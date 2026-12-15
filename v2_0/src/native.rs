//! Windows-only FFI. All strings and handles stay inside the client. No subprocesses.
use crate::{
    Result,
    detection::{
        self,
        Finding::{self, *},
        Snapshot,
    },
};
use std::{
    fs::{self, File},
    io::{self, Read, Write},
    mem::size_of,
    os::windows::{
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawHandle,
    },
    path::{Path, PathBuf},
    ptr::{null, null_mut},
};
use windows_sys::Win32::{
    Foundation::*,
    Security::{Cryptography::*, WinTrust::*},
    Storage::{FileSystem::*, Packaging::Appx::*},
    System::{Console::*, Diagnostics::ToolHelp::*, Registry::*, Threading::*},
};

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}
fn string(buf: &[u16]) -> String {
    String::from_utf16_lossy(buf.split(|&v| v == 0).next().unwrap_or_default())
}

pub fn protect(bytes: &[u8], seal: bool) -> Result<Vec<u8>> {
    let input = CRYPT_INTEGER_BLOB {
        cbData: bytes.len().try_into()?,
        pbData: bytes.as_ptr() as *mut u8,
    };
    let mut out = CRYPT_INTEGER_BLOB::default();
    // DPAPI reads the input blob synchronously. Its allocation is owned by LocalFree.
    unsafe {
        let ok = if seal {
            CryptProtectData(
                &input,
                null(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        } else {
            CryptUnprotectData(
                &input,
                null_mut(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        };
        if ok == 0 || out.pbData.is_null() {
            return Err("DPAPI".into());
        }
        let data = std::slice::from_raw_parts_mut(out.pbData, out.cbData as usize);
        let copy = data.to_vec();
        data.fill(0);
        LocalFree(out.pbData.cast());
        Ok(copy)
    }
}
pub fn secret() -> Result<String> {
    // Restore the exact input mode even if console input fails.
    unsafe {
        let h = GetStdHandle(STD_INPUT_HANDLE);
        let mut mode = 0;
        if GetConsoleMode(h, &mut mode) == 0 || SetConsoleMode(h, mode & !ENABLE_ECHO_INPUT) == 0 {
            return Err("console".into());
        }
        let mut line = String::new();
        let read = io::stdin().read_line(&mut line);
        let ok = SetConsoleMode(h, mode);
        println!();
        read?;
        if ok == 0 {
            return Err("console".into());
        }
        Ok(line.trim().to_owned())
    }
}
pub fn clear() {
    unsafe {
        let h = GetStdHandle(STD_OUTPUT_HANDLE);
        let mut mode = 0;
        if GetConsoleMode(h, &mut mode) != 0
            && SetConsoleMode(h, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING) != 0
        {
            print!("\x1b[2J\x1b[3J\x1b[H");
            let _ = io::stdout().flush();
            SetConsoleMode(h, mode);
        }
    }
}

fn local(p: &Path) -> bool {
    let Some(s) = p.to_str() else { return false };
    if !p.is_absolute()
        || s.as_bytes().get(1..3) != Some(b":\\")
        || !s.as_bytes()[0].is_ascii_alphabetic()
        || s[2..].contains(':')
    {
        return false;
    }
    if unsafe { GetDriveTypeW(wide(&s[..3]).as_ptr()) } != 3 {
        return false;
    }
    p.ancestors()
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .all(|part| {
            fs::symlink_metadata(part)
                .is_ok_and(|m| m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0)
        })
}
fn version(p: &[u16]) -> (String, String) {
    // VerQueryValue points into the owned version buffer. Bound each slice to that buffer.
    unsafe {
        let size = GetFileVersionInfoSizeW(p.as_ptr(), null_mut());
        if size == 0 || size > 1024 * 1024 {
            return Default::default();
        }
        let mut buf = vec![0u32; (size as usize).div_ceil(4)];
        if GetFileVersionInfoW(p.as_ptr(), 0, size, buf.as_mut_ptr().cast()) == 0 {
            return Default::default();
        }
        let query = |field: &str, bytes: bool| -> Option<&[u16]> {
            let mut addr = null_mut();
            let mut n = 0;
            if VerQueryValueW(buf.as_ptr().cast(), wide(field).as_ptr(), &mut addr, &mut n) == 0 {
                return None;
            }
            let count = if bytes { n / 2 } else { n } as usize;
            if (addr as usize) < buf.as_ptr() as usize
                || !(addr as usize).is_multiple_of(2)
                || (addr as usize).checked_add(count * 2)? > buf.as_ptr() as usize + size as usize
            {
                return None;
            }
            Some(std::slice::from_raw_parts(addr.cast(), count))
        };
        let mut langs = vec![(0x409, 0x4b0), (0x409, 0x4e4)];
        if let Some(t) = query(r"\VarFileInfo\Translation", true) {
            for pair in t.chunks_exact(2).take(16) {
                langs.insert(0, (pair[0], pair[1]))
            }
        }
        for (lang, cp) in langs {
            let get = |key: &str| {
                query(&format!(r"\StringFileInfo\{lang:04x}{cp:04x}\{key}"), false)
                    .map(string)
                    .unwrap_or_default()
            };
            let product = get("ProductName");
            let original = get("OriginalFilename");
            if !product.is_empty() || !original.is_empty() {
                return (product, original);
            }
        }
        Default::default()
    }
}
fn signer(file: &File, p: &[u16]) -> Option<String> {
    let mut info = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: p.as_ptr(),
        hFile: file.as_raw_handle(),
        ..Default::default()
    };
    let mut data = WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 { pFile: &mut info },
        dwStateAction: WTD_STATEACTION_VERIFY,
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE,
        ..Default::default()
    };
    let mut policy = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    // Inspect only the leaf of the signer chain selected by the successful policy check.
    unsafe {
        let status = WinVerifyTrust(
            null_mut(),
            &mut policy,
            (&mut data as *mut WINTRUST_DATA).cast(),
        );
        let result = (|| {
            if status != 0 || data.hWVTStateData.is_null() {
                return None;
            }
            let provider = WTHelperProvDataFromStateData(data.hWVTStateData);
            if provider.is_null() {
                return None;
            }
            let signer = WTHelperGetProvSignerFromChain(provider, 0, 0, 0);
            if signer.is_null() {
                return None;
            }
            let cert = WTHelperGetProvCertFromChain(signer, 0).as_ref()?.pCert;
            if cert.is_null() {
                return None;
            }
            let mut name = [0u16; 256];
            let n = CertGetNameStringW(
                cert,
                CERT_NAME_SIMPLE_DISPLAY_TYPE,
                0,
                null(),
                name.as_mut_ptr(),
                256,
            );
            (n > 1 && n < 256).then(|| string(&name))
        })();
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(
            null_mut(),
            &mut policy,
            (&mut data as *mut WINTRUST_DATA).cast(),
        );
        result
    }
}
fn inspect(index: usize, path: &Path) -> Finding {
    if !local(path) {
        return Unknown;
    }
    let Ok(f) = File::options()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(path)
    else {
        return Unknown;
    };
    let p = wide(path.to_str().unwrap());
    let Some(who) = signer(&f, &p) else {
        return Unknown;
    };
    let (product, original) = version(&p);
    detection::desktop(
        index,
        path.file_name()
            .unwrap_or_default()
            .to_str()
            .unwrap_or_default(),
        &who,
        &product,
        &original,
    )
}
const TARGETS: [(&str, &str, usize); 3] = [
    ("Cursor", "Cursor.exe", 0),
    ("Ollama", "ollama app.exe", 1),
    ("Ollama", "ollama.exe", 1),
];
fn installs(s: &mut Snapshot) {
    for (folder, exe, index) in TARGETS {
        let mut candidates = vec![];
        for (base, sub) in [
            ("LOCALAPPDATA", "Programs"),
            ("ProgramFiles", ""),
            ("ProgramFiles(x86)", ""),
        ] {
            if let Some(root) = std::env::var_os(base) {
                candidates.push(PathBuf::from(root).join(sub).join(folder).join(exe))
            }
        }
        for key in [HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE] {
            let mut buf = vec![0u16; 32768];
            let mut len = 65536;
            let name = wide(&format!(
                r"Software\Microsoft\Windows\CurrentVersion\App Paths\{exe}"
            ));
            match unsafe {
                RegGetValueW(
                    key,
                    name.as_ptr(),
                    null(),
                    RRF_RT_REG_SZ,
                    null_mut(),
                    buf.as_mut_ptr().cast(),
                    &mut len,
                )
            } {
                0 => candidates.push(PathBuf::from(string(&buf).trim_matches('"'))),
                ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => (),
                _ => s.observe(index, 0, Unknown),
            }
        }
        for path in candidates {
            let Some(root) = path.to_str().and_then(|v| v.get(..3)) else {
                s.observe(index, 0, Unknown);
                continue;
            };
            if !root.ends_with(":\\")
                || !root.as_bytes()[0].is_ascii_alphabetic()
                || path
                    .components()
                    .any(|part| matches!(part, std::path::Component::ParentDir))
                || unsafe { GetDriveTypeW(wide(root).as_ptr()) } != 3
            {
                s.observe(index, 0, Unknown);
                continue;
            }
            for part in path.ancestors().collect::<Vec<_>>().into_iter().rev() {
                match fs::symlink_metadata(part) {
                    Ok(m) if m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 => {
                        s.observe(index, 0, Unknown);
                        break;
                    }
                    Ok(_) if part == path => s.observe(index, 0, inspect(index, &path)),
                    Ok(_) => (),
                    Err(e) if e.kind() == io::ErrorKind::NotFound => break,
                    Err(_) => {
                        s.observe(index, 0, Unknown);
                        break;
                    }
                }
            }
        }
    }
}

struct App {
    index: usize,
    full: String,
    aumid: String,
    path: PathBuf,
}
const FAMILIES: [&str; 3] = [
    "OpenAI.ChatGPT-Desktop_2p2nqsd0c76g0",
    "OpenAI.ChatGPT_2p2nqsd0c76g0",
    "OpenAI.Codex_2p2nqsd0c76g0",
];
fn packages(family: &str) -> Option<Vec<String>> {
    let mut count = 0;
    let mut size = 0;
    let id = wide(family);
    // The returned pointers must point into the caller's UTF-16 buffer.
    unsafe {
        let result =
            GetPackagesByPackageFamily(id.as_ptr(), &mut count, null_mut(), &mut size, null_mut());
        if result == 0 && count == 0 {
            return Some(vec![]);
        }
        if result != ERROR_INSUFFICIENT_BUFFER || count > 128 || size > 65536 {
            return None;
        }
        let mut names = vec![null_mut(); count as usize];
        let mut buf = vec![0u16; size as usize];
        if GetPackagesByPackageFamily(
            id.as_ptr(),
            &mut count,
            names.as_mut_ptr(),
            &mut size,
            buf.as_mut_ptr(),
        ) != 0
        {
            return None;
        }
        names
            .into_iter()
            .take(count as usize)
            .map(|p| {
                let index = (p as usize).checked_sub(buf.as_ptr() as usize)? / 2;
                Some(string(buf.get(index..)?))
            })
            .collect()
    }
}
// Read only the Id and Executable attributes of installed AppxManifest application
// entries and cross-check the registered AUMID. Never read a user's documents.
fn attr<'a>(tag: &'a str, key: &str) -> Option<&'a str> {
    let (_, v) = tag.split_once(&format!(" {key}="))?;
    let quote = v.chars().next()?;
    if !matches!(quote, '"' | '\'') {
        return None;
    }
    v[1..].split_once(quote).map(|p| p.0)
}
fn app_entries(family: &str, full: &str) -> Option<Vec<App>> {
    let name = wide(full);
    let mut origin = 0;
    let mut len = 32768;
    let mut buf = vec![0u16; len as usize];
    let ids = unsafe {
        if GetStagedPackageOrigin(name.as_ptr(), &mut origin) != 0
            || origin != PackageOrigin_Store
            || GetPackagePathByFullName(name.as_ptr(), &mut len, buf.as_mut_ptr()) != 0
        {
            return None;
        }
        let mut handle = null_mut();
        if OpenPackageInfoByFullName(name.as_ptr(), 0, &mut handle) != 0 {
            return None;
        }
        let mut data = vec![0usize; 8192];
        let mut bytes = 65536;
        let mut count = 0;
        let rc = GetPackageApplicationIds(handle, &mut bytes, data.as_mut_ptr().cast(), &mut count);
        ClosePackageInfo(handle);
        if rc != 0 || count > 128 {
            return None;
        }
        let start = data.as_ptr() as usize;
        let view = std::slice::from_raw_parts(data.as_ptr().cast::<u16>(), data.len() * 4);
        let mut ids = Vec::new();
        for &p in data.iter().take(count as usize) {
            ids.push(string(view.get(p.checked_sub(start)? / 2..)?))
        }
        ids
    };
    let dir = PathBuf::from(string(&buf));
    let manifest = dir.join("AppxManifest.xml");
    if !local(&manifest) {
        return None;
    }
    let mut xml = String::new();
    File::open(manifest)
        .ok()?
        .take(524288)
        .read_to_string(&mut xml)
        .ok()?;
    let xml = xml.replace(['\r', '\n', '\t'], " ");
    let mut apps = Vec::new();
    for rest in xml.split("<Application ").skip(1) {
        let tag = format!(" {}", rest.split_once('>')?.0);
        let Some(exe) = attr(&tag, "Executable") else {
            continue;
        };
        let path = Path::new(exe);
        if path
            .components()
            .any(|c| !matches!(c, std::path::Component::Normal(_)))
        {
            continue;
        }
        let file = path.file_name()?.to_str()?;
        if !matches!(
            file.to_ascii_lowercase().as_str(),
            "codex.exe" | "chatgpt.exe"
        ) {
            continue;
        }
        let id = attr(&tag, "Id")?;
        let aumid = format!("{family}!{id}");
        let path = dir.join(path);
        if !local(&path) || !ids.iter().any(|v| v.eq_ignore_ascii_case(&aumid)) {
            continue;
        }
        let (product, _) = version(&wide(path.to_str()?));
        if let Some(index) = detection::store_app(id, file, &product) {
            apps.push(App {
                index,
                full: full.into(),
                aumid,
                path,
            })
        }
    }
    (!apps.is_empty()).then_some(apps)
}

struct Handle(HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}
fn running(index: usize, id: u32, apps: &[App]) -> Finding {
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, id);
        if h.is_null() {
            return Unknown;
        }
        let _guard = Handle(h);
        let mut buf = vec![0u16; 32768];
        let mut n = 32768;
        if QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut n) == 0 {
            return Unknown;
        }
        let image = string(&buf[..n as usize]);
        let path = Path::new(&image);
        if index < 2 {
            return inspect(index, path);
        }
        let mut a = [0u16; 512];
        let mut size = 512;
        if GetApplicationUserModelId(h, &mut size, a.as_mut_ptr()) != 0 {
            return Unknown;
        }
        let mut f = [0u16; 512];
        size = 512;
        if GetPackageFullName(h, &mut size, f.as_mut_ptr()) != 0 {
            return Unknown;
        }
        if apps.iter().any(|v| {
            v.index == index
                && v.full == string(&f)
                && v.aumid.eq_ignore_ascii_case(&string(&a))
                && v.path
                    .to_str()
                    .is_some_and(|s| s.eq_ignore_ascii_case(&image))
        }) {
            Yes
        } else {
            Unknown
        }
    }
}
pub fn snapshot() -> Snapshot {
    let mut s = Snapshot::new();
    installs(&mut s);
    let mut apps = Vec::new();
    for family in FAMILIES {
        let fallback = if family.contains("Codex") { 3 } else { 2 };
        let Some(list) = packages(family) else {
            s.observe(fallback, 0, Unknown);
            continue;
        };
        for name in list {
            if let Some(found) = app_entries(family, &name) {
                for app in found {
                    s.observe(app.index, 0, Yes);
                    apps.push(app)
                }
            } else {
                s.observe(fallback, 0, Unknown);
                if fallback == 3 {
                    s.observe(2, 0, Unknown)
                }
            }
        }
    }
    // Iterate names in-place. Open only candidate processes with limited query access.
    unsafe {
        let h = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        let mut entry = PROCESSENTRY32W {
            dwSize: size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        if h == INVALID_HANDLE_VALUE {
            for i in 0..4 {
                s.observe(i, 1, Unknown)
            }
            return s;
        }
        let _guard = Handle(h);
        let mut ok = Process32FirstW(h, &mut entry);
        while ok != 0 {
            let index = match string(&entry.szExeFile).to_ascii_lowercase().as_str() {
                "cursor.exe" => Some(0),
                "ollama.exe" | "ollama app.exe" => Some(1),
                "chatgpt.exe" => Some(2),
                "codex.exe" => Some(3),
                _ => None,
            };
            if let Some(i) = index {
                if s.status[i][1] != Yes {
                    s.observe(i, 1, running(i, entry.th32ProcessID, &apps))
                }
            }
            ok = Process32NextW(h, &mut entry);
        }
        if GetLastError() != ERROR_NO_MORE_FILES {
            for i in 0..4 {
                s.observe(i, 1, Unknown)
            }
        }
    }
    s
}
