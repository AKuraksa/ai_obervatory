//! Station key (WP-14): a random 256-bit secret of this station, sent with
//! every report so that the shared token alone no longer lets anyone report
//! in the name of another station. Wire format and the server's binding rules
//! are in `proto::station`.
//!
//! The key lives in its own registry key, HKLM\SOFTWARE\AIObservatory\Station
//! (value `Key`), whose DACL grants access to SYSTEM and Administrators only and
//! inherits nothing, so ordinary users cannot read it (unlike ServerUrl and
//! Token in the parent key). It is generated once, by `install` or by the
//! service when it is missing, and survives reinstalls and updates. Uninstall
//! deletes it. The key is never logged or printed: only its fingerprint.

use std::fmt;

use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_ALL_ACCESS, KEY_READ};
use winreg::RegKey;

use proto::station;

/// Subkey of HKLM with the station key.
pub const KEY: &str = "SOFTWARE\\AIObservatory\\Station";
const VALUE: &str = "Key";
/// Protected DACL: full control for SYSTEM and Administrators, nobody else, no inheritance from the parent.
pub const SDDL: &str = "D:P(A;OICI;KA;;;SY)(A;OICI;KA;;;BA)";

/// The station key. Debug and Display never show it.
#[derive(Clone, PartialEq, Eq)]
pub struct StationKey(String);

impl StationKey {
    /// Value for the `X-AO-Station-Key` header.
    pub fn wire(&self) -> &str {
        &self.0
    }

    /// Fingerprint as the server stores it (64 hex).
    pub fn fingerprint(&self) -> String {
        station::fingerprint(&self.0).unwrap_or_default()
    }

    /// Short fingerprint for the console.
    pub fn short(&self) -> String {
        station::short(&self.fingerprint())
    }

    #[cfg(test)]
    pub fn from_bytes(k: [u8; station::KEY_BYTES]) -> Self {
        StationKey(station::encode_key(&k))
    }
}

impl fmt::Debug for StationKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "StationKey(otisk {})", self.short())
    }
}

impl fmt::Display for StationKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "otisk {}", self.short())
    }
}

/// Where the key is kept. Production: HKLM\SOFTWARE\AIObservatory\Station;
/// tests use a throwaway key under HKCU.
pub struct Store {
    root: RegKey,
    path: String,
    sddl: String,
}

impl Store {
    pub fn machine() -> Store {
        Store { root: RegKey::predef(HKEY_LOCAL_MACHINE), path: KEY.into(), sddl: SDDL.into() }
    }

    #[cfg(test)]
    pub fn at(root: RegKey, path: &str, sddl: &str) -> Store {
        Store { root, path: path.into(), sddl: sddl.into() }
    }
}

/// What reading the store found.
#[derive(Debug, PartialEq)]
pub enum Found {
    Key(StationKey),
    Missing,
    /// Present but not 64 hex characters.
    Invalid,
    /// Exists but this account may not read it (not an administrator).
    Denied,
}

pub fn read(store: &Store) -> Found {
    let k = match store.root.open_subkey_with_flags(&store.path, KEY_READ) {
        Ok(k) => k,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Found::Missing,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => return Found::Denied,
        Err(_) => return Found::Missing,
    };
    match k.get_value::<String, _>(VALUE) {
        Ok(v) => match station::parse_key(&v) {
            Some(bytes) => Found::Key(StationKey(station::encode_key(&bytes))),
            None => Found::Invalid,
        },
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => Found::Denied,
        Err(_) => Found::Missing,
    }
}

/// The station key, generated and stored when missing or invalid. Returns the
/// key and whether it is new. An existing valid key is never replaced, so
/// running `install` again (Group Policy at every boot) keeps the binding on
/// the server. The DACL is (re)applied every time.
pub fn ensure(store: &Store) -> Result<(StationKey, bool), String> {
    let (k, _) = store
        .root
        .create_subkey_with_flags(&store.path, KEY_ALL_ACCESS)
        .map_err(|e| format!("klíč stanice: registr {}: {e} (spusťte jako správce)", store.path))?;
    restrict(&k, &store.sddl)?;
    if let Ok(v) = k.get_value::<String, _>(VALUE) {
        if let Some(bytes) = station::parse_key(&v) {
            return Ok((StationKey(station::encode_key(&bytes)), false));
        }
    }
    let key = StationKey(station::encode_key(&random_key()?));
    k.set_value(VALUE, &key.0).map_err(|e| format!("klíč stanice: zápis: {e}"))?;
    Ok((key, true))
}

/// Delete the key (uninstall). A missing key is fine.
pub fn remove(store: &Store) -> Result<(), String> {
    match store.root.delete_subkey_all(&store.path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("klíč stanice: odstranění: {e}")),
    }
}

/// 256 bits from the system CSPRNG.
fn random_key() -> Result<[u8; station::KEY_BYTES], String> {
    use windows_sys::Win32::Security::Cryptography::{BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG};
    let mut k = [0u8; station::KEY_BYTES];
    let status = unsafe { BCryptGenRandom(std::ptr::null_mut(), k.as_mut_ptr(), k.len() as u32, BCRYPT_USE_SYSTEM_PREFERRED_RNG) };
    if status != 0 {
        return Err(format!("klíč stanice: generátor náhodných čísel selhal (0x{status:08x})"));
    }
    Ok(k)
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Replace the key's DACL with `sddl`, protected from inheritance.
fn restrict(k: &RegKey, sddl: &str) -> Result<(), String> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
    use windows_sys::Win32::Security::{DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR};
    use windows_sys::Win32::System::Registry::RegSetKeySecurity;
    let text = wide(sddl);
    unsafe {
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(text.as_ptr(), SDDL_REVISION_1, &mut sd, std::ptr::null_mut()) == 0 {
            return Err("klíč stanice: neplatné SDDL".into());
        }
        let rc = RegSetKeySecurity(k.raw_handle() as _, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, sd);
        LocalFree(sd as _);
        if rc != 0 {
            return Err(format!("klíč stanice: nastavení oprávnění selhalo ({rc})"));
        }
    }
    Ok(())
}

/// The key's DACL as SDDL, for tests and diagnostics.
#[cfg(test)]
fn dacl_sddl(store: &Store) -> Option<String> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{ConvertSecurityDescriptorToStringSecurityDescriptorW, SDDL_REVISION_1};
    use windows_sys::Win32::Security::DACL_SECURITY_INFORMATION;
    use windows_sys::Win32::System::Registry::RegGetKeySecurity;
    let k = store.root.open_subkey_with_flags(&store.path, KEY_READ).ok()?;
    unsafe {
        let mut len = 0u32;
        RegGetKeySecurity(k.raw_handle() as _, DACL_SECURITY_INFORMATION, std::ptr::null_mut(), &mut len);
        let mut buf = vec![0u64; (len as usize).div_ceil(8) + 1];
        if RegGetKeySecurity(k.raw_handle() as _, DACL_SECURITY_INFORMATION, buf.as_mut_ptr().cast(), &mut len) != 0 {
            return None;
        }
        let mut out: windows_sys::core::PWSTR = std::ptr::null_mut();
        if ConvertSecurityDescriptorToStringSecurityDescriptorW(buf.as_mut_ptr().cast(), SDDL_REVISION_1, DACL_SECURITY_INFORMATION, &mut out, std::ptr::null_mut()) == 0 {
            return None;
        }
        let mut n = 0;
        while *out.add(n) != 0 {
            n += 1;
        }
        let s = String::from_utf16_lossy(std::slice::from_raw_parts(out, n));
        LocalFree(out as _);
        Some(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use winreg::enums::HKEY_CURRENT_USER;

    /// A throwaway store under HKCU. Tests run without admin rights, so the
    /// production DACL gets one more ACE for the key's owner (OW, the test account).
    pub fn test_store(name: &str) -> Store {
        let path = format!("Software\\AIObservatoryTest\\{name}-{}", std::process::id());
        let root = RegKey::predef(HKEY_CURRENT_USER);
        let _ = root.delete_subkey_all(&path);
        Store::at(root, &path, &format!("{SDDL}(A;OICI;KA;;;OW)"))
    }

    /// Remove the parent test key once no test uses it (fails harmlessly while one still does).
    fn tidy() {
        let _ = RegKey::predef(HKEY_CURRENT_USER).delete_subkey("Software\\AIObservatoryTest");
    }

    #[test]
    fn generates_stores_and_restricts_the_key() {
        let s = test_store("gen");
        assert_eq!(read(&s), Found::Missing);
        let (key, created) = ensure(&s).unwrap();
        assert!(created);
        assert_eq!(key.wire().len(), 64);
        assert!(key.wire().bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
        assert_eq!(read(&s), Found::Key(key.clone()));
        // Two stations never get the same key.
        let other = test_store("gen-other");
        let (key2, _) = ensure(&other).unwrap();
        assert_ne!(key, key2);
        // Protected DACL: SYSTEM, Administrators (and here the test owner), nobody else.
        let dacl = dacl_sddl(&s).expect("DACL not readable");
        assert!(dacl.starts_with("D:P"), "{dacl}");
        for ace in ["(A;OICI;KA;;;SY)", "(A;OICI;KA;;;BA)"] {
            assert!(dacl.contains(ace), "{dacl} lacks {ace}");
        }
        for who in [";BU)", ";WD)", ";AU)", ";IU)", ";RC)"] {
            assert!(!dacl.contains(who), "{dacl} grants {who}");
        }
        assert_eq!(dacl.matches("(A;").count(), 3, "{dacl}");
        remove(&s).unwrap();
        remove(&other).unwrap();
        assert_eq!(read(&s), Found::Missing);
        remove(&s).unwrap();
        tidy();
    }

    #[test]
    fn reinstall_keeps_the_key() {
        let s = test_store("again");
        let (first, created) = ensure(&s).unwrap();
        assert!(created);
        for _ in 0..3 {
            let (again, created) = ensure(&s).unwrap();
            assert!(!created);
            assert_eq!(again, first);
        }
        // A key in another case or with whitespace (edited by hand) is the same key.
        let k = s.root.open_subkey_with_flags(&s.path, KEY_ALL_ACCESS).unwrap();
        k.set_value(VALUE, &format!(" {} ", first.wire().to_uppercase())).unwrap();
        assert_eq!(ensure(&s).unwrap(), (first.clone(), false));
        // A broken value is replaced by a new key.
        k.set_value(VALUE, &"not-a-key".to_string()).unwrap();
        assert_eq!(read(&s), Found::Invalid);
        let (fresh, created) = ensure(&s).unwrap();
        assert!(created);
        assert_ne!(fresh, first);
        // Uninstall deletes it; the next install starts over with a new key.
        remove(&s).unwrap();
        let (after, created) = ensure(&s).unwrap();
        assert!(created && after != fresh);
        remove(&s).unwrap();
        tidy();
    }

    #[test]
    fn production_acl_and_place() {
        assert_eq!(SDDL, "D:P(A;OICI;KA;;;SY)(A;OICI;KA;;;BA)");
        assert_eq!(KEY, format!("{}\\Station", crate::config::KEY));
    }

    #[test]
    fn key_never_shows_in_debug_or_display() {
        let key = StationKey::from_bytes([0xab; 32]);
        let fp = key.fingerprint();
        assert_eq!(fp, station::fingerprint(key.wire()).unwrap());
        for text in [format!("{key:?}"), format!("{key}"), format!("{:?}", Some(key.clone()))] {
            assert!(!text.contains(key.wire()) && !text.contains("abab"), "{text}");
            assert!(text.contains(&key.short()), "{text}");
        }
    }
}
