//! Release helpers called by build.ps1 and build.sh. Not shipped to stations.
//!
//! ```text
//! ao-buildtools sbom <workspace> <out.json> [--product NAME] [--version VER] [--tool NAME=VERSION]...
//! ao-buildtools pe-timestamp <file.exe>
//! ```
//! `sbom` reads `SOURCE_DATE_EPOCH` for the document timestamp.

mod sbom;

use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;

/// License data of every package in the lockfile, from `cargo metadata`.
pub fn cargo_metadata(workspace: &Path) -> Result<BTreeMap<(String, String), sbom::Meta>, String> {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let out = Command::new(cargo)
        .args(["metadata", "--format-version", "1", "--locked", "--manifest-path"])
        .arg(workspace.join("Cargo.toml"))
        .output()
        .map_err(|e| format!("cargo metadata: {e}"))?;
    if !out.status.success() {
        return Err(format!("cargo metadata selhalo: {}", String::from_utf8_lossy(&out.stderr).trim()));
    }
    sbom::parse_metadata(&String::from_utf8_lossy(&out.stdout))
}

/// TimeDateStamp of the COFF header of a PE file (0 = no timestamp).
pub fn pe_timestamp(bytes: &[u8]) -> Result<u32, String> {
    let u32_at = |at: usize| bytes.get(at..at + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
    if bytes.get(..2) != Some(b"MZ") {
        return Err("není PE soubor (chybí MZ)".into());
    }
    let pe = u32_at(0x3c).ok_or("zkrácený soubor")? as usize;
    if bytes.get(pe..pe + 4) != Some(b"PE\0\0") {
        return Err("není PE soubor (chybí PE hlavička)".into());
    }
    u32_at(pe + 8).ok_or_else(|| "zkrácená hlavička COFF".into())
}

fn run(args: &[String]) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("sbom") if args.len() >= 3 => {
            let workspace = Path::new(&args[1]);
            let mut opts = sbom::Options { product: "ai-observatory".into(), ..Default::default() };
            let mut rest = args[3..].iter();
            while let Some(flag) = rest.next() {
                let value = rest.next().ok_or_else(|| format!("{flag} bez hodnoty"))?;
                match flag.as_str() {
                    "--product" => opts.product = value.clone(),
                    "--version" => opts.version = value.clone(),
                    "--tool" => {
                        let (n, v) = value.split_once('=').ok_or_else(|| format!("--tool {value}: čekám NÁZEV=VERZE"))?;
                        opts.tools.push((n.trim().into(), v.trim().into()));
                    }
                    _ => return Err(format!("neznámý přepínač {flag}")),
                }
            }
            if opts.version.is_empty() {
                opts.version = proto::version();
            }
            opts.epoch = match std::env::var("SOURCE_DATE_EPOCH") {
                Ok(s) if !s.trim().is_empty() => Some(s.trim().parse().map_err(|_| format!("SOURCE_DATE_EPOCH={s} není číslo"))?),
                _ => None,
            };
            let lock_text = std::fs::read_to_string(workspace.join("Cargo.lock")).map_err(|e| format!("Cargo.lock: {e}"))?;
            let lock = sbom::parse_lock(&lock_text)?;
            let meta = cargo_metadata(workspace)?;
            let (doc, warnings) = sbom::build(&lock, &meta, &opts)?;
            for w in &warnings {
                eprintln!("UPOZORNĚNÍ SBOM: {w}");
            }
            let mut text = serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?;
            text.push('\n');
            std::fs::write(&args[2], text).map_err(|e| format!("{}: {e}", args[2]))?;
            println!("SBOM: {} balíčků z Cargo.lock -> {}", lock.len(), args[2]);
            Ok(())
        }
        Some("pe-timestamp") if args.len() == 2 => {
            let bytes = std::fs::read(&args[1]).map_err(|e| format!("{}: {e}", args[1]))?;
            println!("{}", pe_timestamp(&bytes).map_err(|e| format!("{}: {e}", args[1]))?);
            Ok(())
        }
        _ => Err("použití: ao-buildtools sbom <workspace> <out.json> [--product N] [--version V] [--tool N=V]...\n       ao-buildtools pe-timestamp <file.exe>".into()),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Err(e) = run(&args) {
        eprintln!("{e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pe_timestamp_reads_coff_header() {
        let mut b = vec![0u8; 0x100];
        b[..2].copy_from_slice(b"MZ");
        b[0x3c] = 0x80;
        b[0x80..0x84].copy_from_slice(b"PE\0\0");
        b[0x88..0x8c].copy_from_slice(&0x6a5b_4c3du32.to_le_bytes());
        assert_eq!(pe_timestamp(&b), Ok(0x6a5b_4c3d));
        assert!(pe_timestamp(&b[..0x86]).is_err());
        b[0x80] = b'X';
        assert!(pe_timestamp(&b).unwrap_err().contains("PE hlavička"));
        assert!(pe_timestamp(b"#!/bin/sh").is_err());
    }

    #[test]
    fn usage_errors() {
        assert!(run(&[]).unwrap_err().contains("použití"));
        let a = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert!(run(&a(&["sbom", ".", "x.json", "--tool"])).unwrap_err().contains("bez hodnoty"));
        assert!(run(&a(&["sbom", ".", "x.json", "--tool", "rustc"])).unwrap_err().contains("NÁZEV=VERZE"));
        assert!(run(&a(&["sbom", ".", "x.json", "--bogus", "1"])).unwrap_err().contains("neznámý"));
    }
}
