//! Agent settings in HKLM\SOFTWARE\AIObservatory, set by `install` or Group Policy.

use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE};
use winreg::RegKey;

use crate::stationkey::{self, StationKey};

pub const KEY: &str = "SOFTWARE\\AIObservatory";
/// SHA-256 of the server certificate (WP-13), 64 hex characters.
pub const PIN_VALUE: &str = "ServerCertSha256";

#[derive(Clone, Debug, Default)]
pub struct Config {
    pub server: String,
    pub token: String,
    pub interval_min: u64,
    /// Pinned SHA-256 of the server certificate, 64 lowercase hex; empty = no pinning.
    pub pin: String,
    /// The station key from its protected registry key; `None` when missing
    /// or not readable (not running as SYSTEM or administrator).
    pub station_key: Option<StationKey>,
}

/// Normalise a certificate fingerprint as printed by PowerShell
/// (`GetCertHashString('SHA256')`), openssl (`AB:CD:…`) or by hand:
/// separators `:`, `-` and spaces are dropped, the case is ignored.
pub fn normalize_pin(s: &str) -> Option<String> {
    let hex: String = s.chars().filter(|c| !matches!(c, ':' | '-' | ' ' | '\t')).collect::<String>().to_ascii_lowercase();
    (hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit())).then_some(hex)
}

impl Config {
    pub fn load() -> Config {
        let mut c = Config { interval_min: 15, ..Default::default() };
        if let Ok(k) = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(KEY, KEY_READ) {
            c.server = k.get_value("ServerUrl").unwrap_or_default();
            c.token = k.get_value("Token").unwrap_or_default();
            if let Ok(n) = k.get_value::<u32, _>("IntervalMinutes") {
                c.interval_min = n as u64;
            }
            // A value that is not a fingerprint is kept as is: sending then fails
            // with a clear error instead of silently going without pinning.
            let pin: String = k.get_value(PIN_VALUE).unwrap_or_default();
            c.pin = normalize_pin(&pin).unwrap_or_else(|| pin.trim().to_string());
        }
        if let Ok(v) = std::env::var("AO_SERVER") {
            c.server = v;
        }
        if let Ok(v) = std::env::var("AO_TOKEN") {
            c.token = v;
        }
        c.interval_min = c.interval_min.clamp(1, 24 * 60);
        if let stationkey::Found::Key(k) = stationkey::read(&stationkey::Store::machine()) {
            c.station_key = Some(k);
        }
        c
    }

    pub fn save(&self) -> std::io::Result<()> {
        let (k, _) = RegKey::predef(HKEY_LOCAL_MACHINE).create_subkey_with_flags(KEY, KEY_WRITE)?;
        k.set_value("ServerUrl", &self.server)?;
        k.set_value("Token", &self.token)?;
        k.set_value("IntervalMinutes", &(self.interval_min as u32))?;
        if self.pin.is_empty() {
            match k.delete_value(PIN_VALUE) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
                _ => {}
            }
        } else {
            k.set_value(PIN_VALUE, &self.pin)?;
        }
        Ok(())
    }

    /// Apply --server, --token, --interval, --pin and --no-pin flags.
    pub fn apply_flags(&mut self, args: &[String]) -> Result<(), String> {
        let mut i = 0;
        while i < args.len() {
            let val = |i: usize| args.get(i + 1).cloned().ok_or_else(|| format!("{} vyžaduje hodnotu", args[i]));
            match args[i].as_str() {
                "--server" => { self.server = val(i)?; i += 1; }
                "--token" => { self.token = val(i)?; i += 1; }
                "--interval" => {
                    self.interval_min = val(i)?.parse().map_err(|_| "--interval musí být číslo (minuty)".to_string())?;
                    i += 1;
                }
                "--pin" => {
                    self.pin = normalize_pin(&val(i)?).ok_or_else(|| "--pin musí být SHA-256 otisk certifikátu (64 hex znaků, oddělovače : povoleny)".to_string())?;
                    i += 1;
                }
                "--no-pin" => self.pin.clear(),
                _ => {}
            }
            i += 1;
        }
        Ok(())
    }

    /// Settings that cannot work together; checked before anything is sent or saved.
    pub fn check(&self) -> Result<(), String> {
        let s = self.server.trim().to_ascii_lowercase();
        if !s.is_empty() && !s.starts_with("http://") && !s.starts_with("https://") {
            return Err(format!("adresa serveru musí začínat http:// nebo https:// ({})", self.server));
        }
        if !self.pin.is_empty() {
            if normalize_pin(&self.pin).is_none() {
                return Err(format!("{PIN_VALUE} v registru není SHA-256 otisk (64 hex znaků)"));
            }
            if s.starts_with("http://") {
                return Err(format!("je nastaven otisk certifikátu ({PIN_VALUE}), ale adresa serveru je http://; použijte https://"));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FP: &str = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";

    #[test]
    fn pin_forms() {
        assert_eq!(normalize_pin(FP).as_deref(), Some(FP));
        assert_eq!(normalize_pin(&FP.to_uppercase()).as_deref(), Some(FP));
        let colons = FP.as_bytes().chunks(2).map(|c| std::str::from_utf8(c).unwrap().to_uppercase()).collect::<Vec<_>>().join(":");
        assert_eq!(normalize_pin(&colons).as_deref(), Some(FP));
        assert_eq!(normalize_pin(&format!(" {FP} ")).as_deref(), Some(FP));
        for bad in ["", "abc", &FP[..60], &format!("{FP}00"), &FP.replace('a', "x")] {
            assert_eq!(normalize_pin(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn flags_and_checks() {
        let mut c = Config { server: "https://ao.firma.local:8443".into(), ..Default::default() };
        c.apply_flags(&["--pin".into(), FP.to_uppercase()]).unwrap();
        assert_eq!(c.pin, FP);
        assert!(c.check().is_ok());
        assert!(c.apply_flags(&["--pin".into(), "short".into()]).is_err());
        assert_eq!(c.pin, FP, "a rejected --pin keeps the old value");
        // A pin with plain HTTP would silently skip the check: refused.
        c.server = "http://ao:8080".into();
        assert!(c.check().unwrap_err().contains("https://"));
        c.apply_flags(&["--no-pin".into()]).unwrap();
        assert!(c.pin.is_empty() && c.check().is_ok());
        c.server = "ftp://x".into();
        assert!(c.check().is_err());
        c.server = "https://x".into();
        c.pin = "garbage".into();
        assert!(c.check().is_err());
    }
}
