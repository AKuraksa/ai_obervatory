//! Agent settings in HKLM\SOFTWARE\AIObservatory, set by `install` or Group Policy.

use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE};
use winreg::RegKey;

pub const KEY: &str = "SOFTWARE\\AIObservatory";

#[derive(Clone, Debug)]
pub struct Config {
    pub server: String,
    pub token: String,
    pub interval_min: u64,
}

impl Config {
    pub fn load() -> Config {
        let mut c = Config { server: String::new(), token: String::new(), interval_min: 15 };
        if let Ok(k) = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(KEY, KEY_READ) {
            c.server = k.get_value("ServerUrl").unwrap_or_default();
            c.token = k.get_value("Token").unwrap_or_default();
            if let Ok(n) = k.get_value::<u32, _>("IntervalMinutes") {
                c.interval_min = n as u64;
            }
        }
        if let Ok(v) = std::env::var("AO_SERVER") {
            c.server = v;
        }
        if let Ok(v) = std::env::var("AO_TOKEN") {
            c.token = v;
        }
        c.interval_min = c.interval_min.clamp(1, 24 * 60);
        c
    }

    pub fn save(&self) -> std::io::Result<()> {
        let (k, _) = RegKey::predef(HKEY_LOCAL_MACHINE).create_subkey_with_flags(KEY, KEY_WRITE)?;
        k.set_value("ServerUrl", &self.server)?;
        k.set_value("Token", &self.token)?;
        k.set_value("IntervalMinutes", &(self.interval_min as u32))?;
        Ok(())
    }

    /// Apply --server, --token and --interval flags.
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
                _ => {}
            }
            i += 1;
        }
        Ok(())
    }
}
