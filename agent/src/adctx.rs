//! Active Directory context without LDAP: the OU of the computer and of its
//! users, as recorded by the Group Policy client in the local registry.
//!
//! Group Policy writes the distinguished name of the computer to
//! `...\Group Policy\State\Machine` and of every user it processed to
//! `...\Group Policy\State\<SID>`, value `Distinguished-Name`. The agent only
//! reads these values; it never queries a domain controller itself.

use proto::{ou_path, UserOu};

const STATE_KEY: &str = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Group Policy\\State";
const DN_VALUE: &str = "Distinguished-Name";
/// Shared stations can carry GPO state of many past users; keep the report small.
const MAX_USERS: usize = 200;
const MAX_DN: usize = 1024;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct AdContext {
    pub computer_dn: String,
    pub computer_ou: String,
    pub users: Vec<UserOu>,
}

/// Build the context from raw registry values: the machine DN and `(sid, dn)`
/// pairs. `resolve` turns a SID into "DOMAIN\user". Blank DNs are skipped.
pub fn from_values(machine_dn: &str, users: Vec<(String, String)>, resolve: impl Fn(&str) -> Option<String>) -> AdContext {
    let computer_dn = clean(machine_dn);
    let mut out: Vec<UserOu> = users
        .into_iter()
        .filter(|(sid, _)| is_user_sid(sid))
        .filter_map(|(sid, dn)| {
            let dn = clean(&dn);
            if dn.is_empty() {
                return None;
            }
            let user = resolve(&sid).unwrap_or(sid);
            Some(UserOu { user, ou: ou_path(&dn), dn })
        })
        .collect();
    out.sort_by(|a, b| a.user.to_lowercase().cmp(&b.user.to_lowercase()));
    out.truncate(MAX_USERS);
    AdContext { computer_ou: ou_path(&computer_dn), computer_dn, users: out }
}

/// Domain and Entra ID user SIDs, the same accounts the profile scan looks at.
fn is_user_sid(sid: &str) -> bool {
    sid.starts_with("S-1-5-21-") || sid.starts_with("S-1-12-1-")
}

fn clean(dn: &str) -> String {
    dn.trim().trim_end_matches('\0').chars().take(MAX_DN).collect()
}

/// Read the GPO state. A station outside a domain or without applied GPO has
/// no such key: the result is empty, never an error.
pub fn read() -> AdContext {
    use winreg::enums::HKEY_LOCAL_MACHINE;
    let Ok(state) = winreg::RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey(STATE_KEY) else {
        return AdContext::default();
    };
    let machine_dn: String = state.open_subkey("Machine").and_then(|k| k.get_value(DN_VALUE)).unwrap_or_default();
    let users: Vec<(String, String)> = state
        .enum_keys()
        .flatten()
        .filter(|sid| is_user_sid(sid))
        .filter_map(|sid| {
            let dn: String = state.open_subkey(&sid).and_then(|k| k.get_value(DN_VALUE)).ok()?;
            Some((sid, dn))
        })
        .collect();
    let sids: Vec<String> = users.iter().map(|(s, _)| s.clone()).collect();
    let names = crate::sidnames::accounts(&sids);
    from_values(&machine_dn, users, |sid| names.get(sid).cloned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(sid: &str) -> Option<String> {
        (sid == "S-1-5-21-1-2-3-1001").then(|| "FIRMA\\jnovak".to_string())
    }

    #[test]
    fn builds_computer_and_user_ous() {
        let ctx = from_values(
            "CN=LAB01,OU=IT,OU=Praha,OU=Firma,DC=firma,DC=local\0",
            vec![
                ("S-1-5-21-1-2-3-1001".into(), r"CN=Novák\, Jan,OU=Účetnictví,OU=Firma,DC=firma,DC=local".into()),
                ("S-1-5-21-1-2-3-1002".into(), "CN=Eva,CN=Users,DC=firma,DC=local".into()),
            ],
            names,
        );
        assert_eq!(ctx.computer_ou, "Firma/Praha/IT");
        assert_eq!(ctx.computer_dn, "CN=LAB01,OU=IT,OU=Praha,OU=Firma,DC=firma,DC=local");
        assert_eq!(ctx.users.len(), 2);
        assert_eq!(ctx.users[0].user, "FIRMA\\jnovak");
        assert_eq!(ctx.users[0].ou, "Firma/Účetnictví");
        // Unresolvable SID stays as the SID.
        assert_eq!(ctx.users[1].user, "S-1-5-21-1-2-3-1002");
        assert_eq!(ctx.users[1].ou, "Users");
    }

    #[test]
    fn outside_domain_is_empty() {
        assert_eq!(from_values("", vec![], names), AdContext::default());
        // Blank values and non-user keys are ignored.
        let ctx = from_values("  ", vec![("S-1-5-21-1-2-3-1001".into(), "".into()), ("S-1-5-18".into(), "CN=X,OU=Y,DC=z".into())], names);
        assert_eq!(ctx, AdContext::default());
    }

    #[test]
    fn reading_the_registry_never_fails() {
        // On a dev station outside a domain this is empty; inside one it has a computer DN.
        let ctx = read();
        assert_eq!(ctx.computer_ou, ou_path(&ctx.computer_dn));
        assert!(ctx.users.iter().all(|u| !u.dn.is_empty() && !u.user.is_empty()));
    }
}
