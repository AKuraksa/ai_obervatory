//! Direct, authenticated LDAPS. No service credentials, plaintext fallback or referrals.
mod ber;
#[cfg(test)]
pub(super) mod tests;
mod transport;

use std::{sync::Arc, time::Duration};
use tokio::{net::TcpStream, sync::Semaphore, time::timeout};
use tokio_rustls::{
    rustls::{pki_types::ServerName, ClientConfig},
    TlsConnector,
};

const DEADLINE: Duration = Duration::from_secs(5);

pub(super) struct Directory {
    host: String,
    port: u16,
    server_name: ServerName<'static>,
    tls: Arc<ClientConfig>,
    connections: Semaphore,
    netbios: String,
    suffix: String,
    base: String,
    admins: String,
    readers: String,
    pub max_session: i64,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Outcome {
    Member { admin: bool },
    NoGroup,
    Invalid,
    Unavailable,
}

#[derive(Debug)]
enum Failure {
    Invalid,
    Unavailable,
}

impl From<std::io::Error> for Failure {
    fn from(_: std::io::Error) -> Self {
        Self::Unavailable
    }
}

type Result<T> = std::result::Result<T, Failure>;

fn dns_name(s: &str) -> bool {
    s.len() <= 253
        && s.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

impl Directory {
    pub fn parse(get: impl Fn(&str, &str) -> String) -> std::result::Result<Option<Self>, &'static str> {
        let url = get("AO_LDAP_URL", "");
        if url.is_empty() {
            return Ok(None);
        }
        let bad_url = "AO_LDAP_URL musí mít tvar ldaps://server:636 bez přihlašovacích údajů nebo cesty.";
        let authority = url.strip_prefix("ldaps://").ok_or(bad_url)?;
        let (host, port) = match authority.split_once(':') {
            Some((h, p)) => (h, p.parse::<u16>().ok().filter(|n| *n > 0).ok_or(bad_url)?),
            None => (authority, 636),
        };
        if !dns_name(host) {
            return Err(bad_url);
        }
        let server_name = ServerName::try_from(host.to_owned()).map_err(|_| bad_url)?;
        let domain = get("AO_LDAP_DOMAIN", "");
        let bad_domain =
            "AO_LDAP_DOMAIN musí obsahovat název NetBIOS a příponu UPN, například FIRMA,firma.example.";
        let (netbios, suffix) = domain.split_once(',').ok_or(bad_domain)?;
        let (netbios, suffix) = (netbios.trim(), suffix.trim());
        if netbios.len() > 15
            || netbios.is_empty()
            || !netbios
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            || !dns_name(suffix)
        {
            return Err(bad_domain);
        }
        let base = get("AO_LDAP_BASE_DN", "");
        let admins = get("AO_LDAP_ADMIN_GROUP", "");
        let readers = get("AO_LDAP_READER_GROUP", "");
        if [&base, &admins, &readers]
            .iter()
            .any(|dn| !dn.contains('=') || dn.len() > 4096 || dn.chars().any(char::is_control))
            || admins.trim().eq_ignore_ascii_case(readers.trim())
        {
            return Err("Nastavte AO_LDAP_BASE_DN a různá DN pro AO_LDAP_ADMIN_GROUP a AO_LDAP_READER_GROUP.");
        }
        let max_session = get("AO_LDAP_MAX_SESSION", "28800")
            .parse::<i64>()
            .ok()
            .filter(|s| (1..=31_536_000).contains(s))
            .ok_or("AO_LDAP_MAX_SESSION musí být 1 až 31536000 sekund.")?;
        let tls = transport::client(&get("AO_LDAP_CA", ""), &get("AO_LDAP_PIN", ""))?;
        Ok(Some(Self {
            host: host.to_owned(),
            port,
            server_name,
            tls,
            connections: Semaphore::new(4),
            netbios: netbios.to_ascii_uppercase(),
            suffix: suffix.to_ascii_lowercase(),
            base,
            admins,
            readers,
            max_session,
        }))
    }

    pub fn account(&self, input: &str) -> Option<String> {
        let user = if let Some((domain, user)) = input.split_once('\\') {
            if !domain.eq_ignore_ascii_case(&self.netbios) {
                return None;
            }
            user
        } else if let Some((user, suffix)) = input.split_once('@') {
            if !suffix.eq_ignore_ascii_case(&self.suffix) {
                return None;
            }
            user
        } else {
            input
        };
        if !super::valid_name(user)
            || user.contains([
                '@', '\\', '/', '*', '?', '"', '<', '>', '|', '=', ';', ',', '[', ']', '+',
            ])
            || user.ends_with('$')
        {
            return None;
        }
        Some(format!("{}\\{}", self.netbios, user.to_lowercase()))
    }

    pub async fn check(&self, name: &str, password: &str) -> Outcome {
        if password.is_empty() || password.contains('\0') {
            return Outcome::Invalid;
        }
        // An unavailable controller must not exhaust the local password workers.
        let Ok(_permit) = self.connections.try_acquire() else {
            return Outcome::Unavailable;
        };
        match timeout(DEADLINE, self.authenticate(name, password)).await {
            Ok(Ok(outcome)) => outcome,
            Ok(Err(Failure::Invalid)) => Outcome::Invalid,
            _ => Outcome::Unavailable,
        }
    }

    async fn authenticate(&self, name: &str, password: &str) -> Result<Outcome> {
        let (_, sam) = name.split_once('\\').ok_or(Failure::Invalid)?;
        let socket = TcpStream::connect((self.host.as_str(), self.port)).await?;
        socket.set_nodelay(true)?;
        let mut stream = TlsConnector::from(self.tls.clone())
            .connect(self.server_name.clone(), socket)
            .await?;
        ber::bind(&mut stream, &format!("{sam}@{}", self.suffix), password).await?;
        // A stored UPN can shadow the implicit UPN of a different sAMAccountName.
        // Match the authenticated principal, not just the supplied login string.
        let sid = ber::identity(&mut stream, name).await?;
        for (id, group, admin) in [(3, &self.admins, true), (4, &self.readers, false)] {
            if ber::member(&mut stream, id, &self.base, sam, sid.as_deref(), group).await? {
                return Ok(Outcome::Member { admin });
            }
        }
        Ok(Outcome::NoGroup)
    }
}
