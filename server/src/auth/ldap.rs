//! Direct, authenticated LDAPS. Users always sign in with their own bind. An
//! optional read-only service account only serves diagnostics and the periodic
//! membership check. No plaintext fallback or referrals.
mod ber;
#[cfg(test)]
pub(crate) mod fake;
#[cfg(test)]
pub(super) mod tests;
mod transport;

use std::{sync::Arc, time::Duration};
use tokio::{net::TcpStream, sync::Semaphore, time::timeout};
use tokio_rustls::{
    client::TlsStream,
    rustls::{pki_types::ServerName, ClientConfig},
    TlsConnector,
};

const DEADLINE: Duration = Duration::from_secs(5);

pub(crate) struct Directory {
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
    /// Bind name and password of the optional service account. Never printed.
    service: Option<(String, String)>,
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub(crate) enum Outcome {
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

/// One line of a connection test, for the settings page.
pub(crate) struct Step {
    pub label: &'static str,
    pub ok: bool,
    pub detail: &'static str,
}

/// Result of a sign-in test: the outcome plus membership in each group.
pub(crate) struct Probe {
    pub outcome: Outcome,
    pub admin_group: bool,
    pub reader_group: bool,
}

pub(crate) struct Members {
    pub admins: Vec<String>,
    pub readers: Vec<String>,
    pub truncated: bool,
}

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
        let service = match (get("AO_LDAP_BIND_DN", ""), get("AO_LDAP_BIND_PASSWORD", "")) {
            (name, password) if name.is_empty() && password.is_empty() => None,
            (name, password)
                if (name.contains('=') || name.contains('@'))
                    && name.len() <= 1024
                    && !name.chars().any(char::is_control)
                    && !password.is_empty()
                    && password.len() <= 1024
                    && !password.contains('\0') =>
            {
                Some((name, password))
            }
            _ => {
                return Err("Servisní účet AD: vyplňte AO_LDAP_BIND_DN (DN nebo UPN) i AO_LDAP_BIND_PASSWORD, nebo nechte obě prázdné.")
            }
        };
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
            service,
        }))
    }

    pub fn has_service(&self) -> bool {
        self.service.is_some()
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
        self.verify(name, password, false).await.outcome
    }

    /// Sign-in test for the settings page: like `check`, but searches both groups.
    pub async fn probe(&self, name: &str, password: &str) -> Probe {
        self.verify(name, password, true).await
    }

    async fn verify(&self, name: &str, password: &str, all: bool) -> Probe {
        let outcome = |outcome| Probe { outcome, admin_group: false, reader_group: false };
        if password.is_empty() || password.contains('\0') {
            return outcome(Outcome::Invalid);
        }
        // An unavailable controller must not exhaust the local password workers.
        let Ok(_permit) = self.connections.try_acquire() else {
            return outcome(Outcome::Unavailable);
        };
        match timeout(DEADLINE, self.authenticate(name, password, all)).await {
            Ok(Ok(probe)) => probe,
            Ok(Err(Failure::Invalid)) => outcome(Outcome::Invalid),
            _ => outcome(Outcome::Unavailable),
        }
    }

    async fn connect(&self) -> Result<TlsStream<TcpStream>> {
        let socket = TcpStream::connect((self.host.as_str(), self.port)).await?;
        socket.set_nodelay(true)?;
        Ok(TlsConnector::from(self.tls.clone())
            .connect(self.server_name.clone(), socket)
            .await?)
    }

    async fn authenticate(&self, name: &str, password: &str, all: bool) -> Result<Probe> {
        let (_, sam) = name.split_once('\\').ok_or(Failure::Invalid)?;
        let mut stream = self.connect().await?;
        ber::bind(&mut stream, &format!("{sam}@{}", self.suffix), password).await?;
        // A stored UPN can shadow the implicit UPN of a different sAMAccountName.
        // Match the authenticated principal, not just the supplied login string.
        let sid = ber::identity(&mut stream, name).await?;
        let mut found = [false; 2];
        for (index, (id, group)) in [(3, &self.admins), (4, &self.readers)].into_iter().enumerate() {
            found[index] = ber::member(&mut stream, id, &self.base, sam, sid.as_deref(), group, false).await?;
            if found[index] && !all {
                break;
            }
        }
        let outcome = match found {
            [true, _] => Outcome::Member { admin: true },
            [false, true] => Outcome::Member { admin: false },
            _ => Outcome::NoGroup,
        };
        Ok(Probe { outcome, admin_group: found[0], reader_group: found[1] })
    }

    async fn service_bind(&self) -> Result<TlsStream<TcpStream>> {
        let (name, password) = self.service.as_ref().ok_or(Failure::Unavailable)?;
        let mut stream = self.connect().await?;
        ber::bind(&mut stream, name, password).await?;
        Ok(stream)
    }

    /// TLS and certificate, with a service account also bind and the three DNs.
    pub async fn test(&self) -> Vec<Step> {
        let mut steps = Vec::new();
        let Ok(_permit) = self.connections.try_acquire() else {
            steps.push(Step { label: "Spojení", ok: false, detail: "server právě obsluhuje jiná ověření, zkuste to znovu" });
            return steps;
        };
        if timeout(DEADLINE, self.diagnose(&mut steps)).await.is_err() {
            steps.push(Step { label: "Časový limit", ok: false, detail: "řadič neodpověděl do 5 s" });
        }
        steps
    }

    async fn diagnose(&self, steps: &mut Vec<Step>) {
        let socket = match TcpStream::connect((self.host.as_str(), self.port)).await {
            Ok(socket) => socket,
            Err(_) => {
                steps.push(Step { label: "Spojení TCP", ok: false, detail: "server nebo port nedostupný" });
                return;
            }
        };
        steps.push(Step { label: "Spojení TCP", ok: true, detail: "port odpovídá" });
        let _ = socket.set_nodelay(true);
        let mut stream = match TlsConnector::from(self.tls.clone()).connect(self.server_name.clone(), socket).await {
            Ok(stream) => stream,
            Err(_) => {
                steps.push(Step {
                    label: "TLS a certifikát",
                    ok: false,
                    detail: "certifikát neodpovídá CA nebo otisku, nebo jméno serveru nesouhlasí s certifikátem",
                });
                return;
            }
        };
        steps.push(Step { label: "TLS a certifikát", ok: true, detail: "certifikát ověřen" });
        let Some((name, password)) = &self.service else { return };
        match ber::bind(&mut stream, name, password).await {
            Ok(()) => steps.push(Step { label: "Servisní účet", ok: true, detail: "přihlášen" }),
            Err(Failure::Invalid) => {
                steps.push(Step { label: "Servisní účet", ok: false, detail: "odmítnut, zkontrolujte jméno a heslo" });
                return;
            }
            Err(Failure::Unavailable) => {
                steps.push(Step { label: "Servisní účet", ok: false, detail: "řadič vrátil chybu" });
                return;
            }
        }
        for (id, label, dn) in [
            (2, "Základ hledání", &self.base),
            (3, "Skupina správců", &self.admins),
            (4, "Skupina čtenářů", &self.readers),
        ] {
            let (ok, detail) = match ber::exists(&mut stream, id, dn).await {
                Ok(true) => (true, "nalezeno"),
                Ok(false) => (false, "nenalezeno nebo servisní účet nemá právo čtení"),
                Err(_) => (false, "řadič vrátil chybu"),
            };
            steps.push(Step { label, ok, detail });
        }
    }

    /// Members of both groups through the service account. Read only.
    pub async fn preview(&self) -> std::result::Result<Members, &'static str> {
        if self.service.is_none() {
            return Err("Náhled členů vyžaduje servisní účet.");
        }
        let Ok(_permit) = self.connections.try_acquire() else {
            return Err("Server právě obsluhuje jiná ověření, zkuste to znovu.");
        };
        let run = async {
            let mut stream = self.service_bind().await?;
            let (admins, a) = ber::members(&mut stream, 2, &self.base, &self.admins).await?;
            let (readers, r) = ber::members(&mut stream, 3, &self.base, &self.readers).await?;
            Ok::<_, Failure>(Members { admins, readers, truncated: a || r })
        };
        match timeout(DEADLINE, run).await {
            Ok(Ok(members)) => Ok(members),
            Ok(Err(Failure::Invalid)) => Err("Servisní účet byl odmítnut."),
            _ => Err("Řadič není dostupný nebo vrátil chybu."),
        }
    }

    /// Current membership of a signed-in account, through the service account.
    /// Disabled or deleted accounts are `NoGroup`. Any failure of the service
    /// account itself is `Unavailable` and must never revoke anyone.
    pub async fn recheck(&self, name: &str) -> Outcome {
        let Some((_, sam)) = name.split_once('\\') else { return Outcome::Unavailable };
        let Ok(_permit) = self.connections.try_acquire() else { return Outcome::Unavailable };
        let run = async {
            let mut stream = self.service_bind().await.map_err(|_| Failure::Unavailable)?;
            for (id, group, admin) in [(2, &self.admins, true), (3, &self.readers, false)] {
                if ber::member(&mut stream, id, &self.base, sam, None, group, true).await? {
                    return Ok(Outcome::Member { admin });
                }
            }
            Ok::<_, Failure>(Outcome::NoGroup)
        };
        match timeout(DEADLINE, run).await {
            Ok(Ok(outcome)) => outcome,
            _ => Outcome::Unavailable,
        }
    }
}
