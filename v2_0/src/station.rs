use crate::{
    Result,
    contract::*,
    detection::Snapshot,
    native,
    protocol::*,
    queue::{Queue, Status},
    transport,
};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::{self, BufRead, IsTerminal, Write},
    path::Path,
    sync::mpsc,
    thread,
    time::Duration,
};

#[derive(Debug)]
pub struct Notice(pub &'static str);
impl std::fmt::Display for Notice {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for Notice {}
fn line() -> Result<String> {
    let mut v = String::new();
    io::stdin().read_line(&mut v)?;
    Ok(v.trim().into())
}
#[derive(Serialize, Deserialize)]
struct Identity {
    secret: Vec<u8>,
    trust: Trust,
    grant: Option<Grant>,
}
impl Identity {
    fn save(&self) -> Result<()> {
        let bytes = native::protect(&serde_json::to_vec(self)?, true)?;
        let mut f = fs::File::create("identity.tmp")?;
        f.write_all(&bytes)?;
        f.sync_all()?;
        drop(f);
        fs::rename("identity.tmp", "identity.dpapi")?;
        Ok(())
    }
    fn load() -> Result<Self> {
        if Path::new("identity.dpapi").exists() {
            let data = native::protect(&fs::read("identity.dpapi")?, false)?;
            let id: Self = serde_json::from_slice(&data)?;
            id.trust.endpoint.validate()?;
            return Ok(id);
        }
        if Path::new("queue.sqlite").exists() {
            return Err(Notice("Chybí původní identita. Fronta zůstala zachována.").into());
        }
        let path = std::env::current_exe()?.with_file_name("trust.json");
        let bytes = fs::read(path)
            .map_err(|_| Notice("Vedle klienta chybí veřejný soubor trust.json z Debianu."))?;
        println!("Zadejte SHA-256 souboru trust.json z důvěryhodné konzole Debianu (64 znaků):");
        if !line()?.eq_ignore_ascii_case(&fingerprint(&bytes)) {
            return Err(Notice("Otisk nesouhlasí. Spojení nebylo navázáno.").into());
        }
        let trust: Trust = serde_json::from_slice(&bytes)?;
        trust.endpoint.validate()?;
        let id = Self {
            secret: Key::generate(),
            trust,
            grant: None,
        };
        id.save()?;
        Ok(id)
    }
    fn enroll(&mut self, key: &Key) -> Result<()> {
        let mut answer = transport::register(&self.trust, key, None)?;
        loop {
            match answer {
                Answer::Authorized(grant) => {
                    if !self.trust.accepts(&grant, &key.public(), day() as u64) {
                        return Err(Notice("Podpis nebo rozsah oprávnění nesouhlasí.").into());
                    }
                    self.grant = Some(grant);
                    self.save()?;
                    return Ok(());
                }
                Answer::Pending => {
                    println!(
                        "Čeká na schválení. Porovnejte otisk ve správě zařízení. Po schválení stiskněte Enter, nebo Q pro ukončení."
                    );
                    if line()?.eq_ignore_ascii_case("q") {
                        return Ok(());
                    }
                    answer = transport::register(&self.trust, key, None)?;
                }
                Answer::Rejected => {
                    println!(
                        "Vložte soukromý jednorázový kód ze sekce Zařízení. Prázdný vstup ukončí klienta."
                    );
                    let code = native::secret()?;
                    if code.is_empty() {
                        return Ok(());
                    }
                    answer = transport::register(&self.trust, key, Some(code))?;
                    if matches!(answer, Answer::Rejected) {
                        println!("Kód je neplatný, použitý nebo vypršel.")
                    }
                }
            }
        }
    }
}
fn menu() {
    println!(
        "[1] Zkontrolovat aplikace   [2] Odeslat souhrn   [3] Zahodit náhled\n[4] Ověřit spojení bez čítačů   [Q] Konec   •   volbu potvrďte Enter"
    );
}
pub fn run() -> Result<()> {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return Err(Notice("Vyžaduje se interaktivní konzole.").into());
    }
    let dir = std::path::PathBuf::from(std::env::var_os("LOCALAPPDATA").ok_or("profile")?)
        .join("AI Observatory")
        .join("Windows-v4");
    fs::create_dir_all(&dir)?;
    std::env::set_current_dir(dir)?;
    let lock = fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open("client.lock")?;
    lock.try_lock().map_err(|_| Notice("Klient už běží."))?;
    println!("AI Observatory 2.0 · Windows");
    let mut id = Identity::load()?;
    let k = Key::load(&id.secret);
    let pk = k.public();
    println!(
        "Server: {} · Otisk stanice SHA-256:\n{}",
        id.trust.endpoint.name,
        fingerprint(&pk)
    );
    if id.grant.is_none() {
        id.enroll(&k)?
    }
    let Some(g) = id.grant.as_ref() else {
        return Ok(());
    };
    let t = &id.trust;
    if !t.accepts(g, &pk, g.first) {
        return Err(Notice("Neplatné oprávnění Windows.").into());
    }
    let mut queue = Queue::open(Path::new("queue.sqlite"), g)?;
    println!("Oprávnění Windows · ve frontě: {}", queue.count()?);
    let (send, recv) = mpsc::channel();
    thread::spawn(move || {
        for v in io::stdin().lock().lines().map_while(|v| v.ok()) {
            if send.send(v).is_err() {
                break;
            }
        }
    });
    let mut preview: Option<(u64, Snapshot)> = None;
    menu();
    loop {
        if queue.retire(g.last)? {
            println!("Platnost některých dávek uplynula bez potvrzení.")
        }
        if !t.accepts(g, &pk, day() as u64) {
            return Err(Notice("Oprávnění není platné. Kontrola i přenos jsou zastaveny.").into());
        }
        match recv.recv_timeout(Duration::from_millis(650)) {
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
            Err(mpsc::RecvTimeoutError::Timeout) => (),
            Ok(command) => match command.trim().to_ascii_lowercase().as_str() {
                "q" => break,
                "1" => {
                    if !t.accepts(g, &pk, day() as u64) {
                        continue;
                    }
                    native::clear();
                    drop(preview.take());
                    let d = day() as u64;
                    let view = native::snapshot();
                    view.show();
                    println!("Soukromý náhled • nic z náhledu dosud nebylo uloženo ani odesláno.");
                    preview = Some((d, view));
                    menu();
                }
                "2" => {
                    if let Some((d, snapshot)) = &preview {
                        if !t.accepts(g, &pk, day() as u64) {
                            continue;
                        }
                        let rows = snapshot.rows();
                        let empty = rows.is_empty();
                        if !empty {
                            queue.confirm(t, g, &k, *d, rows)?
                        }
                        preview = None;
                        native::clear();
                        if empty {
                            println!("Bez pozitivních nálezů. Žádná dávka nevznikla.")
                        } else {
                            println!("Souhrn potvrzen a uložen v SQLite. Čeká na doručení.")
                        }
                        menu()
                    } else {
                        println!("Není žádný nepotvrzený náhled.")
                    }
                }
                "3" => {
                    preview = None;
                    native::clear();
                    println!("Náhled zahozen.");
                    menu()
                }
                "4" => match transport::register(t, &k, None) {
                    Ok(Answer::Authorized(ref permit))
                        if t.accepts(permit, &pk, day() as u64)
                            && permit.proof == g.proof
                            && transport::probe(t).is_ok() =>
                    {
                        println!("Spojení i oprávnění ověřeny. Bez čítačů.")
                    }
                    _ => println!("Spojení nebo oprávnění nelze ověřit."),
                },
                _ => menu(),
            },
        }
        match queue.deliver(t, g, &pk)? {
            Status::Idle => (),
            Status::InvalidReceipt(n) => {
                println!("Chyba podpisu potvrzení. Dávka zůstává ve frontě, další pokus za {n} s.")
            }
            Status::Waiting(n) => println!(
                "Spojení nebo potvrzení se nezdařilo. Dávka zůstává ve frontě, další pokus za {n} s."
            ),
            Status::Delivered => println!(
                "Doručeno · podpis potvrzení o uložení ověřen. Ve frontě: {}",
                queue.count()?
            ),
            Status::Expired => println!("Dávka překročila retenční okno."),
        }
    }
    if preview.is_some() {
        native::clear()
    }
    Ok(())
}
