#![cfg(windows)]
#[allow(dead_code)]
mod contract;
mod detection;
mod protocol;
mod queue;
mod station;
#[allow(dead_code)]
mod transport;
// The only native boundary is the Windows client. The server forbids unsafe code.
#[allow(unsafe_code)]
mod native;
type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
fn main() {
    std::panic::set_hook(Box::new(|_| eprintln!("Interní chyba klienta.")));
    if let Err(e) = station::run() {
        if let Some(message) = e.downcast_ref::<station::Notice>() {
            eprintln!("{}", message.0)
        } else {
            eprintln!(
                "Operace se nezdařila. Ověřte soubor důvěry, oprávnění a spojení se serverem."
            )
        }
        eprintln!("Ukončete klávesou Enter.");
        let _ = std::io::stdin().read_line(&mut String::new());
        std::process::exit(1)
    }
}
