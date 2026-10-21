//! Provider-only bounded observer. The controller owns startup and whole-session
//! 1800s shutdown; this command owns only the <=600s read phase.
use pndr_mailbox::{Error, Result, laboratory as l, s23_provider_observer as observer};
use std::path::Path;
fn run() -> Result<observer::Verified> {
    let args: Vec<_> = std::env::args_os().collect();
    if args.get(1).is_some_and(|arg| arg == "--prepare-original") {
        l::need(args.len() == 5)?;
        let raw = l::read(Path::new(&args[2]), observer::MAX_CONFIG)?;
        l::need(observer::hex(&observer::sha256(&raw)) == args[3].to_str().ok_or(Error::Invalid)?)?;
        observer::prepare_original(&raw, Path::new(&args[4]))?;
        println!(
            "S23_PROVIDER_OBSERVER_PREPARE PASS wallet_open=0 authority_attach=0 provider_open=0 writes_original=0"
        );
        std::process::exit(0);
    }
    l::need(args.len() == 6 && args[1] == "--observe")?;
    let expected = args[3].to_str().ok_or(Error::Invalid)?;
    l::need(expected.len() == 64 && expected.bytes().all(|b| b.is_ascii_hexdigit()))?;
    let raw = l::read(Path::new(&args[2]), observer::MAX_CONFIG)?;
    let actual: String = observer::sha256(&raw)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    l::need(actual == expected)?;
    let config = observer::Config::decode(&raw)?;
    let seconds = args[5]
        .to_str()
        .ok_or(Error::Invalid)?
        .parse()
        .map_err(|_| Error::Invalid)?;
    observer::observe(&config, Path::new(&args[4]), seconds)
}
fn main() {
    match run() {
        Ok(result) => println!(
            "S23_PROVIDER_OBSERVER PASS selected_entry={} CURRENT=2 OBSERVE=2 wallet_open=0 authority_attach=0 provider_mutations=0 native_roles=0 application_retries=0",
            result.selected_entry
        ),
        Err(error) => {
            eprintln!("S23_PROVIDER_OBSERVER FAIL fixed_class={}", error as u8);
            std::process::exit(1);
        }
    }
}
