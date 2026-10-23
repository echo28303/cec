//! One bounded owner-private binary stdin/stdout exchange. No keys or private
//! associations in argv, environment lookups, diagnostics or default telemetry.
use pndr_mailbox::{Error, s25_requests as requests};
use std::io::{Read, Write};
use zeroize::Zeroizing;
fn run() -> pndr_mailbox::Result<()> {
    if std::env::args_os().len() != 1 {
        return Err(Error::Invalid);
    }
    let mut input = Zeroizing::new(Vec::new());
    std::io::stdin()
        .take((requests::WORKER_INPUT_BYTES + 1) as u64)
        .read_to_end(&mut input)
        .map_err(|_| Error::StorageUnavailable)?;
    let output = requests::worker_output(&input)?;
    std::io::stdout()
        .write_all(&output)
        .map_err(|_| Error::PersistenceUncertain)?;
    std::io::stdout()
        .flush()
        .map_err(|_| Error::PersistenceUncertain)
}
fn main() {
    std::panic::set_hook(Box::new(|_| eprintln!("REQUEST_MAILBOX_WORKER_PANIC")));
    match std::panic::catch_unwind(run) {
        Ok(Ok(())) => (),
        Ok(Err(error)) => {
            eprintln!("REQUEST_MAILBOX_WORKER_REFUSED class={}", error as u8);
            std::process::exit(1);
        }
        _ => {
            eprintln!("REQUEST_MAILBOX_WORKER_REFUSED");
            std::process::exit(1);
        }
    }
}
