//! Explicitly inactive native archive verifier process. All success bytes are
//! emitted by the library only after the full native archive audit completes.
fn main() {
    std::panic::set_hook(Box::new(|_| eprintln!("PNDR_NATIVE_ARCHIVE_VERIFY_PANIC")));
    match std::panic::catch_unwind(cec_wallet::pndr_archive_verifier::run_stdio) {
        Ok(Ok(())) => (),
        Ok(Err(error)) => {
            eprintln!("{}", error.label());
            std::process::exit(1);
        }
        Err(_) => std::process::exit(1),
    }
}
