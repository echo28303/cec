//! Inactive native archive verifier and isolated protected DATA importer.
//! Success follows the complete native/private audit; no mode activates authority.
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
