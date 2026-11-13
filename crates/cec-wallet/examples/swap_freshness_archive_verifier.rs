//! Distinct inactive component entrypoint for the second independent full audit.
//! All parsing, authentication, protected-state and archive validation is owned
//! by the same production reader. This wrapper grants no publication authority.
fn main() {
    std::panic::set_hook(Box::new(|_| eprintln!("DIAG6_ARCHIVE_AUDIT_PANIC")));
    match std::panic::catch_unwind(cec_wallet::pndr_archive_verifier::run_stdio) {
        Ok(Ok(())) => (),
        Ok(Err(error)) => {
            eprintln!("{}", error.label());
            std::process::exit(1);
        }
        Err(_) => std::process::exit(1),
    }
}
