fn main() {
    if pndr_mailbox::account_view::run().is_err() {
        eprintln!("account-view scopes refused");
        std::process::exit(1);
    }
}
