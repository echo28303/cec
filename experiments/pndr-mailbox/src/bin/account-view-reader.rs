fn main() {
    if pndr_mailbox::account_reader::run().is_err() {
        eprintln!("account-view reader refused");
        std::process::exit(1);
    }
}
