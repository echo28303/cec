fn main() {
    if pndr_private::account_view::run().is_err() {
        eprintln!("account-view crypto refused");
        std::process::exit(1);
    }
}
