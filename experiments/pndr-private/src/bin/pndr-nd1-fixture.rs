fn main() {
    std::panic::set_hook(Box::new(|_| eprintln!("ND1_FIXTURE_PANIC")));
    match std::panic::catch_unwind(pndr_private::nd1::run_fixture) {
        Ok(Ok(())) => (),
        _ => {
            eprintln!("ND1_FIXTURE_REFUSED");
            std::process::exit(1);
        }
    }
}
