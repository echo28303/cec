fn main() {
    std::panic::set_hook(Box::new(|_| eprintln!("ND1_WORKER_PANIC")));
    match std::panic::catch_unwind(pndr_private::nd1::run_worker) {
        Ok(Ok(())) => (),
        _ => {
            eprintln!("ND1_WORKER_REFUSED");
            std::process::exit(1);
        }
    }
}
