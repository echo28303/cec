fn main() {
    std::panic::set_hook(Box::new(|_| eprintln!("CONTACT_WORKER_PANIC")));
    match std::panic::catch_unwind(pndr_private::contacts::run_history_worker) {
        Ok(Ok(())) => (),
        _ => {
            eprintln!("CONTACT_WORKER_REFUSED");
            std::process::exit(1);
        }
    }
}
