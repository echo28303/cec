fn main() {
    std::panic::set_hook(Box::new(|_| eprintln!("PAYMENT_REQUEST_WORKER_PANIC")));
    match std::panic::catch_unwind(pndr_private::payment_requests::run_worker) {
        Ok(Ok(())) => (),
        _ => {
            eprintln!("PAYMENT_REQUEST_WORKER_REFUSED");
            std::process::exit(1);
        }
    }
}
