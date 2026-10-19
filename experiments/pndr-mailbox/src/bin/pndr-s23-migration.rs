//! Explicit nonfinancial migration transport fixture; no CEC initialization.
use std::{
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
};
static STOP: AtomicBool = AtomicBool::new(false);
extern "C" fn stop(_: libc::c_int) {
    STOP.store(true, Ordering::SeqCst);
}
fn main() {
    std::panic::set_hook(Box::new(|_| eprintln!("S23_MIGRATION_PANIC")));
    unsafe {
        libc::signal(libc::SIGTERM, stop as *const () as libc::sighandler_t);
        libc::signal(libc::SIGINT, stop as *const () as libc::sighandler_t);
    }
    let result = std::panic::catch_unwind(|| -> pndr_mailbox::Result<()> {
        let args: Vec<_> = std::env::args_os().collect();
        if args.len() != 2 {
            return Err(pndr_mailbox::Error::Invalid);
        }
        let raw = pndr_mailbox::laboratory::read(Path::new(&args[1]), 8192)?;
        pndr_mailbox::s23_migration::run(&raw, &STOP)
    })
    .unwrap_or(Err(pndr_mailbox::Error::StorageUnavailable));
    match result {
        Ok(()) => println!("S23_NONFINANCIAL_MIGRATION STOPPED"),
        Err(_) => {
            eprintln!("S23_NONFINANCIAL_MIGRATION FAIL");
            std::process::exit(1);
        }
    }
}
