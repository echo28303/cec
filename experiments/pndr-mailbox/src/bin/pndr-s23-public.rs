//! Fixed public signed-byte backend; argument is a private PNDRS23P1 plan.
use std::{
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
};
static STOP: AtomicBool = AtomicBool::new(false);
extern "C" fn stop(_: libc::c_int) {
    STOP.store(true, Ordering::SeqCst);
}
fn main() {
    std::panic::set_hook(Box::new(|_| eprintln!("S23_PUBLIC_PANIC")));
    let result = std::panic::catch_unwind(|| -> pndr_mailbox::Result<()> {
        let args: Vec<_> = std::env::args_os().collect();
        if args.len() != 2 {
            return Err(pndr_mailbox::Error::Invalid);
        }
        let config = pndr_mailbox::s23_public::Config::load(Path::new(&args[1]))?;
        unsafe {
            libc::signal(libc::SIGTERM, stop as *const () as libc::sighandler_t);
            libc::signal(libc::SIGINT, stop as *const () as libc::sighandler_t);
        }
        pndr_mailbox::s23_public::serve(config, &STOP)
    })
    .unwrap_or(Err(pndr_mailbox::Error::StorageUnavailable));
    match result {
        Ok(()) => println!("S23_PUBLIC STOPPED"),
        Err(_) => {
            eprintln!("S23_PUBLIC FAIL");
            std::process::exit(1);
        }
    }
}
