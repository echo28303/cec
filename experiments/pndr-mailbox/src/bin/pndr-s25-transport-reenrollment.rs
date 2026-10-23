//! Fixed-path, owner-private S25 transport-only preparation and readback.
use std::sync::atomic::{AtomicBool, Ordering};
static LOCAL_STOP: AtomicBool = AtomicBool::new(false);
extern "C" fn stop_local(_: libc::c_int) {
    LOCAL_STOP.store(true, Ordering::SeqCst);
}
fn main() {
    std::panic::set_hook(Box::new(|_| {
        eprintln!("S25_TRANSPORT_REENROLLMENT_REFUSED")
    }));
    let result = std::panic::catch_unwind(|| {
        let args = std::env::args_os().collect::<Vec<_>>();
        if args.len() != 2 {
            return Err(pndr_mailbox::Error::Denied);
        }
        if args[1] == "prepare" {
            pndr_mailbox::s25_fixture::prepare_transport_reenrollment()
                .map(|()| "S25_TRANSPORT_REENROLLMENT_PASS")
        } else if args[1] == "check" {
            pndr_mailbox::s25_fixture::check_transport_reenrollment()
                .map(|()| "S25_TRANSPORT_REENROLLMENT_PASS")
        } else if args[1] == "renew" {
            pndr_mailbox::s25_fixture::prepare_transport_renewal()
                .map(|()| "S25_TRANSPORT_RENEWAL_PASS")
        } else if args[1] == "check-renewal" {
            pndr_mailbox::s25_fixture::check_transport_renewal()
                .map(|()| "S25_TRANSPORT_RENEWAL_PASS")
        } else if args[1] == "renew-02" {
            pndr_mailbox::s25_fixture::prepare_transport_renewal_02()
                .map(|()| "S25_TRANSPORT_RENEWAL_02_PASS")
        } else if args[1] == "check-renewal-02" {
            pndr_mailbox::s25_fixture::check_transport_renewal_02()
                .map(|()| "S25_TRANSPORT_RENEWAL_02_PASS")
        } else if args[1] == "local-check" {
            pndr_mailbox::s25_fixture::check_isolated_local_transport()
                .map(|()| "S25_ISOLATED_LOCAL_BINDINGS_PASS")
        } else if args[1] == "local-serve" {
            unsafe {
                libc::signal(libc::SIGTERM, stop_local as usize);
                libc::signal(libc::SIGINT, stop_local as usize);
            }
            pndr_mailbox::s25_fixture::serve_isolated_local_transport(&LOCAL_STOP)
                .map(|()| "S25_ISOLATED_LOCAL_CARRIER_STOPPED")
        } else {
            Err(pndr_mailbox::Error::Denied)
        }
    })
    .unwrap_or(Err(pndr_mailbox::Error::Denied));
    match result {
        Ok(label) => println!("{label}"),
        Err(_) => {
            eprintln!("S25_TRANSPORT_REENROLLMENT_REFUSED");
            std::process::exit(1);
        }
    }
}
