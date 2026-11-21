//! Current already-provisioned provider process with exact root and clock.
use pndr_mailbox::{Error, Metrics, Node, Result, laboratory as l};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
static STOP: AtomicBool = AtomicBool::new(false);
extern "C" fn stop(_: libc::c_int) {
    STOP.store(true, Ordering::SeqCst);
}
fn run() -> Result<()> {
    let args: Vec<_> = std::env::args_os().collect();
    l::need(args.len() == 2)?;
    let raw = l::read(std::path::Path::new(&args[1]), 16384)?;
    let mut r = l::Cursor::new(&raw);
    r.tag(b"PNDRS12L\x01")?;
    match r.byte()? {
        2 => {
            let root = r.path()?;
            let clock = r.path()?;
            r.end()?;
            l::need(!l::current_local_root(&root).is_some_and(|run| l::is_dpos_s02_root(&run)))?;
            // Only async-signal-safe atomic notification occurs in the handler.
            unsafe {
                libc::signal(libc::SIGTERM, stop as *const () as usize);
                libc::signal(libc::SIGINT, stop as *const () as usize);
            }
            let flag = Arc::new(AtomicBool::new(false));
            let child = flag.clone();
            let monitor = std::thread::spawn(move || {
                while !STOP.load(Ordering::SeqCst) && !child.load(Ordering::SeqCst) {
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
                child.store(true, Ordering::SeqCst);
            });
            let result = Node::open_with_clock(
                &root,
                Arc::new(Metrics::default()),
                Arc::new(l::LogicalClock(clock)),
            )
            .and_then(|n| n.serve(flag.clone()));
            flag.store(true, Ordering::SeqCst);
            monitor.join().map_err(|_| Error::StorageUnavailable)?;
            result
        }
        _ => Err(Error::Invalid),
    }
}
fn main() {
    match run() {
        Ok(()) => println!("S12H_PROVIDER PASS"),
        Err(e) => {
            eprintln!("S12H_PROVIDER FAIL {}", e as u8);
            std::process::exit(1)
        }
    }
}
