//! PNDRS12L\x01 plan, role1: original160, rootA, rootB, logicalclock,
//! W01input-out, original-writer-out, pair-out. Role2: root, logicalclock.
//! Optional role2 tail PNDRS12P\x01: private pause-endpoint path + exact
//! publication-request32. Opt-in s12h-coordinator build only, otherwise refused.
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
        1 => {
            let original = r.path()?;
            let roots = [r.path()?, r.path()?];
            let clock = r.path()?;
            let input = r.path()?;
            let writer = r.path()?;
            let pair = r.path()?;
            r.end()?;
            l::provision_pair(&original, roots, &clock, &input, &writer, &pair)
        }
        2 => {
            let root = r.path()?;
            let clock = r.path()?;
            if raw.len() > 9 + 1 + 4 + root.as_os_str().len() + 4 + clock.as_os_str().len() {
                #[cfg(feature = "s12h-coordinator")]
                {
                    r.tag(b"PNDRS12P\x01")?;
                    let endpoint = r.path()?;
                    let request = r.array()?;
                    l::configure_prepare_pause(&root, &clock, endpoint, request)?;
                }
                #[cfg(not(feature = "s12h-coordinator"))]
                return Err(Error::Denied);
            }
            r.end()?;
            // Only async-signal-safe atomic notification occurs in the handler.
            unsafe {
                libc::signal(libc::SIGTERM, stop as usize);
                libc::signal(libc::SIGINT, stop as usize);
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
