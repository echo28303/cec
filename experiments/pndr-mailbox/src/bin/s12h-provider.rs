//! Current already-provisioned provider process with exact root and clock.
use pndr_mailbox::{Error, Metrics, Node, Result, copy_repair, laboratory as l};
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
    let mode = r.byte()?;
    match mode {
        2 | 3 => {
            let root = r.path()?;
            let clock = r.path()?;
            let repair = if mode == 3 {
                let run = std::path::Path::new(
                    pndr_mailbox::pndr_s28_grant::WALLET_W21_W27_S04_ROOT,
                );
                l::need(root == run.join("q/ra") || root == run.join("q/rb"))?;
                let selection = copy_repair::LocalSelection {
                    config_digest: r.array()?,
                    selector: copy_repair::Selector::parse(r.take(copy_repair::SELECTOR_LEN)?)?,
                };
                Some(copy_repair::Authority::new(selection, r.array()?)?)
            } else {
                None
            };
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
            let metrics = Arc::new(Metrics::default());
            let clock = Arc::new(l::LogicalClock(clock));
            let result = match repair {
                Some(selection) => Node::open_with_copy_repair(&root, metrics, clock, selection),
                None => Node::open_with_clock(&root, metrics, clock),
            }
            .and_then(|node| node.serve(flag.clone()));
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
