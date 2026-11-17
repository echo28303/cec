//! Explicit disposable same-process transport fault: forward unchanged authorized
//! bytes, read the real actor reply, drop that one reply, then serve all lookups.
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{Read, Write},
    net::Shutdown,
    os::unix::{
        fs::{OpenOptionsExt, PermissionsExt},
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
pub struct ReplyLoss {
    stop: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
    pub dropped: Arc<AtomicBool>,
    paths: Vec<(PathBuf, cec_core::local_socket::PinnedSocketPath)>,
}
fn read(stream: &mut UnixStream) -> Vec<u8> {
    let mut len = [0; 4];
    stream.read_exact(&mut len).unwrap();
    let n = u32::from_be_bytes(len) as usize;
    assert!((1..=4 * 1024 * 1024).contains(&n));
    let mut raw = vec![0; n];
    stream.read_exact(&mut raw).unwrap();
    let mut eof = [0];
    assert_eq!(stream.read(&mut eof).unwrap(), 0);
    raw
}
fn write(stream: &mut UnixStream, raw: &[u8]) -> std::io::Result<()> {
    stream.write_all(&(raw.len() as u32).to_be_bytes())?;
    stream.write_all(raw)?;
    stream.shutdown(Shutdown::Write)
}
impl ReplyLoss {
    pub fn start(path: &Path, actor: &Path, receipt: &Path) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let dropped = Arc::new(AtomicBool::new(false));
        let mut threads = Vec::new();
        let mut paths = Vec::new();
        for control in [false, true] {
            let suffix = |path: &Path| {
                let mut name = path.as_os_str().to_os_string();
                if control {
                    name.push(".control");
                }
                PathBuf::from(name)
            };
            let path = suffix(path);
            let actor = suffix(actor);
            assert!(!path.exists());
            let address = cec_core::local_socket::PinnedSocketPath::new(&path).unwrap();
            address.check_current().unwrap();
            let listener = UnixListener::bind(address.kernel_path()).unwrap();
            address.check_current().unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
            listener.set_nonblocking(true).unwrap();
            let s = stop.clone();
            let d = dropped.clone();
            let actor = cec_core::local_socket::PinnedSocketPath::new(&actor).unwrap();
            let receipt = receipt.to_owned();
            let thread = thread::spawn(move || {
                while !s.load(Ordering::Acquire) {
                    let (mut peer, _) = match listener.accept() {
                        Ok(v) => v,
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(20));
                            continue;
                        }
                        Err(e) => panic!("local proxy accept: {e}"),
                    };
                    peer.set_read_timeout(Some(Duration::from_secs(120)))
                        .unwrap();
                    let request = read(&mut peer);
                    let parsed: Value = serde_json::from_slice(&request).unwrap();
                    let typed = parsed
                        .get("request")
                        .unwrap_or(&parsed)
                        .get("command")
                        .unwrap();
                    let confirm = typed["command"] == "contact_payment"
                        && typed["operation"]["operation"] == "confirm";
                    let started = Instant::now();
                    actor.check_current().unwrap();
                    let mut backend = UnixStream::connect(actor.kernel_path()).unwrap();
                    actor.check_current().unwrap();
                    backend
                        .set_read_timeout(Some(Duration::from_secs(120)))
                        .unwrap();
                    write(&mut backend, &request).unwrap();
                    let response = read(&mut backend);
                    let reply: Value = serde_json::from_slice(&response).unwrap();
                    if matches!(
                        typed["operation"]["operation"].as_str(),
                        Some("preview_contact" | "accept_contact" | "verify_contact")
                    ) {
                        let path = receipt.parent().unwrap().join(format!(
                            "contact-reply-{}.json",
                            hex::encode(Sha256::digest(&request))
                        ));
                        let record = json!({"scope":"actual actor reply; no financial effect claim", "operation":typed["operation"]["operation"], "actor_status":reply["status"], "actor_error_code":reply["error_code"], "backend_elapsed_ms":started.elapsed().as_millis()});
                        let mut file = fs::OpenOptions::new()
                            .write(true)
                            .create_new(true)
                            .mode(0o600)
                            .open(path)
                            .unwrap();
                        file.write_all(&serde_json::to_vec(&record).unwrap())
                            .unwrap();
                        file.sync_all().unwrap();
                    }
                    if confirm && reply["status"] == "accepted" && !d.swap(true, Ordering::AcqRel) {
                        let record = json!({"boundary":"real actor Confirm reply received then deliberately dropped","request_envelope_sha256":hex::encode(Sha256::digest(&request)),"command_id":typed["operation"]["command_id"],"actor_status":reply["status"]});
                        let mut file = fs::OpenOptions::new()
                            .write(true)
                            .create_new(true)
                            .mode(0o600)
                            .open(&receipt)
                            .unwrap();
                        file.write_all(&serde_json::to_vec(&record).unwrap())
                            .unwrap();
                        file.sync_all().unwrap();
                        drop(peer)
                    } else {
                        // A caller may already have recorded authentic Unknown.
                        // Losing its late reply never repeats the forwarded request.
                        let _ = write(&mut peer, &response);
                    }
                }
            });
            threads.push(thread);
            paths.push((path, address));
        }
        Self {
            stop,
            threads,
            dropped,
            paths,
        }
    }
}
impl Drop for ReplyLoss {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        for thread in self.threads.drain(..) {
            thread.join().unwrap();
        }
        for (path, address) in &self.paths {
            if address.check_current().is_ok() {
                let _ = fs::remove_file(path);
            }
        }
    }
}
