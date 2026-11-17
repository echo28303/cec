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
    thread: Option<JoinHandle<()>>,
    pub dropped: Arc<AtomicBool>,
    path: PathBuf,
    address: cec_core::local_socket::PinnedSocketPath,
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
fn write(stream: &mut UnixStream, raw: &[u8]) {
    stream.write_all(&(raw.len() as u32).to_be_bytes()).unwrap();
    stream.write_all(raw).unwrap();
    stream.shutdown(Shutdown::Write).unwrap()
}
impl ReplyLoss {
    pub fn start(path: &Path, actor: &Path, receipt: &Path) -> Self {
        assert!(!path.exists());
        let address = cec_core::local_socket::PinnedSocketPath::new(path).unwrap();
        address.check_current().unwrap();
        let listener = UnixListener::bind(address.kernel_path()).unwrap();
        address.check_current().unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let dropped = Arc::new(AtomicBool::new(false));
        let s = stop.clone();
        let d = dropped.clone();
        let actor = cec_core::local_socket::PinnedSocketPath::new(actor).unwrap();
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
                write(&mut backend, &request);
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
                    write(&mut peer, &response)
                }
            }
        });
        Self {
            stop,
            thread: Some(thread),
            dropped,
            path: path.to_owned(),
            address,
        }
    }
}
impl Drop for ReplyLoss {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(t) = self.thread.take() {
            t.join().unwrap()
        }
        if self.address.check_current().is_ok() {
            let _ = fs::remove_file(&self.path);
        }
    }
}
