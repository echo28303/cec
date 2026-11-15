//! Shared real HTTP lost-reply cut, without access to financial state.
use super::*;
/// An actual transport cut after the normal node API returns. All requests go
/// through the ordinary HTTP server; only one already returned Submit response
/// is discarded. No success result or financial authority is manufactured.
pub(super) struct ReplyCut {
    pub(super) address: SocketAddr,
    pub(super) armed: Arc<AtomicBool>,
    pub(super) lost: Arc<Mutex<Option<cec_api::Response>>>,
    stop: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
}
impl ReplyCut {
    pub(super) fn new(listener: TcpListener, upstream: SocketAddr) -> Self {
        Self::selected(listener, upstream, false)
    }
    pub(super) fn conditional(listener: TcpListener, upstream: SocketAddr) -> Self {
        Self::selected(listener, upstream, true)
    }
    fn selected(listener: TcpListener, upstream: SocketAddr, conditional: bool) -> Self {
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let armed = Arc::new(AtomicBool::new(false));
        let lost = Arc::new(Mutex::new(None));
        let stop = Arc::new(AtomicBool::new(false));
        let (arm, observed, stopping) = (armed.clone(), lost.clone(), stop.clone());
        let thread = thread::spawn(move || {
            while !stopping.load(Ordering::Acquire) {
                let (mut stream, _) = match listener.accept() {
                    Ok(pair) => pair,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                    Err(e) => panic!("reply-cut listener: {e}"),
                };
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut raw = Vec::new();
                let (end, length) = loop {
                    let mut b = [0; 4096];
                    let n = stream.read(&mut b).unwrap();
                    assert!(n > 0 && raw.len() + n <= 2 * 1024 * 1024);
                    raw.extend_from_slice(&b[..n]);
                    if let Some(end) = raw.windows(4).position(|b| b == b"\r\n\r\n") {
                        let header = std::str::from_utf8(&raw[..end]).unwrap();
                        let length = header
                            .lines()
                            .find_map(|line| {
                                let (name, value) = line.split_once(':')?;
                                name.eq_ignore_ascii_case("content-length")
                                    .then(|| value.trim().parse::<usize>().unwrap())
                            })
                            .unwrap();
                        break (end + 4, length);
                    }
                };
                assert!(length <= 2 * 1024 * 1024);
                while raw.len() - end < length {
                    let mut b = [0; 4096];
                    let n = stream.read(&mut b).unwrap();
                    assert!(n > 0);
                    raw.extend_from_slice(&b[..n]);
                }
                let request: cec_api::Request =
                    serde_json::from_slice(&raw[end..end + length]).unwrap();
                let is_submit = if conditional {
                    matches!(&request, cec_api::Request::CertifyFeeContribution { .. })
                } else {
                    matches!(&request, cec_api::Request::SubmitPayment { .. })
                };
                let response = cec_api::http::post_blocking(
                    upstream,
                    &request,
                    2 * 1024 * 1024,
                    Duration::from_secs(10),
                )
                .unwrap();
                if is_submit && arm.swap(false, Ordering::AcqRel) {
                    assert!(observed.lock().unwrap().replace(response).is_none());
                    // The connection closes with zero HTTP response bytes.
                    continue;
                }
                let body = serde_json::to_vec(&response).unwrap();
                write!(stream,"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",body.len()).unwrap();
                stream.write_all(&body).unwrap();
            }
        });
        Self {
            address,
            armed,
            lost,
            stop,
            thread: Some(thread),
        }
    }
}
impl Drop for ReplyCut {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        self.thread.take().unwrap().join().unwrap();
    }
}
