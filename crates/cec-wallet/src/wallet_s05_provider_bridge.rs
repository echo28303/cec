//! Test-controller transport into the separately allowlisted host provider proxy.
//! Browser receives an ephemeral loopback HTTP proxy; no host TCP namespace.
use crate::{Result, WalletError};
use std::{
    io::{Read, Write},
    net::{Ipv4Addr, SocketAddrV4, TcpListener},
    os::{fd::AsRawFd, unix::net::UnixStream},
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::Duration,
};
pub(super) struct Bridge {
    address: SocketAddrV4,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}
impl Bridge {
    pub(super) fn new(path: &Path) -> Result<Self> {
        if path != Path::new("/provider/network") {
            return Err(WalletError::Request);
        }
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(|_| WalletError::Io)?;
        listener
            .set_nonblocking(true)
            .map_err(|_| WalletError::Io)?;
        let address = match listener.local_addr().map_err(|_| WalletError::Io)? {
            std::net::SocketAddr::V4(v) => v,
            _ => return Err(WalletError::Request),
        };
        let path = path.to_owned();
        let stop = Arc::new(AtomicBool::new(false));
        let cancelled = stop.clone();
        let worker = thread::spawn(move || {
            let workers = Arc::new(Mutex::new(Vec::new()));
            let mut accepted = 0;
            while !cancelled.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut incoming, _)) => {
                        if accepted >= 128 {
                            break;
                        }
                        accepted += 1;
                        let Ok(mut outgoing) = UnixStream::connect(&path) else {
                            continue;
                        };
                        let _ = incoming.set_read_timeout(Some(Duration::from_secs(2)));
                        let _ = incoming.set_write_timeout(Some(Duration::from_secs(2)));
                        let _ = outgoing.set_read_timeout(Some(Duration::from_secs(2)));
                        let _ = outgoing.set_write_timeout(Some(Duration::from_secs(2)));
                        let stop = cancelled.clone();
                        let handle = thread::spawn(move || {
                            let mut buffer = [0; 32768];
                            while !stop.load(Ordering::Acquire) {
                                let mut poll = [
                                    libc::pollfd {
                                        fd: incoming.as_raw_fd(),
                                        events: libc::POLLIN,
                                        revents: 0,
                                    },
                                    libc::pollfd {
                                        fd: outgoing.as_raw_fd(),
                                        events: libc::POLLIN,
                                        revents: 0,
                                    },
                                ];
                                if unsafe { libc::poll(poll.as_mut_ptr(), 2, 100) } < 0 {
                                    break;
                                }
                                if poll[0].revents
                                    & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)
                                    != 0
                                    || poll[1].revents
                                        & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)
                                        != 0
                                {
                                    break;
                                }
                                if poll[0].revents & libc::POLLIN != 0 {
                                    match incoming.read(&mut buffer) {
                                        Ok(0) | Err(_) => break,
                                        Ok(n) => {
                                            if outgoing.write_all(&buffer[..n]).is_err() {
                                                break;
                                            }
                                        }
                                    }
                                }
                                if poll[1].revents & libc::POLLIN != 0 {
                                    match outgoing.read(&mut buffer) {
                                        Ok(0) | Err(_) => break,
                                        Ok(n) => {
                                            if incoming.write_all(&buffer[..n]).is_err() {
                                                break;
                                            }
                                        }
                                    }
                                }
                            }
                        });
                        if let Ok(mut active) = workers.lock() {
                            active.push(handle)
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10))
                    }
                    Err(_) => break,
                }
            }
            cancelled.store(true, Ordering::Release);
            // Drop waits only for finite 2-second stream I/O or 100-ms poll.
            if let Ok(mut active) = workers.lock() {
                for handle in active.drain(..) {
                    let _ = handle.join();
                }
            }
        });
        Ok(Self {
            address,
            stop,
            worker: Some(worker),
        })
    }
    pub(super) fn address(&self) -> SocketAddrV4 {
        self.address
    }
}
impl Drop for Bridge {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}
