//! Owned S17 actor process interruption. Actual boundary receipt originates in
//! the native encrypted-store/coordinator test child, before the parent signals.
//! This helper never interprets a child failure as a successful refusal.
use super::pndr_s17_fixture::{Check, need};
use std::{
    fs::{File, OpenOptions},
    io::{Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            fs::OpenOptionsExt,
            process::{CommandExt, ExitStatusExt},
        },
    },
    path::Path,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

pub(crate) const CHILD_TEST: &str = "pndr_s17_fixture::native_sender_crash_child";
pub(crate) const MODE_ENV: &str = "CEC_PNDR_S17_KILL_MODE";
pub(crate) const MARKER_ENV: &str = "CEC_PNDR_S17_KILL_RECEIPT_FD";

#[derive(Clone, Copy)]
pub(crate) enum Boundary {
    SignedPrivate,
    Protected,
    SinkReceived,
}
impl Boundary {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::SignedPrivate => "SIGNED_PRIVATE",
            Self::Protected => "PROTECTED_BEFORE_ESCAPE",
            Self::SinkReceived => "SINK_RECEIVED_BEFORE_REPLY",
        }
    }
}

fn private_new(path: &Path) -> Check<File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|_| "KILL_CAPTURE_CREATE")
}

/// Child invokes this only after checking the actual retained native stage.
/// Parent owns both pipe ends and the exact child; no PID is accepted as input.
pub(crate) fn native_boundary(boundary: Boundary) -> Check {
    let fd: i32 = std::env::var(MARKER_ENV)
        .map_err(|_| "KILL_PIPE_REQUIRED")?
        .parse()
        .map_err(|_| "KILL_PIPE_REQUIRED")?;
    need(
        fd >= 3 && std::env::var(MODE_ENV).ok().as_deref() == Some(boundary.label()),
        "KILL_BOUNDARY_REQUIRED",
    )?;
    let mut marker = unsafe { File::from_raw_fd(fd) };
    marker
        .write_all(boundary.label().as_bytes())
        .and_then(|_| marker.write_all(b"\n"))
        .map_err(|_| "KILL_PIPE_WRITE")?;
    drop(marker);
    loop {
        std::thread::sleep(Duration::from_secs(1));
    }
}

pub(crate) fn kill_at_native_boundary(boundary: Boundary, captures: &Path) -> Check {
    super::pndr_s17_fixture::new_dir(captures)?;
    let mut descriptors = [-1; 2];
    need(
        unsafe { libc::pipe2(descriptors.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) } == 0,
        "KILL_PIPE_CREATE",
    )?;
    let mut reader = unsafe { File::from_raw_fd(descriptors[0]) };
    let writer = unsafe { File::from_raw_fd(descriptors[1]) };
    let out = private_new(&captures.join("stdout"))?;
    let err = private_new(&captures.join("stderr"))?;
    let mut command = Command::new(std::env::current_exe().map_err(|_| "KILL_EXECUTABLE")?);
    command
        .args(["--exact", CHILD_TEST, "--nocapture", "--test-threads=1"])
        .env(MODE_ENV, boundary.label())
        .env(MARKER_ENV, writer.as_raw_fd().to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::from(out))
        .stderr(Stdio::from(err));
    let write_fd = writer.as_raw_fd();
    unsafe {
        command.pre_exec(move || {
            if libc::setsid() < 0 || libc::fcntl(write_fd, libc::F_SETFD, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            libc::umask(0o077);
            Ok(())
        });
    }
    let mut child = command.spawn().map_err(|_| "KILL_CHILD_SPAWN")?;
    drop(writer);
    let deadline = Instant::now() + Duration::from_secs(180);
    let mut seen = Vec::new();
    let marker_result = (|| -> Check {
        let mut buf = [0u8; 128];
        loop {
            match reader.read(&mut buf) {
                Ok(0) => return Err("KILL_BOUNDARY_MISSING"),
                Ok(n) => {
                    seen.extend_from_slice(&buf[..n]);
                    need(seen.len() <= 128, "KILL_PIPE_BOUND")?;
                    if seen.ends_with(b"\n") {
                        break;
                    }
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                    ) =>
                {
                    ()
                }
                Err(_) => return Err("KILL_PIPE_READ"),
            }
            need(
                child.try_wait().map_err(|_| "KILL_CHILD_WAIT")?.is_none(),
                "KILL_CHILD_PREMATURE_EXIT",
            )?;
            need(Instant::now() < deadline, "KILL_BOUNDARY_TIMEOUT")?;
            std::thread::sleep(Duration::from_millis(5));
        }
        need(
            seen == format!("{}\n", boundary.label()).as_bytes(),
            "KILL_EXACT_BOUNDARY",
        )
    })();
    // The retained Child handle binds the kill to this owned child. Its process
    // group is terminated for cleanup even when the expected marker is absent.
    unsafe {
        libc::kill(-(child.id() as i32), libc::SIGKILL);
    }
    let _ = child.kill();
    let status = child.wait().map_err(|_| "KILL_CHILD_WAIT")?;
    let mut capture = private_new(&captures.join("wait.json"))?;
    let receipt=serde_json::to_vec(&serde_json::json!({"signal":status.signal(),"exit":status.code(),"boundary_received":marker_result.is_ok()})).map_err(|_|"KILL_WAIT_CODEC")?;
    capture
        .write_all(&receipt)
        .and_then(|_| capture.sync_all())
        .map_err(|_| "KILL_WAIT_WRITE")?;
    marker_result?;
    need(
        status.signal() == Some(libc::SIGKILL) && status.code().is_none(),
        "KILL_ACTUAL_SIGNAL9_REQUIRED",
    )
}
