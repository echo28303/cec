//! Optional W07 benchmark lifecycle IPC. No wallet or protocol authority is granted here.
use super::*;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::{fd::AsRawFd, unix::ffi::OsStrExt};

const W07_SCHEMA: &str = "cec-w07-driver-barrier-v1";
const W06_SCHEMA: &str = "cec-w06-driver-barrier-v1";
#[cfg(test)]
const SCHEMA: &str = W07_SCHEMA;
const MAX_FRAME: usize = 4096;
const MAX_READY: usize = 64 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct BarrierPlan {
    schema: String,
    socket_path: PathBuf,
    supervisor_pid: u32,
    supervisor_start_ticks: u64,
    supervisor_executable_sha256: String,
    hold_timeout_seconds: u64,
}

pub(super) fn present_plan<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<BarrierPlan>, D::Error> {
    BarrierPlan::deserialize(deserializer).map(Some)
}

fn digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl BarrierPlan {
    pub(super) fn is_w06(&self) -> bool {
        self.schema == W06_SCHEMA
    }

    pub(super) fn validate(&self, plan: &ConcurrentPlan) -> Result<()> {
        let common = plan.is_v3()
            && self.socket_path.is_absolute()
            && !self.socket_path.as_os_str().as_bytes().contains(&0)
            && self.socket_path.as_os_str().as_bytes().len() < 108
            && (1..=i32::MAX as u32).contains(&self.supervisor_pid)
            && self.supervisor_start_ticks > 0
            && digest(&self.supervisor_executable_sha256);
        let w07 = self.schema == W07_SCHEMA
            && plan.measured_actions == 6
            && plan.arrival_interval_ms == 5000
            && plan.offered_interval_ms == Some(30_000)
            && plan.drain_seconds == 120
            && (1..=300).contains(&self.hold_timeout_seconds);
        let w06 = self.schema == W06_SCHEMA
            && matches!(
                (
                    plan.measured_actions,
                    plan.arrival_interval_ms,
                    plan.offered_interval_ms,
                    plan.drain_seconds,
                    self.hold_timeout_seconds,
                ),
                (2, 5000, Some(10_000), 120, 180) | (60, 2000, Some(120_000), 120, 300)
            );
        require(common && (w07 || w06), "W07_BARRIER_PLAN")
    }

    fn schema(&self) -> &'static str {
        if self.is_w06() {
            W06_SCHEMA
        } else {
            W07_SCHEMA
        }
    }
}

#[derive(Serialize)]
struct ProcessIdentity {
    pid: u32,
    uid: u32,
    start_ticks: u64,
    executable_sha256: String,
    pid_namespace_inode: u64,
    time_namespace_inode: u64,
}

fn start_ticks(pid: u32) -> Result<u64> {
    let raw = read(&PathBuf::from(format!("/proc/{pid}/stat")), 4096, false)?;
    let text = checked(std::str::from_utf8(&raw), "W07_PROCESS_IDENTITY")?;
    checked(
        text.rsplit_once(") ")
            .and_then(|(_, rest)| rest.split_whitespace().nth(19))
            .ok_or(Failure("W07_PROCESS_IDENTITY"))?
            .parse(),
        "W07_PROCESS_IDENTITY",
    )
}

fn process_identity(pid: u32, uid: u32) -> Result<ProcessIdentity> {
    let start = start_ticks(pid)?;
    let mut executable = checked(
        File::open(format!("/proc/{pid}/exe")),
        "W07_PROCESS_IDENTITY",
    )?;
    let mut hash = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    let mut size = 0usize;
    loop {
        let count = checked(executable.read(&mut buffer), "W07_PROCESS_IDENTITY")?;
        if count == 0 {
            break;
        }
        size = size
            .checked_add(count)
            .ok_or(Failure("W07_EXECUTABLE_BOUND"))?;
        require(size <= 1024 * 1024 * 1024, "W07_EXECUTABLE_BOUND")?;
        hash.update(&buffer[..count]);
    }
    require(
        size > 0 && start > 0 && start_ticks(pid)? == start,
        "W07_PROCESS_IDENTITY",
    )?;
    let pid_namespace_inode = checked(
        fs::metadata(format!("/proc/{pid}/ns/pid")),
        "W07_PROCESS_IDENTITY",
    )?
    .ino();
    let time_namespace_inode = checked(
        fs::metadata(format!("/proc/{pid}/ns/time")),
        "W07_PROCESS_IDENTITY",
    )?
    .ino();
    Ok(ProcessIdentity {
        pid,
        uid,
        start_ticks: start,
        executable_sha256: hex::encode(hash.finalize()),
        pid_namespace_inode,
        time_namespace_inode,
    })
}

fn authenticate(stream: &UnixStream, plan: &BarrierPlan, driver: &ProcessIdentity) -> Result<()> {
    let mut credentials = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: both output pointers refer to initialized objects of the stated sizes;
    // the borrowed stream owns a live socket for the entire call.
    let status = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut credentials as *mut libc::ucred).cast(),
            &mut length,
        )
    };
    require(
        status == 0
            && length as usize == std::mem::size_of::<libc::ucred>()
            && credentials.pid > 0
            && credentials.pid as u32 == plan.supervisor_pid
            && credentials.uid == driver.uid,
        "W07_SUPERVISOR_CREDENTIALS",
    )?;
    let actual = process_identity(credentials.pid as u32, credentials.uid)?;
    require(
        actual.start_ticks == plan.supervisor_start_ticks
            && actual.executable_sha256 == plan.supervisor_executable_sha256
            && actual.pid_namespace_inode == driver.pid_namespace_inode
            && actual.time_namespace_inode == driver.time_namespace_inode,
        "W07_SUPERVISOR_IDENTITY",
    )
}

#[derive(Deserialize)]
#[serde(tag = "command", rename_all = "snake_case", deny_unknown_fields)]
enum Command {
    Release {
        schema: String,
        ready_sha256: String,
        start_monotonic_ns: u64,
    },
    Cancel {
        schema: String,
        ready_sha256: String,
    },
}

#[derive(Serialize)]
pub(super) struct Release {
    schema: &'static str,
    ready_sha256: String,
    start_monotonic_ns: u64,
    arrival_end_monotonic_ns: u64,
    cutoff_monotonic_ns: u64,
    received_monotonic_ns: u64,
    received_relative_ns: u64,
    release_lag_ns: u64,
    mapped_start_earliest_ns: u64,
    mapped_start_latest_ns: u64,
    mapped_arrival_end_earliest_ns: u64,
    mapped_cutoff_earliest_ns: u64,
    clock_bracket_width_ns: u64,
}

impl Release {
    pub(super) fn window(&self, plan: &ConcurrentPlan) -> Result<Window> {
        let mut window = Window::from_plan(self.mapped_start_latest_ns, plan)?;
        // Conservatively shrink the uncertain edges; never restart or extend the
        // arm-selected absolute interval when the supervisor release arrives late.
        window.end = self.mapped_arrival_end_earliest_ns;
        window.stop = self.mapped_cutoff_earliest_ns;
        window.census_deadline()?;
        Ok(window)
    }
}

fn map_clock(bridge: &ClockBridge, absolute: u64, latest: bool) -> Result<u64> {
    bridge.validate()?;
    absolute
        .checked_sub(if latest {
            bridge.monotonic_before_ns
        } else {
            bridge.monotonic_after_ns
        })
        .and_then(|offset| bridge.rust_relative_marker_ns.checked_add(offset))
        .ok_or(Failure("W07_CLOCK_RANGE"))
}

fn decide(
    raw: &[u8],
    ready_sha256: &str,
    bridge: &ClockBridge,
    received_monotonic_ns: u64,
    received_relative_ns: u64,
    barrier: &BarrierPlan,
    plan: &ConcurrentPlan,
) -> Result<Release> {
    require(raw.len() <= MAX_FRAME, "W07_FRAME_BOUND")?;
    let command: Command = checked(serde_json::from_slice(raw), "W07_COMMAND_ENCODING")?;
    let (schema, binding) = match &command {
        Command::Release {
            schema,
            ready_sha256,
            ..
        }
        | Command::Cancel {
            schema,
            ready_sha256,
        } => (schema, ready_sha256),
    };
    require(
        schema == barrier.schema() && binding == ready_sha256,
        "W07_RELEASE_BINDING",
    )?;
    let Command::Release {
        start_monotonic_ns: start,
        ..
    } = command
    else {
        return Err(Failure("W07_CANCELLED"));
    };
    require(
        bridge.bracket_width_ns < 1_000_000
            && start >= bridge.monotonic_after_ns
            && start
                <= received_monotonic_ns
                    .checked_add(5_000_000_000)
                    .ok_or(Failure("W07_CLOCK_RANGE"))?,
        "W07_RELEASE_TIME",
    )?;
    let arrival_ns = plan
        .offered_interval_ms
        .and_then(|value| value.checked_mul(1_000_000))
        .ok_or(Failure("W07_CLOCK_RANGE"))?;
    let drain_ns = plan
        .drain_seconds
        .checked_mul(1_000_000_000)
        .ok_or(Failure("W07_CLOCK_RANGE"))?;
    let end = start
        .checked_add(arrival_ns)
        .ok_or(Failure("W07_CLOCK_RANGE"))?;
    let cutoff = end
        .checked_add(drain_ns)
        .ok_or(Failure("W07_CLOCK_RANGE"))?;
    Ok(Release {
        schema: if barrier.is_w06() {
            "cec-w06-driver-release-v1"
        } else {
            "cec-w07-driver-release-v1"
        },
        ready_sha256: ready_sha256.into(),
        start_monotonic_ns: start,
        arrival_end_monotonic_ns: end,
        cutoff_monotonic_ns: cutoff,
        received_monotonic_ns,
        received_relative_ns,
        release_lag_ns: received_monotonic_ns.saturating_sub(start),
        mapped_start_earliest_ns: map_clock(bridge, start, false)?,
        mapped_start_latest_ns: map_clock(bridge, start, true)?,
        mapped_arrival_end_earliest_ns: map_clock(bridge, end, false)?,
        mapped_cutoff_earliest_ns: map_clock(bridge, cutoff, false)?,
        clock_bracket_width_ns: bridge.bracket_width_ns,
    })
}

fn check_deadline(origin: Instant, deadline: u64) -> Result<()> {
    require(ns(origin) < deadline, "W07_HOLD_TIMEOUT")
}

fn exchange(
    stream: &mut UnixStream,
    notice: &[u8],
    origin: Instant,
    deadline: u64,
) -> Result<Vec<u8>> {
    checked(stream.set_nonblocking(true), "W07_SOCKET_IO")?;
    let mut sent = 0;
    while sent < notice.len() {
        check_deadline(origin, deadline)?;
        match stream.write(&notice[sent..]) {
            Ok(0) => return Err(Failure("W07_DISCONNECTED")),
            Ok(count) => sent += count,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => thread::sleep(TICK),
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return Err(Failure("W07_SOCKET_IO")),
        }
    }
    let mut bytes = Vec::new();
    let mut buffer = [0u8; MAX_FRAME + 1];
    loop {
        check_deadline(origin, deadline)?;
        match stream.read(&mut buffer) {
            // The supervisor must half-close its write side after exactly one
            // newline frame. EOF makes trailing/second frames unambiguous.
            Ok(0) => {
                require(
                    bytes.last() == Some(&b'\n')
                        && bytes.iter().filter(|b| **b == b'\n').count() == 1,
                    "W07_FRAME_ENCODING",
                )?;
                bytes.pop();
                return Ok(bytes);
            }
            Ok(count) => {
                require(bytes.len() + count <= MAX_FRAME, "W07_FRAME_BOUND")?;
                bytes.extend_from_slice(&buffer[..count]);
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => thread::sleep(TICK),
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return Err(Failure("W07_SOCKET_IO")),
        }
    }
}

fn create_ready(directory: &Path, ready: &Value) -> Result<String> {
    let bytes = checked(serde_json::to_vec(ready), "W07_READY_ENCODING")?;
    require(bytes.len() <= MAX_READY, "W07_READY_BOUND")?;
    let temporary = directory.join("warmup-terminal.json.next");
    let mut file = checked(
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&temporary),
        "W07_READY_IO",
    )?;
    checked(file.write_all(&bytes), "W07_READY_IO")?;
    checked(file.sync_all(), "W07_READY_IO")?;
    // Atomic publication without replacement, even if a stale final file exists.
    checked(
        fs::hard_link(&temporary, directory.join("warmup-terminal.json")),
        "W07_READY_IO",
    )?;
    checked(fs::remove_file(&temporary), "W07_READY_IO")?;
    checked(
        checked(File::open(directory), "W07_READY_IO")?.sync_all(),
        "W07_READY_IO",
    )?;
    Ok(sha(&bytes))
}

fn terminal_setup(
    setup: &Value,
    plan: &ConcurrentPlan,
    prepared_count: usize,
    mode: &str,
) -> Result<()> {
    let actions = setup["actions"]
        .as_array()
        .ok_or(Failure("W07_SETUP_TERMINAL"))?;
    require(
        matches!(mode, "cec" | "bft-control")
            && setup["mode"] == mode
            && setup["schema"] == "cec-concurrent-load-setup-v2"
            && setup["state"] == "PASS"
            && actions.len() == plan.measured_actions + 1
            && actions[0]["outcome"] == "PASS"
            && actions[1..]
                .iter()
                .all(|action| action["outcome"] == "NOT_STARTED" && action["attempted"] == false)
            && prepared_count
                == if plan.kind == Kind::ConsensusOnly {
                    plan.measured_actions
                } else {
                    0
                },
        "W07_SETUP_TERMINAL",
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn hold(
    plan: &BarrierPlan,
    run: &Run,
    writer: &Writer,
    origin: Instant,
    concurrent: &ConcurrentPlan,
    plan_sha256: &str,
    initial: &Snapshot,
    prepared_count: usize,
    bridge: &ClockBridge,
) -> Result<Release> {
    plan.validate(concurrent)?;
    let deadline = ns(origin)
        .checked_add(plan.hold_timeout_seconds * 1_000_000_000)
        .ok_or(Failure("W07_CLOCK_RANGE"))?;
    inside(&run.plan.run_directory, &plan.socket_path, false)?;
    private_metadata(
        plan.socket_path
            .parent()
            .ok_or(Failure("W07_SOCKET_PATH"))?,
        true,
    )?;
    // bind is create-only. A pre-existing socket is never removed or reused.
    let listener = checked(UnixListener::bind(&plan.socket_path), "W07_SOCKET_BIND")?;
    checked(
        fs::set_permissions(&plan.socket_path, fs::Permissions::from_mode(0o600)),
        "W07_SOCKET_IO",
    )?;
    checked(listener.set_nonblocking(true), "W07_SOCKET_IO")?;
    // SAFETY: geteuid only reads this process's kernel identity.
    let driver = process_identity(std::process::id(), unsafe { libc::geteuid() })?;
    require(
        driver.time_namespace_inode == bridge.time_namespace_inode,
        "W07_CLOCK_IDENTITY",
    )?;
    let setup = read(&writer.directory.join("setup/trace.json"), MAX_TRACE, true)?;
    let setup_value: Value = checked(serde_json::from_slice(&setup), "W07_SETUP_ENCODING")?;
    terminal_setup(
        &setup_value,
        concurrent,
        prepared_count,
        mode_name(run.genesis.ledger().descriptor().mode()),
    )?;
    let ready = json!({"schema":if plan.is_w06() {"cec-w06-driver-ready-v1"} else {"cec-w07-driver-ready-v1"},"state":"HELD",
        "run_id":run.plan.run_id,"run_manifest_sha256":run.plan.run_manifest_sha256,
        "concurrent_plan_sha256":plan_sha256,"kind":concurrent.kind,
        "mode":mode_name(run.genesis.ledger().descriptor().mode()),"driver":driver,
        "clock_bridge":bridge,"setup_trace_sha256":sha(&setup),"setup_trace_bytes":setup.len(),
        "warmup_outcome":"PASS","prepared_count":prepared_count,"measured_admissions":0,
        "initial_signed_history":{"height":initial.height(),"verified_ns":initial.verified_ns,
            "state_hash_hex":hex::encode(initial.replay.ledger().state_hash()),
            "native_tip_hex":hex::encode(initial.replay.native_tip())},
        "source_sha256":{"entry":sha(include_bytes!("../concurrent_load.rs")),
            "module":sha(include_bytes!("mod.rs")),"records":sha(include_bytes!("records.rs")),
            "workers":sha(include_bytes!("workers.rs")),"barrier":sha(include_bytes!("barrier.rs"))},
        "held_at_relative_ns":ns(origin),"hold_deadline_relative_ns":deadline,
        "offered_interval_ns":concurrent.offered_interval_ms.ok_or(Failure("W07_CLOCK_RANGE"))? * 1_000_000,
        "drain_ns":concurrent.drain_seconds * 1_000_000_000,
        "cutoff_offset_ns":concurrent.offered_interval_ms.ok_or(Failure("W07_CLOCK_RANGE"))? * 1_000_000
            + concurrent.drain_seconds * 1_000_000_000});
    check_deadline(origin, deadline)?;
    let ready_sha256 = create_ready(&writer.directory, &ready)?;
    let mut stream = loop {
        check_deadline(origin, deadline)?;
        match listener.accept() {
            Ok((stream, _)) => break stream,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => thread::sleep(TICK),
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return Err(Failure("W07_SOCKET_IO")),
        }
    };
    authenticate(&stream, plan, &driver)?;
    let mut notice = checked(
        serde_json::to_vec(&json!({"schema":if plan.is_w06() {
            "cec-w06-driver-ready-notice-v1"
        } else {
            "cec-w07-driver-ready-notice-v1"
        }, "ready_sha256":ready_sha256})),
        "W07_READY_ENCODING",
    )?;
    notice.push(b'\n');
    let raw = exchange(&mut stream, &notice, origin, deadline)?;
    authenticate(&stream, plan, &driver)?;
    check_deadline(origin, deadline)?;
    let release = decide(
        &raw,
        &ready_sha256,
        bridge,
        monotonic_ns()?,
        ns(origin),
        plan,
        concurrent,
    )?;
    save_json(
        &writer.directory,
        if plan.is_w06() {
            "w06-release.json"
        } else {
            "w07-release.json"
        },
        &release,
    )?;
    Ok(release)
}

#[cfg(test)]
#[path = "barrier_tests.rs"]
mod tests;
