//! Owner-private integration driver for an already running genuine native
//! backend. It creates no wallet or replay authority and invents no funds.
#[path = "../src/runtime_ipc.rs"]
mod runtime_ipc;
use runtime_ipc::{CommandProgress, ResponseStatus, TypedRuntimeCommand};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    schema: String,
    socket: PathBuf,
    command_id: String,
    address: String,
    amount: u64,
    deadline_ms: u64,
    output: PathBuf,
}
#[derive(Serialize)]
struct Observation {
    stage: CommandProgress,
    elapsed_ms: u64,
}
#[derive(Serialize)]
struct Report {
    schema: &'static str,
    status: &'static str,
    observations: Vec<Observation>,
    exact_prepare_idempotent: bool,
    mismatched_payload_refused: bool,
    release_requested: bool,
    elapsed_ms: u64,
}
#[derive(Clone, Copy)]
enum Error {
    Plan,
    Transport,
    Protocol,
    Deadline,
    Output,
}
impl Error {
    fn code(self) -> &'static str {
        match self {
            Self::Plan => "BACKEND_FIXTURE_PLAN",
            Self::Transport => "BACKEND_FIXTURE_TRANSPORT",
            Self::Protocol => "BACKEND_FIXTURE_PROTOCOL",
            Self::Deadline => "BACKEND_FIXTURE_DEADLINE",
            Self::Output => "BACKEND_FIXTURE_OUTPUT",
        }
    }
}
fn read_plan(path: &Path) -> Result<Plan, Error> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| Error::Plan)?;
    let metadata = file.metadata().map_err(|_| Error::Plan)?;
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o777 != 0o600
        || metadata.len() > 16 * 1024
    {
        return Err(Error::Plan);
    }
    let mut raw = zeroize::Zeroizing::new(Vec::new());
    file.take(16 * 1024 + 1)
        .read_to_end(&mut raw)
        .map_err(|_| Error::Plan)?;
    if raw.len() > 16 * 1024 {
        return Err(Error::Plan);
    }
    let plan: Plan = serde_json::from_slice(&raw).map_err(|_| Error::Plan)?;
    if plan.schema != "cec-llwr-backend-fixture-v1"
        || !plan.socket.is_absolute()
        || !plan.output.is_absolute()
        || !(1000..=1_800_000).contains(&plan.deadline_ms)
        || plan.amount == 0
        || plan.amount == u64::MAX
    {
        return Err(Error::Plan);
    }
    Ok(plan)
}
fn elapsed(origin: Instant) -> Result<u64, Error> {
    u64::try_from(origin.elapsed().as_millis()).map_err(|_| Error::Protocol)
}
fn check_deadline(deadline: Instant) -> Result<(), Error> {
    if Instant::now() >= deadline {
        Err(Error::Deadline)
    } else {
        Ok(())
    }
}
fn call(
    plan: &Plan,
    command: TypedRuntimeCommand,
    deadline: Instant,
) -> Result<runtime_ipc::RuntimeResponse, Error> {
    check_deadline(deadline)?;
    runtime_ipc::call(&plan.socket, command).map_err(|_| Error::Transport)
}
fn query(plan: &Plan, deadline: Instant) -> Result<runtime_ipc::RuntimeResponse, Error> {
    call(
        plan,
        TypedRuntimeCommand::CommandStatus {
            command_id: plan.command_id.clone(),
        },
        deadline,
    )
}
fn observe(
    plan: &Plan,
    report: &mut Report,
    origin: Instant,
    deadline: Instant,
    wanted: impl Fn(CommandProgress) -> bool,
) -> Result<runtime_ipc::RuntimeResponse, Error> {
    loop {
        let response = query(plan, deadline)?;
        if response.status == ResponseStatus::Refused {
            return Err(Error::Protocol);
        }
        if let Some(stage) = response.command_progress {
            if report
                .observations
                .last()
                .is_none_or(|last| last.stage != stage)
            {
                if report.observations.len() == 16 {
                    return Err(Error::Protocol);
                }
                report.observations.push(Observation {
                    stage,
                    elapsed_ms: elapsed(origin)?,
                });
            }
            // Retain a late native observation, then classify the attempt late.
            check_deadline(deadline)?;
            if wanted(stage) {
                return Ok(response);
            }
        } else {
            check_deadline(deadline)?;
        }
        let left = deadline.saturating_duration_since(Instant::now());
        thread::sleep(left.min(Duration::from_millis(20)));
    }
}
fn run(plan: &Plan, report: &mut Report, origin: Instant, deadline: Instant) -> Result<(), Error> {
    let prepared = TypedRuntimeCommand::Prepare {
        command_id: plan.command_id.clone(),
        address: plan.address.clone(),
        amount: plan.amount,
    };
    let first = call(plan, prepared.clone(), deadline)?;
    check_deadline(deadline)?;
    if first.status == ResponseStatus::Refused {
        return Err(Error::Protocol);
    }
    let held = observe(plan, report, origin, deadline, |s| {
        s == CommandProgress::ProvedHeld
    })?;
    let tx = held.transaction_id_hex.ok_or(Error::Protocol)?;
    let repeated = call(plan, prepared, deadline)?;
    check_deadline(deadline)?;
    if repeated.status != ResponseStatus::Observed {
        return Err(Error::Protocol);
    }
    let current = query(plan, deadline)?;
    check_deadline(deadline)?;
    if current.transaction_id_hex.as_ref() != Some(&tx)
        || current.command_progress != Some(CommandProgress::ProvedHeld)
    {
        return Err(Error::Protocol);
    }
    report.exact_prepare_idempotent = true;
    let mismatch = call(
        plan,
        TypedRuntimeCommand::Prepare {
            command_id: plan.command_id.clone(),
            address: plan.address.clone(),
            amount: plan.amount + 1,
        },
        deadline,
    )?;
    check_deadline(deadline)?;
    if mismatch.status != ResponseStatus::Refused {
        return Err(Error::Protocol);
    }
    report.mismatched_payload_refused = true;
    loop {
        let released = call(
            plan,
            TypedRuntimeCommand::Release {
                command_id: plan.command_id.clone(),
            },
            deadline,
        )?;
        check_deadline(deadline)?;
        match released.status {
            ResponseStatus::Deferred => std::thread::sleep(Duration::from_millis(50)),
            ResponseStatus::Refused | ResponseStatus::Unknown => return Err(Error::Protocol),
            _ => break,
        }
    }
    report.release_requested = true;
    let included = observe(plan, report, origin, deadline, |s| {
        matches!(
            s,
            CommandProgress::CheckpointIncluded | CommandProgress::Spendable
        )
    })?;
    if included.transaction_id_hex.as_ref() != Some(&tx) {
        return Err(Error::Protocol);
    }
    check_deadline(deadline)
}
fn write_report(path: &Path, report: &Report) -> Result<(), Error> {
    let parent = path.parent().ok_or(Error::Output)?;
    let metadata = fs::symlink_metadata(parent).map_err(|_| Error::Output)?;
    if !metadata.is_dir()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o077 != 0
    {
        return Err(Error::Output);
    }
    let bytes = serde_json::to_vec(report).map_err(|_| Error::Output)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|_| Error::Output)?;
    file.write_all(&bytes)
        .and_then(|_| file.sync_all())
        .map_err(|_| Error::Output)?;
    File::open(parent)
        .and_then(|dir| dir.sync_all())
        .map_err(|_| Error::Output)
}
fn main() {
    let args: Vec<_> = std::env::args_os().collect();
    if args.len() != 3 || args[1] != "--plan" {
        eprintln!("BACKEND_FIXTURE_ARGUMENTS");
        std::process::exit(2);
    }
    let plan = match read_plan(Path::new(&args[2])) {
        Ok(plan) => plan,
        Err(error) => {
            eprintln!("{}", error.code());
            std::process::exit(2);
        }
    };
    let origin = Instant::now();
    let deadline = origin + Duration::from_millis(plan.deadline_ms);
    let mut report = Report {
        schema: "cec-llwr-backend-fixture-result-v1",
        status: "PENDING",
        observations: Vec::with_capacity(16),
        exact_prepare_idempotent: false,
        mismatched_payload_refused: false,
        release_requested: false,
        elapsed_ms: 0,
    };
    let result = run(&plan, &mut report, origin, deadline);
    report.status = match result {
        Ok(()) => "CHECKPOINT_OBSERVED",
        Err(Error::Deadline) => "LATE_OR_CENSORED",
        Err(_) => "FAILED",
    };
    report.elapsed_ms = elapsed(origin).unwrap_or(u64::MAX);
    if let Err(error) = write_report(&plan.output, &report) {
        eprintln!("{}", error.code());
        std::process::exit(2);
    }
    match result {
        Ok(()) => println!(
            "CHECKPOINT_OBSERVED; integration fixture, no native campaign acceptance claim"
        ),
        Err(error) => {
            eprintln!("{}", error.code());
            std::process::exit(1);
        }
    }
}
