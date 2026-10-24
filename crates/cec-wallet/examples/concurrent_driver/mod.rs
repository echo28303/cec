//! Two bounded observer roles, genuine production sender, separate evidence schema.
use super::*;
use std::collections::VecDeque;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
    mpsc::{self, Receiver, SyncSender, TryRecvError, TrySendError},
};

mod barrier;
mod records;
// The node collector and this driver share the policy; each uses one mode and
// a different subset of its lifecycle API.
#[allow(dead_code)]
mod release;
mod w08;
mod workers;
use records::*;
use workers::*;
#[cfg(test)]
mod tests;

const COUNT: usize = 12;
const SPACING_NS: u64 = 5_000_000_000;
const ACTION_NS: u64 = 120_000_000_000;
const DRAIN_NS: u64 = 120_000_000_000;
const ISSUER_CENSUS_NS: u64 = 120_000_000_000;
// The shared end-to-end plan permits sixteen actions including the warmup.
// These are bounded local experiment inputs, not protocol constants.
const MAX_MEASURED_ACTIONS: usize = 15;
const MAX_V3_MEASURED_ACTIONS: usize = 61;
const TICK: Duration = Duration::from_millis(20);
const EVENT_QUEUE: usize = 128;
// NSR event delivery may wait for a bounded trace-snapshot stall. This is an
// operational harness deadline; original action/native timers remain unchanged.
const NSR_EVENT_DELIVERY_WAIT: Duration = Duration::from_secs(5);
const MAX_RECORD: usize = 64 * 1024;
const MAX_JOURNAL: usize = 4 * 1024 * 1024;
const MAX_V3_JOURNAL: usize = 16 * 1024 * 1024;
const MAX_NSR_JOURNAL: usize = 512 * 1024 * 1024;
const MAX_NSR_ACTIONS: usize = 1000;
const MAX_NSR_PREPARATION_WORKERS: usize = 8;
const TIMED_PROOF_THREADS: usize = 2;

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Kind {
    RealWallet,
    ConsensusOnly,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConcurrentPlan {
    schema: String,
    reference_plan_file: PathBuf,
    kind: Kind,
    measured_actions: usize,
    arrival_interval_ms: u64,
    #[serde(default, deserialize_with = "present_offered_interval_ms")]
    offered_interval_ms: Option<u64>,
    drain_seconds: u64,
    artifact_poll_interval_ms: u64,
    history_poll_interval_ms: u64,
    observer_roles: usize,
    retry_rounds: u8,
    #[serde(default, deserialize_with = "barrier::present_plan")]
    w07_barrier: Option<barrier::BarrierPlan>,
    #[serde(default, deserialize_with = "present_offered_interval_ms")]
    action_deadline_seconds: Option<u64>,
    #[serde(default, deserialize_with = "present_offered_interval_ms")]
    preparation_deadline_seconds: Option<u64>,
    #[serde(default, deserialize_with = "present_preparation_workers")]
    preparation_workers: Option<usize>,
    #[serde(default, deserialize_with = "present_preparation_workers")]
    issuer_workers: Option<usize>,
}
fn present_offered_interval_ms<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<u64>, D::Error> {
    u64::deserialize(deserializer).map(Some)
}
fn present_preparation_workers<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<usize>, D::Error> {
    usize::deserialize(deserializer).map(Some)
}
impl ConcurrentPlan {
    fn is_nsr(&self) -> bool {
        self.schema == "cec-concurrent-load-plan-v5"
    }
    fn shared_recipient(&self) -> bool {
        self.is_v3() || self.is_nsr()
    }
    fn action_ns(&self) -> u64 {
        self.action_deadline_seconds.unwrap_or(120) * 1_000_000_000
    }
    fn is_w08(&self) -> bool {
        self.schema == "cec-concurrent-load-plan-v4"
    }
    fn is_v3(&self) -> bool {
        self.schema == "cec-concurrent-load-plan-v3"
    }

    fn is_w07(&self) -> bool {
        self.is_v3()
            && self
                .w07_barrier
                .as_ref()
                .is_some_and(|barrier| !barrier.is_w06())
    }
    fn is_w06(&self) -> bool {
        self.is_v3()
            && self
                .w07_barrier
                .as_ref()
                .is_some_and(barrier::BarrierPlan::is_w06)
    }

    fn recipient_check_indices(&self, after_warmup: bool) -> Vec<usize> {
        if after_warmup {
            if self.is_w07() {
                (1..=self.measured_actions).collect()
            } else if self.shared_recipient() {
                vec![1]
            } else {
                vec![]
            }
        } else if self.shared_recipient() && !self.is_w07() {
            vec![0, 1]
        } else {
            (0..=self.measured_actions).collect()
        }
    }

    fn shape(&self) -> Result<()> {
        if let Some(barrier) = &self.w07_barrier {
            barrier.validate(self)?;
        }
        let nsr_fields = self.action_deadline_seconds.is_some()
            || self.preparation_deadline_seconds.is_some()
            || self.preparation_workers.is_some()
            || self.issuer_workers.is_some();
        require(self.is_nsr() || !nsr_fields, "CONCURRENT_NSR_FIELDS")?;
        let common = self.artifact_poll_interval_ms == 1000
            && self.history_poll_interval_ms == 1000
            && self.observer_roles == 2
            && self.retry_rounds == 2;
        if self.is_nsr() {
            let offered = u64::try_from(self.measured_actions)
                .ok()
                .and_then(|count| count.checked_mul(self.arrival_interval_ms));
            return require(
                common
                    && self.w07_barrier.is_none()
                    && (1..=MAX_NSR_ACTIONS).contains(&self.measured_actions)
                    && (1..=5000).contains(&self.arrival_interval_ms)
                    && offered == self.offered_interval_ms
                    && offered.is_some_and(|v| v <= 600000)
                    && (1..=900).contains(&self.drain_seconds)
                    && self
                        .action_deadline_seconds
                        .is_some_and(|v| (1..=600).contains(&v))
                    && self
                        .preparation_deadline_seconds
                        .is_some_and(|v| (1..=7200).contains(&v))
                    && self
                        .preparation_workers
                        .is_some_and(|v| (1..=MAX_NSR_PREPARATION_WORKERS).contains(&v))
                    && self.issuer_workers.is_some_and(|v| (1..=8).contains(&v)),
                "CONCURRENT_NSR_PLAN",
            );
        }
        if self.is_w08() {
            return require(
                common
                    && self.w07_barrier.is_none()
                    && release::valid_schedule(
                        self.measured_actions,
                        self.arrival_interval_ms,
                        self.offered_interval_ms,
                        self.drain_seconds,
                    ),
                "W08_PLAN",
            );
        }
        if self.schema == "cec-concurrent-load-plan-v2" {
            return require(
                common
                    && self.offered_interval_ms.is_none()
                    && (1..=MAX_MEASURED_ACTIONS).contains(&self.measured_actions)
                    && (1..=5000).contains(&self.arrival_interval_ms)
                    && (1..=120).contains(&self.drain_seconds),
                "CONCURRENT_EXPERIMENT_PLAN",
            );
        }
        if self.is_v3() {
            let offered = u64::try_from(self.measured_actions)
                .ok()
                .and_then(|count| count.checked_mul(self.arrival_interval_ms));
            return require(
                common
                    && (1..=MAX_V3_MEASURED_ACTIONS).contains(&self.measured_actions)
                    && (1..=5000).contains(&self.arrival_interval_ms)
                    && offered == self.offered_interval_ms
                    && (1..=120).contains(&self.drain_seconds),
                "CONCURRENT_SUSTAINED_PLAN",
            );
        }
        require(
            self.schema == "cec-concurrent-load-plan-v1"
                && self.offered_interval_ms.is_none()
                && self.measured_actions == COUNT
                && self.arrival_interval_ms == 5000
                && self.drain_seconds == 120
                && common,
            "CONCURRENT_CALIBRATION_PLAN",
        )
    }
    fn validate_reference_plan(&self, plan: &Plan) -> Result<()> {
        self.shape()?;
        let reference_version = if self.is_nsr() {
            plan.schema == "cec-wallet-end-to-end-plan-v4"
                && plan.drain_seconds == Some(self.drain_seconds)
        } else if self.is_v3() {
            plan.schema == "cec-wallet-end-to-end-plan-v3"
                && plan.drain_seconds == Some(self.drain_seconds)
        } else {
            plan.drain_seconds.is_none()
        };
        require(
            reference_version
                && plan.actions.len() == self.measured_actions + 1
                && plan.actions[0].sample == Sample::Warmup
                && plan.actions[1..]
                    .iter()
                    .all(|a| a.sample == Sample::Measured && a.depends_on.is_none())
                && plan
                    .actions
                    .iter()
                    .all(|a| a.deadline_seconds == self.action_deadline_seconds.unwrap_or(120))
                && plan.max_polls_per_action
                    == if self.is_nsr() {
                        self.action_deadline_seconds.unwrap_or(120) as u32
                    } else {
                        120
                    }
                && plan.artifact_timeout_ms == 2000
                && plan.poll_interval_ms == 1000
                && plan.max_exact_retries == 2,
            "CONCURRENT_POPULATION",
        )
    }
    fn validate_wallet_layout(&self, plan: &Plan, config_paths: &BTreeSet<PathBuf>) -> Result<()> {
        self.validate_reference_plan(plan)?;
        if self.shared_recipient() && !self.is_w07() {
            let senders = plan
                .actions
                .iter()
                .map(|action| action.sender_config.clone())
                .collect::<BTreeSet<_>>();
            let measured_recipient = &plan.actions[1].recipient_config;
            let recipients = plan
                .actions
                .iter()
                .map(|action| action.recipient_config.clone())
                .collect::<BTreeSet<_>>();
            let configs = plan
                .actions
                .iter()
                .flat_map(|action| {
                    [
                        action.sender_config.clone(),
                        action.recipient_config.clone(),
                    ]
                })
                .collect::<BTreeSet<_>>();
            require(
                senders.len() == self.measured_actions + 1
                    && recipients.len() == 2
                    && plan.actions[1..]
                        .iter()
                        .all(|action| &action.recipient_config == measured_recipient)
                    && &plan.actions[0].recipient_config != measured_recipient
                    && !senders.contains(&plan.actions[0].recipient_config)
                    && !senders.contains(measured_recipient)
                    && configs.len() == self.measured_actions + 3
                    && config_paths.len() == configs.len()
                    && config_paths.iter().all(|path| configs.contains(path)),
                "CONCURRENT_SHARED_RECIPIENT_LAYOUT",
            )?;
        }
        if self.is_w07() {
            let senders = plan
                .actions
                .iter()
                .map(|a| a.sender_config.clone())
                .collect::<BTreeSet<_>>();
            let recipients = plan
                .actions
                .iter()
                .map(|a| a.recipient_config.clone())
                .collect::<BTreeSet<_>>();
            let expected = senders.union(&recipients).cloned().collect::<BTreeSet<_>>();
            require(
                senders.len() == self.measured_actions + 1
                    && recipients.len() == self.measured_actions + 1
                    && senders.is_disjoint(&recipients)
                    && config_paths == &expected,
                "W07_INDEPENDENT_RECIPIENT_LAYOUT",
            )?;
        }
        require(
            config_paths.len()
                == if self.shared_recipient() && !self.is_w07() {
                    self.measured_actions + 3
                } else {
                    2 * (self.measured_actions + 1)
                },
            "CONCURRENT_DISTINCT_CONFIGS",
        )
    }

    fn validate(&self, run: &Run) -> Result<()> {
        self.validate_wallet_layout(&run.plan, &run.configs.keys().cloned().collect())?;
        let mut wallets = BTreeSet::new();
        let mut keyrings = BTreeSet::new();
        let mut caches = BTreeSet::new();
        for config in run.configs.values() {
            require(config.proof_threads == 2, "CONCURRENT_WALLET_PROOF_THREADS")?;
            require(
                wallets.insert(&config.wallet_dir)
                    && keyrings.insert(&config.keyring_dir)
                    && caches.insert(&config.history_cache),
                "CONCURRENT_DISTINCT_PRIVATE_PATHS",
            )?;
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
struct Window {
    start: u64,
    end: u64,
    stop: u64,
    count: usize,
    spacing_ns: u64,
    drain_ns: u64,
    calibration: bool,
    version: u8,
    deadline_skew_ns: u64,
    action_limit_ns: u64,
}
impl Window {
    fn new(start: u64) -> Result<Self> {
        Self::bounded(start, COUNT, SPACING_NS, DRAIN_NS, true)
    }
    fn from_plan(start: u64, plan: &ConcurrentPlan) -> Result<Self> {
        plan.shape()?;
        if plan.schema == "cec-concurrent-load-plan-v1" {
            return Self::new(start);
        }
        if plan.is_nsr() {
            let mut window = Self::bounded_version(
                start,
                plan.measured_actions,
                plan.arrival_interval_ms * 1_000_000,
                plan.drain_seconds * 1_000_000_000,
                5,
            )?;
            window.action_limit_ns = plan.action_ns();
            window.deadline(window.count)?;
            return Ok(window);
        }
        if plan.is_v3() {
            return Self::bounded_v3(
                start,
                plan.measured_actions,
                plan.arrival_interval_ms * 1_000_000,
                plan.drain_seconds * 1_000_000_000,
            );
        }
        if plan.is_w08() {
            return Self::bounded_version(
                start,
                release::COUNT,
                release::SPACING_NS,
                release::DRAIN_NS,
                4,
            );
        }
        Self::bounded(
            start,
            plan.measured_actions,
            plan.arrival_interval_ms * 1_000_000,
            plan.drain_seconds * 1_000_000_000,
            false,
        )
    }

    fn bounded_v3(start: u64, count: usize, spacing_ns: u64, drain_ns: u64) -> Result<Self> {
        Self::bounded_version(start, count, spacing_ns, drain_ns, 3)
    }
    fn bounded(
        start: u64,
        count: usize,
        spacing_ns: u64,
        drain_ns: u64,
        calibration: bool,
    ) -> Result<Self> {
        Self::bounded_version(
            start,
            count,
            spacing_ns,
            drain_ns,
            if calibration { 1 } else { 2 },
        )
    }

    fn bounded_version(
        start: u64,
        count: usize,
        spacing_ns: u64,
        drain_ns: u64,
        version: u8,
    ) -> Result<Self> {
        let count_limit = if version == 5 {
            MAX_NSR_ACTIONS
        } else if version == 3 {
            MAX_V3_MEASURED_ACTIONS
        } else {
            MAX_MEASURED_ACTIONS
        };
        require(
            (1..=count_limit).contains(&count)
                && (1..=if version == 4 {
                    release::SPACING_NS
                } else {
                    SPACING_NS
                })
                    .contains(&spacing_ns)
                && (1..=if version == 5 {
                    900_000_000_000
                } else {
                    DRAIN_NS
                })
                    .contains(&drain_ns),
            if version == 3 {
                "CONCURRENT_SUSTAINED_PLAN"
            } else {
                "CONCURRENT_EXPERIMENT_PLAN"
            },
        )?;
        let end = start
            .checked_add(count as u64 * spacing_ns)
            .ok_or(Failure("CLOCK_BOUND"))?;
        let window = Self {
            start,
            end,
            stop: end.checked_add(drain_ns).ok_or(Failure("CLOCK_BOUND"))?,
            count,
            spacing_ns,
            drain_ns,
            calibration: version == 1,
            version,
            deadline_skew_ns: 0,
            action_limit_ns: ACTION_NS,
        };
        window.census_deadline()?;
        Ok(window)
    }
    fn scheduled(self, index: usize) -> Result<u64> {
        require((1..=self.count).contains(&index), "ACTION_INDEX")?;
        self.start
            .checked_add((index as u64 - 1) * self.spacing_ns)
            .ok_or(Failure("CLOCK_BOUND"))
    }
    fn deadline(self, index: usize) -> Result<u64> {
        Ok(self
            .scheduled(index)?
            .checked_add(self.action_limit_ns)
            .ok_or(Failure("CLOCK_BOUND"))?
            .checked_sub(self.deadline_skew_ns)
            .ok_or(Failure("CLOCK_BOUND"))?
            .min(self.stop))
    }

    fn census_deadline(self) -> Result<u64> {
        self.stop
            .checked_add(if self.calibration {
                0
            } else {
                ISSUER_CENSUS_NS
            })
            .ok_or(Failure("CLOCK_BOUND"))
    }

    fn check_issuer_wait(self, now: u64, issuer_done: bool) -> Result<()> {
        require(
            issuer_done || now < self.census_deadline()?,
            if self.calibration {
                "ISSUER_NOT_COMPLETE_AT_CUTOFF"
            } else {
                "ISSUER_CENSUS_LIMIT"
            },
        )
    }
}

#[derive(Clone, Serialize)]
struct ClockBridge {
    clock_name: &'static str,
    boot_id: String,
    time_namespace_inode: u64,
    rust_relative_marker_ns: u64,
    monotonic_before_ns: u64,
    monotonic_after_ns: u64,
    bracket_width_ns: u64,
}
impl ClockBridge {
    fn capture(origin: Instant) -> Result<Self> {
        let boot_raw = checked(
            fs::read("/proc/sys/kernel/random/boot_id"),
            "CLOCK_IDENTITY_IO",
        )?;
        require(boot_raw.len() <= 64, "CLOCK_IDENTITY_IO")?;
        let boot_id = checked(String::from_utf8(boot_raw), "CLOCK_IDENTITY_IO")?
            .trim()
            .to_owned();
        require(
            boot_id.len() == 36
                && boot_id.bytes().enumerate().all(|(index, byte)| {
                    matches!(index, 8 | 13 | 18 | 23) && byte == b'-'
                        || !matches!(index, 8 | 13 | 18 | 23)
                            && byte.is_ascii_hexdigit()
                            && !byte.is_ascii_uppercase()
                }),
            "CLOCK_BOOT_ID",
        )?;
        let time_namespace_inode =
            checked(fs::metadata("/proc/self/ns/time"), "CLOCK_IDENTITY_IO")?.ino();
        require(time_namespace_inode > 0, "CLOCK_IDENTITY_IO")?;
        let monotonic_before_ns = monotonic_ns()?;
        let rust_relative_marker_ns = ns(origin);
        let monotonic_after_ns = monotonic_ns()?;
        let bracket_width_ns = monotonic_after_ns
            .checked_sub(monotonic_before_ns)
            .ok_or(Failure("CLOCK_BRIDGE_ORDER"))?;
        let value = Self {
            clock_name: "CLOCK_MONOTONIC",
            boot_id,
            time_namespace_inode,
            rust_relative_marker_ns,
            monotonic_before_ns,
            monotonic_after_ns,
            bracket_width_ns,
        };
        value.validate()?;
        Ok(value)
    }

    fn validate(&self) -> Result<()> {
        require(
            self.clock_name == "CLOCK_MONOTONIC"
                && self.monotonic_before_ns >= self.rust_relative_marker_ns
                && self.monotonic_after_ns >= self.monotonic_before_ns
                && self.bracket_width_ns
                    == self
                        .monotonic_after_ns
                        .checked_sub(self.monotonic_before_ns)
                        .ok_or(Failure("CLOCK_BRIDGE_ORDER"))?,
            "CLOCK_BRIDGE_ORDER",
        )
    }
}

pub(super) fn measurement_clock_bridge(origin: Instant) -> Result<Value> {
    checked(
        serde_json::to_value(ClockBridge::capture(origin)?),
        "CLOCK_BRIDGE_ENCODING",
    )
}

fn monotonic_ns() -> Result<u64> {
    let mut value = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: the pointer is valid for one initialized timespec and CLOCK_MONOTONIC
    // has no mutation contract beyond writing that value.
    require(
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut value) } == 0
            && value.tv_sec >= 0
            && (0..1_000_000_000).contains(&value.tv_nsec),
        "CLOCK_MONOTONIC_READ",
    )?;
    u64::try_from(value.tv_sec)
        .ok()
        .and_then(|seconds| seconds.checked_mul(1_000_000_000))
        .and_then(|base| {
            u64::try_from(value.tv_nsec)
                .ok()
                .and_then(|ns| base.checked_add(ns))
        })
        .ok_or(Failure("CLOCK_MONOTONIC_BOUND"))
}

fn retain_primary_error(primary: &mut Option<Failure>, error: Failure) {
    // Role joins are ordered by topology, not by causal failure time. A peer's
    // cancellation must not mask the substantive error in another durable role.
    if primary.is_none_or(|old| old.0 == "ROLE_CANCELLED" && error.0 != "ROLE_CANCELLED") {
        *primary = Some(error);
    }
}

fn pause_until(origin: Instant, until: u64, cancelled: &AtomicBool) -> bool {
    while !cancelled.load(Ordering::SeqCst) && ns(origin) < until {
        thread::sleep(TICK.min(Duration::from_nanos(until - ns(origin).min(until))));
    }
    !cancelled.load(Ordering::SeqCst)
}

fn save_json(directory: &Path, name: &str, value: &impl Serialize) -> Result<()> {
    save_json_with_limit(directory, name, value, MAX_TRACE)
}

fn save_json_with_limit(
    directory: &Path,
    name: &str,
    value: &impl Serialize,
    maximum: usize,
) -> Result<()> {
    require(
        matches!(maximum, MAX_TRACE | MAX_NSR_TRACE),
        "CONCURRENT_TRACE_LIMIT",
    )?;
    let bytes = checked(serde_json::to_vec_pretty(value), "CONCURRENT_ENCODING")?;
    require(bytes.len() <= maximum, "CONCURRENT_TRACE_LIMIT")?;
    let temporary = directory.join(format!("{name}.next"));
    let mut file = checked(
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&temporary),
        "CONCURRENT_TRACE_IO",
    )?;
    checked(file.write_all(&bytes), "CONCURRENT_TRACE_IO")?;
    checked(file.sync_all(), "CONCURRENT_TRACE_IO")?;
    checked(
        fs::rename(temporary, directory.join(name)),
        "CONCURRENT_TRACE_IO",
    )?;
    checked(
        checked(File::open(directory), "CONCURRENT_TRACE_IO")?.sync_all(),
        "CONCURRENT_TRACE_IO",
    )
}

fn recipient_empty_check(
    run: &Run,
    trace: &mut Trace,
    setup_writer: &Writer,
    origin: Instant,
    index: usize,
    phase: Option<&'static str>,
) -> Result<u64> {
    let action = run.plan.actions.get(index).ok_or(Failure("ACTION_INDEX"))?;
    let mut timings = CommandTimings::new(origin);
    let outcome = current_wallet_command::run_with_timings(
        &args("status", &action.recipient_config, None, None)?,
        &mut timings,
    );
    trace
        .setup_commands
        .push(checked(timings.public_json(), "SAFE_TIMING_ENCODING")?);
    setup_writer.save(trace)?;
    let outcome = checked(outcome, "INITIAL_RECIPIENT_SCAN")?;
    require(
        outcome.exit_code == 0
            && [
                "SPENDABLE",
                "FINAL_NOT_YET_SPENDABLE",
                "PENDING",
                "GUARDED_SEED_RECOVERY",
            ]
            .into_iter()
            .all(|key| outcome.value["balances_atomic"][key].as_str() == Some("0"))
            && outcome.value["pending_tx_ids"]
                .as_array()
                .is_some_and(Vec::is_empty),
        "RECIPIENT_NOT_EMPTY",
    )?;
    let record_phase = phase.is_some();
    let phase = match phase {
        Some("before_warmup") => RecipientEmptyCheckPhase::BeforeWarmup,
        Some("after_warmup") => RecipientEmptyCheckPhase::AfterWarmup,
        None => RecipientEmptyCheckPhase::Legacy,
        Some(_) => return Err(Failure("RECIPIENT_PHASE_INVALID")),
    };
    trace.initial_empty_wallet_checks.push(RecipientEmptyCheck {
        phase,
        representative_index: index,
    });
    if record_phase {
        setup_writer.save(trace)?;
    }
    height(&outcome)
}

fn after_warmup_snapshot(
    run: &Run,
    trace: &mut Trace,
    setup_writer: &Writer,
    origin: Instant,
    plan: &ConcurrentPlan,
    initial: Snapshot,
) -> Result<Snapshot> {
    let mut newest = None;
    let mut newest_height = initial.height();
    for index in plan.recipient_check_indices(true) {
        // Status independently verifies and persists history. Retain its height
        // and exact cache so the owner cannot later be handed an older replay.
        let height = recipient_empty_check(
            run,
            trace,
            setup_writer,
            origin,
            index,
            Some("after_warmup"),
        )?;
        if (plan.is_w07() || plan.is_nsr()) && height > newest_height {
            newest_height = height;
            newest = Some(&run.configs[&run.plan.actions[index].recipient_config]);
        }
    }
    let Some(config) = newest else {
        return Ok(initial);
    };
    let (verified, _lock) = history(config, &run.genesis, newest_height)?;
    let History::Checkpoints(replay) = verified else {
        return Err(Failure("WARMUP_SIGNED_HISTORY_REQUIRED"));
    };
    require(
        replay.blocks().iter().any(|block| {
            block.height == initial.height() && block.block_hash == initial.replay.native_tip()
        }),
        "SHARED_HISTORY_PREFIX_CHANGED",
    )?;
    Ok(Snapshot {
        replay: Arc::from(replay),
        verified_ns: ns(origin),
        source_cache: config.history_cache.clone(),
    })
}

fn preparation_proof_pool(plan: &ConcurrentPlan) -> Result<rayon::ThreadPool> {
    plan.shape()?;
    require(
        plan.is_nsr() && plan.kind == Kind::ConsensusOnly,
        "PREGEN_PROOF_POOL_SCOPE",
    )?;
    let threads = plan
        .preparation_workers
        .ok_or(Failure("CONCURRENT_NSR_PLAN"))?;
    checked(
        rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .thread_name(|index| format!("cec-nsr-preparation-{index}"))
            .build(),
        "PREGEN_PROOF_POOL_FAILED",
    )
}

fn setup_bounds(plan: &ConcurrentPlan) -> Value {
    let mut bounds = json!({"warmup":1,"measured":plan.measured_actions,"setup_is_measured":false});
    if plan.is_nsr() {
        bounds["preparation_execution"] = preparation_execution_bounds(plan, None);
    }
    bounds
}

fn preparation_execution_bounds(plan: &ConcurrentPlan, pool: Option<&rayon::ThreadPool>) -> Value {
    let preparation_threads = if plan.kind == Kind::ConsensusOnly {
        plan.preparation_workers
    } else {
        None
    };
    json!({
        "schema":"cec-nsr-preparation-execution-v1",
        "scope":"one shared local Rayon pool during genuine proof preparation only; no timed or legacy pool change",
        "configured_proof_threads":preparation_threads,
        "actual_proof_threads":pool.map(rayon::ThreadPool::current_num_threads),
        "pool_created":pool.is_some(),
        "wallet_workers":preparation_threads.map(|workers| workers.min(plan.measured_actions)),
        "result_queue_capacity":preparation_threads.map(|workers| workers.min(plan.measured_actions)),
        "timed_global_proof_threads":TIMED_PROOF_THREADS})
}

fn initial_setup(
    run: &Run,
    writer: &Writer,
    origin: Instant,
    plan: &ConcurrentPlan,
    gate: Option<&w08::Gate>,
) -> Result<(Snapshot, BTreeMap<usize, Pending>)> {
    let setup_writer = Writer::new(&writer.directory.join("setup"))?;
    let mut trace = Trace {
        schema: if plan.shared_recipient() {
            "cec-concurrent-load-setup-v2"
        } else {
            "cec-concurrent-load-setup-v1"
        },
        state: "SETUP",
        clock: "single-process-Instant-origin-nanoseconds",
        run_id: run.plan.run_id.clone(),
        run_manifest_sha256: run.plan.run_manifest_sha256.clone(),
        mode: mode_name(run.genesis.ledger().descriptor().mode()),
        provenance: provenance()?,
        bounds: setup_bounds(plan),
        setup_commands: Vec::new(),
        initial_empty_wallet_checks: Vec::new(),
        actions: run.plan.actions.iter().map(Observation::new).collect(),
        summary: None,
    };
    setup_writer.save(&trace)?;
    for index in plan.recipient_check_indices(false) {
        recipient_empty_check(
            run,
            &mut trace,
            &setup_writer,
            origin,
            index,
            plan.shared_recipient().then_some("before_warmup"),
        )?;
    }
    let started = ns(origin);
    trace.actions[0].started_ns = Some(started);
    trace.actions[0].deadline_ns = Some(
        started
            .checked_add(plan.action_ns())
            .ok_or(Failure("CLOCK_BOUND"))?,
    );
    trace.actions[0].outcome = "RUNNING";
    if let Some(gate) = gate {
        w08::warmup(run, &mut trace, &setup_writer, origin, gate)?;
    } else {
        perform(run, &mut trace, &setup_writer, origin, 0)?;
    }
    trace.actions[0].finished_ns = Some(ns(origin));
    let warm_height = trace.actions[0]
        .checkpoint
        .as_ref()
        .and_then(|v| v["verified_tip_height"].as_u64())
        .ok_or(Failure("WARMUP_SIGNED_HISTORY_REQUIRED"))?;
    let config = &run.configs[&run.plan.actions[0].recipient_config];
    let (warm_history, lock) = history(config, &run.genesis, warm_height)?;
    let History::Checkpoints(replay) = warm_history else {
        return Err(Failure("WARMUP_SIGNED_HISTORY_REQUIRED"));
    };
    let snapshot = Snapshot {
        replay: Arc::from(replay),
        verified_ns: ns(origin),
        source_cache: config.history_cache.clone(),
    };
    drop(lock);
    let snapshot = after_warmup_snapshot(run, &mut trace, &setup_writer, origin, plan, snapshot)?;
    let mut prepared = BTreeMap::new();
    if plan.kind == Kind::ConsensusOnly && plan.is_nsr() {
        prepared = prepare_nsr(run, &snapshot, &mut trace, &setup_writer, origin, plan)?;
    } else if plan.kind == Kind::ConsensusOnly {
        let deadline = ns(origin)
            .checked_add(300_000_000_000)
            .ok_or(Failure("CLOCK_BOUND"))?;
        let mut nullifiers = BTreeSet::new();
        for index in 1..=plan.measured_actions {
            require(ns(origin) < deadline, "PREGEN_DEADLINE")?;
            run.stable_inputs(index)?;
            let action = &run.plan.actions[index];
            let config = &run.configs[&action.sender_config];
            let mut timings = CommandTimings::new(origin);
            // Preparation fetches only signed checkpoint history. Bound BUSY
            // backoff to the existing preparation deadline; never retry a
            // wallet operation or discard its durable pending state.
            let outcome = current_wallet_command::run_with_timings_history_retry(
                &args("scan", &action.sender_config, None, None)?,
                &mut timings,
                origin
                    .checked_add(Duration::from_nanos(deadline))
                    .ok_or(Failure("CLOCK_BOUND"))?,
            );
            trace
                .setup_commands
                .push(checked(timings.public_json(), "SAFE_TIMING_ENCODING")?);
            setup_writer.save(&trace)?;
            let (verified, _lock) = history(
                config,
                &run.genesis,
                height(&checked(outcome, "PREGEN_SCAN")?)?,
            )?;
            let mut wallet = checked(Wallet::open(&config.configuration_path), "PREGEN_WALLET")?;
            verified.scan(&mut wallet, &run.genesis)?;
            require(
                checked(wallet.pending_ids(), "CURRENT_PENDING_READ")?.is_empty(),
                "PREGEN_PENDING",
            )?;
            let mut timings = cec_wallet::WalletTimings::new(origin);
            let submission = checked(
                wallet.prepare_payment_with_timings(
                    &run.genesis.crypto(),
                    &run.requests[index],
                    &mut timings,
                ),
                "PREGEN_NATIVE_PREPARATION",
            )?;
            let bytes = submission.bytes().to_vec();
            let tx = *submission.tx_id();
            let ledger = verified.ledger(&run.genesis);
            let payment = checked(
                run.genesis.crypto().verify_payment(
                    &bytes,
                    &ledger.payment_context(),
                    ledger.accepted_roots(),
                ),
                "PREGEN_NATIVE_VALIDATION",
            )?;
            require(
                payment.nullifiers().iter().all(|nf| nullifiers.insert(*nf)),
                "PREGEN_OVERLAPPING_NULLIFIER",
            )?;
            drop(wallet);
            require(
                original_payment(config, &tx)? == bytes,
                "PREGEN_DURABLE_BYTES",
            )?;
            prepared.insert(index, Pending { index, tx, bytes });
            trace.setup_commands.push(json!({"kind":"genuine_pregeneration","action":index,
                "timings":checked(timings.public_json(), "SAFE_TIMING_ENCODING")?,
                "scope":"native proof and durable bytes before arrivals, consensus-only preparation"}));
            setup_writer.save(&trace)?;
            require(ns(origin) <= deadline, "PREGEN_DEADLINE")?;
        }
    }
    trace.state = "PASS";
    setup_writer.save(&trace)?;
    Ok((snapshot, prepared))
}

// NSR preparation operates only on independent sender wallets. The shared
// verifier and independently verified warmup replay are reused; no certificate,
// receipt, API admission or signing-history mutation occurs during preparation.
fn prepare_nsr(
    run: &Run,
    snapshot: &Snapshot,
    trace: &mut Trace,
    writer: &Writer,
    origin: Instant,
    plan: &ConcurrentPlan,
) -> Result<BTreeMap<usize, Pending>> {
    use std::sync::atomic::AtomicUsize;
    let deadline = ns(origin)
        .checked_add(
            plan.preparation_deadline_seconds
                .ok_or(Failure("CONCURRENT_NSR_PLAN"))?
                * 1_000_000_000,
        )
        .ok_or(Failure("CLOCK_BOUND"))?;
    let workers = plan
        .preparation_workers
        .ok_or(Failure("CONCURRENT_NSR_PLAN"))?
        .min(plan.measured_actions);
    // The historical/timed global pool stays at two threads. All bounded
    // wallet workers borrow this single setup pool and the same verifier;
    // no worker creates its own pool, keys, replay or wallet identity.
    let proof_pool = preparation_proof_pool(plan)?;
    let proof_threads = proof_pool.current_num_threads();
    trace.bounds["preparation_execution"] = preparation_execution_bounds(plan, Some(&proof_pool));
    writer.save(trace)?;
    let crypto = run.genesis.crypto();
    let next = AtomicUsize::new(1);
    let cancelled = AtomicBool::new(false);
    let mut prepared = BTreeMap::new();
    let mut nullifiers = BTreeSet::new();
    thread::scope(|scope| -> Result<()> {
        let (sender, receiver) = mpsc::sync_channel(workers);
        for _ in 0..workers {
            let sender = sender.clone();
            let next = &next;
            let cancelled = &cancelled;
            let proof_pool = &proof_pool;
            let crypto = &crypto;
            scope.spawn(move || {
                while !cancelled.load(Ordering::SeqCst) {
                    let index = next.fetch_add(1, Ordering::SeqCst);
                    if index > plan.measured_actions {
                        break;
                    }
                    // Keep verifier permit/single-flight waits and durable
                    // wallet IO on this caller thread. Only the native proof
                    // builder enters the one shared setup Rayon pool.
                    let result = (|| {
                        require(ns(origin) < deadline, "PREGEN_DEADLINE")?;
                        run.stable_inputs(index)?;
                        let config = &run.configs[&run.plan.actions[index].sender_config];
                        let mut wallet =
                            checked(Wallet::open(&config.configuration_path), "PREGEN_WALLET")?;
                        checked(
                            wallet.scan_from_cache(
                                crypto,
                                &snapshot.replay,
                                &snapshot.source_cache,
                            ),
                            "PREGEN_SIGNED_SCAN",
                        )?;
                        require(
                            checked(wallet.pending_ids(), "CURRENT_PENDING_READ")?.is_empty(),
                            "PREGEN_PENDING",
                        )?;
                        let mut timings = cec_wallet::WalletTimings::new(origin);
                        let submission = checked(
                            wallet.prepare_payment_with_timings_in_proof_pool(
                                crypto,
                                &run.requests[index],
                                &mut timings,
                                proof_pool,
                            ),
                            "PREGEN_NATIVE_PREPARATION",
                        )?;
                        let bytes = submission.bytes().to_vec();
                        let tx = *submission.tx_id();
                        let ledger = snapshot.replay.ledger();
                        let payment = checked(
                            crypto.verify_payment(
                                &bytes,
                                &ledger.payment_context(),
                                ledger.accepted_roots(),
                            ),
                            "PREGEN_NATIVE_VALIDATION",
                        )?;
                        let nfs = payment.nullifiers().to_vec();
                        drop(wallet);
                        require(
                            original_payment(config, &tx)? == bytes,
                            "PREGEN_DURABLE_BYTES",
                        )?;
                        require(ns(origin) <= deadline, "PREGEN_DEADLINE")?;
                        Ok((
                            Pending { index, tx, bytes },
                            nfs,
                            checked(timings.public_json(), "SAFE_TIMING_ENCODING")?,
                        ))
                    })();
                    if sender.send(result).is_err() {
                        break;
                    }
                }
            });
        }
        drop(sender);
        let mut failure = None;
        for result in receiver {
            match result {
                Ok((payment, nfs, timings)) => {
                    if !nfs.iter().all(|nf| nullifiers.insert(*nf)) {
                        failure = Some(Failure("PREGEN_OVERLAPPING_NULLIFIER"));
                        cancelled.store(true, Ordering::SeqCst);
                        continue;
                    }
                    let index = payment.index;
                    prepared.insert(index, payment);
                    trace.setup_commands.push(json!({"kind":"genuine_pregeneration","action":index,
                        "timings":timings,"workers":workers,"proof_threads":proof_threads,
                        "scope":"genuine proof, verified funded snapshot and durable original bytes before offers; no certificates or admission"}));
                    if let Err(error) = writer.save(trace) {
                        failure = Some(error);
                        cancelled.store(true, Ordering::SeqCst);
                    }
                }
                Err(error) => {
                    if failure.is_none() {
                        failure = Some(error);
                    }
                    cancelled.store(true, Ordering::SeqCst);
                }
            }
        }
        if let Some(error) = failure {
            return Err(error);
        }
        require(prepared.len() == plan.measured_actions, "PREGEN_POPULATION")
    })?;
    Ok(prepared)
}

fn failure_diagnostic(phase: &'static str, code: &'static str) {
    // Failure carries a static class, never an external error or private value.
    // Bound its encoding too; do not print paths, argv, plan or error payloads.
    let code = if !code.is_empty()
        && code.len() <= 96
        && code
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
    {
        code
    } else {
        "UNKNOWN"
    };
    eprintln!(
        "{}",
        json!({"schema":"cec-concurrent-entry-failure-v1","state":"FAIL",
            "phase":phase,"code":code})
    );
}

fn execute(path: &Path, origin: Instant) -> Result<bool> {
    let mut phase = "plan_read";
    let result = execute_with_phase(path, origin, &mut phase);
    if let Err(error) = result.as_ref() {
        failure_diagnostic(phase, error.0);
    }
    result
}

fn execute_with_phase(path: &Path, origin: Instant, phase: &mut &'static str) -> Result<bool> {
    let raw = Zeroizing::new(read(path, MAX_PLAN, true)?);
    *phase = "plan_decode";
    let plan: ConcurrentPlan = checked(serde_json::from_slice(&raw), "CONCURRENT_PLAN_ENCODING")?;
    *phase = "plan_shape";
    plan.shape()?;
    require(
        plan.is_nsr() || raw.len() <= LEGACY_MAX_PLAN,
        "CONCURRENT_PLAN_LIMIT",
    )?;
    // Python admission authenticates the qualified build graph; native plan,
    // run and typed gate checks below remain independently mandatory.
    *phase = "reference_load";
    let run = Run::load(&plan.reference_plan_file)?;
    *phase = "plan_scope";
    inside(&run.plan.run_directory, path, true)?;
    *phase = "wallet_layout";
    plan.validate(&run)?;
    *phase = "writer_open";
    let writer = if plan.is_nsr() {
        Writer::new_nsr(&run.plan.output_directory)?
    } else {
        Writer::new(&run.plan.output_directory)?
    };
    *phase = "preoffer_environment";
    nsr_preoffer_environment(&writer, plan.is_nsr())?;
    *phase = "gate_open";
    let gate = if plan.is_w08() {
        Some(w08::Gate::open(&run, &plan, origin)?)
    } else {
        None
    };
    *phase = "setup";
    let (initial, prepared) = match initial_setup(&run, &writer, origin, &plan, gate.as_ref()) {
        Ok(value) => value,
        Err(error) => {
            let cleanup_error = gate.as_ref().and_then(|gate| gate.cancel_all().err());
            save_json(
                &writer.directory,
                "failure.json",
                &json!({"schema":"cec-concurrent-load-failure-v1","state":"FAIL","phase":"setup","code":error.0,
                    "cleanup_error":cleanup_error.map(|e|e.0)}),
            )?;
            return Err(error);
        }
    };
    *phase = "preoffer_barrier";
    if let Err(error) = nsr_preoffer_barrier(&run, &writer, origin, plan.is_nsr()) {
        save_json(
            &writer.directory,
            "failure.json",
            &json!({"schema":"cec-concurrent-load-failure-v1","state":"FAIL","phase":"preoffer","code":error.0}),
        )?;
        return Err(error);
    }
    *phase = "clock_bridge";
    let clock_bridge = if plan.shared_recipient() || plan.is_w08() {
        Some(ClockBridge::capture(origin)?)
    } else {
        None
    };
    *phase = "release_barrier";
    let released = if let Some(barrier) = &plan.w07_barrier {
        match barrier::hold(
            barrier,
            &run,
            &writer,
            origin,
            &plan,
            &sha(&raw),
            &initial,
            prepared.len(),
            clock_bridge.as_ref().ok_or(Failure("W07_CLOCK_REQUIRED"))?,
        ) {
            Ok(release) => Some(release),
            Err(error) => {
                save_json(
                    &writer.directory,
                    "failure.json",
                    &json!({"schema":"cec-concurrent-load-failure-v1","state":"FAIL",
                        "phase":if plan.is_w06() {"w06_barrier"} else {"w07_barrier"},
                        "code":error.0,"measured_admissions":0}),
                )?;
                return Err(error);
            }
        }
    } else {
        None
    };
    *phase = "session_arm";
    let w08_session = gate.map(|gate| gate.arm(&writer, origin)).transpose()?;
    *phase = "window";
    let window = if let Some(session) = &w08_session {
        session.window(&plan)?
    } else if let Some(release) = &released {
        release.window(&plan)?
    } else {
        Window::from_plan(
            ns(origin)
                .checked_add(100_000_000)
                .ok_or(Failure("CLOCK_BOUND"))?,
            &plan,
        )?
    };
    *phase = "reducer_open";
    let mut reducer = Reducer::new(&run, &plan, &sha(&raw), window, &initial, clock_bridge)?;
    *phase = "reducer_context";
    if let Some(release) = released {
        if plan.is_w06() {
            reducer.set_w06_release(release)?;
        } else {
            reducer.set_w07_release(release)?;
        }
    }
    if let Some(session) = &w08_session {
        reducer.set_w08_context(session.context())?;
    }
    *phase = "initial_trace";
    save_json_with_limit(
        &writer.directory,
        "trace.json",
        &reducer,
        writer.max_trace_bytes,
    )?;
    let (events_tx, events_rx) = mpsc::sync_channel(EVENT_QUEUE);
    let cancelled = AtomicBool::new(false);
    let observation_done = AtomicBool::new(false);
    let complete = (0..=window.count)
        .map(|_| AtomicBool::new(false))
        .collect::<Vec<_>>();
    let (arrivals_tx, arrivals_rx) = mpsc::sync_channel(window.count);
    let (pending_tx, pending_rx) = mpsc::sync_channel(window.count + 1);
    let (snapshots_tx, snapshots_rx) = mpsc::sync_channel(1);
    let mut journals = Vec::new();
    *phase = "journal_open";
    for role in Role::ALL {
        journals.push(Journal::with_limit(
            &writer.directory,
            role,
            origin,
            events_tx.clone(),
            &cancelled,
            if window.version == 5 {
                MAX_NSR_JOURNAL
            } else if window.version == 3 {
                MAX_V3_JOURNAL
            } else {
                MAX_JOURNAL
            },
        )?);
    }
    drop(events_tx);
    // Keep phase bookkeeping outside role loops and event/reducer processing.
    *phase = "runtime";
    let native_result = thread::scope(|scope| -> Result<()> {
        let initial_height = initial.height();
        let run = &run;
        let plan = &plan;
        let cancelled = &cancelled;
        let observation_done = &observation_done;
        let complete = &complete;
        let w08_session = w08_session.as_ref();
        let mut js = journals.into_iter();
        let scheduler_journal = js.next().ok_or(Failure("JOURNAL_COUNT"))?;
        let issuer_journal = js.next().ok_or(Failure("JOURNAL_COUNT"))?;
        let history_journal = js.next().ok_or(Failure("JOURNAL_COUNT"))?;
        let recipient_journal = js.next().ok_or(Failure("JOURNAL_COUNT"))?;
        let jobs = [
            scope.spawn(move || {
                role_run(scheduler_journal, |j| {
                    if let Some(session) = w08_session {
                        w08::schedule(session, j, arrivals_tx, window, origin, cancelled)
                    } else {
                        schedule(j, arrivals_tx, window, origin, cancelled)
                    }
                })
            }),
            scope.spawn(move || {
                role_run(issuer_journal, |j| {
                    if let Some(session) = w08_session {
                        w08::issue(
                            run,
                            plan,
                            session,
                            j,
                            arrivals_rx,
                            pending_tx,
                            prepared,
                            window,
                            origin,
                            cancelled,
                            complete,
                        )
                    } else {
                        issue(
                            run,
                            plan,
                            j,
                            arrivals_rx,
                            pending_tx,
                            prepared,
                            window,
                            origin,
                            cancelled,
                            complete,
                        )
                    }
                })
            }),
            scope.spawn(move || {
                role_run(history_journal, |j| {
                    produce_history(
                        run,
                        plan,
                        j,
                        snapshots_tx,
                        initial_height,
                        window,
                        origin,
                        cancelled,
                        observation_done,
                    )
                })
            }),
            scope.spawn(move || {
                role_run(recipient_journal, |j| {
                    if plan.shared_recipient() {
                        consume_v3(
                            run,
                            plan,
                            j,
                            pending_rx,
                            snapshots_rx,
                            initial,
                            window,
                            origin,
                            cancelled,
                            observation_done,
                            complete,
                        )
                    } else {
                        consume(
                            run,
                            plan,
                            j,
                            pending_rx,
                            snapshots_rx,
                            initial,
                            window,
                            origin,
                            cancelled,
                            observation_done,
                            complete,
                        )
                    }
                })
            }),
        ];
        let mut first_error = None;
        let mut last_trace_ns = ns(origin);
        loop {
            match events_rx.recv_timeout(Duration::from_millis(100)) {
                Ok(delivery) => {
                    if let Err(error) = reducer.delivered(delivery, ns(origin)) {
                        if first_error.is_none() {
                            reducer.run_failure("reducer_delivery", None, error, ns(origin));
                        }
                        retain_primary_error(&mut first_error, error);
                        cancelled.store(true, Ordering::SeqCst);
                    }
                    // Every event is already synchronously durable in its role
                    // journal. NSR avoids rewriting the growing whole trace for
                    // every event; emit bounded snapshots and the final trace.
                    let now = ns(origin);
                    if !plan.is_nsr() || now.saturating_sub(last_trace_ns) >= 1_000_000_000 {
                        if let Err(error) = save_json_with_limit(
                            &writer.directory,
                            "trace.json",
                            &reducer,
                            writer.max_trace_bytes,
                        ) {
                            if first_error.is_none() {
                                reducer.run_failure("trace_snapshot", None, error, ns(origin));
                            }
                            retain_primary_error(&mut first_error, error);
                            cancelled.store(true, Ordering::SeqCst);
                        }
                        last_trace_ns = now;
                    }
                }
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
        for (role, job) in Role::ALL.into_iter().zip(jobs) {
            match job.join() {
                Ok(Ok(())) => {}
                Ok(Err(error)) => {
                    reducer.run_failure("role_join", Some(role), error, ns(origin));
                    retain_primary_error(&mut first_error, error);
                }
                Err(_) => {
                    let error = Failure("CONCURRENT_ROLE_PANIC");
                    reducer.run_failure("role_join", Some(role), error, ns(origin));
                    retain_primary_error(&mut first_error, error);
                }
            }
        }
        first_error.map_or(Ok(()), Err)
    });
    if let Some(error) = native_result.as_ref().err() {
        *phase = "runtime_failure_write";
        // A small durable diagnosis survives even when the growing whole-trace
        // serialization or write itself is the failing stage.
        save_json(
            &writer.directory,
            "runtime-failure.json",
            &reducer.runtime_failure(*error, ns(origin)),
        )?;
    }
    *phase = "closeout";
    reducer.finish(ns(origin), native_result.as_ref().err().map(|e| e.0))?;
    save_json_with_limit(
        &writer.directory,
        "trace.json",
        &reducer,
        writer.max_trace_bytes,
    )?;
    save_json_with_limit(
        &writer.directory,
        "summary.json",
        &reducer.summary(),
        writer.max_trace_bytes,
    )?;
    *phase = "runtime";
    native_result?;
    *phase = "final_validation";
    require(reducer.passed(), "CONCURRENT_REDUCER_FAILED")?;
    Ok(true)
}

pub(super) fn main_entry() -> ExitCode {
    std::panic::set_hook(Box::new(|_| eprintln!("CONCURRENT_LOAD_PANIC_REDACTED")));
    if rayon::ThreadPoolBuilder::new()
        .num_threads(TIMED_PROOF_THREADS)
        .build_global()
        .is_err()
    {
        eprintln!("CONCURRENT_LOAD_PROOF_POOL_FAILED");
        failure_diagnostic("proof_pool", "CONCURRENT_LOAD_PROOF_POOL_FAILED");
        return ExitCode::FAILURE;
    }
    let values = std::env::args_os().skip(1).collect::<Vec<_>>();
    if values.len() != 2 || values[0] != "--plan" {
        eprintln!("CONCURRENT_PRIVATE_PLAN_REQUIRED");
        failure_diagnostic("arguments", "CONCURRENT_PRIVATE_PLAN_REQUIRED");
        return ExitCode::FAILURE;
    }
    match execute(Path::new(&values[1]), Instant::now()) {
        Ok(true) => ExitCode::SUCCESS,
        _ => {
            eprintln!("CONCURRENT_LOAD_FAILED_PRIVATE_DETAILS_SUPPRESSED");
            ExitCode::FAILURE
        }
    }
}
