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
const MAX_RECORD: usize = 64 * 1024;
const MAX_JOURNAL: usize = 4 * 1024 * 1024;
const MAX_V3_JOURNAL: usize = 16 * 1024 * 1024;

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
}
fn present_offered_interval_ms<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<u64>, D::Error> {
    u64::deserialize(deserializer).map(Some)
}
impl ConcurrentPlan {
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
            } else if self.is_v3() {
                vec![1]
            } else {
                vec![]
            }
        } else if self.is_v3() && !self.is_w07() {
            vec![0, 1]
        } else {
            (0..=self.measured_actions).collect()
        }
    }

    fn shape(&self) -> Result<()> {
        if let Some(barrier) = &self.w07_barrier {
            barrier.validate(self)?;
        }
        let common = self.artifact_poll_interval_ms == 1000
            && self.history_poll_interval_ms == 1000
            && self.observer_roles == 2
            && self.retry_rounds == 2;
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
        let reference_version = if self.is_v3() {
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
                && plan.actions.iter().all(|a| a.deadline_seconds == 120)
                && plan.max_polls_per_action == 120
                && plan.artifact_timeout_ms == 2000
                && plan.poll_interval_ms == 1000
                && plan.max_exact_retries == 2,
            "CONCURRENT_POPULATION",
        )
    }
    fn validate_wallet_layout(&self, plan: &Plan, config_paths: &BTreeSet<PathBuf>) -> Result<()> {
        self.validate_reference_plan(plan)?;
        if self.is_v3() && !self.is_w07() {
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
                == if self.is_v3() && !self.is_w07() {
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
            require(
                config.proof_threads == 2
                    && wallets.insert(&config.wallet_dir)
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
        let count_limit = if version == 3 {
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
                && (1..=DRAIN_NS).contains(&drain_ns),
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
            .checked_add(ACTION_NS)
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

fn pause_until(origin: Instant, until: u64, cancelled: &AtomicBool) -> bool {
    while !cancelled.load(Ordering::SeqCst) && ns(origin) < until {
        thread::sleep(TICK.min(Duration::from_nanos(until - ns(origin).min(until))));
    }
    !cancelled.load(Ordering::SeqCst)
}

fn save_json(directory: &Path, name: &str, value: &impl Serialize) -> Result<()> {
    let bytes = checked(serde_json::to_vec_pretty(value), "CONCURRENT_ENCODING")?;
    require(bytes.len() <= MAX_TRACE, "CONCURRENT_TRACE_LIMIT")?;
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
    let outcome = cli::run_with_timings(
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
        if plan.is_w07() && height > newest_height {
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
    })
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
        schema: if plan.is_v3() {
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
        bounds: json!({"warmup":1,"measured":plan.measured_actions,"setup_is_measured":false}),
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
            plan.is_v3().then_some("before_warmup"),
        )?;
    }
    let started = ns(origin);
    trace.actions[0].started_ns = Some(started);
    trace.actions[0].deadline_ns = Some(
        started
            .checked_add(ACTION_NS)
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
    };
    drop(lock);
    let snapshot = after_warmup_snapshot(run, &mut trace, &setup_writer, origin, plan, snapshot)?;
    let mut prepared = BTreeMap::new();
    if plan.kind == Kind::ConsensusOnly {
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
            let outcome = cli::run_with_timings_history_retry(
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
            let mut wallet = checked(
                Wallet::open(&config.wallet_dir, &config.keyring_dir),
                "PREGEN_WALLET",
            )?;
            verified.scan(&mut wallet, &run.genesis)?;
            require(wallet.pending_ids().next().is_none(), "PREGEN_PENDING")?;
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

fn execute(path: &Path, origin: Instant) -> Result<bool> {
    let raw = Zeroizing::new(read(path, MAX_PLAN, true)?);
    let plan: ConcurrentPlan = checked(serde_json::from_slice(&raw), "CONCURRENT_PLAN_ENCODING")?;
    plan.shape()?;
    // Python admission authenticates the qualified build graph; native plan,
    // run and typed gate checks below remain independently mandatory.
    let run = Run::load(&plan.reference_plan_file)?;
    inside(&run.plan.run_directory, path, true)?;
    plan.validate(&run)?;
    let writer = Writer::new(&run.plan.output_directory)?;
    let gate = if plan.is_w08() {
        Some(w08::Gate::open(&run, &plan, origin)?)
    } else {
        None
    };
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
    let clock_bridge = if plan.is_v3() || plan.is_w08() {
        Some(ClockBridge::capture(origin)?)
    } else {
        None
    };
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
    let w08_session = gate.map(|gate| gate.arm(&writer, origin)).transpose()?;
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
    let mut reducer = Reducer::new(&run, &plan, &sha(&raw), window, &initial, clock_bridge)?;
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
    save_json(&writer.directory, "trace.json", &reducer)?;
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
    for role in Role::ALL {
        journals.push(Journal::with_limit(
            &writer.directory,
            role,
            origin,
            events_tx.clone(),
            &cancelled,
            if window.version == 3 {
                MAX_V3_JOURNAL
            } else {
                MAX_JOURNAL
            },
        )?);
    }
    drop(events_tx);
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
                    if plan.is_v3() {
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
        loop {
            match events_rx.recv_timeout(Duration::from_millis(100)) {
                Ok(delivery) => {
                    if let Err(error) = reducer.delivered(delivery, ns(origin)) {
                        first_error.get_or_insert(error);
                        cancelled.store(true, Ordering::SeqCst);
                    }
                    if let Err(error) = save_json(&writer.directory, "trace.json", &reducer) {
                        first_error.get_or_insert(error);
                        cancelled.store(true, Ordering::SeqCst);
                    }
                }
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
        for job in jobs {
            match job.join() {
                Ok(Ok(())) => {}
                Ok(Err(error)) => {
                    first_error.get_or_insert(error);
                }
                Err(_) => {
                    first_error.get_or_insert(Failure("CONCURRENT_ROLE_PANIC"));
                }
            }
        }
        first_error.map_or(Ok(()), Err)
    });
    reducer.finish(ns(origin), native_result.as_ref().err().map(|e| e.0))?;
    save_json(&writer.directory, "trace.json", &reducer)?;
    save_json(&writer.directory, "summary.json", &reducer.summary())?;
    native_result?;
    require(reducer.passed(), "CONCURRENT_REDUCER_FAILED")?;
    Ok(true)
}

pub(super) fn main_entry() -> ExitCode {
    std::panic::set_hook(Box::new(|_| eprintln!("CONCURRENT_LOAD_PANIC_REDACTED")));
    if rayon::ThreadPoolBuilder::new()
        .num_threads(2)
        .build_global()
        .is_err()
    {
        eprintln!("CONCURRENT_LOAD_PROOF_POOL_FAILED");
        return ExitCode::FAILURE;
    }
    let values = std::env::args_os().skip(1).collect::<Vec<_>>();
    if values.len() != 2 || values[0] != "--plan" {
        eprintln!("CONCURRENT_PRIVATE_PLAN_REQUIRED");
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
