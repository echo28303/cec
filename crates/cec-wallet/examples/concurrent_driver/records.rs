use super::*;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Role {
    Scheduler,
    Issuer,
    History,
    Recipient,
}
impl Role {
    pub const ALL: [Self; 4] = [
        Self::Scheduler,
        Self::Issuer,
        Self::History,
        Self::Recipient,
    ];
    fn name(self) -> &'static str {
        match self {
            Self::Scheduler => "scheduler",
            Self::Issuer => "issuer",
            Self::History => "history",
            Self::Recipient => "recipient",
        }
    }
}

#[derive(Clone, Serialize)]
pub(super) struct HttpObservation {
    pub attempt: u8,
    pub started_ns: u64,
    pub finished_ns: Option<u64>,
    pub admitted: bool,
    pub code: Option<String>,
    pub invalid_evidence: bool,
}
impl HttpObservation {
    pub fn validate(&self) -> Result<()> {
        require(!self.invalid_evidence, "INVALID_SUBMIT_EVIDENCE")?;
        require(
            self.code.is_none()
                || matches!(
                    self.code.as_deref(),
                    Some(
                        "BUSY"
                            | "UNAVAILABLE"
                            | "NOT_READY"
                            | "ALREADY_CHECKPOINTED"
                            | "CAPACITY_EXHAUSTED"
                    )
                ),
            "UNEXPECTED_VALID_PAYMENT_REJECTION",
        )
    }
}

#[derive(Clone, Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub(super) enum Event {
    W08 {
        observation: w08::Observation,
    },
    Offered {
        index: usize,
        scheduled_ns: u64,
    },
    Enqueued {
        index: usize,
        started_ns: u64,
        finished_ns: u64,
        accepted: bool,
    },
    Dequeued {
        index: usize,
    },
    CommandStarted {
        index: usize,
    },
    CommandFinished {
        index: usize,
        timings: Value,
        http: Option<HttpObservation>,
        tx: Option<String>,
    },
    Prepared {
        index: usize,
        tx: String,
        bytes: usize,
        sha256: String,
    },
    HttpIntent {
        index: usize,
        attempt: u8,
    },
    HttpNotDispatched {
        index: usize,
        attempt: u8,
    },
    HttpFinished {
        index: usize,
        observation: HttpObservation,
    },
    ObservationQueueIntent {
        index: usize,
        #[serde(skip_serializing_if = "Option::is_none")]
        tx_id_hex: Option<String>,
    },
    ObservationEnqueued {
        index: usize,
        #[serde(skip_serializing_if = "Option::is_none")]
        tx_id_hex: Option<String>,
        started_ns: u64,
        finished_ns: u64,
        accepted: bool,
    },
    ObservationDequeued {
        index: usize,
        #[serde(skip_serializing_if = "Option::is_none")]
        tx_id_hex: Option<String>,
    },
    ObserverTurn {
        index: usize,
        poll: u32,
        due_ns: u64,
        started_ns: u64,
        active_actions: usize,
        shared_height: u64,
    },
    ObserverNextDue {
        index: usize,
        due_ns: u64,
    },
    Phase {
        index: Option<usize>,
        kind: &'static str,
        started_ns: u64,
        finished_ns: u64,
        code: &'static str,
    },
    Artifact {
        index: usize,
        kind: &'static str,
        bytes: usize,
        sha256: String,
    },
    Mark {
        index: usize,
        kind: &'static str,
        at_ns: u64,
    },
    Checkpoint {
        index: usize,
        evidence: Value,
    },
    RecipientOwnerOpened {
        owner: u8,
        representative_index: usize,
    },
    RecipientSnapshotApplied {
        owner: u8,
        height: u64,
        verified_ns: u64,
    },
    RecipientOwnerClosed {
        owner: u8,
        activated_indices: Vec<usize>,
        receipts_retained: Vec<usize>,
    },
    History {
        height: u64,
        state_hash: String,
        native_tip: String,
        verified_ns: u64,
    },
    Outcome {
        index: usize,
        outcome: &'static str,
        code: Option<&'static str>,
    },
    Complete,
    Failed {
        index: Option<usize>,
        code: &'static str,
    },
}
impl Event {
    fn permitted(&self, role: Role) -> bool {
        match self {
            Self::W08 { observation } => observation.permitted(role),
            Self::Offered { .. } | Self::Enqueued { .. } => role == Role::Scheduler,
            Self::Dequeued { .. }
            | Self::CommandStarted { .. }
            | Self::CommandFinished { .. }
            | Self::Prepared { .. }
            | Self::HttpIntent { .. }
            | Self::HttpNotDispatched { .. }
            | Self::HttpFinished { .. }
            | Self::ObservationQueueIntent { .. }
            | Self::ObservationEnqueued { .. } => role == Role::Issuer,
            Self::ObservationDequeued { .. }
            | Self::ObserverTurn { .. }
            | Self::ObserverNextDue { .. }
            | Self::Artifact { .. }
            | Self::Mark { .. }
            | Self::Checkpoint { .. }
            | Self::RecipientOwnerOpened { .. }
            | Self::RecipientSnapshotApplied { .. }
            | Self::RecipientOwnerClosed { .. } => role == Role::Recipient,
            Self::History { .. } => role == Role::History,
            Self::Phase { .. } => matches!(role, Role::History | Role::Recipient),
            Self::Outcome { .. } => matches!(role, Role::Issuer | Role::Recipient),
            Self::Complete | Self::Failed { .. } => true,
        }
    }
}

#[derive(Default)]
struct RecipientOwnerRecord {
    representative_index: usize,
    applied_height: Option<u64>,
    closed: bool,
    activated_indices: BTreeSet<usize>,
    receipts_retained: BTreeSet<usize>,
}

#[derive(Clone, Serialize)]
pub(super) struct Record {
    pub role: Role,
    pub sequence: u64,
    pub recorded_ns: u64,
    pub event: Event,
}

pub(super) struct Delivery {
    pub record: Record,
    pub persisted_ns: u64,
}

pub(super) fn deliver_nsr_event(
    sender: &SyncSender<Delivery>,
    cancelled: &AtomicBool,
    mut delivery: Delivery,
    maximum_wait: Duration,
) -> Result<()> {
    let started = Instant::now();
    loop {
        match sender.try_send(delivery) {
            Ok(()) => return Ok(()),
            Err(TrySendError::Disconnected(_)) => {
                return Err(Failure("REDUCER_QUEUE_DISCONNECTED"));
            }
            Err(TrySendError::Full(returned)) => {
                delivery = returned;
                require(!cancelled.load(Ordering::SeqCst), "ROLE_CANCELLED")?;
                let remaining = maximum_wait.saturating_sub(started.elapsed());
                require(!remaining.is_zero(), "REDUCER_QUEUE_FULL_DEADLINE")?;
                thread::sleep(Duration::from_millis(1).min(remaining));
            }
        }
    }
}

pub(super) fn checked_journal_bytes(
    current: usize,
    incoming: usize,
    maximum: usize,
) -> Result<usize> {
    require(incoming <= MAX_RECORD, "ROLE_JOURNAL_LIMIT")?;
    let next = current
        .checked_add(incoming)
        .ok_or(Failure("ROLE_JOURNAL_LIMIT"))?;
    require(next <= maximum, "ROLE_JOURNAL_LIMIT")?;
    Ok(next)
}

pub(super) struct Journal<'a> {
    file: File,
    role: Role,
    sequence: u64,
    bytes: usize,
    max_bytes: usize,
    origin: Instant,
    sender: SyncSender<Delivery>,
    pub cancelled: &'a AtomicBool,
    pub active: Option<usize>,
}
impl<'a> Journal<'a> {
    #[allow(dead_code)]
    pub fn new(
        directory: &Path,
        role: Role,
        origin: Instant,
        sender: SyncSender<Delivery>,
        cancelled: &'a AtomicBool,
    ) -> Result<Self> {
        Self::with_limit(directory, role, origin, sender, cancelled, MAX_JOURNAL)
    }
    pub fn with_limit(
        directory: &Path,
        role: Role,
        origin: Instant,
        sender: SyncSender<Delivery>,
        cancelled: &'a AtomicBool,
        max_bytes: usize,
    ) -> Result<Self> {
        require(
            matches!(max_bytes, MAX_JOURNAL | MAX_V3_JOURNAL | MAX_NSR_JOURNAL),
            "ROLE_JOURNAL_LIMIT",
        )?;
        let file = checked(
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(directory.join(format!("{}.jsonl", role.name()))),
            "ROLE_JOURNAL_IO",
        )?;
        checked(
            checked(File::open(directory), "ROLE_JOURNAL_IO")?.sync_all(),
            "ROLE_JOURNAL_IO",
        )?;
        Ok(Self {
            file,
            role,
            sequence: 0,
            bytes: 0,
            max_bytes,
            origin,
            sender,
            cancelled,
            active: None,
        })
    }
    fn append(&mut self, event: Event) -> Result<Record> {
        require(event.permitted(self.role), "ROLE_EVENT_AUTHORITY")?;
        self.sequence = self
            .sequence
            .checked_add(1)
            .ok_or(Failure("JOURNAL_SEQUENCE"))?;
        let record = Record {
            role: self.role,
            sequence: self.sequence,
            recorded_ns: ns(self.origin),
            event,
        };
        let mut raw = checked(serde_json::to_vec(&record), "ROLE_JOURNAL_ENCODING")?;
        raw.push(b'\n');
        let previous = self.bytes;
        self.bytes = previous
            .checked_add(raw.len())
            .ok_or(Failure("ROLE_JOURNAL_LIMIT"))?;
        checked_journal_bytes(previous, raw.len(), self.max_bytes)?;
        checked(self.file.write_all(&raw), "ROLE_JOURNAL_IO")?;
        checked(self.file.sync_all(), "ROLE_JOURNAL_IO")?;
        Ok(record)
    }
    pub fn emit(&mut self, event: Event) -> Result<()> {
        self.emit_recorded(event).map(|_| ())
    }
    pub fn now(&self) -> u64 {
        ns(self.origin)
    }
    pub fn emit_recorded(&mut self, event: Event) -> Result<u64> {
        let record = self.append(event)?;
        let recorded_ns = record.recorded_ns;
        let delivery = Delivery {
            record,
            persisted_ns: ns(self.origin),
        };
        let result = if self.max_bytes == MAX_NSR_JOURNAL {
            deliver_nsr_event(
                &self.sender,
                self.cancelled,
                delivery,
                NSR_EVENT_DELIVERY_WAIT,
            )
        } else {
            // Historical v1-v4 operational behavior remains unchanged.
            self.sender
                .try_send(delivery)
                .map_err(|_| Failure("REDUCER_QUEUE_UNAVAILABLE"))
        };
        match result {
            Ok(()) => Ok(recorded_ns),
            Err(error) => {
                self.cancelled.store(true, Ordering::SeqCst);
                Err(error)
            }
        }
    }
    fn failure(&mut self, error: Failure) {
        // The durable journal remains evidence even if the reducer queue has failed.
        if let Ok(record) = self.append(Event::Failed {
            index: self.active,
            code: error.0,
        }) {
            let _ = self.sender.try_send(Delivery {
                record,
                persisted_ns: ns(self.origin),
            });
        }
        self.cancelled.store(true, Ordering::SeqCst);
    }
}

pub(super) fn role_run(
    mut journal: Journal<'_>,
    work: impl FnOnce(&mut Journal<'_>) -> Result<()>,
) -> Result<()> {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| work(&mut journal)));
    match result {
        Ok(Ok(())) => match journal.emit(Event::Complete) {
            Ok(()) => Ok(()),
            Err(error) => {
                journal.failure(error);
                Err(error)
            }
        },
        Ok(Err(error)) => {
            journal.failure(error);
            Err(error)
        }
        Err(_) => {
            let error = Failure("CONCURRENT_ROLE_PANIC");
            journal.failure(error);
            Err(error)
        }
    }
}

#[derive(Serialize)]
struct ActionRecord {
    index: usize,
    scheduled_ns: u64,
    deadline_ns: u64,
    offered_ns: Option<u64>,
    enqueue_bracket: Option<(u64, u64, bool)>,
    dequeued_ns: Option<u64>,
    command_in_flight: bool,
    commands: Vec<Value>,
    tx_id_hex: Option<String>,
    prepared: Option<Value>,
    http: BTreeMap<u8, HttpObservation>,
    direct_http_intents: BTreeMap<u8, u64>,
    observation_queue_intent_ns: Option<u64>,
    #[serde(skip)]
    observation_queue_intent_tx_id_hex: Option<String>,
    observation_enqueue_bracket: Option<(u64, u64, bool)>,
    #[serde(skip)]
    observation_enqueued_tx_id_hex: Option<String>,
    observation_dequeued_ns: Option<u64>,
    #[serde(skip)]
    observation_dequeued_tx_id_hex: Option<String>,
    observer_turns: Vec<Value>,
    next_observer_due_ns: Option<u64>,
    marks: BTreeMap<&'static str, u64>,
    phases: Vec<Value>,
    artifacts: BTreeMap<&'static str, Value>,
    checkpoint: Option<Value>,
    outcome: &'static str,
    failure_code: Option<&'static str>,
    finished_ns: Option<u64>,
    outcome_observations: Vec<Value>,
}

fn failure_rank(code: &str) -> u8 {
    if code == "ROLE_CANCELLED" {
        1
    } else if matches!(
        code,
        "INVALID_SUBMIT_EVIDENCE"
            | "INVALID_ARTIFACT_EVIDENCE"
            | "INVALID_RESERVATION_CERTIFICATE"
            | "INVALID_RECEIPT_CERTIFICATES"
            | "RECEIPT_PAYMENT_CHANGED"
            | "NATIVE_PAYMENT_REJECTED"
            | "NATIVE_RECIPIENT_REJECTED"
            | "TARGET_NOTE_VALIDATION"
            | "COMMITTED_PAYMENT_BYTES_CHANGED"
            | "SHARED_HISTORY_PREFIX_CHANGED"
            | "RECIPIENT_SIGNED_SCAN_REJECTED"
            | "RECIPIENT_TX_CHANGED"
            | "OBSERVATION_TASK_IDENTITY"
    ) {
        3
    } else {
        2
    }
}
impl ActionRecord {
    fn new(index: usize, window: Window) -> Result<Self> {
        Ok(Self {
            index,
            scheduled_ns: window.scheduled(index)?,
            deadline_ns: window.deadline(index)?,
            offered_ns: None,
            enqueue_bracket: None,
            dequeued_ns: None,
            command_in_flight: false,
            commands: Vec::new(),
            tx_id_hex: None,
            prepared: None,
            http: BTreeMap::new(),
            direct_http_intents: BTreeMap::new(),
            observation_queue_intent_ns: None,
            observation_queue_intent_tx_id_hex: None,
            observation_enqueue_bracket: None,
            observation_enqueued_tx_id_hex: None,
            observation_dequeued_ns: None,
            observation_dequeued_tx_id_hex: None,
            observer_turns: Vec::new(),
            next_observer_due_ns: None,
            marks: BTreeMap::new(),
            phases: Vec::new(),
            artifacts: BTreeMap::new(),
            checkpoint: None,
            outcome: "NOT_STARTED",
            failure_code: None,
            finished_ns: None,
            outcome_observations: Vec::new(),
        })
    }
    fn tx(&mut self, tx: String) -> Result<()> {
        ident(&tx)?;
        require(
            self.tx_id_hex.as_ref().is_none_or(|old| old == &tx),
            "ACTION_TX_CHANGED",
        )?;
        self.tx_id_hex.get_or_insert(tx);
        Ok(())
    }
    fn mark(&mut self, kind: &'static str, at: u64) -> Result<()> {
        require(OBSERVATIONS.contains(&kind), "UNKNOWN_MILESTONE")?;
        self.marks
            .entry(kind)
            .and_modify(|old| *old = (*old).min(at))
            .or_insert(at);
        Ok(())
    }
    fn timely(&self, name: &str) -> bool {
        self.marks.get(name).is_some_and(|t| *t <= self.deadline_ns)
    }
    fn verified_phase_count(&self, name: &str) -> usize {
        self.phases
            .iter()
            .filter(|phase| phase["kind"] == name && phase["code"] == "VERIFIED")
            .count()
    }
    fn add_http(&mut self, value: HttpObservation, replacement: bool) -> Result<()> {
        require(
            value.attempt <= 2 && value.finished_ns.is_none_or(|t| t >= value.started_ns),
            "HTTP_CLOCK",
        )?;
        match self.http.get(&value.attempt) {
            Some(old) => require(
                replacement && old.finished_ns.is_none() && old.started_ns == value.started_ns,
                "DUPLICATE_HTTP_EVENT",
            )?,
            None => require(!replacement, "MISSING_HTTP_START")?,
        }
        if value.admitted {
            self.mark(
                "admission_reported",
                value
                    .finished_ns
                    .ok_or(Failure("MISSING_HTTP_COMPLETION"))?,
            )?;
        }
        self.http.insert(value.attempt, value);
        Ok(())
    }
}

#[derive(Serialize)]
pub(super) struct Reducer {
    schema: &'static str,
    state: &'static str,
    clock: &'static str,
    run_id: String,
    run_manifest_sha256: String,
    mode: &'static str,
    kind: Kind,
    plan_sha256: String,
    provenance: Value,
    bounds: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    clock_bridge: Option<ClockBridge>,
    #[serde(skip_serializing_if = "Option::is_none")]
    producer_recipient_census: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    w07_release: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    w06_release: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    w08_context: Option<Value>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    w08_observations: Vec<w08::Observation>,
    #[serde(skip)]
    w08_actual_work: BTreeSet<usize>,
    #[serde(skip)]
    w08_closeout: Option<usize>,
    arrival_start_ns: u64,
    arrival_window_end_ns: u64,
    global_drain_deadline_ns: u64,
    finished_ns: Option<u64>,
    role_sequences: BTreeMap<Role, u64>,
    role_recorded_ns: BTreeMap<Role, u64>,
    completed_roles: BTreeSet<Role>,
    actions: Vec<ActionRecord>,
    history: Vec<Value>,
    role_phases: Vec<Value>,
    failures: Vec<Value>,
    journal_event_count: usize,
    journal_deliveries: Vec<Value>,
    #[serde(skip)]
    recipient_owners: BTreeMap<u8, RecipientOwnerRecord>,
    #[serde(skip)]
    w07_recipient_owners: Option<BTreeMap<u8, usize>>,
}
impl Reducer {
    pub(super) fn set_w08_context(&mut self, context: Value) -> Result<()> {
        require(
            self.schema == "cec-concurrent-load-trace-v4" && self.w08_context.is_none(),
            "W08_CONTEXT_ONCE",
        )?;
        self.w08_context = Some(context);
        Ok(())
    }
    pub(super) fn configure_w07_owners(&mut self, plan: &Plan) -> Result<()> {
        let representatives = recipient_representatives(&plan.actions, self.actions.len())?;
        require(
            self.actions.len() == 6 && representatives.len() == 6,
            "W07_RECIPIENT_OWNER_LAYOUT",
        )?;
        self.w07_recipient_owners = Some(
            representatives
                .into_values()
                .enumerate()
                .map(|(owner, index)| (owner as u8, index))
                .collect(),
        );
        Ok(())
    }
    pub(super) fn set_w07_release(&mut self, release: barrier::Release) -> Result<()> {
        self.w07_release = Some(checked(
            serde_json::to_value(release),
            "W07_RELEASE_ENCODING",
        )?);
        self.provenance["concurrent_barrier_sha256"] = json!(sha(include_bytes!("barrier.rs")));
        Ok(())
    }
    pub(super) fn set_w06_release(&mut self, release: barrier::Release) -> Result<()> {
        require(
            self.w06_release.is_none() && self.w07_release.is_none(),
            "W06_RELEASE_ONCE",
        )?;
        self.w06_release = Some(checked(
            serde_json::to_value(release),
            "W06_RELEASE_ENCODING",
        )?);
        self.provenance["concurrent_barrier_sha256"] = json!(sha(include_bytes!("barrier.rs")));
        Ok(())
    }
    #[cfg(test)]
    pub(super) fn set_mode_for_test(&mut self, mode: &'static str) {
        assert!(matches!(mode, "cec" | "bft"), "SYNTHETIC_MODE");
        self.mode = mode;
    }

    pub fn new(
        run: &Run,
        plan: &ConcurrentPlan,
        plan_hash: &str,
        window: Window,
        initial: &Snapshot,
        clock_bridge: Option<ClockBridge>,
    ) -> Result<Self> {
        let mut value = Self::base(window, plan.kind)?;
        require(
            clock_bridge.is_some() == (plan.shared_recipient() || plan.is_w08()),
            "CLOCK_BRIDGE_VERSION",
        )?;
        if let Some(bridge) = &clock_bridge {
            bridge.validate()?;
        }
        if plan.is_w07() {
            value.configure_w07_owners(&run.plan)?;
        }
        value.clock_bridge = clock_bridge;
        value.run_id = run.plan.run_id.clone();
        value.run_manifest_sha256 = run.plan.run_manifest_sha256.clone();
        value.plan_sha256 = plan_hash.into();
        value.mode = mode_name(run.genesis.ledger().descriptor().mode());
        if plan.is_nsr() {
            value.bounds["issuer_workers"] = json!(plan.issuer_workers);
            value.bounds["preparation_workers"] = json!(plan.preparation_workers);
            value.bounds["preparation_deadline_seconds"] = json!(plan.preparation_deadline_seconds);
            value.bounds["trace_snapshot_interval_ns"] = json!(1_000_000_000u64);
            value.bounds["transition_durability"] = json!(
                "per-event synchronous role journals; bounded summary snapshots plus final trace"
            );
        }
        value.bounds["artifact_timeout_ms"] = json!(run.plan.artifact_timeout_ms);
        value.bounds["initial_shared_history"] = json!({"height":initial.height(),"verified_ns":initial.verified_ns,
            "state_hash_hex":hex::encode(initial.replay.ledger().state_hash()),"native_tip_hex":hex::encode(initial.replay.native_tip())});
        value.provenance = provenance()?;
        value.provenance["concurrent_module_sha256"] = json!(sha(include_bytes!("mod.rs")));
        value.provenance["concurrent_records_sha256"] = json!(sha(include_bytes!("records.rs")));
        value.provenance["concurrent_workers_sha256"] = json!(sha(include_bytes!("workers.rs")));
        value.provenance["concurrent_entry_sha256"] =
            json!(sha(include_bytes!("../concurrent_load.rs")));
        value.provenance["concurrent_plan_schema_sha256"] = match window.version {
            1 => json!(sha(include_bytes!("plan.schema.json"))),
            2 => json!(sha(include_bytes!("plan-v2.schema.json"))),
            3 => json!(sha(include_bytes!("plan-v3.schema.json"))),
            4 => json!(sha(include_bytes!("plan-v4.schema.json"))),
            5 => json!(sha(include_bytes!("plan-v5.schema.json"))),
            _ => return Err(Failure("CONCURRENT_PLAN_VERSION")),
        };
        if plan.is_w08() {
            value.provenance["w08_driver_sha256"] = json!(sha(include_bytes!("w08.rs")));
            value.provenance["w08_policy_sha256"] = json!(sha(include_bytes!("release.rs")));
        }
        Ok(value)
    }
    pub(super) fn base(window: Window, kind: Kind) -> Result<Self> {
        let initial_v3_census = (matches!(window.version, 3 | 5)).then(|| {
            json!({
                "assigned_indices":(1..=window.count).collect::<Vec<_>>(),
                "scheduler_rejected":[],
                "issuer_terminal_without_task":[],
                "task_received_indices":[],
                "task_received_late_nonactivated":[],
                "activated_indices":[],
                "task_received_activated_terminal":[],
            })
        });
        Ok(Self {
            schema: match window.version {
                1 => "cec-concurrent-load-trace-v1",
                2 => "cec-concurrent-load-trace-v2",
                3 => "cec-concurrent-load-trace-v3",
                4 => "cec-concurrent-load-trace-v4",
                5 => "cec-concurrent-load-trace-v5",
                _ => return Err(Failure("CONCURRENT_PLAN_VERSION")),
            },
            state: "RUNNING",
            clock: "single-process-Instant-origin-nanoseconds",
            run_id: String::new(),
            run_manifest_sha256: String::new(),
            mode: "cec",
            kind,
            plan_sha256: String::new(),
            provenance: Value::Null,
            bounds: json!({"calibration_only":window.calibration,"measured_actions":window.count,"spacing_ns":window.spacing_ns,"per_action_limit_ns":window.action_limit_ns,
                "drain_limit_ns":window.drain_ns,"issuer_census_grace_ns":if window.calibration {0} else {ISSUER_CENSUS_NS},
                "issuer_census_deadline_ns":window.census_deadline()?,"observer_roles":2,"issuer_roles":1,"arrival_roles":1,"reducer_roles":1,
                "rayon_threads":2,"history_helpers_from_history_role":1,"native_helper_go_threads":2,
                "whole_descendant_cpu_enforcement":"external root supervisor required; logical role counts are not CPU quotas",
                "max_polls_per_action":if window.version == 5 {window.action_limit_ns/1_000_000_000} else {120},"max_history_polls":if window.version == 5 {(window.stop-window.start)/1_000_000_000+1} else {240},"artifact_poll_interval_ms":1000,"history_poll_interval_ms":1000,"max_retained_snapshots":2,
                "event_queue":EVENT_QUEUE,"arrival_queue":window.count,"observation_queue":window.count+1,
                "role_journal_max_bytes":if window.version == 5 {MAX_NSR_JOURNAL} else if window.version == 3 {MAX_V3_JOURNAL} else {MAX_JOURNAL},"event_max_bytes":MAX_RECORD,"trace_max_bytes":if window.version == 5 {MAX_NSR_TRACE} else {MAX_TRACE},
                "history_max_height":MAX_HEIGHT,"history_max_bytes":MAX_HISTORY,
                "status_is_finality":false,"capacity_or_steady_state_claim":false}),
            clock_bridge: None,
            producer_recipient_census: initial_v3_census,
            w07_release: None,
            w06_release: None,
            w08_context: None,
            w08_observations: Vec::new(),
            w08_actual_work: BTreeSet::new(),
            w08_closeout: None,
            arrival_start_ns: window.start,
            arrival_window_end_ns: window.end,
            global_drain_deadline_ns: window.stop,
            finished_ns: None,
            role_sequences: BTreeMap::new(),
            role_recorded_ns: BTreeMap::new(),
            completed_roles: BTreeSet::new(),
            actions: (1..=window.count)
                .map(|i| ActionRecord::new(i, window))
                .collect::<Result<_>>()?,
            history: Vec::new(),
            role_phases: Vec::new(),
            failures: Vec::new(),
            journal_event_count: 0,
            journal_deliveries: Vec::new(),
            recipient_owners: BTreeMap::new(),
            w07_recipient_owners: None,
        })
    }
    pub fn delivered(&mut self, delivery: Delivery, received_ns: u64) -> Result<()> {
        require(
            delivery.record.recorded_ns <= delivery.persisted_ns
                && delivery.persisted_ns <= received_ns,
            "DELIVERY_CLOCK",
        )?;
        let observation = json!({"role":delivery.record.role,"sequence":delivery.record.sequence,
            "recorded_ns":delivery.record.recorded_ns,"persisted_ns":delivery.persisted_ns,"reducer_received_ns":received_ns});
        self.apply(delivery.record)?;
        self.journal_deliveries.push(observation);
        Ok(())
    }
    fn action(&mut self, index: usize) -> Result<&mut ActionRecord> {
        require((1..=self.actions.len()).contains(&index), "ACTION_INDEX")?;
        Ok(&mut self.actions[index - 1])
    }
    pub fn apply(&mut self, record: Record) -> Result<()> {
        require(
            record.event.permitted(record.role) && !self.completed_roles.contains(&record.role),
            "ROLE_EVENT_AUTHORITY",
        )?;
        require(
            record.sequence == self.role_sequences.get(&record.role).copied().unwrap_or(0) + 1,
            "EVENT_SEQUENCE_GAP_OR_REPEAT",
        )?;
        require(
            self.role_recorded_ns
                .get(&record.role)
                .is_none_or(|old| *old <= record.recorded_ns),
            "ROLE_CLOCK_REVERSAL",
        )?;
        let now = record.recorded_ns;
        match record.event {
            Event::W08 { observation } => {
                require(
                    self.schema == "cec-concurrent-load-trace-v4" && self.w08_context.is_some(),
                    "W08_EVENT_CONTEXT",
                )?;
                observation.validate()?;
                match &observation {
                    w08::Observation::Work {
                        action, started, ..
                    } => {
                        require(
                            self.w08_closeout.is_none()
                                && if *started {
                                    self.w08_actual_work.len() < release::CAPACITY
                                        && self.w08_actual_work.insert(*action)
                                } else {
                                    self.w08_actual_work.remove(action)
                                },
                            "W08_ACTUAL_WORK_CENSUS",
                        )?;
                    }
                    w08::Observation::Closeout {
                        unresolved_node_calls,
                        ..
                    } => {
                        require(
                            self.w08_closeout.is_none() && self.w08_actual_work.is_empty(),
                            "W08_ACTUAL_WORK_NOT_JOINED",
                        )?;
                        self.w08_closeout = Some(*unresolved_node_calls);
                    }
                    w08::Observation::CleanupError { code } => {
                        self.failures.push(json!({"role":record.role,"code":code,"phase":"w08_cleanup","recorded_ns":now}));
                    }
                    _ => {}
                }
                self.w08_observations.push(observation);
            }
            Event::Offered {
                index,
                scheduled_ns,
            } => {
                let a = self.action(index)?;
                require(
                    a.offered_ns.is_none() && a.scheduled_ns == scheduled_ns && now >= scheduled_ns,
                    "ARRIVAL_ORDER",
                )?;
                a.offered_ns = Some(now);
            }
            Event::Enqueued {
                index,
                started_ns,
                finished_ns,
                accepted,
            } => {
                let a = self.action(index)?;
                require(
                    a.offered_ns.is_some_and(|t| t <= started_ns)
                        && started_ns <= finished_ns
                        && finished_ns <= now
                        && a.enqueue_bracket.is_none(),
                    "ARRIVAL_BRACKET",
                )?;
                a.enqueue_bracket = Some((started_ns, finished_ns, accepted));
                if !accepted {
                    a.outcome = "CLIENT_QUEUE_FULL";
                    a.finished_ns = Some(now);
                }
            }
            Event::Dequeued { index } => {
                let a = self.action(index)?;
                require(
                    a.offered_ns.is_some()
                        && a.dequeued_ns.is_none()
                        && a.enqueue_bracket.is_none_or(|(_, _, accepted)| accepted),
                    "CLIENT_DEQUEUE",
                )?;
                a.dequeued_ns = Some(now);
                a.outcome = "RUNNING";
            }
            Event::CommandStarted { index } => {
                let a = self.action(index)?;
                require(
                    !a.command_in_flight && a.commands.is_empty(),
                    "COMMAND_REENTRY",
                )?;
                a.command_in_flight = true;
            }
            Event::CommandFinished {
                index,
                timings,
                http,
                tx,
            } => {
                let a = self.action(index)?;
                require(a.command_in_flight, "COMMAND_WITHOUT_START")?;
                a.command_in_flight = false;
                if let Some(tx) = tx {
                    a.tx(tx)?;
                }
                if let Some(at) = timings["offsets_ns"]["wallet_journal_sync_complete"].as_u64() {
                    a.mark("pending_journal_complete", at)?;
                }
                if let Some(http) = http {
                    require(http.finished_ns.is_some_and(|t| t <= now), "HTTP_CLOCK")?;
                    a.add_http(http, false)?;
                }
                a.commands.push(timings);
            }
            Event::Prepared {
                index,
                tx,
                bytes,
                sha256,
            } => {
                let a = self.action(index)?;
                a.tx(tx)?;
                require(
                    a.prepared.is_none()
                        && bytes == cec_crypto::PAYMENT_BYTES
                        && ident(&sha256).is_ok(),
                    "PREPARED_ARTIFACT",
                )?;
                a.prepared =
                    Some(json!({"bytes":bytes,"sha256":sha256,"readback_complete_ns":now}));
            }
            Event::HttpIntent { index, attempt } => {
                let a = self.action(index)?;
                require(
                    attempt <= 2
                        && !a.http.contains_key(&attempt)
                        && !a.direct_http_intents.contains_key(&attempt),
                    "DUPLICATE_HTTP_EVENT",
                )?;
                a.direct_http_intents.insert(attempt, now);
            }
            Event::HttpNotDispatched { index, attempt } => {
                let a = self.action(index)?;
                require(
                    a.direct_http_intents.remove(&attempt).is_some(),
                    "MISSING_HTTP_INTENT",
                )?;
            }
            Event::HttpFinished { index, observation } => {
                require(
                    observation.finished_ns.is_some_and(|t| t <= now),
                    "HTTP_CLOCK",
                )?;
                let a = self.action(index)?;
                require(
                    a.direct_http_intents
                        .remove(&observation.attempt)
                        .is_some_and(|at| at <= observation.started_ns),
                    "MISSING_HTTP_INTENT",
                )?;
                a.add_http(observation, false)?;
            }
            Event::ObservationQueueIntent { index, tx_id_hex } => {
                let v3 = matches!(
                    self.schema,
                    "cec-concurrent-load-trace-v3" | "cec-concurrent-load-trace-v5"
                );
                let a = self.action(index)?;
                require(
                    a.prepared.is_some()
                        && a.observation_queue_intent_ns.is_none()
                        && if v3 {
                            tx_id_hex.as_ref().is_some_and(|tx| {
                                ident(tx).is_ok() && a.tx_id_hex.as_ref() == Some(tx)
                            })
                        } else {
                            tx_id_hex.is_none()
                        },
                    "OBSERVATION_QUEUE_IDENTITY",
                )?;
                a.observation_queue_intent_ns = Some(now);
                a.observation_queue_intent_tx_id_hex = tx_id_hex;
            }
            Event::ObservationEnqueued {
                index,
                tx_id_hex,
                started_ns,
                finished_ns,
                accepted,
            } => {
                let v3 = matches!(
                    self.schema,
                    "cec-concurrent-load-trace-v3" | "cec-concurrent-load-trace-v5"
                );
                let a = self.action(index)?;
                require(
                    a.observation_queue_intent_ns
                        .is_some_and(|t| t <= started_ns)
                        && started_ns <= finished_ns
                        && finished_ns <= now
                        && a.observation_enqueue_bracket.is_none()
                        && if v3 {
                            tx_id_hex.as_ref().is_some_and(|tx| {
                                a.tx_id_hex.as_ref() == Some(tx)
                                    && a.observation_queue_intent_tx_id_hex.as_ref() == Some(tx)
                            })
                        } else {
                            tx_id_hex.is_none()
                        },
                    "OBSERVATION_ENQUEUE_BRACKET",
                )?;
                a.observation_enqueue_bracket = Some((started_ns, finished_ns, accepted));
                a.observation_enqueued_tx_id_hex = tx_id_hex;
            }
            Event::ObservationDequeued { index, tx_id_hex } => {
                let v3 = matches!(
                    self.schema,
                    "cec-concurrent-load-trace-v3" | "cec-concurrent-load-trace-v5"
                );
                let a = self.action(index)?;
                require(
                    a.prepared.is_some()
                        && a.observation_dequeued_ns.is_none()
                        && if v3 {
                            tx_id_hex.as_ref().is_some_and(|tx| {
                                a.tx_id_hex.as_ref() == Some(tx)
                                    && a.observation_queue_intent_tx_id_hex.as_ref() == Some(tx)
                                    && a.observation_enqueued_tx_id_hex.as_ref() == Some(tx)
                            })
                        } else {
                            tx_id_hex.is_none()
                        },
                    "OBSERVATION_DEQUEUE",
                )?;
                a.observation_dequeued_ns = Some(now);
                a.observation_dequeued_tx_id_hex = tx_id_hex;
            }
            Event::ObserverTurn {
                index,
                poll,
                due_ns,
                started_ns,
                active_actions,
                shared_height,
            } => {
                let population = self.actions.len();
                let poll_limit = self.bounds["max_polls_per_action"].as_u64().unwrap_or(120);
                let a = self.action(index)?;
                require(
                    a.observation_dequeued_ns.is_some()
                        && poll as usize == a.observer_turns.len() + 1
                        && u64::from(poll) <= poll_limit
                        && due_ns <= started_ns
                        && started_ns <= now
                        && (1..=population).contains(&active_actions)
                        && shared_height > 0
                        && shared_height <= MAX_HEIGHT,
                    "OBSERVER_TURN_ORDER",
                )?;
                a.observer_turns.push(json!({"poll":poll,"due_ns":due_ns,"started_ns":started_ns,
                    "due_lag_ns":started_ns-due_ns,"active_actions":active_actions,"shared_height":shared_height}));
            }
            Event::ObserverNextDue { index, due_ns } => {
                let a = self.action(index)?;
                require(
                    a.observer_turns.last().is_some_and(|turn| {
                        turn["started_ns"].as_u64().is_some_and(|at| at <= due_ns)
                    }),
                    "OBSERVER_DUE_CLOCK",
                )?;
                a.next_observer_due_ns = Some(due_ns);
            }
            Event::Phase {
                index,
                kind,
                started_ns,
                finished_ns,
                code,
            } => {
                require(
                    started_ns <= finished_ns && finished_ns <= now,
                    "PHASE_CLOCK",
                )?;
                let phase = json!({"role":record.role,"kind":kind,"started_ns":started_ns,"finished_ns":finished_ns,"code":code});
                if let Some(index) = index {
                    self.action(index)?.phases.push(phase);
                } else {
                    self.role_phases.push(phase);
                }
            }
            Event::Artifact {
                index,
                kind,
                bytes,
                sha256,
            } => {
                require(
                    matches!(
                        kind,
                        "reserve_certificate"
                            | "receipt_reserve_certificate"
                            | "receipt_publish_certificate"
                            | "receipt"
                    ) && ident(&sha256).is_ok(),
                    "ARTIFACT_METADATA",
                )?;
                let a = self.action(index)?;
                let value = json!({"bytes":bytes,"sha256":sha256});
                require(
                    a.artifacts.get(kind).is_none_or(|old| *old == value),
                    "ARTIFACT_CHANGED",
                )?;
                a.artifacts.insert(kind, value);
            }
            Event::Mark { index, kind, at_ns } => {
                let require_receipt_evidence = matches!(
                    self.schema,
                    "cec-concurrent-load-trace-v3" | "cec-concurrent-load-trace-v5"
                ) && self.mode == "cec"
                    && kind == "native_recipient_verified";
                require(
                    at_ns <= now
                        && matches!(
                            kind,
                            "rc_strictly_verified"
                                | "pc_strictly_verified"
                                | "native_recipient_verified"
                                | "final_verified"
                                | "checkpoint_inclusion_verified"
                                | "target_notes_spendable"
                        ),
                    "MILESTONE_CLOCK",
                )?;
                let a = self.action(index)?;
                if require_receipt_evidence {
                    require(
                        [
                            "receipt",
                            "receipt_reserve_certificate",
                            "receipt_publish_certificate",
                        ]
                        .into_iter()
                        .all(|artifact| a.artifacts.contains_key(artifact))
                            && a.verified_phase_count(
                                "strict_receipt_certificates_and_exact_bytes",
                            ) == 1
                            && a.verified_phase_count("native_receipt_verify_and_encrypted_sync")
                                == 1,
                        "V3_RECIPIENT_RECEIPT_JOIN",
                    )?;
                }
                require(
                    a.prepared.is_some() && !a.http.is_empty(),
                    "UNSUBMITTED_MILESTONE",
                )?;
                require(
                    a.http.values().any(|h| h.started_ns <= at_ns),
                    "MILESTONE_BEFORE_SUBMISSION",
                )?;
                a.mark(kind, at_ns)?;
            }
            Event::Checkpoint { index, evidence } => {
                let a = self.action(index)?;
                require(
                    a.checkpoint.as_ref().is_none_or(|old| *old == evidence),
                    "CHECKPOINT_CHANGED",
                )?;
                a.checkpoint = Some(evidence);
            }
            Event::RecipientOwnerOpened {
                owner,
                representative_index,
            } => {
                require(
                    matches!(
                        self.schema,
                        "cec-concurrent-load-trace-v3" | "cec-concurrent-load-trace-v5"
                    ) && (1..=self.actions.len()).contains(&representative_index)
                        && !self.recipient_owners.contains_key(&owner),
                    "RECIPIENT_OWNER_OPEN",
                )?;
                self.recipient_owners.insert(
                    owner,
                    RecipientOwnerRecord {
                        representative_index,
                        ..RecipientOwnerRecord::default()
                    },
                );
            }
            Event::RecipientSnapshotApplied {
                owner,
                height,
                verified_ns,
            } => {
                let state = self
                    .recipient_owners
                    .get_mut(&owner)
                    .ok_or(Failure("RECIPIENT_OWNER_UNKNOWN"))?;
                require(
                    !state.closed
                        && height > 0
                        && height <= MAX_HEIGHT
                        && verified_ns <= now
                        && state.applied_height.is_none_or(|old| old < height),
                    "RECIPIENT_OWNER_SNAPSHOT_ORDER",
                )?;
                state.applied_height = Some(height);
            }
            Event::RecipientOwnerClosed {
                owner,
                activated_indices,
                receipts_retained,
            } => {
                let activated = activated_indices.iter().copied().collect::<BTreeSet<_>>();
                let receipts = receipts_retained.iter().copied().collect::<BTreeSet<_>>();
                let population = self.actions.len();
                let state = self
                    .recipient_owners
                    .get_mut(&owner)
                    .ok_or(Failure("RECIPIENT_OWNER_UNKNOWN"))?;
                require(
                    !state.closed
                        && state.applied_height.is_some()
                        && activated.len() == activated_indices.len()
                        && receipts.len() == receipts_retained.len()
                        && activated
                            .iter()
                            .all(|index| (1..=population).contains(index))
                        && receipts.is_subset(&activated),
                    "RECIPIENT_OWNER_CLOSE",
                )?;
                state.closed = true;
                state.activated_indices = activated;
                state.receipts_retained = receipts;
            }
            Event::History {
                height,
                state_hash,
                native_tip,
                verified_ns,
            } => {
                require(
                    height > 0
                        && height <= MAX_HEIGHT
                        && verified_ns <= now
                        && ident(&state_hash).is_ok()
                        && ident(&native_tip).is_ok()
                        && self
                            .history
                            .last()
                            .is_none_or(|h| h["height"].as_u64().is_some_and(|old| old < height)),
                    "SHARED_HISTORY_ORDER",
                )?;
                self.history.push(json!({"height":height,"state_hash_hex":state_hash,"native_tip_hex":native_tip,"verified_ns":verified_ns}));
            }
            Event::Outcome {
                index,
                outcome,
                code,
            } => {
                let a = self.action(index)?;
                require(
                    matches!(
                        outcome,
                        "PASS"
                            | "LOCAL_REJECTED"
                            | "NOT_DISPATCHED_BEFORE_DEADLINE"
                            | "PREPARED_NOT_SUBMITTED"
                            | "TIMED_OUT"
                            | "POLL_LIMIT"
                    ),
                    "OUTCOME_LABEL",
                )?;
                if outcome == "PASS" {
                    require(
                        [
                            "final_verified",
                            "checkpoint_inclusion_verified",
                            "target_notes_spendable",
                        ]
                        .into_iter()
                        .all(|m| a.timely(m)),
                        "FALSE_ACTION_PASS",
                    )?;
                }
                a.outcome_observations.push(
                    json!({"role":record.role,"outcome":outcome,"code":code,"recorded_ns":now}),
                );
                // Another worker may finish an already-running genuine check
                // after a substantive failure. Keep its verified milestones and
                // raw outcome, but never relabel this action as successful.
                if a.failure_code
                    .is_none_or(|primary| failure_rank(primary) < 2)
                {
                    a.outcome = outcome;
                    a.failure_code = code;
                    a.finished_ns = Some(now);
                }
            }
            Event::Failed { index, code } => {
                self.failures
                    .push(json!({"role":record.role,"action":index,"code":code,"recorded_ns":now}));
                if let Some(index) = index {
                    let a = self.action(index)?;
                    let rank = failure_rank(code);
                    let primary = a.failure_code.map(failure_rank).unwrap_or(0);
                    let cancellation_after_completion = rank == 1 && a.finished_ns.is_some();
                    if rank > primary && !cancellation_after_completion {
                        a.outcome = match rank {
                            3 => "INVALID_EVIDENCE",
                            2 => "ACTION_FAILED",
                            _ => "INTERRUPTED_UNKNOWN",
                        };
                        a.failure_code = Some(code);
                        if rank >= 2 {
                            a.finished_ns = Some(now);
                        }
                    }
                }
            }
            Event::Complete => {
                self.completed_roles.insert(record.role);
            }
        }
        self.role_sequences.insert(record.role, record.sequence);
        self.role_recorded_ns.insert(record.role, now);
        self.journal_event_count += 1;
        Ok(())
    }
    fn v3_census(&self) -> Result<Value> {
        let assigned = (1..=self.actions.len()).collect::<BTreeSet<_>>();
        let mut scheduler_rejected = BTreeSet::new();
        let mut issuer_terminal_without_task = BTreeSet::new();
        let mut task_received = BTreeSet::new();
        let mut late_nonactivated = BTreeSet::new();
        let mut activated = BTreeSet::new();
        let mut activated_terminal = BTreeSet::new();
        for action in &self.actions {
            require(action.offered_ns.is_some(), "V3_OFFER_CENSUS")?;
            let (_, _, enqueue_accepted) = action
                .enqueue_bracket
                .ok_or(Failure("V3_OFFER_DISPOSITION"))?;
            if !enqueue_accepted {
                require(
                    action.dequeued_ns.is_none()
                        && action.prepared.is_none()
                        && action.observation_queue_intent_ns.is_none()
                        && action.observation_queue_intent_tx_id_hex.is_none()
                        && action.observation_enqueue_bracket.is_none()
                        && action.observation_enqueued_tx_id_hex.is_none()
                        && action.observation_dequeued_ns.is_none()
                        && action.observation_dequeued_tx_id_hex.is_none()
                        && action.outcome == "CLIENT_QUEUE_FULL",
                    "V3_SCHEDULER_REJECTED_LEAF",
                )?;
                scheduler_rejected.insert(action.index);
                continue;
            }
            require(action.dequeued_ns.is_some(), "V3_ISSUER_DEQUEUE_CENSUS")?;
            match action.observation_enqueue_bracket {
                Some((_, _, true)) => {
                    require(
                        action.prepared.is_some()
                            && action.observation_queue_intent_ns.is_some()
                            && action.observation_dequeued_ns.is_some()
                            && action.tx_id_hex.is_some()
                            && action.observation_queue_intent_tx_id_hex == action.tx_id_hex
                            && action.observation_enqueued_tx_id_hex == action.tx_id_hex
                            && action.observation_dequeued_tx_id_hex == action.tx_id_hex,
                        "V3_RECEIVED_TASK_JOIN",
                    )?;
                    task_received.insert(action.index);
                    if action.observation_dequeued_ns >= Some(action.deadline_ns) {
                        require(
                            action.outcome == "TIMED_OUT" && action.observer_turns.is_empty(),
                            "V3_LATE_NONACTIVATED_LEAF",
                        )?;
                        late_nonactivated.insert(action.index);
                    } else {
                        require(
                            matches!(action.outcome, "PASS" | "TIMED_OUT" | "POLL_LIMIT")
                                && action.finished_ns.is_some(),
                            "V3_ACTIVATED_TERMINAL_LEAF",
                        )?;
                        activated.insert(action.index);
                        activated_terminal.insert(action.index);
                    }
                }
                Some((_, _, false)) => return Err(Failure("V3_OBSERVATION_QUEUE_FAILURE")),
                None => {
                    let prepared_matches = match action.outcome {
                        "PREPARED_NOT_SUBMITTED" => action.prepared.is_some(),
                        "LOCAL_REJECTED" | "NOT_DISPATCHED_BEFORE_DEADLINE" => {
                            action.prepared.is_none()
                        }
                        _ => false,
                    };
                    require(
                        prepared_matches
                            && action.observation_queue_intent_ns.is_none()
                            && action.observation_queue_intent_tx_id_hex.is_none()
                            && action.observation_enqueued_tx_id_hex.is_none()
                            && action.observation_dequeued_ns.is_none()
                            && action.observation_dequeued_tx_id_hex.is_none(),
                        "V3_ISSUER_TERMINAL_LEAF",
                    )?;
                    issuer_terminal_without_task.insert(action.index);
                }
            }
        }
        require(
            task_received == late_nonactivated.union(&activated).copied().collect()
                && activated == activated_terminal,
            "V3_RECEIVED_ACTIVATED_PARTITION",
        )?;
        let leaves = [
            &scheduler_rejected,
            &issuer_terminal_without_task,
            &late_nonactivated,
            &activated_terminal,
        ];
        let mut union = BTreeSet::new();
        for leaf in leaves {
            require(
                leaf.iter().all(|index| union.insert(*index)),
                "V3_CENSUS_OVERLAP",
            )?;
        }
        require(union == assigned, "V3_CENSUS_INCOMPLETE")?;

        require(
            !self.recipient_owners.is_empty()
                && self.recipient_owners.values().all(|owner| owner.closed),
            "V3_RECIPIENT_OWNER_CLOSE_CENSUS",
        )?;
        require(
            self.w07_release.is_some() == self.w07_recipient_owners.is_some()
                && !(self.w07_release.is_some() && self.w06_release.is_some()),
            "W07_RECIPIENT_OWNER_LAYOUT",
        )?;
        if let Some(expected) = &self.w07_recipient_owners {
            let actual = self
                .recipient_owners
                .iter()
                .map(|(id, owner)| (*id, owner.representative_index))
                .collect::<BTreeMap<_, _>>();
            require(
                &actual == expected
                    && self.recipient_owners.values().all(|owner| {
                        owner
                            .activated_indices
                            .iter()
                            .all(|index| *index == owner.representative_index)
                    }),
                "W07_RECIPIENT_OWNER_LAYOUT",
            )?;
        }
        let mut owner_activated = BTreeSet::new();
        let mut owner_receipts = BTreeSet::new();
        let mut representatives = BTreeSet::new();
        for owner in self.recipient_owners.values() {
            require(
                representatives.insert(owner.representative_index)
                    && owner
                        .activated_indices
                        .iter()
                        .all(|index| owner_activated.insert(*index))
                    && owner
                        .receipts_retained
                        .iter()
                        .all(|index| owner_receipts.insert(*index)),
                "V3_RECIPIENT_OWNER_PARTITION",
            )?;
        }
        require(
            owner_activated == activated,
            "V3_RECIPIENT_OWNER_ACTIVATED_JOIN",
        )?;
        if self.mode == "cec" {
            let native = self
                .actions
                .iter()
                .filter(|action| {
                    activated.contains(&action.index)
                        && action.marks.contains_key("native_recipient_verified")
                })
                .map(|action| action.index)
                .collect::<BTreeSet<_>>();
            require(
                owner_receipts == native
                    && native.iter().all(|index| {
                        let action = &self.actions[*index - 1];
                        [
                            "receipt",
                            "receipt_reserve_certificate",
                            "receipt_publish_certificate",
                        ]
                        .into_iter()
                        .all(|kind| action.artifacts.contains_key(kind))
                            && action
                                .verified_phase_count("strict_receipt_certificates_and_exact_bytes")
                                == 1
                            && action
                                .verified_phase_count("native_receipt_verify_and_encrypted_sync")
                                == 1
                    }),
                "V3_RECIPIENT_RECEIPT_JOIN",
            )?;
        } else {
            require(
                owner_receipts.is_empty()
                    && self.actions.iter().all(|action| {
                        [
                            "receipt",
                            "receipt_reserve_certificate",
                            "receipt_publish_certificate",
                        ]
                        .into_iter()
                        .all(|kind| !action.artifacts.contains_key(kind))
                            && action
                                .verified_phase_count("strict_receipt_certificates_and_exact_bytes")
                                == 0
                            && action
                                .verified_phase_count("native_receipt_verify_and_encrypted_sync")
                                == 0
                    }),
                "V3_CONTROL_RECEIPT_CENSUS",
            )?;
        }
        let values = |set: &BTreeSet<usize>| set.iter().copied().collect::<Vec<_>>();
        Ok(json!({
            "assigned_indices":values(&assigned),
            "scheduler_rejected":values(&scheduler_rejected),
            "issuer_terminal_without_task":values(&issuer_terminal_without_task),
            "task_received_indices":values(&task_received),
            "task_received_late_nonactivated":values(&late_nonactivated),
            "activated_indices":values(&activated),
            "task_received_activated_terminal":values(&activated_terminal),
        }))
    }

    fn w08_census(&self) -> Result<Value> {
        let closeouts = self
            .w08_observations
            .iter()
            .filter_map(|event| match event {
                w08::Observation::RecipientCloseout {
                    received,
                    late_nonactivated,
                    activated,
                    terminal,
                } => Some((received, late_nonactivated, activated, terminal)),
                _ => None,
            })
            .collect::<Vec<_>>();
        require(closeouts.len() == 1, "W08_RECIPIENT_CLOSEOUT_ONCE")?;
        let (received, late, activated, terminal) = closeouts[0];
        let mut issuer_only = BTreeSet::new();
        let mut observed = BTreeSet::new();
        let mut observed_late = BTreeSet::new();
        for action in &self.actions {
            require(
                action.offered_ns.is_some()
                    && action.dequeued_ns.is_some()
                    && action
                        .enqueue_bracket
                        .is_some_and(|(_, _, accepted)| accepted)
                    && action.finished_ns.is_some(),
                "W08_OFFER_TERMINAL_CENSUS",
            )?;
            match action.observation_enqueue_bracket {
                Some((_, _, true)) => {
                    require(
                        action.prepared.is_some()
                            && action.observation_queue_intent_ns.is_some()
                            && action.observation_dequeued_ns.is_some()
                            && matches!(action.outcome, "PASS" | "TIMED_OUT" | "POLL_LIMIT"),
                        "W08_RECEIVED_TERMINAL_LEAF",
                    )?;
                    observed.insert(action.index);
                    if action.observation_dequeued_ns >= Some(action.deadline_ns) {
                        require(
                            action.outcome == "TIMED_OUT" && action.observer_turns.is_empty(),
                            "W08_LATE_NONACTIVATED_LEAF",
                        )?;
                        observed_late.insert(action.index);
                    }
                }
                Some((_, _, false)) => return Err(Failure("W08_OBSERVATION_QUEUE_FAILURE")),
                None => {
                    require(
                        action.observation_queue_intent_ns.is_none()
                            && action.observation_dequeued_ns.is_none()
                            && match action.outcome {
                                "PREPARED_NOT_SUBMITTED" => action.prepared.is_some(),
                                "NOT_DISPATCHED_BEFORE_DEADLINE" => action.prepared.is_none(),
                                _ => false,
                            },
                        "W08_ISSUER_TERMINAL_LEAF",
                    )?;
                    issuer_only.insert(action.index);
                }
            }
        }
        let assigned = (1..=release::COUNT).collect::<BTreeSet<_>>();
        require(
            &observed == received
                && &observed_late == late
                && activated == terminal
                && *activated == observed.difference(late).copied().collect()
                && issuer_only.is_disjoint(received)
                && assigned == issuer_only.union(received).copied().collect(),
            "W08_CENSUS_JOIN",
        )?;
        Ok(
            json!({"schema":"cec-w08-independent-recipient-census-v1", "assigned_indices":assigned,
            "scheduler_rejected":[], "issuer_terminal_without_task":issuer_only,
            "task_received_indices":received,"task_received_late_nonactivated":late,
            "activated_indices":activated,"task_received_activated_terminal":terminal,
            "recipient_layout":"independent action recipients; wallet dropped before recipient closeout"}),
        )
    }

    pub(super) fn run_failure(
        &mut self,
        phase: &'static str,
        role: Option<Role>,
        error: Failure,
        now: u64,
    ) {
        // Fixed stages and static error classes only; no argv, payloads, paths,
        // addresses, wallet identities or unrestricted debug messages.
        self.failures
            .push(json!({"phase":phase,"role":role,"code":error.0,"recorded_ns":now}));
    }

    pub(super) fn runtime_failure(&self, error: Failure, now: u64) -> Value {
        let primary = self
            .failures
            .iter()
            .rev()
            .find(|entry| entry["code"] == error.0 && entry.get("phase").is_some())
            .cloned()
            .unwrap_or_else(|| json!({"phase":"runtime","code":error.0}));
        json!({"schema":"cec-concurrent-runtime-failure-v1","state":"FAIL",
            "primary":primary,"recorded_ns":now})
    }

    pub fn finish(&mut self, now: u64, error: Option<&'static str>) -> Result<()> {
        self.finished_ns = Some(now);
        if let Some(code) = error {
            self.failures.push(json!({"code":code,"recorded_ns":now}));
        }
        let mut complete = self.completed_roles.len() == 4 && self.failures.is_empty();
        if self.schema == "cec-concurrent-load-trace-v4"
            && (self.w08_context.is_none()
                || !self.w08_actual_work.is_empty()
                || self.w08_closeout != Some(0))
        {
            self.failures
                .push(json!({"code":"W08_WORK_OR_NODE_CALL_CENSUS_INCOMPLETE","recorded_ns":now}));
            complete = false;
        }
        if complete && self.schema == "cec-concurrent-load-trace-v4" {
            match self.w08_census() {
                Ok(census) => self.producer_recipient_census = Some(census),
                Err(error) => {
                    self.failures.push(json!({"code":error.0,"phase":"producer_recipient_census","recorded_ns":now}));
                    complete = false;
                }
            }
        }
        for a in &mut self.actions {
            if matches!(a.outcome, "RUNNING" | "NOT_STARTED") {
                a.outcome = if complete {
                    "TIMED_OUT"
                } else {
                    "INTERRUPTED_UNKNOWN"
                };
                if complete {
                    a.finished_ns = Some(now);
                }
            }
        }
        if complete
            && matches!(
                self.schema,
                "cec-concurrent-load-trace-v3" | "cec-concurrent-load-trace-v5"
            )
        {
            match self.v3_census() {
                Ok(census) => self.producer_recipient_census = Some(census),
                Err(error) => {
                    self.failures.push(
                        json!({"code":error.0,"phase":"producer_recipient_census","recorded_ns":now}),
                    );
                    complete = false;
                }
            }
        }
        self.state = if complete { "PASS" } else { "FAIL" };
        Ok(())
    }
    pub fn passed(&self) -> bool {
        self.state == "PASS"
    }
    pub fn summary(&self) -> Value {
        let calibration = self.schema == "cec-concurrent-load-trace-v1";
        let count = |mark: &str| self.actions.iter().filter(|a| a.timely(mark)).count();
        let submitted = self
            .actions
            .iter()
            .filter(|a| !a.http.is_empty())
            .collect::<Vec<_>>();
        let census = self.state == "PASS"
            && self.actions.iter().all(|a| {
                a.offered_ns.is_some()
                    && a.enqueue_bracket
                        .is_some_and(|(_, _, accepted)| !accepted || a.dequeued_ns.is_some())
                    && !a.command_in_flight
                    && a.direct_http_intents.is_empty()
                    && a.http.values().all(|h| h.finished_ns.is_some())
            });
        let unresolved = submitted
            .iter()
            .filter(|a| !a.timely("checkpoint_inclusion_verified"))
            .count();
        let final_inclusion = submitted
            .iter()
            .filter_map(|a| a.marks.get("checkpoint_inclusion_verified"))
            .max()
            .copied();
        let mut latency = BTreeMap::new();
        for name in [
            "rc_strictly_verified",
            "pc_strictly_verified",
            "native_recipient_verified",
            "final_verified",
            "checkpoint_inclusion_verified",
            "target_notes_spendable",
        ] {
            latency.insert(
                name,
                quantiles(
                    self.actions
                        .iter()
                        .filter(|a| a.timely(name))
                        .filter_map(|a| {
                            a.marks[name].checked_sub(a.http.values().map(|h| h.started_ns).min()?)
                        })
                        .collect(),
                ),
            );
        }
        let interval = self.finished_ns.map(|end| {
            end.min(self.global_drain_deadline_ns)
                .saturating_sub(self.arrival_start_ns)
        });
        let summary_schema = match self.schema {
            "cec-concurrent-load-trace-v1" => "cec-concurrent-load-summary-v1",
            "cec-concurrent-load-trace-v2" => "cec-concurrent-load-summary-v2",
            "cec-concurrent-load-trace-v3" => "cec-concurrent-load-summary-v3",
            "cec-concurrent-load-trace-v4" => "cec-concurrent-load-summary-v4",
            "cec-concurrent-load-trace-v5" => "cec-concurrent-load-summary-v5",
            _ => "cec-concurrent-load-summary-invalid",
        };
        let mut summary = json!({"schema":summary_schema,"state":self.state,"kind":self.kind,
            "planned":self.actions.len(),"warmup":1,"command_attempts_recorded":self.actions.iter().filter(|a| a.command_in_flight || !a.commands.is_empty()).count(),
            "offers_recorded":self.actions.iter().filter(|a|a.offered_ns.is_some()).count(),
            "enqueues_recorded":self.actions.iter().filter(|a|a.enqueue_bracket.is_some_and(|(_,_,accepted)|accepted)).count(),
            "issuer_dequeues_recorded":self.actions.iter().filter(|a|a.dequeued_ns.is_some()).count(),
            "known_logical_submissions":submitted.len(),"known_http_attempts":self.actions.iter().map(|a|a.http.len()).sum::<usize>(),
            "known_retry_attempts":self.actions.iter().map(|a|a.http.keys().filter(|i|**i>0).count()).sum::<usize>(),
            "known_http_started_after_action_deadline":self.actions.iter().map(|a|a.http.values().filter(|h|h.started_ns>a.deadline_ns).count()).sum::<usize>(),
            "known_http_completed_after_action_deadline":self.actions.iter().map(|a|a.http.values().filter(|h|h.finished_ns.is_some_and(|t|t>a.deadline_ns)).count()).sum::<usize>(),
            "submission_event_census_complete":census,"actual_not_submitted":if census {Some(self.actions.len()-submitted.len())} else {None},
            "reserved":count("rc_strictly_verified"),"pc_observed":count("pc_strictly_verified"),"final":count("final_verified"),
            "checkpointed":count("checkpoint_inclusion_verified"),"spendable":count("target_notes_spendable"),
            "locally_rejected":self.actions.iter().filter(|a|a.outcome=="LOCAL_REJECTED").count(),
            "invalid_evidence":self.actions.iter().filter(|a|a.outcome=="INVALID_EVIDENCE").count(),
            "other_action_failures":self.actions.iter().filter(|a|a.outcome=="ACTION_FAILED").count(),
            "interrupted_unknown":self.actions.iter().filter(|a|a.outcome=="INTERRUPTED_UNKNOWN").count(),
            "client_queue_full":self.actions.iter().filter(|a|a.outcome=="CLIENT_QUEUE_FULL").count(),
            "prepared_not_submitted":self.actions.iter().filter(|a|a.prepared.is_some()&&a.http.is_empty()).count(),
            "timed_out":self.actions.iter().filter(|a|a.outcome=="TIMED_OUT").count(),
            "stalled_poll_limit":self.actions.iter().filter(|a|a.outcome=="POLL_LIMIT").count(),
            "known_unresolved_submitted":unresolved,"effective_unresolved_submitted":if census {Some(unresolved)} else {None},
            "observed_drain_ns":if census && unresolved==0 {Some(final_inclusion.map_or(0,|t|t.saturating_sub(self.arrival_window_end_ns)))} else {None},
            "eligible_observation_interval_ns":interval,"latencies_submit_to_authenticated_observation":latency,
            "sustained_throughput":null,"physical_network_bytes":null,"disk_writes":null,
            "scope":if calibration {"Finite 60s calibration. PASS means bounded evidence collection completed, not all actions succeeded or steady/capacity evidence. Real-wallet and pre-generated consensus-only classes are distinct; shared observer costs are not CLI primitive timings."}
                else {"Bounded independent arrivals with declared count, spacing and drain. PASS means evidence collection completed, not all actions succeeded or a capacity/comparison gate passed. Real-wallet and pre-generated consensus-only classes are distinct; shared observer costs are not CLI primitive timings."}});
        if matches!(
            self.schema,
            "cec-concurrent-load-trace-v3"
                | "cec-concurrent-load-trace-v4"
                | "cec-concurrent-load-trace-v5"
        ) {
            summary["producer_recipient_census"] = self
                .producer_recipient_census
                .clone()
                .unwrap_or(Value::Null);
        }
        if self.schema == "cec-concurrent-load-trace-v5" {
            summary["event_delivery"] = json!({
                "queue_capacity": EVENT_QUEUE,
                "role_journal_max_bytes": MAX_NSR_JOURNAL,
                "whole_trace_max_bytes": MAX_NSR_TRACE,
                "maximum_actions": MAX_NSR_ACTIONS,
                "maximum_action_deadline_ns": 600_000_000_000_u64,
                "record_serialized_max_bytes": MAX_RECORD,
                "queue_serialized_bound_bytes": EVENT_QUEUE * MAX_RECORD,
                "maximum_wait_ns": NSR_EVENT_DELIVERY_WAIT.as_nanos() as u64,
                "max_durable_to_reducer_delay_ns": self.journal_deliveries.iter().filter_map(|entry| {
                    entry["reducer_received_ns"].as_u64()?.checked_sub(entry["persisted_ns"].as_u64()?)
                }).max(),
                "scope": "Finite serialized event and journal envelopes; resident allocations are measured separately. Durable-to-reducer delay includes bounded queue and coordinator processing waits. Longer action/drain settings increase retained event volume; ROLE_JOURNAL_LIMIT or CONCURRENT_TRACE_LIMIT remains a collection failure, never payment success."});
        }
        if let Some(release) = &self.w07_release {
            summary["w07_release"] = release.clone();
        }
        if let Some(release) = &self.w06_release {
            summary["w06_release"] = release.clone();
        }
        if let Some(context) = &self.w08_context {
            summary["w08_context"] = context.clone();
            summary["w08_observations"] = json!(self.w08_observations);
            summary["w08_scope"] = json!(
                "Policy slot occupancy is not an assertion that cryptographic/network work has stopped. Monotonic node/driver call observations are not first-wire-byte timestamps; original deadlines and unknown completion remain retained."
            );
        }
        summary
    }
}

#[cfg(test)]
#[path = "w07_tests.rs"]
mod w07_tests;
