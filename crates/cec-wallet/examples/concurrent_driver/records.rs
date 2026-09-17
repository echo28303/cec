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
    },
    ObservationEnqueued {
        index: usize,
        started_ns: u64,
        finished_ns: u64,
        accepted: bool,
    },
    ObservationDequeued {
        index: usize,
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
            | Self::Checkpoint { .. } => role == Role::Recipient,
            Self::History { .. } => role == Role::History,
            Self::Phase { .. } => matches!(role, Role::History | Role::Recipient),
            Self::Outcome { .. } => matches!(role, Role::Issuer | Role::Recipient),
            Self::Complete | Self::Failed { .. } => true,
        }
    }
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

pub(super) struct Journal<'a> {
    file: File,
    role: Role,
    sequence: u64,
    bytes: usize,
    origin: Instant,
    sender: SyncSender<Delivery>,
    pub cancelled: &'a AtomicBool,
    pub active: Option<usize>,
}
impl<'a> Journal<'a> {
    pub fn new(
        directory: &Path,
        role: Role,
        origin: Instant,
        sender: SyncSender<Delivery>,
        cancelled: &'a AtomicBool,
    ) -> Result<Self> {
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
        self.bytes = self
            .bytes
            .checked_add(raw.len())
            .ok_or(Failure("ROLE_JOURNAL_LIMIT"))?;
        require(
            raw.len() <= MAX_RECORD && self.bytes <= MAX_JOURNAL,
            "ROLE_JOURNAL_LIMIT",
        )?;
        checked(self.file.write_all(&raw), "ROLE_JOURNAL_IO")?;
        checked(self.file.sync_all(), "ROLE_JOURNAL_IO")?;
        Ok(record)
    }
    pub fn emit(&mut self, event: Event) -> Result<()> {
        let record = self.append(event)?;
        match self.sender.try_send(Delivery {
            record,
            persisted_ns: ns(self.origin),
        }) {
            Ok(()) => Ok(()),
            Err(_) => {
                self.cancelled.store(true, Ordering::SeqCst);
                Err(Failure("REDUCER_QUEUE_UNAVAILABLE"))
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
        Ok(Ok(())) => journal.emit(Event::Complete),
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
    observation_enqueue_bracket: Option<(u64, u64, bool)>,
    observation_dequeued_ns: Option<u64>,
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
            observation_enqueue_bracket: None,
            observation_dequeued_ns: None,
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
}
impl Reducer {
    pub fn new(
        run: &Run,
        plan: &ConcurrentPlan,
        plan_hash: &str,
        window: Window,
        initial: &Snapshot,
    ) -> Result<Self> {
        let mut value = Self::base(window, plan.kind)?;
        value.run_id = run.plan.run_id.clone();
        value.run_manifest_sha256 = run.plan.run_manifest_sha256.clone();
        value.plan_sha256 = plan_hash.into();
        value.mode = mode_name(run.genesis.ledger().descriptor().mode());
        value.bounds["artifact_timeout_ms"] = json!(run.plan.artifact_timeout_ms);
        value.bounds["initial_shared_history"] = json!({"height":initial.height(),"verified_ns":initial.verified_ns,
            "state_hash_hex":hex::encode(initial.replay.ledger().state_hash()),"native_tip_hex":hex::encode(initial.replay.native_tip())});
        value.provenance = provenance()?;
        value.provenance["concurrent_module_sha256"] = json!(sha(include_bytes!("mod.rs")));
        value.provenance["concurrent_records_sha256"] = json!(sha(include_bytes!("records.rs")));
        value.provenance["concurrent_workers_sha256"] = json!(sha(include_bytes!("workers.rs")));
        value.provenance["concurrent_entry_sha256"] =
            json!(sha(include_bytes!("../concurrent_load.rs")));
        value.provenance["concurrent_plan_schema_sha256"] = if window.calibration {
            json!(sha(include_bytes!("plan.schema.json")))
        } else {
            json!(sha(include_bytes!("plan-v2.schema.json")))
        };
        Ok(value)
    }
    pub(super) fn base(window: Window, kind: Kind) -> Result<Self> {
        Ok(Self {
            schema: if window.calibration {
                "cec-concurrent-load-trace-v1"
            } else {
                "cec-concurrent-load-trace-v2"
            },
            state: "RUNNING",
            clock: "single-process-Instant-origin-nanoseconds",
            run_id: String::new(),
            run_manifest_sha256: String::new(),
            mode: "cec",
            kind,
            plan_sha256: String::new(),
            provenance: Value::Null,
            bounds: json!({"calibration_only":window.calibration,"measured_actions":window.count,"spacing_ns":window.spacing_ns,"per_action_limit_ns":ACTION_NS,
                "drain_limit_ns":window.drain_ns,"issuer_census_grace_ns":if window.calibration {0} else {ISSUER_CENSUS_NS},
                "issuer_census_deadline_ns":window.census_deadline()?,"observer_roles":2,"issuer_roles":1,"arrival_roles":1,"reducer_roles":1,
                "rayon_threads":2,"history_helpers_from_history_role":1,"native_helper_go_threads":2,
                "whole_descendant_cpu_enforcement":"external root supervisor required; logical role counts are not CPU quotas",
                "max_polls_per_action":120,"max_history_polls":240,"artifact_poll_interval_ms":1000,"history_poll_interval_ms":1000,"max_retained_snapshots":2,
                "event_queue":EVENT_QUEUE,"arrival_queue":window.count,"observation_queue":window.count+1,
                "role_journal_max_bytes":MAX_JOURNAL,"event_max_bytes":MAX_RECORD,"trace_max_bytes":MAX_TRACE,
                "history_max_height":MAX_HEIGHT,"history_max_bytes":MAX_HISTORY,
                "status_is_finality":false,"capacity_or_steady_state_claim":false}),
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
            Event::ObservationQueueIntent { index } => {
                let a = self.action(index)?;
                require(
                    a.prepared.is_some() && a.observation_queue_intent_ns.is_none(),
                    "OBSERVATION_QUEUE_IDENTITY",
                )?;
                a.observation_queue_intent_ns = Some(now);
            }
            Event::ObservationEnqueued {
                index,
                started_ns,
                finished_ns,
                accepted,
            } => {
                let a = self.action(index)?;
                require(
                    a.observation_queue_intent_ns
                        .is_some_and(|t| t <= started_ns)
                        && started_ns <= finished_ns
                        && finished_ns <= now
                        && a.observation_enqueue_bracket.is_none(),
                    "OBSERVATION_ENQUEUE_BRACKET",
                )?;
                a.observation_enqueue_bracket = Some((started_ns, finished_ns, accepted));
            }
            Event::ObservationDequeued { index } => {
                let a = self.action(index)?;
                require(
                    a.prepared.is_some() && a.observation_dequeued_ns.is_none(),
                    "OBSERVATION_DEQUEUE",
                )?;
                a.observation_dequeued_ns = Some(now);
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
                let a = self.action(index)?;
                require(
                    a.observation_dequeued_ns.is_some()
                        && poll as usize == a.observer_turns.len() + 1
                        && poll <= 120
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
    pub fn finish(&mut self, now: u64, error: Option<&'static str>) -> Result<()> {
        self.finished_ns = Some(now);
        if let Some(code) = error {
            self.failures.push(json!({"code":code,"recorded_ns":now}));
        }
        let complete = self.completed_roles.len() == 4 && self.failures.is_empty();
        self.state = if complete { "PASS" } else { "FAIL" };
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
        Ok(())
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
        json!({"schema":if calibration {"cec-concurrent-load-summary-v1"} else {"cec-concurrent-load-summary-v2"},"state":self.state,"kind":self.kind,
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
                else {"Bounded independent arrivals with declared count, spacing and drain. PASS means evidence collection completed, not all actions succeeded or a capacity/comparison gate passed. Real-wallet and pre-generated consensus-only classes are distinct; shared observer costs are not CLI primitive timings."}})
    }
}
