use super::*;

#[cfg(test)]
#[path = "snapshot_tests.rs"]
mod snapshot_tests;

#[derive(Clone, Copy)]
enum RecipientScanStage {
    InitialOwner,
    SharedSnapshot,
}

// Exhaustive, fixed labels only: never format a wallet error or private data.
fn wallet_scan_code(error: &cec_wallet::WalletError) -> &'static str {
    use cec_wallet::WalletError;
    match error {
        WalletError::Address => "INVALID_CEC_ADDRESS",
        WalletError::Network => "WRONG_NETWORK_OR_PROFILE",
        WalletError::Artifact => "INVALID_WALLET_ARTIFACT",
        WalletError::NotSynchronized => "WALLET_NOT_SYNCHRONIZED",
        WalletError::History => "UNVERIFIED_OR_REWOUND_HISTORY",
        WalletError::Receipt => "INVALID_RECEIPT",
        WalletError::Request => "RECIPIENT_OR_AMOUNT_MISMATCH",
        WalletError::Crypto => "NATIVE_CRYPTOGRAPHY_FAILED",
        WalletError::Note => "INVALID_NOTE_COMMITMENT_OR_OWNERSHIP",
        WalletError::Insufficient => "INSUFFICIENT_SPENDABLE_NOTES",
        WalletError::Consolidation => "CHECKPOINTED_CONSOLIDATION_REQUIRED",
        WalletError::Arithmetic => "ARITHMETIC_OVERFLOW",
        WalletError::Limit => "LOCAL_WALLET_RESOURCE_LIMIT",
        WalletError::Io => "WALLET_IO_ERROR",
        WalletError::Permissions => "PRIVATE_FILE_PERMISSIONS_REQUIRED",
        WalletError::Busy => "WALLET_ALREADY_OPEN",
        WalletError::Encryption => "AGE_ENCRYPTION_ERROR",
        WalletError::JournalRollback => "MISSING_OR_STALE_OPERATION_JOURNAL",
        WalletError::PersistenceUncertain => "PERSISTENCE_UNCERTAIN_REOPEN_REQUIRED",
        WalletError::Entropy => "OS_ENTROPY_UNAVAILABLE",
        WalletError::UnknownOperation => "UNKNOWN_OUTGOING_OPERATION",
        WalletError::RecoveryGuarded => "RECOVERY_NOT_AUTHORIZED_OR_GUARDED",
        WalletError::TerminalOperation => "TERMINAL_OR_SUPERSEDED_OPERATION",
    }
}

fn recipient_scan_result(
    scan: impl FnOnce() -> cec_wallet::Result<()>,
    journal: &mut Journal<'_>,
    stage: RecipientScanStage,
) -> Result<()> {
    let started_ns = journal.now();
    scan().map_err(|error| {
        // Preserve the scan failure even if the diagnostic journal also fails.
        // Existing role closeout still records the terminal failure and cancels.
        let _ = journal.emit(Event::Phase {
            index: journal.active,
            kind: match stage {
                RecipientScanStage::InitialOwner => "recipient_owner_initial_scan",
                RecipientScanStage::SharedSnapshot => "recipient_shared_snapshot_apply",
            },
            started_ns,
            finished_ns: journal.now(),
            code: wallet_scan_code(&error),
        });
        Failure("RECIPIENT_SIGNED_SCAN_REJECTED")
    })
}

pub(super) struct Pending {
    pub index: usize,
    pub tx: Id,
    pub bytes: Vec<u8>,
}
pub(super) struct Snapshot {
    pub replay: Arc<VerifiedReplay>,
    pub verified_ns: u64,
    pub source_cache: PathBuf,
}
impl Snapshot {
    pub fn height(&self) -> u64 {
        self.replay.ledger().height()
    }
}
pub(super) struct SnapshotEnvelope {
    snapshot: Snapshot,
    acknowledged: SyncSender<()>,
}
pub(super) enum PendingMessage {
    Payment(Pending),
    // NSRv5 consumers may receive the item before the issuer's post-send
    // journal event is durable and queued for the reducer. This one-shot
    // publication token preserves that causal order without changing events.
    PaymentAwaitingPublication(Pending, Receiver<()>),
    IssuerComplete,
}

pub(super) fn wait_observation_publication(
    publication: Receiver<()>,
    cancelled: &AtomicBool,
    window: Window,
    mut now_ns: impl FnMut() -> u64,
) -> Result<()> {
    let result = (|| {
        loop {
            require(!cancelled.load(Ordering::SeqCst), "ROLE_CANCELLED")?;
            let now = now_ns();
            // Late tasks retain their existing dequeue/TIMED_OUT census.
            // Waiting ends at the issuer census bound, not the action cutoff.
            window.check_issuer_wait(now, false)?;
            let remaining = Duration::from_nanos(window.census_deadline()? - now);
            match publication.recv_timeout(TICK.min(remaining)) {
                Ok(()) => {
                    require(!cancelled.load(Ordering::SeqCst), "ROLE_CANCELLED")?;
                    // Wakeup/receipt cannot extend the existing census bound.
                    return window.check_issuer_wait(now_ns(), false);
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    require(!cancelled.load(Ordering::SeqCst), "ROLE_CANCELLED")?;
                    return Err(Failure("OBSERVATION_PUBLICATION_DISCONNECTED"));
                }
            }
        }
    })();
    if result.is_err() {
        // Preserve a substantive recipient refusal before dropping its token:
        // an issuer that joins first must observe cancellation, not replace
        // the causal refusal with a publication-disconnected error.
        cancelled.store(true, Ordering::SeqCst);
    }
    drop(publication);
    result
}

pub(super) fn release_observation_publication(
    publication: &SyncSender<()>,
    cancelled: &AtomicBool,
) -> Result<()> {
    require(!cancelled.load(Ordering::SeqCst), "ROLE_CANCELLED")?;
    if publication.try_send(()).is_err() {
        // Receiver refusal/drop may race with the pre-send cancellation read.
        require(!cancelled.load(Ordering::SeqCst), "ROLE_CANCELLED")?;
        return Err(Failure("OBSERVATION_PUBLICATION_DISCONNECTED"));
    }
    Ok(())
}

pub(super) fn publish_observation(
    pending: &SyncSender<PendingMessage>,
    payment: Pending,
    journal: &mut Journal<'_>,
    window: Window,
    origin: Instant,
) -> Result<()> {
    let index = payment.index;
    let tx_id_hex = (matches!(window.version, 3 | 5)).then(|| hex::encode(payment.tx));
    journal.emit(Event::ObservationQueueIntent {
        index,
        tx_id_hex: tx_id_hex.clone(),
    })?;
    let (message, publication) = if window.version == 5 {
        let (sender, receiver) = mpsc::sync_channel(1);
        (
            PendingMessage::PaymentAwaitingPublication(payment, receiver),
            Some(sender),
        )
    } else {
        (PendingMessage::Payment(payment), None)
    };
    let started_ns = ns(origin);
    let accepted = pending.try_send(message).is_ok();
    let finished_ns = ns(origin);
    journal.emit(Event::ObservationEnqueued {
        index,
        tx_id_hex,
        started_ns,
        finished_ns,
        accepted,
    })?;
    require(accepted, "OBSERVATION_QUEUE_UNAVAILABLE")?;
    if let Some(publication) = publication {
        // emit has fsynced the actual accepted enqueue and sent its delivery
        // into the shared FIFO. The reducer need not acknowledge application.
        release_observation_publication(&publication, journal.cancelled)?;
    }
    Ok(())
}

// Admission reports pending work, not an authenticated terminal outcome. Both
// NSRv5 issuer paths keep the original bytes for the existing two retry rounds;
// completion/deadline checks in those loops still suppress unnecessary sends.
// Frozen earlier plan versions retain their original admission-based selection.
pub(super) fn retain_retry_candidate(
    retries: &mut BTreeMap<usize, Pending>,
    plan: &ConcurrentPlan,
    payment: &Pending,
    admitted: bool,
) {
    if !admitted || plan.is_nsr() {
        retries.insert(
            payment.index,
            Pending {
                index: payment.index,
                tx: payment.tx,
                bytes: payment.bytes.clone(),
            },
        );
    }
}

// Use the original action/window budget once. Deferred exact retransmission
// gives normally exiting collectors another opportunity without unlocking any
// input or changing a node timer. Fractions avoid an overflowing budget * 2.
pub(super) fn nsr_retry_due(window: Window, index: usize, attempt: u8) -> Result<u64> {
    require(window.version == 5, "NSR_RETRY_SCOPE")?;
    require(matches!(attempt, 1 | 2), "NSR_RETRY_ATTEMPT")?;
    let scheduled = window.scheduled(index)?;
    let budget = window
        .deadline(index)?
        .checked_sub(scheduled)
        .ok_or(Failure("CLOCK_BOUND"))?;
    let attempt = u64::from(attempt);
    let offset = (budget / 3)
        .checked_mul(attempt)
        .and_then(|whole| whole.checked_add((budget % 3) * attempt / 3))
        .ok_or(Failure("CLOCK_BOUND"))?;
    scheduled.checked_add(offset).ok_or(Failure("CLOCK_BOUND"))
}

// Only scheduling metadata is duplicated, never Pending or its original packet.
// Clock/wait/send hooks let focused tests exercise this actual issuer loop with
// a virtual clock. Production uses Instant, the existing TICK and exact_submit.
#[allow(clippy::too_many_arguments)]
pub(super) fn retry_nsr(
    retries: &BTreeMap<usize, Pending>,
    window: Window,
    cancelled: &AtomicBool,
    complete: &[AtomicBool],
    mut now: impl FnMut() -> u64,
    mut wait: impl FnMut(Duration),
    mut submit: impl FnMut(&Pending, u8) -> Result<()>,
) -> Result<()> {
    require(window.version == 5, "NSR_RETRY_SCOPE")?;
    require(
        (1..=MAX_NSR_ACTIONS).contains(&window.count)
            && retries.len() <= window.count
            && complete.len() > window.count,
        "NSR_RETRY_POPULATION",
    )?;
    require(!cancelled.load(Ordering::SeqCst), "ROLE_CANCELLED")?;
    let capacity = retries
        .len()
        .checked_mul(2)
        .ok_or(Failure("NSR_RETRY_POPULATION"))?;
    let mut schedule = Vec::with_capacity(capacity);
    for (&index, payment) in retries {
        require(payment.index == index, "NSR_RETRY_POPULATION")?;
        for attempt in 1..=2 {
            schedule.push((nsr_retry_due(window, index, attempt)?, index, attempt));
        }
    }
    schedule.sort_unstable();
    for (due, index, attempt) in schedule {
        loop {
            require(!cancelled.load(Ordering::SeqCst), "ROLE_CANCELLED")?;
            if complete[index].load(Ordering::SeqCst) {
                break;
            }
            let current = now();
            if current >= window.deadline(index)? {
                break;
            }
            if current < due {
                wait(Duration::from_nanos(due - current).min(TICK));
                continue;
            }
            // Completion/cancellation can change while reading the clock.
            // exact_submit still revalidates the original durable bytes and
            // checks the unchanged deadline immediately before HTTP dispatch.
            require(!cancelled.load(Ordering::SeqCst), "ROLE_CANCELLED")?;
            if !complete[index].load(Ordering::SeqCst) && now() < window.deadline(index)? {
                submit(&retries[&index], attempt)?;
            }
            break;
        }
    }
    Ok(())
}

// This handoff accounts for an already-running genuine CLI command even when
// its proving/HTTP work ends after the observation cutoff. Late tasks get no
// wallet open, replay, receipt polling or retry; their actual issuer clocks and
// a durable censored outcome remain in the separate journals.
pub(super) struct PendingCensus {
    seen: BTreeSet<usize>,
    late: BTreeSet<usize>,
    pub issuer_done: bool,
}
impl PendingCensus {
    pub fn new() -> Self {
        Self {
            seen: BTreeSet::new(),
            late: BTreeSet::new(),
            issuer_done: false,
        }
    }

    pub fn receive(
        &mut self,
        message: PendingMessage,
        journal: &mut Journal<'_>,
        window: Window,
        origin: Instant,
    ) -> Result<Option<Pending>> {
        match message {
            PendingMessage::PaymentAwaitingPublication(pending, publication) => {
                if window.version != 5 {
                    journal.cancelled.store(true, Ordering::SeqCst);
                    return Err(Failure("OBSERVATION_PUBLICATION_VERSION"));
                }
                journal.active = Some(pending.index);
                wait_observation_publication(publication, journal.cancelled, window, || {
                    ns(origin)
                })?;
                self.receive(PendingMessage::Payment(pending), journal, window, origin)
            }
            PendingMessage::IssuerComplete => {
                require(!self.issuer_done, "DUPLICATE_ISSUER_COMPLETE")?;
                self.issuer_done = true;
                Ok(None)
            }
            PendingMessage::Payment(pending) => {
                let index = pending.index;
                journal.active = Some(index);
                require(
                    (1..=window.count).contains(&index)
                        && self.seen.insert(index)
                        && !self.issuer_done,
                    "DUPLICATE_OBSERVATION_TASK",
                )?;
                require(
                    cec_crypto::transaction_id(&pending.bytes) == pending.tx,
                    "OBSERVATION_TASK_IDENTITY",
                )?;
                let dequeued_ns = journal.emit_recorded(Event::ObservationDequeued {
                    index,
                    tx_id_hex: (matches!(window.version, 3 | 5)).then(|| hex::encode(pending.tx)),
                })?;
                if !window.calibration && dequeued_ns >= window.deadline(index)? {
                    self.late.insert(index);
                    journal.emit(Event::Outcome {
                        index,
                        outcome: "TIMED_OUT",
                        code: None,
                    })?;
                    return Ok(None);
                }
                Ok(Some(pending))
            }
        }
    }

    fn received(&self) -> &BTreeSet<usize> {
        &self.seen
    }

    fn late(&self) -> &BTreeSet<usize> {
        &self.late
    }
}

pub(super) fn schedule(
    journal: &mut Journal<'_>,
    sender: SyncSender<usize>,
    window: Window,
    origin: Instant,
    cancelled: &AtomicBool,
) -> Result<()> {
    for index in 1..=window.count {
        journal.active = None;
        let scheduled_ns = window.scheduled(index)?;
        if !pause_until(origin, scheduled_ns, cancelled) {
            return Err(Failure("ROLE_CANCELLED"));
        }
        journal.active = Some(index);
        journal.emit(Event::Offered {
            index,
            scheduled_ns,
        })?;
        let started_ns = ns(origin);
        let accepted = match sender.try_send(index) {
            Ok(()) => true,
            Err(TrySendError::Full(_)) => false,
            Err(TrySendError::Disconnected(_)) => return Err(Failure("ISSUER_DISCONNECTED")),
        };
        journal.emit(Event::Enqueued {
            index,
            started_ns,
            finished_ns: ns(origin),
            accepted,
        })?;
    }
    journal.active = None;
    Ok(())
}

pub(super) fn exact_submit(
    run: &Run,
    pending: &Pending,
    attempt: u8,
    journal: &mut Journal<'_>,
    window: Window,
    origin: Instant,
) -> Result<(bool, bool)> {
    let result = submit_observed(run, pending, attempt, journal, window, origin, None)?;
    Ok((result.sent, result.admitted))
}

pub(super) struct SubmitObservation {
    pub sent: bool,
    pub admitted: bool,
    pub invocation_mono_ns: Option<u64>,
}

#[allow(clippy::too_many_arguments)]
pub(super) fn submit_observed(
    run: &Run,
    pending: &Pending,
    attempt: u8,
    journal: &mut Journal<'_>,
    window: Window,
    origin: Instant,
    absolute_deadline: Option<u64>,
) -> Result<SubmitObservation> {
    let not_sent = || SubmitObservation {
        sent: false,
        admitted: false,
        invocation_mono_ns: None,
    };
    run.stable_inputs(pending.index)?;
    let deadline = window.deadline(pending.index)?;
    if ns(origin) >= deadline {
        return Ok(not_sent());
    }
    let source = &run.configs[&run.plan.actions[pending.index].sender_config];
    require(
        original_payment(source, &pending.tx)? == pending.bytes,
        "PREPARED_BYTES_CHANGED",
    )?;
    if ns(origin) >= deadline {
        return Ok(not_sent());
    }
    journal.emit(Event::HttpIntent {
        index: pending.index,
        attempt,
    })?;
    if ns(origin) >= deadline {
        journal.emit(Event::HttpNotDispatched {
            index: pending.index,
            attempt,
        })?;
        return Ok(not_sent());
    }
    let started_ns = ns(origin);
    let timeout = Duration::from_nanos(deadline.saturating_sub(started_ns))
        .min(Duration::from_millis(run.plan.artifact_timeout_ms));
    let request = Request::SubmitPayment {
        payment_b64: cec_api::encode(&pending.bytes),
    };
    let invocation_mono_ns = absolute_deadline.map(|_| monotonic_ns()).transpose()?;
    if invocation_mono_ns
        .zip(absolute_deadline)
        .is_some_and(|(now, deadline)| now >= deadline)
    {
        journal.emit(Event::HttpNotDispatched {
            index: pending.index,
            attempt,
        })?;
        return Ok(not_sent());
    }
    let result = post_blocking(source.api_address, &request, MAX_RESPONSE, timeout)
        .and_then(|r| r.into_result());
    let (admitted, code, invalid) = match result {
        Ok(value) => {
            let valid = value["tx_id_hex"].as_str() == Some(hex::encode(pending.tx).as_str())
                && matches!(
                    value["status"].as_str(),
                    Some("PENDING_UNKNOWN" | "CHECKPOINTED")
                );
            (valid, None, !valid)
        }
        Err(code) => (false, Some(code.to_string()), false),
    };
    let observation = HttpObservation {
        attempt,
        started_ns,
        finished_ns: Some(ns(origin)),
        admitted,
        code,
        invalid_evidence: invalid,
    };
    journal.emit(Event::HttpFinished {
        index: pending.index,
        observation: observation.clone(),
    })?;
    observation.validate()?;
    Ok(SubmitObservation {
        sent: true,
        admitted,
        invocation_mono_ns,
    })
}

pub(super) fn http_from_command(
    timings: &Value,
    outcome: Option<&cli::Outcome>,
) -> Option<HttpObservation> {
    let started_ns = timings["offsets_ns"]["submit_request_started"].as_u64()?;
    let code = outcome
        .and_then(|result| result.value["code"].as_str())
        .or_else(|| timings["error_code"].as_str())
        .map(str::to_owned);
    Some(HttpObservation {
        attempt: 0,
        started_ns,
        finished_ns: timings["offsets_ns"]["submit_request_complete"].as_u64(),
        admitted: outcome.is_some_and(|result| result.value["admission_reported"] == true),
        invalid_evidence: code.as_deref() == Some("INVALID_REMOTE_EVIDENCE"),
        code,
    })
}

struct RealCommand {
    tx: Option<Id>,
    timings: Value,
    result: std::result::Result<cli::Outcome, cli::CliError>,
}
fn run_real_command(
    run: &Run,
    index: usize,
    origin: Instant,
    window: Window,
    history_retry: bool,
) -> Result<RealCommand> {
    run.stable_inputs(index)?;
    let action = &run.plan.actions[index];
    let mut timing = CommandTimings::new(origin);
    let command = args(
        "send",
        &action.sender_config,
        Some(&action.request_file),
        None,
    )?;
    let result = if history_retry {
        let deadline = origin
            .checked_add(Duration::from_nanos(window.deadline(index)?))
            .ok_or(Failure("CLOCK_BOUND"))?;
        current_wallet_command::run_with_timings_history_retry(&command, &mut timing, deadline)
    } else {
        current_wallet_command::run_with_timings(&command, &mut timing)
    };
    Ok(RealCommand {
        tx: timing.tx_id().copied(),
        timings: checked(timing.public_json(), "SAFE_TIMING_ENCODING")?,
        result,
    })
}
fn finish_real_command(
    run: &Run,
    index: usize,
    journal: &mut Journal<'_>,
    command: RealCommand,
) -> Result<Option<(Pending, bool)>> {
    let action = &run.plan.actions[index];
    let RealCommand {
        tx,
        timings: value,
        result,
    } = command;
    let admitted = result
        .as_ref()
        .is_ok_and(|r| r.value["admission_reported"] == true);
    let http = http_from_command(&value, result.as_ref().ok());
    // One durable record includes both the finished command and its HTTP census.
    // Later journal readback/identity validation cannot erase this observation.
    journal.emit(Event::CommandFinished {
        index,
        timings: value,
        http: http.clone(),
        tx: tx.map(hex::encode),
    })?;
    if let Some(http) = &http {
        http.validate()?;
    }
    require(result.is_err() || tx.is_some(), "COMMAND_TX_MISSING")?;
    if http.is_none() {
        if let Some(tx) = tx {
            let bytes = original_payment(&run.configs[&action.sender_config], &tx)?;
            require(
                cec_crypto::transaction_id(&bytes) == tx,
                "PENDING_PAYMENT_ID",
            )?;
            journal.emit(Event::Prepared {
                index,
                tx: hex::encode(tx),
                bytes: bytes.len(),
                sha256: sha(&bytes),
            })?;
            journal.emit(Event::Outcome {
                index,
                outcome: "PREPARED_NOT_SUBMITTED",
                code: Some("NO_HTTP_SUBMISSION"),
            })?;
        } else {
            journal.emit(Event::Outcome {
                index,
                outcome: "LOCAL_REJECTED",
                code: Some("NO_HTTP_SUBMISSION"),
            })?;
        }
        return Ok(None);
    }
    let tx = tx.ok_or(Failure("COMMAND_TX_MISSING"))?;
    let bytes = original_payment(&run.configs[&action.sender_config], &tx)?;
    require(
        cec_crypto::transaction_id(&bytes) == tx,
        "PENDING_PAYMENT_ID",
    )?;
    Ok(Some((Pending { index, tx, bytes }, admitted)))
}

fn real_send(
    run: &Run,
    index: usize,
    journal: &mut Journal<'_>,
    origin: Instant,
    window: Window,
    history_retry: bool,
) -> Result<Option<(Pending, bool)>> {
    run.stable_inputs(index)?;
    journal.emit(Event::CommandStarted { index })?;
    let command = run_real_command(run, index, origin, window, history_retry)?;
    finish_real_command(run, index, journal, command)
}

// One manager owns all issuer records; independent production commands execute
// in a finite pool. Result and work queues each hold at most eight messages.
#[allow(clippy::too_many_arguments)]
fn issue_nsr_real(
    run: &Run,
    plan: &ConcurrentPlan,
    journal: &mut Journal<'_>,
    arrivals: Receiver<usize>,
    pending: SyncSender<PendingMessage>,
    window: Window,
    origin: Instant,
    cancelled: &AtomicBool,
    complete: &[AtomicBool],
) -> Result<()> {
    let workers = plan
        .issuer_workers
        .ok_or(Failure("CONCURRENT_NSR_PLAN"))?
        .min(window.count);
    let local_stop = AtomicBool::new(false);
    let (jobs_tx, jobs_rx) = mpsc::sync_channel::<usize>(workers);
    let jobs_rx = std::sync::Mutex::new(jobs_rx);
    thread::scope(|scope| -> Result<()> {
        let (result_tx, result_rx) = mpsc::sync_channel(workers);
        for _ in 0..workers {
            let result_tx = result_tx.clone();
            let jobs_rx = &jobs_rx;
            let local_stop = &local_stop;
            scope.spawn(move || {
                loop {
                    if local_stop.load(Ordering::SeqCst) || cancelled.load(Ordering::SeqCst) {
                        break;
                    }
                    let index = match jobs_rx.lock() {
                        Ok(receiver) => match receiver.recv_timeout(TICK) {
                            Ok(index) => index,
                            Err(mpsc::RecvTimeoutError::Timeout) => continue,
                            Err(_) => break,
                        },
                        Err(_) => break,
                    };
                    let command = run_real_command(run, index, origin, window, true);
                    if result_tx.send((index, command)).is_err() {
                        break;
                    }
                }
            });
        }
        drop(result_tx);
        let mut outstanding = 0usize;
        let mut arrivals_done = false;
        let mut retries = BTreeMap::new();
        let operation = (|| -> Result<()> {
            while !arrivals_done || outstanding > 0 {
                require(!cancelled.load(Ordering::SeqCst), "ROLE_CANCELLED")?;
                if !arrivals_done && outstanding < workers {
                    match arrivals.try_recv() {
                        Ok(index) => {
                            journal.active = Some(index);
                            journal.emit(Event::Dequeued { index })?;
                            if ns(origin) >= window.deadline(index)? {
                                journal.emit(Event::Outcome {
                                    index,
                                    outcome: "NOT_DISPATCHED_BEFORE_DEADLINE",
                                    code: None,
                                })?;
                            } else {
                                journal.emit(Event::CommandStarted { index })?;
                                checked(jobs_tx.try_send(index), "ISSUER_QUEUE_UNAVAILABLE")?;
                                outstanding += 1;
                            }
                        }
                        Err(TryRecvError::Disconnected) => arrivals_done = true,
                        Err(TryRecvError::Empty) => {}
                    }
                }
                match result_rx.try_recv() {
                    Ok((index, command)) => {
                        outstanding = outstanding
                            .checked_sub(1)
                            .ok_or(Failure("ISSUER_WORKER_CENSUS"))?;
                        journal.active = Some(index);
                        if let Some((payment, admitted)) =
                            finish_real_command(run, index, journal, command?)?
                        {
                            journal.emit(Event::Prepared {
                                index,
                                tx: hex::encode(payment.tx),
                                bytes: payment.bytes.len(),
                                sha256: sha(&payment.bytes),
                            })?;
                            retain_retry_candidate(&mut retries, plan, &payment, admitted);
                            publish_observation(&pending, payment, journal, window, origin)?;
                        }
                    }
                    Err(TryRecvError::Disconnected) if outstanding > 0 => {
                        return Err(Failure("ISSUER_WORKER_CENSUS"));
                    }
                    Err(TryRecvError::Empty | TryRecvError::Disconnected) => {
                        thread::sleep(Duration::from_millis(1))
                    }
                }
            }
            journal.active = None;
            retry_nsr(
                &retries,
                window,
                cancelled,
                complete,
                || ns(origin),
                thread::sleep,
                |payment, attempt| {
                    journal.active = Some(payment.index);
                    exact_submit(run, payment, attempt, journal, window, origin).map(|_| ())
                },
            )?;
            journal.active = None;
            checked(
                pending.try_send(PendingMessage::IssuerComplete),
                "OBSERVATION_QUEUE_UNAVAILABLE",
            )
        })();
        local_stop.store(true, Ordering::SeqCst);
        drop(jobs_tx);
        // Drain until every worker closes its sender, even when cancelled. This
        // avoids a blocked bounded sender during the scoped join.
        loop {
            match result_rx.recv_timeout(TICK) {
                Ok(_) | Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
        operation
    })
}

#[allow(clippy::too_many_arguments)]
pub(super) fn issue(
    run: &Run,
    plan: &ConcurrentPlan,
    journal: &mut Journal<'_>,
    arrivals: Receiver<usize>,
    pending: SyncSender<PendingMessage>,
    mut prebuilt: BTreeMap<usize, Pending>,
    window: Window,
    origin: Instant,
    cancelled: &AtomicBool,
    complete: &[AtomicBool],
) -> Result<()> {
    if plan.is_nsr() && plan.kind == Kind::RealWallet {
        return issue_nsr_real(
            run, plan, journal, arrivals, pending, window, origin, cancelled, complete,
        );
    }
    let mut retries = BTreeMap::new();
    loop {
        journal.active = None;
        if cancelled.load(Ordering::SeqCst) {
            return Err(Failure("ROLE_CANCELLED"));
        }
        let index = match arrivals.recv_timeout(TICK) {
            Ok(index) => index,
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        };
        journal.active = Some(index);
        journal.emit(Event::Dequeued { index })?;
        if ns(origin) >= window.deadline(index)? {
            journal.emit(Event::Outcome {
                index,
                outcome: "NOT_DISPATCHED_BEFORE_DEADLINE",
                code: None,
            })?;
            continue;
        }
        let (payment, admitted) = match plan.kind {
            Kind::RealWallet => {
                match real_send(run, index, journal, origin, window, plan.is_w07())? {
                    Some(value) => value,
                    None => continue,
                }
            }
            Kind::ConsensusOnly => {
                let payment = prebuilt.remove(&index).ok_or(Failure("PREGEN_MISSING"))?;
                journal.emit(Event::Prepared {
                    index,
                    tx: hex::encode(payment.tx),
                    bytes: payment.bytes.len(),
                    sha256: sha(&payment.bytes),
                })?;
                let (sent, admitted) = exact_submit(run, &payment, 0, journal, window, origin)?;
                if !sent {
                    journal.emit(Event::Outcome {
                        index,
                        outcome: "PREPARED_NOT_SUBMITTED",
                        code: None,
                    })?;
                    continue;
                }
                (payment, admitted)
            }
        };
        if plan.kind == Kind::RealWallet {
            journal.emit(Event::Prepared {
                index,
                tx: hex::encode(payment.tx),
                bytes: payment.bytes.len(),
                sha256: sha(&payment.bytes),
            })?;
        }
        retain_retry_candidate(&mut retries, plan, &payment, admitted);
        // A failed queue remains a recorded refusal, never fictional backlog.
        publish_observation(&pending, payment, journal, window, origin)?;
    }
    if plan.is_nsr() {
        journal.active = None;
        retry_nsr(
            &retries,
            window,
            cancelled,
            complete,
            || ns(origin),
            thread::sleep,
            |payment, attempt| {
                journal.active = Some(payment.index);
                exact_submit(run, payment, attempt, journal, window, origin).map(|_| ())
            },
        )?;
    } else {
        for attempt in 1..=plan.retry_rounds {
            for (&index, payment) in &retries {
                journal.active = None;
                if cancelled.load(Ordering::SeqCst) {
                    return Err(Failure("ROLE_CANCELLED"));
                }
                if !complete[index].load(Ordering::SeqCst) && ns(origin) < window.deadline(index)? {
                    journal.active = Some(index);
                    let _ = exact_submit(run, payment, attempt, journal, window, origin)?;
                }
            }
        }
    }
    journal.active = None;
    checked(
        pending.try_send(PendingMessage::IssuerComplete),
        "OBSERVATION_QUEUE_UNAVAILABLE",
    )?;
    Ok(())
}

fn history_hint(
    run: &Run,
    config: &Config,
    journal: &mut Journal<'_>,
    origin: Instant,
    stop: u64,
) -> Result<Option<u64>> {
    let started_ns = ns(origin);
    if started_ns >= stop {
        return Ok(None);
    }
    let result = post_blocking(
        config.api_address,
        &Request::GetHealth,
        MAX_RESPONSE,
        Duration::from_nanos(stop - started_ns)
            .min(Duration::from_millis(run.plan.artifact_timeout_ms)),
    )
    .and_then(|r| r.into_result());
    journal.emit(Event::Phase {
        index: None,
        kind: "history_height_hint",
        started_ns,
        finished_ns: ns(origin),
        code: if result.is_ok() {
            "RESPONSE"
        } else {
            "UNAVAILABLE"
        },
    })?;
    match result {
        Ok(value) => {
            require(
                value["config_hash_hex"].as_str()
                    == Some(hex::encode(run.genesis.ledger().context().config).as_str())
                    && value["profile_id_hex"].as_str()
                        == Some(hex::encode(run.genesis.ledger().context().profile).as_str()),
                "HISTORY_HINT_IDENTITY",
            )?;
            let height = value["height"]
                .as_u64()
                .ok_or(Failure("HISTORY_HINT_HEIGHT"))?;
            require(height <= MAX_HEIGHT, "HISTORY_LIMIT")?;
            Ok(Some(height))
        }
        Err(Code::Unavailable | Code::Busy | Code::NotReady | Code::NotFound) => Ok(None),
        Err(_) => Err(Failure("HISTORY_HINT_REJECTED")),
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn produce_history(
    run: &Run,
    plan: &ConcurrentPlan,
    journal: &mut Journal<'_>,
    sender: SyncSender<SnapshotEnvelope>,
    initial_height: u64,
    window: Window,
    origin: Instant,
    cancelled: &AtomicBool,
    done: &AtomicBool,
) -> Result<()> {
    let action = &run.plan.actions[0];
    let config = &run.configs[&action.recipient_config];
    let mut last_height = initial_height;
    let mut last_tip = None;
    let mut last_refresh = 0;
    let max_history_polls = if plan.is_nsr() {
        (window.stop - window.start) / 1_000_000_000 + 1
    } else {
        240
    };
    for _ in 0..max_history_polls {
        if cancelled.load(Ordering::SeqCst) {
            return Err(Failure("ROLE_CANCELLED"));
        }
        if done.load(Ordering::SeqCst) || ns(origin) >= window.stop {
            return Ok(());
        }
        let hint = history_hint(run, config, journal, origin, window.stop)?;
        if hint.is_some_and(|h| h > last_height)
            || ns(origin).saturating_sub(last_refresh) >= 5_000_000_000
        {
            run.stable_inputs(0)?;
            let started_ns = ns(origin);
            let mut timings = CommandTimings::new(origin);
            let scanned = current_wallet_command::run_with_timings(
                &args("scan", &action.recipient_config, None, None)?,
                &mut timings,
            );
            journal.emit(Event::Phase {
                index: None,
                kind: "shared_cli_history_refresh",
                started_ns,
                finished_ns: ns(origin),
                code: if scanned.is_ok() {
                    "RETURNED"
                } else {
                    "FAILED"
                },
            })?;
            last_refresh = ns(origin);
            let scanned = match scanned {
                Ok(v) => v,
                Err(e) if retryable(&e) => {
                    pause_until(
                        origin,
                        ns(origin)
                            .saturating_add(plan.history_poll_interval_ms * 1_000_000)
                            .min(window.stop),
                        cancelled,
                    );
                    continue;
                }
                Err(_) => return Err(Failure("SHARED_HISTORY_SCAN_REJECTED")),
            };
            let height = height(&scanned)?;
            require(height >= last_height, "SHARED_HISTORY_REWIND")?;
            if height > last_height {
                let started_ns = ns(origin);
                let (verified, _lock) = history(config, &run.genesis, height)?;
                let History::Checkpoints(replay) = verified else {
                    return Err(Failure("SHARED_SIGNED_HISTORY_REQUIRED"));
                };
                if let Some(tip) = last_tip {
                    require(
                        replay
                            .blocks()
                            .iter()
                            .any(|b| b.height == last_height && b.block_hash == tip),
                        "SHARED_HISTORY_PREFIX_CHANGED",
                    )?;
                }
                last_tip = Some(replay.native_tip());
                last_height = height;
                let snapshot = Snapshot {
                    replay: Arc::from(replay),
                    verified_ns: ns(origin),
                    source_cache: config.history_cache.clone(),
                };
                journal.emit(Event::Phase {
                    index: None,
                    kind: "shared_native_replay",
                    started_ns,
                    finished_ns: snapshot.verified_ns,
                    code: "VERIFIED",
                })?;
                journal.emit(Event::History {
                    height,
                    state_hash: hex::encode(snapshot.replay.ledger().state_hash()),
                    native_tip: hex::encode(snapshot.replay.native_tip()),
                    verified_ns: snapshot.verified_ns,
                })?;
                let (ack_tx, ack_rx) = mpsc::sync_channel(1);
                let mut envelope = SnapshotEnvelope {
                    snapshot,
                    acknowledged: ack_tx,
                };
                let started_ns = ns(origin);
                loop {
                    if cancelled.load(Ordering::SeqCst) {
                        return Err(Failure("ROLE_CANCELLED"));
                    }
                    if done.load(Ordering::SeqCst) {
                        return Ok(());
                    }
                    match sender.try_send(envelope) {
                        Ok(()) => break,
                        Err(TrySendError::Full(value)) => {
                            envelope = value;
                            thread::sleep(TICK);
                        }
                        Err(TrySendError::Disconnected(_)) => {
                            return Err(Failure("HISTORY_CONSUMER_DISCONNECTED"));
                        }
                    }
                }
                loop {
                    match ack_rx.recv_timeout(TICK) {
                        Ok(()) => break,
                        Err(mpsc::RecvTimeoutError::Disconnected)
                            if done.load(Ordering::SeqCst) =>
                        {
                            return Ok(());
                        }
                        Err(mpsc::RecvTimeoutError::Disconnected) => {
                            return Err(Failure("HISTORY_ACK_DISCONNECTED"));
                        }
                        Err(mpsc::RecvTimeoutError::Timeout) => {
                            if cancelled.load(Ordering::SeqCst) {
                                return Err(Failure("ROLE_CANCELLED"));
                            }
                            if done.load(Ordering::SeqCst) {
                                return Ok(());
                            }
                        }
                    }
                }
                journal.emit(Event::Phase {
                    index: None,
                    kind: "history_snapshot_handoff",
                    started_ns,
                    finished_ns: ns(origin),
                    code: "ACKNOWLEDGED",
                })?;
            }
        }
        let next = ns(origin)
            .saturating_add(plan.history_poll_interval_ms * 1_000_000)
            .min(window.stop);
        pause_until(origin, next, cancelled);
    }
    Err(Failure("HISTORY_POLL_LIMIT"))
}

struct ActionObservation {
    pending: Pending,
    receipt: Option<Vec<u8>>,
    marks: BTreeMap<&'static str, u64>,
    polls: u32,
    due: u64,
}
impl ActionObservation {
    fn mark(&mut self, journal: &mut Journal<'_>, name: &'static str, at: u64) -> Result<()> {
        if !self.marks.contains_key(name) {
            journal.emit(Event::Mark {
                index: self.pending.index,
                kind: name,
                at_ns: at,
            })?;
            self.marks.insert(name, at);
        }
        Ok(())
    }
}

struct Recipient {
    action: ActionObservation,
    wallet: Wallet,
    applied_height: Option<u64>,
}

fn get_artifact(
    run: &Run,
    state: &ActionObservation,
    journal: &mut Journal<'_>,
    origin: Instant,
    deadline: u64,
    kind: ArtifactKind,
    label: &'static str,
) -> Result<Option<Vec<u8>>> {
    let now = ns(origin);
    if now >= deadline {
        return Ok(None);
    }
    let index = state.pending.index;
    let source = &run.configs[&run.plan.actions[index].sender_config];
    let result = post_blocking(
        source.api_address,
        &Request::GetArtifact {
            tx_id_hex: hex::encode(state.pending.tx),
            kind,
        },
        MAX_RESPONSE,
        Duration::from_nanos(deadline - now)
            .min(Duration::from_millis(run.plan.artifact_timeout_ms)),
    )
    .and_then(|r| r.into_result());
    journal.emit(Event::Phase {
        index: Some(index),
        kind: label,
        started_ns: now,
        finished_ns: ns(origin),
        code: if result.is_ok() {
            "RESPONSE"
        } else {
            "UNAVAILABLE"
        },
    })?;
    match result {
        Ok(value) => Ok(Some(
            artifact(
                &value,
                &state.pending.tx,
                label,
                run.genesis.ledger().descriptor().limits().max_frame_bytes,
            )
            .map_err(|_| Failure("INVALID_ARTIFACT_EVIDENCE"))?,
        )),
        Err(Code::Unavailable | Code::Busy | Code::NotReady | Code::NotFound) => Ok(None),
        Err(_) => Err(Failure("API_ARTIFACT_REJECTED")),
    }
}

#[allow(clippy::too_many_arguments)]
fn observe_turn(
    run: &Run,
    state: &mut ActionObservation,
    wallet: &mut Wallet,
    applied_height: Option<&mut Option<u64>>,
    snapshot: &Snapshot,
    journal: &mut Journal<'_>,
    origin: Instant,
    deadline: u64,
) -> Result<bool> {
    let index = state.pending.index;
    let tx = state.pending.tx;
    let ledger = snapshot.replay.ledger();
    let crypto = run.genesis.crypto();
    let mode = ledger.descriptor().mode();
    if mode == Mode::Cec
        && !state.marks.contains_key("rc_strictly_verified")
        && let Some(raw) = get_artifact(
            run,
            state,
            journal,
            origin,
            deadline,
            ArtifactKind::ReservationCertificate,
            "reservation_certificate",
        )?
    {
        let started_ns = ns(origin);
        let certificate = checked(
            Certificate::decode(&raw, ledger.descriptor().roster()),
            "INVALID_RESERVATION_CERTIFICATE",
        )?;
        let verified = checked(
            certificate.verify(&ledger.context(), ledger.descriptor().roster()),
            "INVALID_RESERVATION_CERTIFICATE",
        )?;
        require(
            verified.tx_id() == tx && verified.phase() == Phase::Reserve,
            "INVALID_RESERVATION_CERTIFICATE",
        )?;
        let finished_ns = ns(origin);
        journal.emit(Event::Phase {
            index: Some(index),
            kind: "strict_reservation_certificate",
            started_ns,
            finished_ns,
            code: "VERIFIED",
        })?;
        state.mark(journal, "rc_strictly_verified", finished_ns)?;
        journal.emit(Event::Artifact {
            index,
            kind: "reserve_certificate",
            bytes: raw.len(),
            sha256: sha(&raw),
        })?;
    }
    if mode == Mode::Cec
        && state.receipt.is_none()
        && let Some(raw) = get_artifact(
            run,
            state,
            journal,
            origin,
            deadline,
            ArtifactKind::Receipt,
            "receipt",
        )?
    {
        let started_ns = ns(origin);
        let receipt = checked(
            Receipt::decode(
                &raw,
                &ledger.context(),
                ledger.descriptor().roster(),
                ledger.descriptor().limits().max_transaction_bytes,
            ),
            "INVALID_RECEIPT_CERTIFICATES",
        )?;
        require(
            receipt.payment == state.pending.bytes,
            "RECEIPT_PAYMENT_CHANGED",
        )?;
        let at = ns(origin);
        journal.emit(Event::Phase {
            index: Some(index),
            kind: "strict_receipt_certificates_and_exact_bytes",
            started_ns,
            finished_ns: at,
            code: "VERIFIED",
        })?;
        state.mark(journal, "rc_strictly_verified", at)?;
        state.mark(journal, "pc_strictly_verified", at)?;
        // A separately retrieved valid RC can have a different signer subset;
        // retain both authenticated artifacts without imposing a new protocol rule.
        for (kind, bytes) in [
            (
                "receipt_reserve_certificate",
                checked(
                    receipt.reserve.certificate().encode(),
                    "CERTIFICATE_ENCODING",
                )?,
            ),
            (
                "receipt_publish_certificate",
                checked(
                    receipt.publish.certificate().encode(),
                    "CERTIFICATE_ENCODING",
                )?,
            ),
        ] {
            journal.emit(Event::Artifact {
                index,
                kind,
                bytes: bytes.len(),
                sha256: sha(&bytes),
            })?;
        }
        journal.emit(Event::Artifact {
            index,
            kind: "receipt",
            bytes: raw.len(),
            sha256: sha(&raw),
        })?;
        state.receipt = Some(raw);
    }
    if ns(origin) >= deadline {
        return Ok(false);
    }
    // Independent inclusion and exact public bytes establish control finality
    // before local recipient decryption/persistence/witness work. Never backdate
    // this target check to the earlier shared snapshot completion timestamp.
    if !state.marks.contains_key("checkpoint_inclusion_verified")
        && let Some((height, position)) = ledger.applied().get(&tx)
    {
        let payment = ledger
            .committed_payments()
            .iter()
            .find(|p| p.payment().tx_id() == &tx)
            .ok_or(Failure("COMMITTED_PAYMENT_MISSING"))?;
        require(
            payment.payment().bytes() == state.pending.bytes,
            "COMMITTED_PAYMENT_BYTES_CHANGED",
        )?;
        let block = snapshot
            .replay
            .blocks()
            .iter()
            .find(|b| b.height == *height)
            .ok_or(Failure("COMMITTED_BLOCK_MISSING"))?;
        let at = ns(origin);
        journal.emit(Event::Checkpoint {index,evidence:json!({"height":height,"entry_index":position,
            "verified_tip_height":ledger.height(),"shared_history_verified_ns":snapshot.verified_ns,
            "native_block_hash_hex":hex::encode(block.block_hash),"state_hash_hex":hex::encode(block.state_hash),
            "block_file_sha256":hex::encode(block.block_file_sha256),"commit_file_sha256":hex::encode(block.commit_file_sha256)})})?;
        state.mark(journal, "checkpoint_inclusion_verified", at)?;
        if mode == Mode::BftControl {
            state.mark(journal, "final_verified", at)?;
        }
    }
    if ns(origin) >= deadline {
        return Ok(false);
    }
    if let Some(applied_height) = applied_height
        && *applied_height != Some(snapshot.height())
    {
        let started_ns = ns(origin);
        checked(
            wallet.scan_from_cache(&crypto, &snapshot.replay, &snapshot.source_cache),
            "RECIPIENT_SIGNED_SCAN_REJECTED",
        )?;
        *applied_height = Some(snapshot.height());
        journal.emit(Event::Phase {
            index: Some(index),
            kind: "recipient_shared_snapshot_apply",
            started_ns,
            finished_ns: ns(origin),
            code: "VERIFIED",
        })?;
    }
    if ns(origin) >= deadline {
        return Ok(false);
    }
    if mode == Mode::Cec
        && !state.marks.contains_key("native_recipient_verified")
        && let Some(raw) = state.receipt.as_ref()
    {
        let started_ns = ns(origin);
        match crypto.verify_payment(
            &state.pending.bytes,
            &ledger.payment_context(),
            ledger.accepted_roots(),
        ) {
            Err(cec_crypto::CryptoError::UnknownAnchor) => {
                journal.emit(Event::Phase {
                    index: Some(index),
                    kind: "receipt_anchor_preflight",
                    started_ns,
                    finished_ns: ns(origin),
                    code: "WAITING_VERIFIED_ANCHOR",
                })?;
            }
            Err(_) => return Err(Failure("NATIVE_PAYMENT_REJECTED")),
            Ok(_) => {
                let received = checked(
                    wallet.receive_final(&crypto, raw, Some(&run.requests[index])),
                    "NATIVE_RECIPIENT_REJECTED",
                )?;
                require(received == tx, "RECIPIENT_TX_CHANGED")?;
                let finished_ns = ns(origin);
                journal.emit(Event::Phase {
                    index: Some(index),
                    kind: "native_receipt_verify_and_encrypted_sync",
                    started_ns,
                    finished_ns,
                    code: "VERIFIED",
                })?;
                state.mark(journal, "native_recipient_verified", finished_ns)?;
                state.mark(journal, "final_verified", finished_ns)?;
            }
        }
    }
    if ns(origin) >= deadline {
        return Ok(false);
    }
    if state.marks.contains_key("checkpoint_inclusion_verified")
        && !state.marks.contains_key("target_notes_spendable")
    {
        let started_ns = ns(origin);
        let spendable = checked(
            wallet.received_spendability(&tx, &run.requests[index]),
            "TARGET_NOTE_VALIDATION",
        )?;
        let finished_ns = ns(origin);
        journal.emit(Event::Phase {
            index: Some(index),
            kind: "exact_target_request_and_witness",
            started_ns,
            finished_ns,
            code: if spendable {
                "SPENDABLE"
            } else {
                "NOT_SPENDABLE"
            },
        })?;
        if spendable {
            state.mark(journal, "target_notes_spendable", finished_ns)?;
            if mode == Mode::BftControl {
                state.mark(journal, "native_recipient_verified", finished_ns)?;
            }
        }
    }
    Ok([
        "final_verified",
        "checkpoint_inclusion_verified",
        "target_notes_spendable",
    ]
    .into_iter()
    .all(|m| state.marks.get(m).is_some_and(|at| *at <= deadline)))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn consume(
    run: &Run,
    plan: &ConcurrentPlan,
    journal: &mut Journal<'_>,
    incoming: Receiver<PendingMessage>,
    snapshots: Receiver<SnapshotEnvelope>,
    mut snapshot: Snapshot,
    window: Window,
    origin: Instant,
    cancelled: &AtomicBool,
    done: &AtomicBool,
    complete: &[AtomicBool],
) -> Result<()> {
    let mut active = BTreeMap::<usize, Recipient>::new();
    let mut order = VecDeque::new();
    let mut census = PendingCensus::new();
    let mut activated = BTreeSet::new();
    let mut terminal = BTreeSet::new();
    loop {
        if cancelled.load(Ordering::SeqCst) {
            return Err(Failure("ROLE_CANCELLED"));
        }
        if !window.calibration {
            window.check_issuer_wait(ns(origin), census.issuer_done)?;
        }
        while let Ok(message) = incoming.try_recv() {
            if let Some(pending) = census.receive(message, journal, window, origin)? {
                let index = pending.index;
                run.stable_inputs(index)?;
                let config = &run.configs[&run.plan.actions[index].recipient_config];
                let wallet = checked(
                    Wallet::open(&config.configuration_path),
                    "RECIPIENT_WALLET_OPEN",
                )?;
                active.insert(
                    index,
                    Recipient {
                        action: ActionObservation {
                            pending,
                            receipt: None,
                            marks: BTreeMap::new(),
                            polls: 0,
                            due: ns(origin),
                        },
                        wallet,
                        applied_height: None,
                    },
                );
                activated.insert(index);
                order.push_back(index);
            }
        }
        journal.active = None;
        match snapshots.try_recv() {
            Ok(envelope) => {
                require(
                    envelope.snapshot.height() > snapshot.height()
                        && envelope.snapshot.replay.blocks().iter().any(|b| {
                            b.height == snapshot.height()
                                && b.block_hash == snapshot.replay.native_tip()
                        }),
                    "SHARED_HISTORY_PREFIX_CHANGED",
                )?;
                snapshot = envelope.snapshot;
                checked(envelope.acknowledged.try_send(()), "HISTORY_ACK_FAILED")?;
            }
            Err(TryRecvError::Empty | TryRecvError::Disconnected) => {}
        }
        if census.issuer_done && active.is_empty() {
            if window.version == 4 {
                journal.emit(Event::W08 {
                    observation: w08::Observation::RecipientCloseout {
                        received: census.seen.clone(),
                        late_nonactivated: census.late.clone(),
                        activated,
                        terminal,
                    },
                })?;
            }
            done.store(true, Ordering::SeqCst);
            journal.active = None;
            return Ok(());
        }
        let turns = order.len();
        for _ in 0..turns {
            let index = order.pop_front().ok_or(Failure("OBSERVER_QUEUE_STATE"))?;
            journal.active = Some(index);
            let active_actions = active.len();
            let state = active
                .get_mut(&index)
                .ok_or(Failure("OBSERVER_QUEUE_STATE"))?;
            let deadline = window.deadline(index)?;
            let outcome = if ns(origin) >= deadline {
                Some("TIMED_OUT")
            } else if state.action.polls >= run.plan.max_polls_per_action {
                Some("POLL_LIMIT")
            } else if ns(origin) < state.action.due {
                None
            } else {
                state.action.polls += 1;
                let started_ns = ns(origin);
                journal.emit(Event::ObserverTurn {
                    index,
                    poll: state.action.polls,
                    due_ns: state.action.due,
                    started_ns,
                    active_actions,
                    shared_height: snapshot.height(),
                })?;
                let ready = observe_turn(
                    run,
                    &mut state.action,
                    &mut state.wallet,
                    Some(&mut state.applied_height),
                    &snapshot,
                    journal,
                    origin,
                    deadline,
                )?;
                journal.emit(Event::Phase {
                    index: Some(index),
                    kind: "observer_turn",
                    started_ns,
                    finished_ns: ns(origin),
                    code: if ready { "COMPLETE" } else { "PENDING" },
                })?;
                if state
                    .action
                    .marks
                    .get("final_verified")
                    .is_some_and(|at| *at <= deadline)
                {
                    complete[index].store(true, Ordering::SeqCst);
                }
                state.action.due =
                    ns(origin).saturating_add(plan.artifact_poll_interval_ms * 1_000_000);
                journal.emit(Event::ObserverNextDue {
                    index,
                    due_ns: state.action.due,
                })?;
                if ready { Some("PASS") } else { None }
            };
            if let Some(outcome) = outcome {
                journal.emit(Event::Outcome {
                    index,
                    outcome,
                    code: None,
                })?;
                active.remove(&index);
                terminal.insert(index);
            } else {
                order.push_back(index);
            }
        }
        journal.active = None;
        window.check_issuer_wait(ns(origin), census.issuer_done)?;
        thread::sleep(TICK);
    }
}

// One wallet owner per distinct measured recipient, all driven by the same
// recipient observer role. Ordering also binds the public owner ordinals.
pub(super) fn recipient_representatives(
    actions: &[Action],
    count: usize,
) -> Result<BTreeMap<PathBuf, usize>> {
    require(
        count > 0 && count <= MAX_NSR_ACTIONS && actions.len() == count + 1,
        "V3_RECIPIENT_OWNER_BOUND",
    )?;
    let mut representatives = BTreeMap::new();
    for (index, action) in actions.iter().enumerate().skip(1) {
        representatives
            .entry(action.recipient_config.clone())
            .or_insert(index);
    }
    Ok(representatives)
}

struct RecipientOwner {
    ordinal: u8,
    config: PathBuf,
    wallet: Wallet,
    applied_height: u64,
    activated_indices: BTreeSet<usize>,
    receipts_retained: BTreeSet<usize>,
}

struct V3Consumer {
    owners: BTreeMap<PathBuf, RecipientOwner>,
    active: BTreeMap<usize, ActionObservation>,
    round_robin: VecDeque<usize>,
    assigned_indices: BTreeSet<usize>,
    task_received_indices: BTreeSet<usize>,
    activated_indices: BTreeSet<usize>,
    census: PendingCensus,
}

impl V3Consumer {
    fn new(
        run: &Run,
        window: Window,
        snapshot: &Snapshot,
        journal: &mut Journal<'_>,
    ) -> Result<Self> {
        require(matches!(window.version, 3 | 5), "V3_CONSUMER_VERSION")?;
        let assigned_indices = (1..=window.count).collect::<BTreeSet<_>>();
        let representatives = recipient_representatives(&run.plan.actions, window.count)?;
        let mut owners = BTreeMap::new();
        for (ordinal, (path, representative_index)) in representatives.into_iter().enumerate() {
            let ordinal = u8::try_from(ordinal).map_err(|_| Failure("V3_RECIPIENT_OWNER_BOUND"))?;
            run.stable_inputs(representative_index)?;
            let config = &run.configs[&path];
            let mut wallet = checked(
                Wallet::open(&config.configuration_path),
                "RECIPIENT_WALLET_OPEN",
            )?;
            recipient_scan_result(
                || {
                    wallet.scan_from_cache(
                        &run.genesis.crypto(),
                        &snapshot.replay,
                        &snapshot.source_cache,
                    )
                },
                journal,
                RecipientScanStage::InitialOwner,
            )?;
            journal.emit(Event::RecipientOwnerOpened {
                owner: ordinal,
                representative_index,
            })?;
            journal.emit(Event::RecipientSnapshotApplied {
                owner: ordinal,
                height: snapshot.height(),
                verified_ns: snapshot.verified_ns,
            })?;
            owners.insert(
                path.clone(),
                RecipientOwner {
                    ordinal,
                    config: path,
                    wallet,
                    applied_height: snapshot.height(),
                    activated_indices: BTreeSet::new(),
                    receipts_retained: BTreeSet::new(),
                },
            );
        }
        Ok(Self {
            owners,
            active: BTreeMap::new(),
            round_robin: VecDeque::new(),
            assigned_indices,
            task_received_indices: BTreeSet::new(),
            activated_indices: BTreeSet::new(),
            census: PendingCensus::new(),
        })
    }

    fn receive(
        &mut self,
        message: PendingMessage,
        run: &Run,
        journal: &mut Journal<'_>,
        window: Window,
        origin: Instant,
    ) -> Result<()> {
        let pending = self.census.receive(message, journal, window, origin)?;
        self.task_received_indices = self.census.received().clone();
        let Some(pending) = pending else {
            return Ok(());
        };
        let index = pending.index;
        run.stable_inputs(index)?;
        require(
            self.assigned_indices.contains(&index)
                && !self.census.late().contains(&index)
                && self.activated_indices.insert(index),
            "V3_ACTIVATED_TASK_CENSUS",
        )?;
        let owner_key = &run.plan.actions[index].recipient_config;
        let owner = self
            .owners
            .get_mut(owner_key)
            .ok_or(Failure("V3_RECIPIENT_OWNER_UNKNOWN"))?;
        require(
            &owner.config == owner_key && owner.activated_indices.insert(index),
            "V3_RECIPIENT_OWNER_ACTIVATION",
        )?;
        require(
            self.active
                .insert(
                    index,
                    ActionObservation {
                        pending,
                        receipt: None,
                        marks: BTreeMap::new(),
                        polls: 0,
                        due: ns(origin),
                    },
                )
                .is_none(),
            "V3_ACTIVE_TASK_DUPLICATE",
        )?;
        self.round_robin.push_back(index);
        Ok(())
    }

    fn apply_snapshot(
        &mut self,
        run: &Run,
        snapshot: &Snapshot,
        journal: &mut Journal<'_>,
    ) -> Result<()> {
        for owner in self.owners.values_mut() {
            require(
                snapshot.height() > owner.applied_height,
                "RECIPIENT_OWNER_SNAPSHOT_ORDER",
            )?;
            recipient_scan_result(
                || {
                    owner.wallet.scan_from_cache(
                        &run.genesis.crypto(),
                        &snapshot.replay,
                        &snapshot.source_cache,
                    )
                },
                journal,
                RecipientScanStage::SharedSnapshot,
            )?;
            owner.applied_height = snapshot.height();
            journal.emit(Event::RecipientSnapshotApplied {
                owner: owner.ordinal,
                height: snapshot.height(),
                verified_ns: snapshot.verified_ns,
            })?;
        }
        Ok(())
    }

    fn close(self, mode: Mode, journal: &mut Journal<'_>) -> Result<()> {
        require(
            self.census.issuer_done
                && self.active.is_empty()
                && self.round_robin.is_empty()
                && self.task_received_indices == *self.census.received()
                && self.census.late().is_subset(&self.task_received_indices)
                && self
                    .activated_indices
                    .is_subset(&self.task_received_indices)
                && self.census.late().is_disjoint(&self.activated_indices),
            "V3_CONSUMER_CLOSE_CENSUS",
        )?;
        require(
            self.task_received_indices
                == self
                    .census
                    .late()
                    .union(&self.activated_indices)
                    .copied()
                    .collect(),
            "V3_CONSUMER_CLOSE_CENSUS",
        )?;
        let mut owner_activated = BTreeSet::new();
        for owner in self.owners.values() {
            require(
                owner
                    .activated_indices
                    .iter()
                    .all(|index| owner_activated.insert(*index))
                    && (mode == Mode::Cec || owner.receipts_retained.is_empty()),
                "V3_RECIPIENT_OWNER_CLOSE",
            )?;
        }
        require(
            owner_activated == self.activated_indices,
            "V3_RECIPIENT_OWNER_CLOSE",
        )?;
        for owner in self.owners.values() {
            journal.emit(Event::RecipientOwnerClosed {
                owner: owner.ordinal,
                activated_indices: owner.activated_indices.iter().copied().collect(),
                receipts_retained: owner.receipts_retained.iter().copied().collect(),
            })?;
        }
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn consume_v3(
    run: &Run,
    plan: &ConcurrentPlan,
    journal: &mut Journal<'_>,
    incoming: Receiver<PendingMessage>,
    snapshots: Receiver<SnapshotEnvelope>,
    mut snapshot: Snapshot,
    window: Window,
    origin: Instant,
    cancelled: &AtomicBool,
    done: &AtomicBool,
    complete: &[AtomicBool],
) -> Result<()> {
    require(
        plan.shared_recipient() && matches!(window.version, 3 | 5),
        "V3_CONSUMER_VERSION",
    )?;
    let mode = run.genesis.ledger().descriptor().mode();
    let mut consumer = V3Consumer::new(run, window, &snapshot, journal)?;
    loop {
        if cancelled.load(Ordering::SeqCst) {
            return Err(Failure("ROLE_CANCELLED"));
        }
        window.check_issuer_wait(ns(origin), consumer.census.issuer_done)?;
        while let Ok(message) = incoming.try_recv() {
            consumer.receive(message, run, journal, window, origin)?;
        }
        journal.active = None;
        match snapshots.try_recv() {
            Ok(envelope) => {
                require(
                    envelope.snapshot.height() > snapshot.height()
                        && envelope.snapshot.replay.blocks().iter().any(|block| {
                            block.height == snapshot.height()
                                && block.block_hash == snapshot.replay.native_tip()
                        }),
                    "SHARED_HISTORY_PREFIX_CHANGED",
                )?;
                consumer.apply_snapshot(run, &envelope.snapshot, journal)?;
                snapshot = envelope.snapshot;
                checked(envelope.acknowledged.try_send(()), "HISTORY_ACK_FAILED")?;
            }
            Err(TryRecvError::Empty | TryRecvError::Disconnected) => {}
        }
        if consumer.census.issuer_done && consumer.active.is_empty() {
            consumer.close(mode, journal)?;
            done.store(true, Ordering::SeqCst);
            journal.active = None;
            return Ok(());
        }
        let turns = consumer.round_robin.len();
        for _ in 0..turns {
            let index = consumer
                .round_robin
                .pop_front()
                .ok_or(Failure("OBSERVER_QUEUE_STATE"))?;
            journal.active = Some(index);
            let active_actions = consumer.active.len();
            let mut state = consumer
                .active
                .remove(&index)
                .ok_or(Failure("OBSERVER_QUEUE_STATE"))?;
            let owner_key = &run.plan.actions[index].recipient_config;
            let owner = consumer
                .owners
                .get_mut(owner_key)
                .ok_or(Failure("V3_RECIPIENT_OWNER_UNKNOWN"))?;
            let deadline = window.deadline(index)?;
            let outcome = if ns(origin) >= deadline {
                Some("TIMED_OUT")
            } else if state.polls >= run.plan.max_polls_per_action {
                Some("POLL_LIMIT")
            } else if ns(origin) < state.due {
                None
            } else {
                state.polls += 1;
                let started_ns = ns(origin);
                journal.emit(Event::ObserverTurn {
                    index,
                    poll: state.polls,
                    due_ns: state.due,
                    started_ns,
                    active_actions,
                    shared_height: snapshot.height(),
                })?;
                let ready = observe_turn(
                    run,
                    &mut state,
                    &mut owner.wallet,
                    None,
                    &snapshot,
                    journal,
                    origin,
                    deadline,
                )?;
                journal.emit(Event::Phase {
                    index: Some(index),
                    kind: "observer_turn",
                    started_ns,
                    finished_ns: ns(origin),
                    code: if ready { "COMPLETE" } else { "PENDING" },
                })?;
                if state
                    .marks
                    .get("final_verified")
                    .is_some_and(|at| *at <= deadline)
                {
                    complete[index].store(true, Ordering::SeqCst);
                }
                state.due = ns(origin).saturating_add(plan.artifact_poll_interval_ms * 1_000_000);
                journal.emit(Event::ObserverNextDue {
                    index,
                    due_ns: state.due,
                })?;
                if ready { Some("PASS") } else { None }
            };
            if let Some(outcome) = outcome {
                if mode == Mode::Cec && state.marks.contains_key("native_recipient_verified") {
                    require(state.receipt.is_some(), "V3_RECIPIENT_RECEIPT_JOIN")?;
                    owner.receipts_retained.insert(index);
                }
                journal.emit(Event::Outcome {
                    index,
                    outcome,
                    code: None,
                })?;
            } else {
                consumer.active.insert(index, state);
                consumer.round_robin.push_back(index);
            }
        }
        journal.active = None;
        window.check_issuer_wait(ns(origin), consumer.census.issuer_done)?;
        thread::sleep(TICK);
    }
}
