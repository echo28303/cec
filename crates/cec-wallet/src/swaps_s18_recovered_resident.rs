//! The recovered S18 resident uses destination-owned current custody. Shared
//! command dispatch retains the exact normal approval and original-ID rules.
use super::swaps_s09_resident::{Request, ResidentWallet};
use super::*;
use crate::{
    interactive_authority::{ActionPreview, Session, WireAuthorization},
    native_session_recovered_master::NativeRecoveredWallet,
    protected_master_recovery::ProtectedMasterRecovery,
    runtime_ipc::TypedRuntimeCommand,
};

struct RecoveredResident<'a> {
    wallet: &'a NativeRecoveredWallet,
    master: &'a ProtectedMasterRecovery,
    password: &'a [u8],
}
impl ResidentWallet for RecoveredResident<'_> {
    fn interaction_active(&self) -> bool {
        self.wallet.lifecycle_authority().active()
    }
    fn preview_command(
        &self,
        session: &Session,
        command: &TypedRuntimeCommand,
    ) -> crate::Result<ActionPreview> {
        self.wallet.preview_command(session, command)
    }
    fn approve(
        &self,
        session: &Session,
        preview: &ActionPreview,
    ) -> crate::Result<WireAuthorization> {
        self.wallet.approve(session, preview)
    }
    fn receipt(
        &self,
        run: &Run,
        n: usize,
        session: &Session,
        client: &RuntimeClient,
        request: &Request,
    ) -> Check<Value> {
        need(n == 1, "S18_RECOVERED_BOB_ONLY")?;
        super::swaps_s09_resident::recovered_receipt(
            run,
            self.wallet,
            self.master,
            self.password,
            session,
            client,
            request,
        )
    }
}

fn with_recovered(
    run: &Run,
    target: u64,
    history_target: Option<u64>,
    stop_label: &str,
    operation: impl FnOnce(&RecoveredResident<'_>, &Session, &RuntimeClient, Instant, Instant) -> Check,
) -> Check {
    need(
        run.swaps_s18_journey() && run.s18_restored_selected(),
        "S18_RECOVERED_RESIDENT_SCOPE",
    )?;
    let _source_denial = super::swaps_s18_recovery::source_denial(run)?;
    let phase_deadline = fees::phase_deadline()?;
    // The exact source-denied/private-PID handoff authenticates the original
    // controller pin, loss marker, boot and WORK cutoff before restored work.
    // Finite Sync/Discover uses the full recovered runtime too: the existing
    // observation-only mode refuses both commands. Require real readiness before
    // either runtime can inspect pending work or select a financial worker.
    let (deadline, ready) = native_ready_handoff()?.ok_or("S18_RECOVERED_NATIVE_READY_REQUIRED")?;
    need(
        deadline <= phase_deadline,
        "S18_RECOVERED_ORIGINAL_NATIVE_PARENT",
    )?;
    let _original_parent = cec_abci::pndr_transport::request_deadline_scope(deadline);
    let activated = super::swaps_s18_master::activate(run, target)?;
    let password = super::swaps_s18_master::password(run)?;
    let mut config = activated.config;
    config.history_target = history_target;
    let socket = config.socket.clone();
    let opened = Instant::now();
    let (mut wallet, session) = ck(
        NativeRecoveredWallet::open(
            &activated.master,
            super::swaps_s18_master::credential(&password),
            activated.owner,
        ),
        "S18_DESTINATION_CURRENT_OWNER_AUTHENTICATION",
    )?;
    let action = ck(
        wallet.recovered_start_preview(&session, &config, run.genesis.clone(), false, deadline),
        "S18_FRESH_RECOVERED_START_PREVIEW",
    )?;
    let approval = ck(
        wallet.approve_recovered_start(
            &activated.master,
            super::swaps_s18_master::credential(&password),
            &session,
            &action,
        ),
        "S18_EXPLICIT_RECOVERED_START_AUTHENTICATION",
    )?;
    ck(
        wallet.start_recovered_with_native_ready(
            &session,
            action,
            &approval,
            config,
            run.genesis.clone(),
            deadline,
            ready,
        ),
        "S18_CURRENT_RECOVERED_RESIDENT_START",
    )?;
    let result = (|| {
        let clients = run.s18_restored_owner().join("client");
        new_dir(&clients)?;
        let client = ck(
            wallet.client(&session, &socket, &clients),
            "S18_RECOVERED_MANAGED_CLIENT",
        )?;
        let host = RecoveredResident {
            wallet: &wallet,
            master: &activated.master,
            password: &password,
        };
        operation(&host, &session, &client, deadline, opened)
    })();
    let report =
        ck(wallet.lock(), "S18_RECOVERED_RESIDENT_LOCK")?.ok_or("S18_RECOVERED_STOP_REPORT")?;
    save(
        &run.root
            .join(format!("{}.json", run.unused_label(stop_label)?)),
        &report,
    )?;
    need(
        report.terminal_error.is_none() && report.unfinished_workers == 0,
        "S18_RECOVERED_RESIDENT_STOP_UNHEALTHY",
    )?;
    result
}

/// Finish the caller-selected authenticated cut through the current recovered
/// runtime before a snapshot cold-opens the durable destination head.
pub(super) fn observe(run: &Run, target: u64, label: &str) -> Check {
    need(
        target > 0 && super::swaps_s09_resident::valid_label(label),
        "S18_RECOVERED_INTAKE_TARGET_LABEL",
    )?;
    with_recovered(
        run,
        target,
        Some(target),
        &format!("{label}-stop"),
        |host, session, client, deadline, _| {
            Run::s09_authenticated_intake(host, session, client, 1, target, deadline)
        },
    )
}

pub(super) fn run(run: &Run, target: u64) -> Check {
    let socket = ck(
        crate::protected_recovered_owner::recovered_socket(&run.s18_restored_owner()),
        "S18_RECOVERED_SOCKET_SCOPE",
    )?;
    with_recovered(
        run,
        target,
        None,
        "s18-recovered-bob-stop",
        |host, session, client, deadline, opened| {
            let directory = run.root.join("resident-1");
            new_dir(&directory)?;
            let inbox = directory.join("inbox");
            new_dir(&inbox)?;
            let results = directory.join("results");
            new_dir(&results)?;
            let requests = directory.join("requests");
            new_dir(&requests)?;
            let mut sequence = 1u64;
            while results.join(format!("{sequence:06}.json")).exists() {
                sequence = sequence.checked_add(1).ok_or("S18_QUEUE_LIMIT")?;
            }
            save(
                &directory.join(format!("ready-{sequence:06}.json")),
                &json!({
                    "schema":"cec-swaps-s18-resident-ready-v1","owner":1,"next_sequence":sequence,
                    "managed_one_use_authority":true,"socket":socket,"recovered":true,
                    "cold_open_seconds":opened.elapsed().as_secs_f64(),"start_approval_is_not_claim_approval":true,
                }),
            )?;
            loop {
                need(
                    Instant::now() < deadline,
                    "S18_RECOVERED_RESIDENT_ORIGINAL_PARENT",
                )?;
                let path = inbox.join(format!("{sequence:06}.json"));
                if !path.exists() {
                    std::thread::sleep(Duration::from_millis(100));
                    continue;
                }
                let raw = read(&path, 262144)?;
                let request: Request =
                    ck(serde_json::from_slice(&raw), "S18_RECOVERED_REQUEST_CODEC")?;
                need(
                    request.schema == "cec-swaps-s18-resident-request-v1"
                        && request.sequence == sequence
                        && super::swaps_s09_resident::valid_label(&request.label),
                    "S18_RECOVERED_REQUEST_SCOPE",
                )?;
                let mut stop = false;
                let started = Instant::now();
                // New ProtectiveClaim admission reaches the same shared normal
                // dispatch: absent/denied approval never retains or delivers it.
                let response = match run
                    .s09_resident_command(1, host, session, client, &requests, &request, &mut stop)
                {
                    Ok(value) => json!({"ok":true,"result":value}),
                    Err(class) => json!({"ok":false,"error_class":class}),
                };
                save(
                    &results.join(format!("{sequence:06}.json")),
                    &json!({
                        "schema":"cec-swaps-s18-resident-result-v1","owner":1,"sequence":sequence,
                        "label":request.label,"request_sha256":hex::encode(Sha256::digest(&raw)),
                        "elapsed_ms":started.elapsed().as_millis(),"outcome":response,"recovered":true,
                    }),
                )?;
                if stop {
                    return Ok(());
                }
                sequence = sequence.checked_add(1).ok_or("S18_QUEUE_LIMIT")?;
            }
        },
    )
}
