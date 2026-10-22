//! Exact post18 continuation. Admission DATA cannot mint publication authority.
//! This route contains no payment submission or fallback to historical opens.
use super::*;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Admission {
    schema: String,
    pub(super) selected: ExactHistoryResume,
    pub(super) selected_committed_sha256: String,
    pub(super) pending: Option<ExactHistoryResume>,
    pair: [u8; 32],
    generation: u64,
    session: [u8; 32],
    original_work: PathBuf,
    retry_marker_sha256: String,
    retry_response_sha256: String,
    signed_projection_sha256: String,
    observation_result: PathBuf,
    observation_result_sha256: String,
    observed_statement_sha256: String,
    workorder_sha256: String,
    observation_runtime_sha256: String,
    #[serde(default)]
    private_resume: Option<PrivateResume>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PrivateResume {
    attempt_index: u32,
    attempt_id: String,
    target: ExactHistoryResume,
    prepared_intent_sha256: String,
    authenticated_receipt_sha256: String,
    reconciliation_sha256: String,
}

fn private_resume_work(c: &Config, a: &Admission) -> Check<Option<PathBuf>> {
    match (&*a.schema, &a.private_resume) {
        ("cec-pndr-s23-post18-completion-admission-v1", None) => Ok(None),
        ("cec-pndr-s23-post18-private-resume-admission-v1", Some(resume)) => {
            need(
                resume.attempt_index > 0
                    && resume.attempt_id == format!("storage-recovery-{:04}", resume.attempt_index)
                    && a.selected.directory == c.root.join("p/send/native-6")
                    && a.pending.is_none()
                    && resume.target.directory == c.root.join("p/send/native-7"),
                "S23_PRIVATE_RESUME_LAYOUT",
            )?;
            for pin in [
                &resume.target.statement_sha256,
                &resume.target.descriptor_sha256,
                &resume.target.archive_sha256,
                &resume.prepared_intent_sha256,
                &resume.authenticated_receipt_sha256,
                &resume.reconciliation_sha256,
            ] {
                id(pin)?;
            }
            Ok(Some(c.root.join(format!(
                "scenario-gated-completion-recovery-{:04}/wallet-completion",
                resume.attempt_index
            ))))
        }
        _ => Err("S23_PRIVATE_RESUME_SCHEMA"),
    }
}

pub(super) fn preflight(c: &Config) -> Check {
    if c.gated_completion.is_none() {
        return Ok(());
    }
    let phase = std::env::var("CEC_PNDR_S23_PHASE").map_err(|_| "S23_PHASE")?;
    preflight_phase(c, &phase)
}
fn preflight_phase(c: &Config, phase: &str) -> Check {
    let a = c.gated_completion.as_ref().ok_or("S23_GATED_REQUIRED")?;
    let private_work = private_resume_work(c, a)?;
    need(
        rescue_retained_complete(c)
            && c.lab_run == c.root.join("n")
            && c.coordinator == c.root.join("p/c.sock")
            && c.bootstrap_retained.is_some()
            && !c.selected4_completion
            && !c.selected_completion_tail
            && c.selected_history_resume.is_none()
            && c.exact_history_resume.is_none()
            && c.pending_history_resume.is_none()
            && c.completion_index == Some(19)
            && c.completion_work.as_deref() == Some(c.root.join("s23-completion-19").as_path())
            && a.original_work == c.root.join("s23-completion-12")
            && (private_work.is_some() || a.selected.directory == c.root.join("p/send/native-5"))
            && a.pending
                .as_ref()
                .is_none_or(|p| p.directory == c.root.join("p/send/native-6"))
            && a.pair != [0; 32]
            && a.generation == 1
            && a.session != [0; 32],
        "S23_GATED_LAYOUT",
    )?;
    need(
        matches!(phase, "preflight" | "complete_retained_submission"),
        "S23_GATED_PHASE",
    )?;
    scoped(&a.observation_result)?;
    need(
        a.observation_result.starts_with(c.root.join("control"))
            && !a.observation_result.starts_with(&a.original_work),
        "S23_GATED_OBSERVATION_LAYOUT",
    )?;
    for hash in [
        &a.selected_committed_sha256,
        &a.retry_marker_sha256,
        &a.retry_response_sha256,
        &a.signed_projection_sha256,
        &a.observation_result_sha256,
        &a.observed_statement_sha256,
        &a.workorder_sha256,
        &a.observation_runtime_sha256,
    ] {
        id(hash)?;
    }
    for candidate in std::iter::once(&a.selected).chain(a.pending.iter()) {
        for hash in [
            &candidate.statement_sha256,
            &candidate.descriptor_sha256,
            &candidate.archive_sha256,
        ] {
            id(hash)?;
        }
    }
    Ok(())
}

fn retry_bytes(a: &Admission) -> Check<Zeroizing<Vec<u8>>> {
    let marker = read_private(&a.original_work.join("retry-attempted"), 128)?;
    let response = read_private(&a.original_work.join("retry-response.json"), 4096)?;
    let projection = read_private(
        &a.original_work.join("signed-projection.json"),
        2 * 1024 * 1024,
    )?;
    retry_identity(a, &marker, &response, &projection)?;
    Ok(projection)
}
fn retry_identity(a: &Admission, marker: &[u8], response: &[u8], projection: &[u8]) -> Check {
    need(
        marker == b"S23_PHASE_COMPLETE\n"
            && digest(marker) == id(&a.retry_marker_sha256)?
            && digest(response) == id(&a.retry_response_sha256)?
            && digest(projection) == id(&a.signed_projection_sha256)?,
        "S23_GATED_ORIGINAL_RETRY_IDENTITY",
    )?;
    let value: serde_json::Value =
        serde_json::from_slice(response).map_err(|_| "S23_GATED_ORIGINAL_RETRY_RESPONSE")?;
    need(
        value.as_object().is_some_and(|o| o.len() == 4)
            && value["schema"] == "cec-pndr-s23-same-byte-retry-response-v1"
            && value["attempts"] == 1
            && value["response"] == "OK_HINT"
            && value["inclusion"] == "NOT_YET_VERIFIED",
        "S23_GATED_ORIGINAL_RETRY_RESPONSE",
    )?;
    projection_rows(projection)?;
    Ok(())
}
fn projection_rows(bytes: &[u8]) -> Check<Vec<serde_json::Value>> {
    serde_json::from_slice::<serde_json::Value>(bytes)
        .map_err(|_| "S23_GATED_PROJECTION")?
        .as_array()
        .filter(|v| v.len() == 7)
        .cloned()
        .ok_or("S23_GATED_PROJECTION")
}
fn same_obligation(original: &[u8], current: &[u8]) -> Check {
    let original = projection_rows(original)?;
    let current = projection_rows(current)?;
    need(
        original[1..6] == current[1..6],
        "S23_GATED_SIGNED_OBLIGATION",
    )
}
fn selected_statement(
    a: &Admission,
    b: &Bootstrap,
) -> Check<cec_core::pndr_publication::Committed> {
    let raw = read_private(
        &a.selected.directory.join("committed"),
        b.pair.capacity.max_body(),
    )?;
    need(
        digest(&raw) == id(&a.selected_committed_sha256)?,
        "S23_GATED_SELECTED_CERTIFICATE",
    )?;
    let certificate = recovery::committed(&raw, &b.pair)?;
    let statement = read_history_resume_pin(
        &a.selected,
        "statement",
        b.pair.capacity.max_statement(),
        &a.selected.statement_sha256,
    )?;
    let parsed =
        cec_core::pndr_publication::Statement::parse_for_capacity(&statement, b.pair.capacity)
            .map_err(|_| "S23_GATED_SELECTED_STATEMENT")?;
    selected_binding(a, &parsed, certificate.statement())?;
    let descriptor = read_history_resume_pin(
        &a.selected,
        "descriptor",
        24576,
        &a.selected.descriptor_sha256,
    )?;
    let archive = read_history_resume_pin(
        &a.selected,
        "archive",
        4 * 1024 * 1024,
        &a.selected.archive_sha256,
    )?;
    need(
        !descriptor.is_empty()
            && digest(&archive) == parsed.native.archive_digest
            && archive.len() as u64 == parsed.native.archive_length,
        "S23_GATED_SELECTED_ARCHIVE",
    )?;
    Ok(certificate)
}
fn selected_binding(
    a: &Admission,
    selected: &cec_core::pndr_publication::Statement,
    current: &cec_core::pndr_publication::Statement,
) -> Check {
    need(
        selected == current
            && selected.kind == PUBLISH
            && selected.native.command_kind == 2
            && selected.pair == a.pair
            && selected.generation == a.generation
            && selected.session == a.session
            && digest(
                &selected
                    .encode()
                    .map_err(|_| "S23_GATED_SELECTED_STATEMENT")?,
            ) == id(&a.observed_statement_sha256)?,
        "S23_GATED_CURRENT_BINDING",
    )
}
fn require_inclusion(applied: Option<(u64, u32)>) -> Check {
    need(
        applied.is_some(),
        "S23_GATED_INCLUSION_UNRESOLVED_NO_SUBMIT",
    )
}

fn observation_binding(a: &Admission, raw: &[u8]) -> Check {
    need(
        digest(raw) == id(&a.observation_result_sha256)?,
        "S23_GATED_OBSERVATION_PIN",
    )?;
    let value: serde_json::Value =
        serde_json::from_slice(raw).map_err(|_| "S23_GATED_OBSERVATION")?;
    let expected = serde_json::json!({
        "schema":"cec-pndr-s23-provider-observation-v1", "status":"PASS",
        "current_attempted":2,"observe_attempted":2,"current_returned":2,"observe_returned":2,
        "selected_entry":0,"branch":"SELECTED_PARENT", "pair":hex::encode(a.pair),
        "generation":a.generation,"session":hex::encode(a.session),
        "selected_statement_sha256":a.observed_statement_sha256,
        "workorder_sha256":a.workorder_sha256,"runtime_sha256":a.observation_runtime_sha256,
        "certificate_shared":true,"snapshots_authenticated":true,"contiguous_floors":true,
        "pending_zero":true,"ready":true,"wallet_open":0,"authority_attach":0,
        "provider_mutations":0,"native_roles":0,"application_retries":0
    });
    need(value == expected, "S23_GATED_OBSERVATION")
}

fn private_target_binding(
    parent: &cec_core::pndr_publication::Statement,
    target: &cec_core::pndr_publication::Statement,
) -> Check {
    need(
        target.kind == PUBLISH
            && target.native.command_kind == 1
            && target.pair == parent.pair
            && target.generation == parent.generation
            && target.session == parent.session
            && target.native.parent == parent.native.head
            && target.native.head != parent.native.head
            && target.native.public_record == parent.native.public_record
            && target.native.private_manifest != parent.native.private_manifest,
        "S23_PRIVATE_RESUME_TARGET",
    )
}

/// Bounded DATA association only. The original owner signature is checked under
/// the guarded lease below; enrolled open repeats the full native/archive/epoch
/// validator before publication. This parser grants no authority.
fn private_intent_binding(
    raw: &[u8],
    target: &NativeBinding,
    descriptor: &[u8],
    archive: &[u8],
) -> Check {
    const MAGIC: &[u8] = b"CEC-PNDR-PREPARED-PRIVATE-v1\0";
    fn take<'a>(raw: &'a [u8], pos: &mut usize, end: usize, n: usize) -> Check<&'a [u8]> {
        let next = pos.checked_add(n).ok_or("S23_PRIVATE_RESUME_INTENT")?;
        need(next <= end, "S23_PRIVATE_RESUME_INTENT")?;
        let bytes = &raw[*pos..next];
        *pos = next;
        Ok(bytes)
    }
    need(
        raw.starts_with(MAGIC) && raw.len() >= MAGIC.len() + 32 + 4 + 4 + 8 + 64,
        "S23_PRIVATE_RESUME_INTENT",
    )?;
    let end = raw.len() - 64;
    let mut pos = MAGIC.len() + 32; // Epoch is authenticated and checked by enrolled open.
    let n = u32::from_be_bytes(
        take(raw, &mut pos, end, 4)?
            .try_into()
            .map_err(|_| "S23_PRIVATE_RESUME_INTENT")?,
    ) as usize;
    need(n > 0 && n <= 4096, "S23_PRIVATE_RESUME_INTENT")?;
    need(
        digest(take(raw, &mut pos, end, n)?) == target.head,
        "S23_PRIVATE_RESUME_INTENT",
    )?;
    let n = u32::from_be_bytes(
        take(raw, &mut pos, end, 4)?
            .try_into()
            .map_err(|_| "S23_PRIVATE_RESUME_INTENT")?,
    ) as usize;
    need(
        n > 0 && n <= 24576 && take(raw, &mut pos, end, n)? == descriptor,
        "S23_PRIVATE_RESUME_INTENT",
    )?;
    let n = u64::from_be_bytes(
        take(raw, &mut pos, end, 8)?
            .try_into()
            .map_err(|_| "S23_PRIVATE_RESUME_INTENT")?,
    );
    need(
        n == archive.len() as u64
            && take(raw, &mut pos, end, archive.len())? == archive
            && pos == end
            && digest(archive) == target.archive_digest
            && n == target.archive_length,
        "S23_PRIVATE_RESUME_INTENT",
    )
}

fn complete_private_resume(
    c: &Config,
    a: &Admission,
    adapter: Adapter,
    native: Arc<cec_abci::pndr_publication::Authority>,
    mut receiver: Receiver,
    selected: &cec_core::pndr_publication::Statement,
    command: [u8; 32],
    wallet: [u8; 32],
    work: &Path,
    projection: &[u8],
    enrollment: &[u8],
) -> Check {
    let resume = a
        .private_resume
        .as_ref()
        .ok_or("S23_PRIVATE_RESUME_REQUIRED")?;
    let target_raw = read_history_resume_pin(
        &resume.target,
        "statement",
        CAPACITY.max_statement(),
        &resume.target.statement_sha256,
    )?;
    let target = cec_core::pndr_publication::Statement::parse_for_capacity(&target_raw, CAPACITY)
        .map_err(|_| "S23_PRIVATE_RESUME_TARGET")?;
    private_target_binding(selected, &target)?;
    need(
        read_private(&resume.target.directory.join("native-binding"), 201)?.as_slice()
            == target.native.encode()
            && digest(&read_private(
                &resume.target.directory.join("parent-committed"),
                CAPACITY.max_body(),
            )?) == id(&a.selected_committed_sha256)?
            && !resume
                .target
                .directory
                .join("committed")
                .try_exists()
                .map_err(|_| "S23_PRIVATE_RESUME_METADATA")?,
        "S23_PRIVATE_RESUME_TARGET",
    )?;
    let descriptor = read_history_resume_pin(
        &resume.target,
        "descriptor",
        24576,
        &resume.target.descriptor_sha256,
    )?;
    let archive = read_history_resume_pin(
        &resume.target,
        "archive",
        4 * 1024 * 1024,
        &resume.target.archive_sha256,
    )?;
    let owner = receiver.root.clone();
    let intent_path = owner.join("keyring").join(format!(
        "pndr-prepared-private-{}",
        hex::encode(selected.native.head)
    ));
    let intent = read_private(&intent_path, 4 * 1024 * 1024 + 32768)?;
    need(
        digest(&intent) == id(&resume.prepared_intent_sha256)?,
        "S23_PRIVATE_RESUME_INTENT_PIN",
    )?;
    private_intent_binding(&intent, &target.native, &descriptor, &archive)?;
    receiver
        .wallet
        .store
        .joint_head()
        .map_err(|_| "S23_PRIVATE_RESUME_HEAD")?
        .with_identity_reader(|file| {
            let mut secret = Zeroizing::new(Vec::new());
            Read::by_ref(file)
                .take(257)
                .read_to_end(&mut secret)
                .map_err(|_| cec_abci::joint_head::Error::Io)?;
            if cec_core::pndr_private_intent::verify(
                &secret,
                &intent[..intent.len() - 64],
                &intent[intent.len() - 64..],
            ) {
                Ok(())
            } else {
                Err(cec_abci::joint_head::Error::Corrupt)
            }
        })
        .map_err(|_| "S23_PRIVATE_RESUME_OWNER_INTENT")?;
    let source = c.root.join("s23-completion-19");
    let receipt = read_private(&source.join("authenticated-receipt"), 1024 * 1024)?;
    let reconciliation = read_private(&source.join("reconciliation.json"), 8192)?;
    need(
        digest(&receipt) == id(&resume.authenticated_receipt_sha256)?
            && digest(&reconciliation) == id(&resume.reconciliation_sha256)?,
        "S23_PRIVATE_RESUME_SAVED_PINS",
    )?;
    validate_saved_reconciliation(
        &source.join("reconciliation.json"),
        receiver.view.height(),
        true,
    )?;
    // This genuine native/receipt check happens BEFORE dropping the guarded
    // lease or calling the enrolled opener, which can finish provider mutation.
    authenticated_private_inclusion(
        &mut receiver,
        command,
        &adapter.f.genesis.crypto(),
        &receipt,
    )?;
    let outbox = receiver
        .wallet
        .store
        .pndr_outbox(&command)
        .map_err(|_| "S23_PRIVATE_RESUME_OUTBOX")?
        .ok_or("S23_PRIVATE_RESUME_OUTBOX")?;
    let public = receiver
        .wallet
        .store
        .joint_head()
        .map_err(|_| "S23_PRIVATE_RESUME_HEAD")?
        .public_record_hash()
        .map_err(|_| "S23_PRIVATE_RESUME_HEAD")?;
    let height = receiver.view.height();
    drop(receiver);
    // The controller retains exclusive continuation ownership across the lease
    // handoff. The maintained enrolled opener reauthenticates the owner intent,
    // original epoch, rooted private closure and complete protected archive.
    let mut receiver = reopen_publication(&adapter, owner, wallet, native)?;
    let head = receiver
        .wallet
        .store
        .joint_head()
        .map_err(|_| "S23_PRIVATE_RESUME_HEAD")?;
    let private = head
        .private_selection()
        .map_err(|_| "S23_PRIVATE_RESUME_HEAD")?;
    need(
        receiver.view.selection_hash() == target.native.head
            && receiver.view.height() == height
            && head
                .public_record_hash()
                .map_err(|_| "S23_PRIVATE_RESUME_HEAD")?
                == public
            && private.manifest_cipher_sha == target.native.private_manifest
            && private.source_selection_sha == selected.native.head,
        "S23_PRIVATE_RESUME_INSTALLED_TARGET",
    )?;
    let after = receiver
        .wallet
        .store
        .pndr_outbox(&command)
        .map_err(|_| "S23_PRIVATE_RESUME_OUTBOX")?
        .ok_or("S23_PRIVATE_RESUME_OUTBOX")?;
    need(
        after.tx == outbox.tx && after.bytes == outbox.bytes,
        "S23_PRIVATE_RESUME_EXACT_PAYMENT",
    )?;
    authenticated_private_inclusion(
        &mut receiver,
        command,
        &adapter.f.genesis.crypto(),
        &receipt,
    )?;
    let delivery = receiver
        .wallet
        .store
        .pndr_delivery_state(1)
        .map_err(|_| "S23_PRIVATE_RESUME_DELIVERY")?;
    let nf = delivery.nullifier.ok_or("S23_PRIVATE_RESUME_DELIVERY")?;
    write_private_new(&work.join("original-enrollment"), enrollment)?;
    let run = Run::private_transport(
        c.root.clone(),
        adapter,
        work.join("original-enrollment"),
        c.clock.clone(),
    );
    // No second atomic import, history install or publication is constructed.
    selected4_change_accounting(&run, &mut receiver, command, 1, nf)?;
    retain_exact(&work.join("signed-projection.json"), projection)?;
    retain_exact(&work.join("reconciliation.json"), &reconciliation)?;
    retain_exact(&work.join("authenticated-receipt"), &receipt)?;
    finish_atomic_completion_evidence(&mut receiver, command, work)
}

pub(super) fn complete(c: &Config) -> Check {
    preflight(c)?;
    let a = c.gated_completion.as_ref().ok_or("S23_GATED_REQUIRED")?;
    let _scope = c
        .selected_deadline(21600)?
        .map(protect::coordinator_request_scope);
    let deadline =
        protect::coordinator_parent_deadline().ok_or("S23_SCENARIO_DEADLINE_REQUIRED")?;
    // Before guarded wallet opening: exact original retry evidence is mandatory.
    // Its absence is never interpreted as authority to submit again.
    let original_projection = retry_bytes(a)?;
    let observation = read_private(&a.observation_result, 65536)?;
    observation_binding(a, &observation)?;
    let original_work = c
        .completion_work
        .as_deref()
        .ok_or("S23_COMPLETION_WORK_REQUIRED")?;
    let private_work = private_resume_work(c, a)?;
    let work = private_work.as_deref().unwrap_or(original_work);
    // An interrupted successor is a consumed invocation, not resumable by this
    // command. The bounded controller owns the single debit independently.
    // The controller may precreate only this exact private empty child after
    // reservation, so the wallet needs no writable capture/output parent mount.
    phase_work(work)?;
    let adapter = c.adapter(false)?;
    let b = c.open_original(work, &adapter.f.genesis, 1)?;
    require_original_files(&adapter, &b)?;
    need(
        b.pair.identity().map_err(|_| "S23_GATED_PAIR")? == a.pair,
        "S23_GATED_PAIR",
    )?;
    let selection = b.selection(&adapter.f.genesis)?;
    let selected = selected_statement(a, &b)?;
    // Discovery validates both certificates and a complete contiguous signature
    // history. Activation below additionally challenges current fencing. No
    // renamed config label or saved public result grants a writer capability.
    let discovered = recovery::discover(&c.coordinator, &b.pair)?;
    selected_binding(a, selected.statement(), discovered.current.statement())?;
    let retained = c
        .bootstrap_retained
        .as_ref()
        .ok_or("S23_RETAINED_BOOTSTRAP_MODE")?;
    let pin_raw = read_private(&retained.evidence.join("expected-pin.json"), 32768)?;
    let baseline = read_private(
        &retained.evidence.join("financial-projection.json"),
        2 * 1024 * 1024,
    )?;
    retained_evidence_hashes(retained, &pin_raw, &baseline)?;
    let pin: BootstrapPin = serde_json::from_slice(&pin_raw).map_err(|_| "S23_GATED_PIN")?;
    let original_raw = read_private(&retained.certificate, b.pair.capacity.max_body())?;
    let original_cert = recovery::committed(&original_raw, &b.pair)?;
    need(
        pin.schema == "cec-pndr-s23-retained-bootstrap-v1"
            && pin.pair == a.pair
            && pin.generation == a.generation
            && pin.session == a.session
            && pin.wallet.as_slice() == &b.pair.original[128..]
            && pin.certificate_sha256 == digest(&original_raw)
            && pin.original_payload_sha256
                == digest(&read_private(
                    &retained.evidence.join("original-payload"),
                    32595,
                )?)
            && pin.carrier_sha256 == digest(&read_private(&c.carrier, 65536)?)
            && pin.selection_sha256 == digest(selection.durable_pin())
            && pin.projection_sha256 == digest(&baseline)
            && discovered
                .history
                .iter()
                .any(|h| h.statement() == original_cert.statement())
            && discovered
                .history
                .iter()
                .any(|h| h.statement() == selected.statement()),
        "S23_GATED_PIN",
    )?;
    completion_descendant(
        &selected.statement().native,
        &discovered.history,
        &original_cert.statement().native,
    )?;
    same_obligation(&baseline, &original_projection)?;
    retry_bytes(a)?;
    // Guarded open takes a lock and syncs selected directories; it cannot run
    // resume_private_publication. Ordinary publication opening is forbidden.
    let mut receiver = reopen_guarded(&adapter, adapter.owner(1), pin.wallet)?;
    let head = receiver
        .wallet
        .store
        .joint_head()
        .map_err(|_| "S23_GATED_HEAD")?;
    let private = head.private_selection().map_err(|_| "S23_GATED_HEAD")?;
    let mut native_command = b"CEC-PNDR-NATIVE-SELECT-v1\0".to_vec();
    native_command.extend(selected.statement().native.parent);
    native_command.extend(selected.statement().native.private_manifest);
    native_command.extend(selected.statement().native.public_record);
    native_command.push(selected.statement().native.command_kind);
    need(
        receiver.view.selection_hash() == selected.statement().native.head
            && private.manifest_cipher_sha == selected.statement().native.private_manifest
            && private.source_selection_sha == selected.statement().native.parent
            && head.public_record_hash().map_err(|_| "S23_GATED_HEAD")?
                == selected.statement().native.public_record
            && digest(&native_command) == selected.statement().native.command,
        "S23_GATED_LOCAL_BINDING",
    )?;
    let wallet_generation = receiver.wallet.store.generation();
    let current_projection =
        crate::wallet_store::pndr_recovery::selected_signed_projection_diagnosed(
            &mut receiver.wallet.store,
            receiver.view.selection_hash(),
            wallet_generation,
            pin.command,
        )
        .map_err(|_| "S23_GATED_SIGNED_PROJECTION")?;
    same_obligation(&original_projection, &current_projection)?;
    let outbox = receiver
        .wallet
        .store
        .pndr_outbox(&pin.command)
        .map_err(|_| "S23_GATED_OUTBOX")?
        .ok_or("S23_GATED_OUTBOX")?;
    need(outbox.tx == pin.tx, "S23_GATED_EXACT_PAYMENT")?;
    let verifier_root = work.join("gated-verifier");
    new_dir(&verifier_root)?;
    let (path, hash) = c.role("archive_verifier")?;
    let native = Arc::new(
        cec_abci::pndr_publication::Authority::connect(
            b.pair.clone(),
            a.generation,
            a.session,
            recovery::floors(&discovered.current)?,
            Arc::new(
                cec_abci::pndr_transport::UnixTransport::new_for_capacity(
                    &c.coordinator,
                    b.pair.capacity,
                )
                .map_err(|_| "S23_GATED_TRANSPORT")?,
            ),
            Arc::new(
                cec_abci::pndr_archive::Verifier::pin(path, hash, &verifier_root, 60)
                    .map_err(|_| "S23_GATED_VERIFIER")?,
            ),
        )
        .map_err(|_| "S23_GATED_AUTHORITY")?,
    );
    if a.private_resume.is_some() {
        return complete_private_resume(
            c,
            a,
            adapter,
            native,
            receiver,
            selected.statement(),
            pin.command,
            pin.wallet,
            work,
            &original_projection,
            &b.enrollment,
        );
    }
    retry_bytes(a)?;
    activate_selected_sender(&mut receiver, &native, "S23_GATED_ACTIVATION")?;
    let after_activation =
        crate::wallet_store::pndr_recovery::selected_signed_projection_diagnosed(
            &mut receiver.wallet.store,
            receiver.view.selection_hash(),
            wallet_generation,
            pin.command,
        )
        .map_err(|_| "S23_GATED_ACTIVATION_PROJECTION")?;
    need(
        after_activation == current_projection,
        "S23_GATED_ACTIVATION_CHANGED",
    )?;
    // Authority attachment may persist authenticated floors, but does not
    // publish/install a candidate. Every mutation boundary repeats retry pins.
    let pages = receiver.root.join("public-pages");
    if a.pending.is_none() {
        // The selected-only branch cannot skip the retained exact candidate by
        // constructing a new history publication for an unresolved obligation.
        require_inclusion(
            receiver
                .view
                .applied(&outbox.tx)
                .map_err(|_| "S23_GATED_APPLIED")?,
        )?;
    }
    if let Some(pending) = &a.pending {
        let audit = work.join("gated-pending-history");
        new_dir(&audit)?;
        let target = retained_history_candidate(
            c,
            &adapter,
            &b,
            &mut receiver.wallet.store,
            &audit,
            pending,
            true,
        )?;
        let replay_deadline = deadline.min(Instant::now() + Duration::from_secs(1800));
        let mut completed = cec_abci::incremental::begin_suffix(
            &adapter.f.genesis,
            receiver
                .wallet
                .store
                .joint_head()
                .map_err(|_| "S23_GATED_HEAD")?,
            &pages,
        )
        .and_then(|builder| {
            builder.replay_with_cancel(
                &adapter.f.genesis,
                &pages,
                &adapter.f.helper,
                &adapter.engine,
                &adapter.blocks,
                target.height(),
                Arc::new(AtomicBool::new(false)),
                replay_deadline,
            )
        })
        .map_err(|_| "S23_GATED_SIGNED_REPLAY")?;
        // A finite prefix without this exact tx never reaches candidate staging,
        // terminal row mutation or provider publication. There is no submit path.
        require_inclusion(
            completed
                .applied(&outbox.tx)
                .map_err(|_| "S23_GATED_APPLIED")?,
        )?;
        retry_bytes(a)?;
        receiver.view = crate::pndr_import_history::resume_retained_history_completed(
            &mut receiver.wallet,
            &adapter.f.genesis,
            &pages,
            target,
            completed,
            replay_deadline,
        )
        .map_err(|_| "S23_GATED_REPLAY_OR_INSTALL")?;
        let expected_head = receiver.view.selection_hash();
        let root = receiver.root.clone();
        drop(receiver);
        retry_bytes(a)?;
        receiver = reopen_guarded(&adapter, root, pin.wallet)?;
        need(
            receiver.view.selection_hash() == expected_head,
            "S23_GATED_PENDING_DISK_REOPEN",
        )?;
        activate_selected_sender(&mut receiver, &native, "S23_GATED_PENDING_REOPEN_AUTHORITY")?;
    }
    let run = Run::private_transport(
        c.root.clone(),
        adapter,
        work.join("original-enrollment"),
        c.clock.clone(),
    );
    write_private_new(&work.join("original-enrollment"), &b.enrollment)?;
    let (status_hint, status_api_code) = completion_status_hint(
        selection
            .post_until(
                &cec_api::Request::GetPaymentStatus {
                    tx_id_hex: hex::encode(outbox.tx),
                },
                1024 * 1024,
                Duration::from_secs(30),
                deadline,
            )
            .and_then(cec_api::Response::into_result),
        outbox.tx,
    );
    // Both admitted branches already proved this exact original inclusion.
    // A missing selected receipt position is a stop, never a reason to chase a
    // new tip or construct a replacement history publication.
    retry_bytes(a)?;
    require_inclusion(
        receiver
            .view
            .applied(&outbox.tx)
            .map_err(|_| "S23_GATED_APPLIED")?,
    )?;
    retry_bytes(a)?;
    let unchanged = receiver
        .wallet
        .store
        .pndr_outbox(&pin.command)
        .map_err(|_| "S23_GATED_OUTBOX")?
        .ok_or("S23_GATED_OUTBOX")?;
    need(
        unchanged.tx == outbox.tx && unchanged.bytes == outbox.bytes,
        "S23_GATED_EXACT_PAYMENT",
    )?;
    write_private_new(&work.join("signed-projection.json"), &original_projection)?;
    write_private_new(
        &work.join("reconciliation.json"),
        &serde_json::to_vec(&serde_json::json!({
            "schema":"cec-pndr-s23-submit-reconciliation-v1", "history_authenticated":true,
            "observed_height":receiver.view.height(), "exact_payment_applied":true,
            "prior_exposure":"UNKNOWN", "submission_attempted":false,
        "status_hint":status_hint,
        "status_api_code":status_api_code.map_or_else(|| "UNKNOWN".to_owned(), |code| code.to_string())
        }))
        .map_err(|_| "S23_GATED_RECONCILIATION")?,
    )?;
    finish_private_inclusion(&run, &selection, &mut receiver, pin.command, work, true)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn admission() -> Admission {
        serde_json::from_value(admission_json()).unwrap()
    }
    fn admission_json() -> serde_json::Value {
        let root = Path::new(RESCUE_SCOPE);
        let candidate = |ordinal| {
            serde_json::json!({"directory":root.join(format!("p/send/native-{ordinal}")),
            "statement_sha256":"11".repeat(32),"descriptor_sha256":"22".repeat(32),"archive_sha256":"33".repeat(32)})
        };
        serde_json::json!({"schema":"cec-pndr-s23-post18-completion-admission-v1",
            "selected":candidate(5),"selected_committed_sha256":"44".repeat(32),"pending":candidate(6),
            "pair":([1;32].to_vec()),"generation":1,"session":([2;32].to_vec()),
            "original_work":root.join("s23-completion-12"),
            "retry_marker_sha256":"55".repeat(32),"retry_response_sha256":"66".repeat(32),
            "signed_projection_sha256":"77".repeat(32),
            "observation_result":root.join("control/gated/observed.json"),
            "observation_result_sha256":"88".repeat(32),"observed_statement_sha256":"99".repeat(32),
            "workorder_sha256":"aa".repeat(32),"observation_runtime_sha256":"bb".repeat(32)})
    }
    fn config() -> serde_json::Value {
        let root = Path::new(RESCUE_SCOPE);
        serde_json::json!({"schema":"cec-pndr-s23-adapter-v1", "root":root,"lab_run":root.join("n"),
            "source":root,"cases":root.join("devices"),"providers":root.join("p"),"factors":root.join("originals"),
            "blocks":root.join("public/wallet-blocks"),"engine_genesis":root.join("engine"),
            "engine_sha256_hex":"11".repeat(32),"config_sha256_hex":"22".repeat(32),"clock":root.join("clock"),
            "coordinator":root.join("p/c.sock"),"carrier":root.join("originals/transport.carrier"),
            "cold_destination":root.join("r"),"flow_work":root.join("s23-flow-17"),
            "completion_work":root.join("s23-completion-19"),"completion_index":19,
            "bootstrap_retained":{"certificate":root.join("control/cert"),"evidence":root.join("control/bootstrap-retained-07")},
            "gated_completion":admission_json(),"roles":{}})
    }
    fn private_config() -> serde_json::Value {
        let mut c = config();
        let a = &mut c["gated_completion"];
        a["schema"] = serde_json::json!("cec-pndr-s23-post18-private-resume-admission-v1");
        a["selected"]["directory"] =
            serde_json::json!(Path::new(RESCUE_SCOPE).join("p/send/native-6"));
        a["pending"] = serde_json::Value::Null;
        a["private_resume"] = serde_json::json!({
            "attempt_index":6,"attempt_id":"storage-recovery-0006",
            "target":{"directory":Path::new(RESCUE_SCOPE).join("p/send/native-7"),
                "statement_sha256":"11".repeat(32),"descriptor_sha256":"22".repeat(32),
                "archive_sha256":"33".repeat(32)},
            "prepared_intent_sha256":"44".repeat(32),"authenticated_receipt_sha256":"55".repeat(32),
            "reconciliation_sha256":"66".repeat(32)});
        c
    }
    #[test]
    fn private_resume_requires_exact_schema_six_to_seven_and_fresh_attempt_work() {
        let value = private_config();
        let c: Config = serde_json::from_value(value.clone()).unwrap();
        preflight_phase(&c, "complete_retained_submission").unwrap();
        assert_eq!(
            private_resume_work(&c, c.gated_completion.as_ref().unwrap()).unwrap(),
            Some(
                Path::new(RESCUE_SCOPE)
                    .join("scenario-gated-completion-recovery-0006/wallet-completion")
            )
        );
        for mutation in 0..9 {
            let mut changed = value.clone();
            let a = &mut changed["gated_completion"];
            match mutation {
                0 => a["schema"] = serde_json::json!("cec-pndr-s23-post18-completion-admission-v1"),
                1 => a["private_resume"]["attempt_index"] = serde_json::json!(0),
                2 => a["private_resume"]["attempt_id"] = serde_json::json!("storage-recovery-6"),
                3 => {
                    a["private_resume"]["target"]["directory"] =
                        serde_json::json!(Path::new(RESCUE_SCOPE).join("p/send/native-8"))
                }
                4 => {
                    a["selected"]["directory"] =
                        serde_json::json!(Path::new(RESCUE_SCOPE).join("p/send/native-5"))
                }
                5 => a["pending"] = admission_json()["pending"].clone(),
                6 => a["private_resume"]["prepared_intent_sha256"] = serde_json::json!("invalid"),
                7 => a["private_resume"] = serde_json::Value::Null,
                _ => {
                    changed["completion_work"] =
                        serde_json::json!(Path::new(RESCUE_SCOPE).join("s23-completion-20"))
                }
            }
            assert!(
                preflight_phase(
                    &serde_json::from_value(changed).unwrap(),
                    "complete_retained_submission"
                )
                .is_err(),
                "mutation {mutation}"
            );
        }
        let mut unknown = value;
        unknown["gated_completion"]["private_resume"]["fallback"] = serde_json::json!(true);
        assert!(serde_json::from_value::<Config>(unknown).is_err());
    }
    #[test]
    fn private_intent_data_must_bind_exact_head_descriptor_archive_and_kind() {
        let archive = b"retained-private-archive";
        let descriptor = b"retained-descriptor";
        let head = b"retained-native7-head";
        let target = NativeBinding {
            parent: [1; 32],
            head: digest(head),
            private_manifest: [2; 32],
            public_record: [3; 32],
            command: [4; 32],
            command_kind: 1,
            archive_digest: digest(archive),
            archive_length: archive.len() as u64,
        };
        let mut intent = b"CEC-PNDR-PREPARED-PRIVATE-v1\0".to_vec();
        intent.extend([5; 32]);
        intent.extend((head.len() as u32).to_be_bytes());
        intent.extend(head);
        intent.extend((descriptor.len() as u32).to_be_bytes());
        intent.extend(descriptor);
        intent.extend((archive.len() as u64).to_be_bytes());
        intent.extend(archive);
        intent.extend([6; 64]); // DATA parser never treats this tag as authentication.
        private_intent_binding(&intent, &target, descriptor, archive).unwrap();
        for mutation in 0..5 {
            let mut raw = intent.clone();
            match mutation {
                0 => raw[0] ^= 1,
                1 => raw.truncate(raw.len() - 1),
                2 => raw.insert(raw.len() - 64, 0),
                3 => raw[b"CEC-PNDR-PREPARED-PRIVATE-v1\0".len() + 32 + 4] ^= 1,
                _ => raw[b"CEC-PNDR-PREPARED-PRIVATE-v1\0".len() + 32..][..4]
                    .copy_from_slice(&u32::MAX.to_be_bytes()),
            }
            assert!(
                private_intent_binding(&raw, &target, descriptor, archive).is_err(),
                "mutation {mutation}"
            );
        }
        assert!(private_intent_binding(&intent, &target, b"other-descriptor", archive).is_err());
        assert!(private_intent_binding(&intent, &target, descriptor, b"other-archive").is_err());
    }
    #[test]
    fn gated_completion_exact_layout_rejects_historical_labels_and_extra_debit() {
        let value = config();
        preflight_phase(
            &serde_json::from_value(value.clone()).unwrap(),
            "complete_retained_submission",
        )
        .unwrap();
        for (key, wrong) in [
            ("completion_index", serde_json::json!(20)),
            ("selected4_completion", serde_json::json!(true)),
            ("selected_completion_tail", serde_json::json!(true)),
        ] {
            let mut changed = value.clone();
            changed[key] = wrong;
            assert!(
                preflight_phase(
                    &serde_json::from_value(changed).unwrap(),
                    "complete_retained_submission"
                )
                .is_err(),
                "{key}"
            );
        }
        for (section, directory) in [
            ("selected", "p/send/native-4"),
            ("pending", "p/send/native-5"),
            ("pending", "p/send/native-7"),
            ("pending", "p/send/native-6/../native-6"),
        ] {
            let mut changed = value.clone();
            changed["gated_completion"][section]["directory"] =
                serde_json::json!(Path::new(RESCUE_SCOPE).join(directory));
            assert!(
                preflight_phase(
                    &serde_json::from_value(changed).unwrap(),
                    "complete_retained_submission"
                )
                .is_err()
            );
        }
        for phase in [
            "receive",
            "cold",
            "verify_selected_history_candidate",
            "probe_selected_history_scope",
        ] {
            assert!(
                preflight_phase(&serde_json::from_value(value.clone()).unwrap(), phase).is_err()
            );
        }
        let mut selected_only = value;
        selected_only["gated_completion"]["pending"] = serde_json::Value::Null;
        preflight_phase(
            &serde_json::from_value(selected_only).unwrap(),
            "complete_retained_submission",
        )
        .unwrap();
    }
    #[test]
    fn gated_completion_retry_is_irrevocable_even_when_response_is_missing_or_changed() {
        let mut a = admission();
        let marker = b"S23_PHASE_COMPLETE\n";
        let response = br#"{"schema":"cec-pndr-s23-same-byte-retry-response-v1","attempts":1,"response":"OK_HINT","inclusion":"NOT_YET_VERIFIED"}"#;
        let projection = br#"[0,1,2,3,4,5,6]"#;
        a.retry_marker_sha256 = hex::encode(digest(marker));
        a.retry_response_sha256 = hex::encode(digest(response));
        a.signed_projection_sha256 = hex::encode(digest(projection));
        retry_identity(&a, marker, response, projection).unwrap();
        for (m, r, p) in [
            (&b""[..], &response[..], &projection[..]),
            (&marker[..], &b""[..], &projection[..]),
            (&marker[..], &response[..], &b"[]"[..]),
            (&marker[..], &b"{}"[..], &projection[..]),
        ] {
            assert!(retry_identity(&a, m, r, p).is_err());
        }
        let changed = br#"{"schema":"cec-pndr-s23-same-byte-retry-response-v1","attempts":0,"response":"OK_HINT","inclusion":"NOT_YET_VERIFIED"}"#;
        a.retry_response_sha256 = hex::encode(digest(changed));
        assert_eq!(
            retry_identity(&a, marker, changed, projection),
            Err("S23_GATED_ORIGINAL_RETRY_RESPONSE")
        );
    }
    #[test]
    fn gated_completion_requires_authentic_inclusion_and_exact_signed_rows() {
        assert_eq!(
            require_inclusion(None),
            Err("S23_GATED_INCLUSION_UNRESOLVED_NO_SUBMIT")
        );
        require_inclusion(Some((2016, 0))).unwrap();
        same_obligation(b"[0,1,2,3,4,5,6]", b"[7,1,2,3,4,5,8]").unwrap();
        for changed in [
            b"[0,1,2,3,4,9,6]".as_slice(),
            b"[0,1,2,9,4,5,6]".as_slice(),
            b"[]",
        ] {
            assert!(same_obligation(b"[0,1,2,3,4,5,6]", changed).is_err());
        }
    }
    #[test]
    fn gated_completion_observation_links_exact_identity_counts_and_owner_lineage() {
        let mut a = admission();
        let value = serde_json::json!({
            "schema":"cec-pndr-s23-provider-observation-v1","status":"PASS",
            "current_attempted":2,"observe_attempted":2,"current_returned":2,"observe_returned":2,
            "selected_entry":0,"branch":"SELECTED_PARENT","pair":hex::encode(a.pair),
            "generation":a.generation,"session":hex::encode(a.session),
            "selected_statement_sha256":a.observed_statement_sha256,
            "workorder_sha256":a.workorder_sha256,"runtime_sha256":a.observation_runtime_sha256,
            "certificate_shared":true,"snapshots_authenticated":true,"contiguous_floors":true,
            "pending_zero":true,"ready":true,"wallet_open":0,"authority_attach":0,
            "provider_mutations":0,"native_roles":0,"application_retries":0});
        let raw = serde_json::to_vec(&value).unwrap();
        a.observation_result_sha256 = hex::encode(digest(&raw));
        observation_binding(&a, &raw).unwrap();
        for (key, wrong) in [
            ("branch", serde_json::json!("EXACT_TARGET")),
            ("pair", serde_json::json!("ff".repeat(32))),
            ("session", serde_json::json!("ff".repeat(32))),
            ("generation", serde_json::json!(2)),
            ("workorder_sha256", serde_json::json!("ff".repeat(32))),
            (
                "selected_statement_sha256",
                serde_json::json!("ff".repeat(32)),
            ),
            ("observe_returned", serde_json::json!(1)),
            ("wallet_open", serde_json::json!(1)),
            ("extra", serde_json::json!(true)),
        ] {
            let mut changed = value.clone();
            changed[key] = wrong;
            let raw = serde_json::to_vec(&changed).unwrap();
            a.observation_result_sha256 = hex::encode(digest(&raw));
            assert_eq!(
                observation_binding(&a, &raw),
                Err("S23_GATED_OBSERVATION"),
                "{key}"
            );
        }
    }
    #[test]
    fn gated_completion_current_binding_rejects_wrong_parent_candidate_and_epoch() {
        use cec_core::pndr_publication::{Closure, Statement};
        let mut a = admission();
        let statement = Statement {
            capacity: CAPACITY,
            pair: a.pair,
            request: [3; 32],
            kind: PUBLISH,
            generation: a.generation,
            session: a.session,
            native: NativeBinding {
                parent: [4; 32],
                head: [5; 32],
                private_manifest: [6; 32],
                public_record: [7; 32],
                command: [8; 32],
                command_kind: 2,
                archive_digest: [9; 32],
                archive_length: 1,
            },
            intents: [[1; 140], [2; 140]],
            closure: [0usize, 1].map(|i| Closure {
                root: [i as u8 + 1; 140],
                members: vec![[i as u8 + 1; 140]],
                sets: vec![[i as u8 + 1; 64]],
            }),
            expected: [[0; 112]; 2],
            next_session: [0; 32],
            next_grants: [[0; 32]; 2],
        };
        a.observed_statement_sha256 = hex::encode(digest(&statement.encode().unwrap()));
        selected_binding(&a, &statement, &statement).unwrap();
        let mut private_target = statement.clone();
        private_target.native.parent = statement.native.head;
        private_target.native.head = [20; 32];
        private_target.native.private_manifest = [21; 32];
        private_target.native.command_kind = 1;
        private_target_binding(&statement, &private_target).unwrap();
        for field in 0..6 {
            let mut wrong = private_target.clone();
            match field {
                0 => wrong.native.parent = [22; 32],
                1 => wrong.native.command_kind = 2,
                2 => wrong.native.public_record = [22; 32],
                3 => wrong.generation += 1,
                4 => wrong.session = [22; 32],
                _ => wrong.native.private_manifest = statement.native.private_manifest,
            }
            assert!(private_target_binding(&statement, &wrong).is_err());
        }
        for field in 0..5 {
            let mut changed = statement.clone();
            match field {
                0 => changed.native.parent = [10; 32],
                1 => changed.native.head = [10; 32],
                2 => changed.generation += 1,
                3 => changed.session = [10; 32],
                _ => changed.pair = [10; 32],
            }
            assert!(selected_binding(&a, &statement, &changed).is_err());
            assert!(selected_binding(&a, &changed, &changed).is_err());
        }
    }
}
