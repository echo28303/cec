//! Read-only evidence from the one isolated S25 source and stopped recovery.
use super::*;
use crate::{
    catalog_client::{self, CatalogClient, UnixTransport as CatalogTransport},
    native_restore_staging::RestoreOpening,
    pndr_owner_restore,
    pndr_owner_runtime::PinnedFile,
    pndr_owner_setup::SetupEnvironment,
    pndr_recovery_kit::KitTrust,
    protected_recovered_owner::{self, RecoveryProgressState},
    protected_setup::SelectedOwner,
    receiver_endpoint::Evidence,
    wallet_store::WalletStore,
    wallet_v2::WalletV2,
};
use cec_abci::{
    incremental::VerifiedIncremental,
    joint_head::{Context, OpenedJointHead},
    observer::VerifiedReplay,
    pndr_archive::Verifier,
    pndr_publication::{self as native_publication, Authority, Floor, Transport},
    pndr_transport::{ArchiveCodec, UnixTransport},
};
use cec_core::{
    pndr_publication::{self as publication, Committed, Pair},
    pndr_wallet_gui_s25_binding as s25,
};
use serde_json::{Value, json};
use std::time::{Duration, Instant};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SourceWriter {
    schema: String,
    original_sha256: String,
    financial_head: String,
    publication_statement: String,
    publication_records: [String; 5],
}

fn read(path: &Path, max: usize) -> Result<Zeroizing<Vec<u8>>> {
    crate::secret_store::read_private(path, max).map(Zeroizing::new)
}

fn id(text: &str) -> Result<Id> {
    let value = cec_api::id(text).map_err(refused)?;
    require(hex::encode(value) == text && value != [0; 32])?;
    Ok(value)
}

fn pinned(path: &Path, expected: &str) -> Result<Zeroizing<Vec<u8>>> {
    let bytes = read(path, 256 * 1024)?;
    require(hash(&bytes) == id(expected)?)?;
    Ok(bytes)
}

fn object(path: &Path, expected: &str) -> Result<Value> {
    serde_json::from_slice(&pinned(path, expected)?).map_err(refused)
}

fn field<'a>(value: &'a Value, name: &str) -> Result<&'a str> {
    value[name].as_str().ok_or(WalletError::Artifact)
}

fn fixture_binding(env: &SetupEnvironment<'_>) -> Result<cec_core::pndr_p6_binding::Binding> {
    let descriptor = env.genesis.ledger().descriptor();
    let permit = descriptor
        .local_pndr_authorization()
        .ok_or(WalletError::Network)?;
    require(
        descriptor.dpos_s06_local()
            && descriptor.network_admission_allowed()
            && env.history_blocks == Path::new(s25::RUN_ROOT).join("history"),
    )?;
    s25::verify_manifest(permit.manifest()).map_err(refused)
}

/// This qualification helper intentionally implements only publication reads.
struct PublicationReadOnly(UnixTransport);

impl Transport for PublicationReadOnly {
    fn observe(
        &self,
        challenge: Id,
        floors: [Floor; 2],
    ) -> [native_publication::Result<native_publication::Observation>; 2] {
        self.0.observe(challenge, floors)
    }

    fn current_publication(&self) -> native_publication::Result<native_publication::Publication> {
        self.0.current_publication()
    }

    fn publish(
        &self,
        _: &publication::NativeBinding,
        _: &[u8],
        _: &[u8],
    ) -> native_publication::Result<native_publication::Publication> {
        Err(native_publication::Error::Guarded)
    }
}

fn reader(
    env: &SetupEnvironment<'_>,
    evidence: &Evidence,
    pair: &Pair,
) -> Result<Arc<PublicationReadOnly>> {
    let transport = evidence
        .owner_transport(
            Path::new(s25::COORDINATOR),
            pair.capacity,
            ArchiveCodec::DposI5LocalV1,
            Some(&env.genesis),
        )
        .map_err(refused)?;
    Ok(Arc::new(PublicationReadOnly(transport)))
}

fn authenticate_certificate(
    pair: &Pair,
    raw: &native_publication::Publication,
) -> Result<Committed> {
    let statement = publication::Statement::parse_for_capacity(&raw.statement, pair.capacity)
        .map_err(refused)?;
    let records = std::array::from_fn(|index| raw.records[index].as_slice());
    Committed::verify(pair, statement, records).map_err(refused)
}

fn observer(
    pair: &Pair,
    certificate: &Committed,
    reader: Arc<PublicationReadOnly>,
    verifier: Arc<Verifier>,
) -> Result<Authority> {
    let mut floors = [Floor::default(); 2];
    for record in certificate.records() {
        let entry = record.fields();
        let floor = &mut floors[usize::from(entry.domain)];
        if entry.revision > floor.revision {
            *floor = Floor {
                revision: entry.revision,
                cut: record.identity(),
            };
        }
    }
    require(floors.iter().all(|floor| floor.revision > 0))?;
    let (generation, session) = pndr_owner_restore::epoch(certificate)?;
    Authority::connect(pair.clone(), generation, session, floors, reader, verifier).map_err(refused)
}

pub(crate) fn source_writer(
    env: &SetupEnvironment<'_>,
    owner: &SelectedOwner,
    card: &KitTrust,
    encoded_receiver: &[u8],
) -> Result<Value> {
    let binding = fixture_binding(env)?;
    require(
        owner.directory().as_os_str() == Path::new(s25::OWNER_ROOT).as_os_str()
            && owner.public_owner()? == binding.owners[1].owner_key,
    )?;
    let evidence = Evidence::decode(encoded_receiver)?;
    let (pair, _, _) =
        crate::pndr_send_protection::enrollment_context(evidence.enrollment()?).map_err(refused)?;
    require(pair.original == card.original)?;
    let keyring = owner.directory().join("keyring");
    let mut store = owner.open_guarded_financial_store()?;
    require(matches!(
        store.check_native_writable(),
        Err(WalletError::PersistenceUncertain)
    ))?;
    let head = store.joint_head()?.selection_hash().map_err(refused)?;
    let root = Path::new(s25::RUN_ROOT);
    let worker = &binding.workers["verifier"];
    let verifier = Arc::new(
        Verifier::pin(&worker.path, worker.sha256, &root.join("trust"), 30).map_err(refused)?,
    );
    let _deadline =
        cec_abci::pndr_transport::request_deadline_scope(Instant::now() + Duration::from_secs(120));
    let reader = reader(env, &evidence, &pair)?;
    let raw = reader.current_publication().map_err(refused)?;
    let certificate = authenticate_certificate(&pair, &raw)?;
    require(certificate.statement().kind == publication::PUBLISH)?;
    let observer = observer(&pair, &certificate, reader, verifier)?;
    observer.check_retained_epoch(&keyring).map_err(refused)?;
    observer.verify_existing(head).map_err(refused)?;
    serde_json::to_value(SourceWriter {
        schema: "cec-wallet-gui-s25-source-financial-writer-v1".into(),
        original_sha256: hex::encode(hash(&card.original)),
        financial_head: hex::encode(head),
        publication_statement: cec_api::encode(&raw.statement),
        publication_records: raw.records.each_ref().map(|record| cec_api::encode(record)),
    })
    .map_err(refused)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AuditSelection {
    schema: String,
    operational_sha256: String,
    saved_package_sha256: String,
    source_audit_sha256: String,
    source_writer_sha256: String,
    source_catalog_sha256: String,
    original: String,
    candidate: String,
    crypto: PinnedFile,
    scopes: PinnedFile,
    #[serde(default)]
    stopped_original: Option<StoppedOriginal>,
    #[serde(default)]
    retained_terminal: Option<RetainedTerminal>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StoppedOriginal {
    quote_id: String,
    signed_height: u64,
    signed_hash: String,
    #[serde(default)]
    prior_owning_audit_sha256: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RetainedTerminal {
    prior_owning_audit_sha256: String,
    publication_sha256: Vec<String>,
}

/// Authenticate the exact retained publication succession under the same
/// FENCE successor. This read never establishes live provider authority.
fn check_retained_terminal_publications(
    trust: &Path,
    selected: &RetainedTerminal,
    previous: &Value,
    pair: &Pair,
    fence: &Committed,
    head: &OpenedJointHead,
) -> Result<()> {
    require(!selected.publication_sha256.is_empty())?;
    let (generation, session) = pndr_owner_restore::epoch(fence)?;
    let mut previous_head = id(field(previous, "private_head")?)?;
    let mut leaves = std::collections::BTreeSet::new();
    let mut last = None;
    for (position, digest) in selected.publication_sha256.iter().enumerate() {
        let path = trust.join(format!("retained-terminal-publication-{position}"));
        let raw = pinned(&path, digest)?;
        let certificate = pndr_owner_restore::committed(&raw, pair)?;
        let statement = certificate.statement();
        require(
            statement.kind == publication::PUBLISH
                && (statement.generation, statement.session) == (generation, session)
                && leaves.insert(statement.native.head),
        )?;
        if position == 0 {
            require(statement.native.head == previous_head)?;
        } else {
            require(statement.native.parent == previous_head)?;
        }
        previous_head = statement.native.head;
        last = Some(statement.native.clone());
    }
    let terminal = last.ok_or(WalletError::RecoveryGuarded)?;
    require(
        terminal.head == head.selection_hash().map_err(refused)?
            && terminal.private_manifest == head.private_manifest_hash().map_err(refused)?
            && terminal.public_record == head.public_record_hash().map_err(refused)?,
    )
}

fn require_source_denial(root: &Path) -> Result<()> {
    let denied = [
        root.join("desktop/source"),
        root.join("desktop/onboarding-intent"),
        root.join("audit-password"),
        root.join("password"),
        root.join("custody"),
        root.join("saved-material"),
        root.join("recovery-inputs"),
        root.join("admission"),
        root.join("trust/operational-restore.json"),
        root.join("trust/operational-resume.json"),
        root.join("trust/receiver-endpoint-evidence"),
        root.join("q/writer-context"),
        root.join("q/original-recovery-kit"),
        root.join("q/own-receive-enrollment"),
        root.join("q/sa/config"),
        root.join("q/sb/config"),
        root.join("q/ra/config"),
        root.join("q/rb/config"),
        root.join("w/q"),
    ];
    for path in &denied {
        require(
            matches!(std::fs::symlink_metadata(path), Err(error) if error.kind() == std::io::ErrorKind::NotFound),
        )?;
    }
    for entry in std::fs::read_dir("/proc/self/fd").map_err(refused)? {
        if let Ok(target) = std::fs::read_link(entry.map_err(refused)?.path()) {
            require(!denied.iter().any(|path| target.starts_with(path)))?;
        }
    }
    Ok(())
}

struct CatalogReadOnly(CatalogTransport);

impl catalog_client::Transport for CatalogReadOnly {
    fn exchange(&self, domain: usize, frame: &[u8]) -> Result<Vec<u8>> {
        require(frame.get(13) == Some(&authority::QUERY))?;
        catalog_client::Transport::exchange(&self.0, domain, frame)
    }
}

fn challenged_catalog(
    root: &Path,
    master: &ProtectedMasterRecovery,
    source: &Value,
) -> Result<authority::Current> {
    let retained = master
        .catalog_continuity()?
        .ok_or(WalletError::RecoveryGuarded)?;
    let enrollment = authority::Enrollment::authenticate(&retained.enrollment).map_err(refused)?;
    master.check_catalog_enrollment(&enrollment)?;
    let lineage = enrollment.identity().map_err(refused)?;
    require(lineage == id(field(source, "lineage")?)?)?;
    let floor = authority::Floor {
        index: source["index"].as_u64().ok_or(WalletError::Artifact)?,
        head: id(field(source, "head")?)?,
    };
    let key = SigningKey::from_bytes(&retained.device_secret);
    let client = CatalogClient {
        transport: CatalogReadOnly(CatalogTransport {
            endpoints: [root.join("q/sa/m.sock"), root.join("q/sb/m.sock")],
        }),
    };
    let current = client.current_with_recovery(&enrollment, &key, Some(floor), None)?;
    current
        .authorize_writer(key.verifying_key().to_bytes())
        .map_err(refused)?;
    let decision = current.decision();
    let change = decision.change().ok_or(WalletError::RecoveryGuarded)?;
    require(
        change.kind == authority::RECOVER
            && change.predecessor == floor.head
            && change.lineage == lineage
            && source["generation"].as_u64() == Some(change.before.generation)
            && source["epoch"].as_u64() == Some(change.epoch)
            && floor.index.checked_add(1) == Some(decision.floor().index),
    )?;
    Ok(current)
}

fn recovered_payment(
    mut store: WalletStore,
    mut view: VerifiedIncremental,
    env: &SetupEnvironment<'_>,
    source: &Value,
    selection: &AuditSelection,
    recipient: &str,
    receive_root: Id,
    deadline: Instant,
) -> Result<Value> {
    let census =
        crate::pndr_owner_backend::recovered_start_checkpoint(&mut store, &mut view, receive_root)?;
    let (operations, more) = store.pndr_workflow_operation_page(None, 2)?;
    let [operation] = operations.as_slice() else {
        return Err(WalletError::RecoveryGuarded);
    };
    let quote = operation.payment_quote()?;
    let [leg] = quote.legs.as_slice() else {
        return Err(WalletError::RecoveryGuarded);
    };
    let original = operation.command;
    let command = operation.native_command;
    let input = id(field(source, "funding_output_nullifier")?)?;
    let funding = id(field(source, "funding_candidate")?)?;
    let input_commitment = id(field(source, "funding_output_commitment")?)?;
    let candidate = id(&selection.candidate)?;
    let outbox = store.pndr_outbox(&command)?.ok_or(WalletError::History)?;
    let intent = store.intent_data(&command)?;
    require(
        !more
            && hex::encode(original) == selection.original
            && leg.payment.root_hex == recipient
            && leg.payment.asset_hex == hex::encode(cec_nam::note::NATIVE)
            && leg.payment.amount == 10
            && quote.fee == 1
            && intent.inputs.as_slice() == [input]
            && outbox.tx == candidate
            && store.pndr_workflow_initial_protection(&command)?
            && store.pndr_workflow_proof_dispatched(&command)?
            && store
                .pndr_submission_acknowledgment(&command, Some(&outbox))?
                .is_some()
            && store.inspection_locks()?.is_empty(),
    )?;
    let replay = VerifiedReplay::replay_until(
        &env.genesis,
        env.history_helper,
        env.engine_genesis,
        env.history_blocks,
        view.height(),
        deadline,
    )
    .map_err(refused)?;
    let successor = replay
        .verify_follow_on_until(
            &env.genesis,
            env.history_helper,
            env.engine_genesis,
            env.history_blocks,
            deadline,
        )
        .map_err(refused)?;
    let ledger = replay.ledger();
    let payments = ledger.committed_payments();
    require(
        payments.len() == 2
            && replay.native_tip() == view.selected_native_anchor().map_err(refused)?.1
            && ledger.state_hash() == view.state_hash()
            && ledger.root() == view.root()
            && payments[0].payment().tx_id() == &funding
            && payments[0].payment().commitments().first() == Some(&input_commitment)
            && payments[1].payment().tx_id() == &candidate
            && payments[1].payment().bytes() == outbox.bytes.as_slice()
            && payments[1].payment().nullifiers() == [input]
            && payments[1].payment().commitments().len() == 2
            && payments[1].payment().fee() == 1
            && ledger.spends().get(&input) == Some(&candidate),
    )?;
    let mut wallet = WalletV2::from_store(store);
    let notes = wallet.store.nam_notes(None, 3)?;
    require(
        notes.len() == 2
            && notes.iter().any(|note| {
                !note.internal
                    && note.origin == funding
                    && note.commitment == input_commitment
                    && note.nullifier == input
                    && note.output_index == 0
            }),
    )?;
    let change = notes
        .iter()
        .find(|note| note.internal)
        .ok_or(WalletError::Note)?;
    let change_opening = change.opening()?;
    require(
        change.origin == candidate
            && usize::from(change.output_index) == 1
            && payments[1].payment().commitments().get(1) == Some(&change.commitment)
            && change_opening.asset == cec_nam::note::NATIVE
            && change_opening.amount == 39
            && view.spend(&change.nullifier).map_err(refused)?.is_none(),
    )?;
    wallet.pndr_eligible(&mut view, change.nullifier)?;
    let fees = wallet.pndr_fee_facts(&mut view, &env.genesis.crypto(), operation)?;
    let collected = fees.collected.as_ref().ok_or(WalletError::History)?;
    let request = operation.fee_original_hash()?;
    require(
        fees.valid_for_original(&operation.fee_original()?)
            && fees.original_request_sha256_hex == request
            && fees.approved_fee == 1
            && collected.checkpoint.height == payments[1].height()
            && fees.locked_funding.is_none(),
    )?;
    let balances = wallet.ordinary_balances(&mut view)?;
    let [balance] = balances.assets.as_slice() else {
        return Err(WalletError::RecoveryGuarded);
    };
    require(
        balances.valid()
            && balance.asset == cec_nam::note::NATIVE
            && balance.ordinary_held.atomic().0 == 39
            && balance.available_at_cut.atomic().0 == 39
            && balance.reserved_inputs.atomic().0 == 0
            && matches!(
                wallet.store.check_native_writable(),
                Err(WalletError::PersistenceUncertain)
            ),
    )?;
    Ok(json!({
        "original": selection.original, "request_sha256": request, "candidate": selection.candidate,
        "incoming_candidate": hex::encode(funding), "input_commitment": hex::encode(input_commitment),
        "input_nullifier": hex::encode(input), "change_commitment": hex::encode(change.commitment),
        "held_atoms": "39", "available_atoms": "39", "reserved_atoms": "0", "fee_atoms": "1",
        "proof_confirmed": true, "initial_protection_established": true, "submission_receipt_authenticated": true,
        "candidate_sha256": hex::encode(hash(&outbox.bytes)), "inclusion_height": payments[1].height(),
        "verified_height": view.height(), "signed_successor_height": successor.height,
        "signed_successor_hash": hex::encode(successor.block_hash),
        "complete_terminal_inventory_sha256": hex::encode(census), "retained_payment_originals": 1,
    }))
}

fn stopped_original(
    mut store: WalletStore,
    env: &SetupEnvironment<'_>,
    source: &Value,
    selection: &AuditSelection,
    checked: &StoppedOriginal,
    recipient: &str,
    deadline: Instant,
) -> Result<Value> {
    let census = store.recovered_operation_inventory()?;
    let [operation] = census.operations.as_slice() else {
        return Err(WalletError::RecoveryGuarded);
    };
    let quote = operation.payment_quote()?;
    let [leg] = quote.legs.as_slice() else {
        return Err(WalletError::RecoveryGuarded);
    };
    let command = operation.native_command;
    let input = id(field(source, "funding_output_nullifier")?)?;
    let funding = id(field(source, "funding_candidate")?)?;
    require(
        hex::encode(operation.command) == selection.original
            && quote.quote_id == checked.quote_id
            && leg.payment.root_hex == recipient
            && leg.payment.asset_hex == hex::encode(cec_nam::note::NATIVE)
            && leg.payment.amount == 10
            && quote.fee == 1
            && store.intent_data(&command)?.inputs.as_slice() == [input],
    )?;
    let scanned = store.inspection_locks()?;
    require(scanned.iter().all(|(locked, _)| *locked == input))?;
    let outbox = store.pndr_outbox(&command)?;
    let release = store.pndr_submission_acknowledgment(&command, outbox.as_ref())?;
    let mut retained_delivery_frames = 0;
    if let Some(outbox) = &outbox {
        for position in 0..outbox.outputs.len() {
            if store
                .pndr_frame(&command, position, cec_crypto::pndr_nd1::Purpose::Delivery)?
                .is_some()
            {
                retained_delivery_frames += 1;
            }
        }
    }
    eprintln!("S25_STOPPED_ORIGINAL exact owning inventory authenticated");
    let replay = VerifiedReplay::replay_until(
        &env.genesis, env.history_helper, env.engine_genesis, env.history_blocks,
        checked.signed_height, deadline,
    )
    .map_err(refused)?;
    let successor = replay
        .verify_follow_on_until(
            &env.genesis, env.history_helper, env.engine_genesis, env.history_blocks, deadline,
        )
        .map_err(refused)?;
    let payments = replay.ledger().committed_payments();
    require(
        hex::encode(replay.native_tip()) == checked.signed_hash
            && successor.height == checked.signed_height + 1
            && payments.get(0).is_some_and(|row| *row.payment().tx_id() == funding)
            && payments.len() <= 2,
    )?;
    let inclusion = payments.get(1).map(|payment| {
        require(
            outbox.as_ref().is_some_and(|outbox| {
                *payment.payment().tx_id() == outbox.tx && payment.payment().bytes() == outbox.bytes
            }) && payment.payment().nullifiers() == [input],
        )?;
        Ok::<_, WalletError>(payment.height())
    }).transpose()?;
    Ok(json!({
        "original": selection.original, "request_sha256": operation.fee_original_hash()?,
        "candidate": outbox.as_ref().map(|row| hex::encode(row.tx)),
        "proof_dispatched": store.pndr_workflow_proof_dispatched(&command)?,
        "initial_protection_established": store.pndr_workflow_initial_protection(&command)?,
        "submission_acknowledgement_retained": release.is_some(),
        "retained_delivery_frames": retained_delivery_frames,
        "source_input_locks": scanned.len(), "signed_inclusion_height": inclusion,
        "independent_signed_height": checked.signed_height,
        "signed_successor_height": successor.height, "authenticated_native_inventory_sha256": hex::encode(census.digest),
    }))
}

/// Independent separate-process audit of the authenticated stopped destination.
#[doc(hidden)]
pub fn gui_s25_recovered_audit(env: &SetupEnvironment<'_>, selected_sha256: &str) -> Result<Value> {
    let root = Path::new(s25::RUN_ROOT);
    let trust = root.join("trust");
    require_source_denial(root)?;
    require(
        matches!(std::fs::symlink_metadata(s25::RECOVERED_SOCKET), Err(error)
            if error.kind() == std::io::ErrorKind::NotFound),
    )?;
    let binding = fixture_binding(env)?;
    let selection: AuditSelection = serde_json::from_slice(&pinned(
        &trust.join("recovered-audit-selection.json"),
        selected_sha256,
    )?)
    .map_err(refused)?;
    let original_only = selection.stopped_original.is_some();
    require(match (original_only, selection.retained_terminal.is_some()) {
        (true, false) => {
            selection.schema == "cec-wallet-gui-s25-stopped-original-audit-selection-v1"
                && selection.candidate.is_empty()
        }
        (false, true) => {
            selection.schema == "cec-wallet-gui-s25-retained-terminal-audit-selection-v1"
        }
        (false, false) => selection.schema == "cec-wallet-gui-s25-recovered-audit-selection-v1",
        (true, true) => false,
    })?;
    let mark = |stage| {
        if original_only || selection.retained_terminal.is_some() {
            eprintln!("S25_STOPPED_ORIGINAL stage={stage}");
        }
    };
    mark("selection");
    let prior_audit = selection.stopped_original.as_ref()
        .and_then(|value| value.prior_owning_audit_sha256.as_deref())
        .or_else(|| selection.retained_terminal.as_ref().map(|value| value.prior_owning_audit_sha256.as_str()));
    let historical = prior_audit
        .map(|digest| object(&trust.join("prior-stopped-original-accounting.json"), digest))
        .transpose()?;
    if let Some(prior) = &historical {
        require(
            prior["schema"] == "cec-wallet-gui-s25-stopped-original-accounting-v1"
                && prior["payment"]["original"] == selection.original
                && prior["source_denied"] == true
                && matches!(prior.get("provider_challenged_in_this_audit"), None | Some(Value::Bool(true)))
                && prior["old_writer_guard"] == "stale"
                && prior["actor_started"] == false
                && prior["financial_dispatches"] == 0
                && prior["new_proofs"] == 0
                && [root.join("q/c.sock"), root.join("q/sa/m.sock"), root.join("q/sb/m.sock")]
                    .iter()
                    .all(|path| matches!(std::fs::symlink_metadata(path), Err(error)
                        if error.kind() == std::io::ErrorKind::NotFound)),
        )?;
        if selection.retained_terminal.is_some() {
            let payment = &prior["payment"];
            require(
                prior["provider_challenged_in_this_audit"] == true
                    && payment["candidate"] == selection.candidate
                    && payment["proof_dispatched"] == true
                    && payment["initial_protection_established"] == true
                    && payment["submission_acknowledgement_retained"] == true
                    && payment["source_input_locks"].as_u64() == Some(0),
            )?;
        }
    }
    let operational = object(
        &trust.join(if original_only { "operational-original-audit.json" } else { "operational-cold.json" }),
        &selection.operational_sha256,
    )?;
    require(
        operational["schema"] == "peerlync-recovery-operational-v1"
            && operational["restore_destination"] == s25::RESTORED_OWNER_ROOT
            && operational["coordinator"] == s25::COORDINATOR
            && operational["companion_opener"].is_null()
            && operational["receiver_endpoint_evidence"].is_null()
            && operational["receiver_archive_opener"].is_null(),
    )?;
    mark("operational");
    let restore = id(field(&operational, "restore_operation_hex")?)?;
    let source = object(
        &root.join("s25-source-stopped-accounting.json"),
        &selection.source_audit_sha256,
    )?;
    let catalog_source = object(
        &trust.join("source-catalog-current.json"),
        &selection.source_catalog_sha256,
    )?;
    require(
        source["schema"] == "cec-wallet-gui-s25-source-stopped-accounting-v1"
            && catalog_source["schema"] == "cec-wallet-gui-s25-source-catalog-current-v1"
            && source["installation_sha256"] == catalog_source["installation_sha256"],
    )?;
    let old: SourceWriter = serde_json::from_slice(&pinned(
        &trust.join("source-financial-writer.json"),
        &selection.source_writer_sha256,
    )?)
    .map_err(refused)?;
    mark("source_bindings");
    let scratch = trust.join("recovered-audit-scratch");
    setup::private_directory(&scratch)?;
    let worker = &binding.workers["archive"];
    let checker = OfflineChecker {
        worker: crate::pndr_recovery_kit::ArchiveWorkerPin {
            path: worker.path.clone(),
            sha256: worker.sha256,
        },
        workspace: scratch.clone(),
    };
    let helpers = cec_disclosure::account_view::PinnedHelpers::pin(
        &selection.crypto.path,
        id(&selection.crypto.sha256_hex)?,
        &selection.scopes.path,
        id(&selection.scopes.sha256_hex)?,
    )
    .map_err(refused)?;
    let password = read(&trust.join("recovered-audit-password"), 4096)?;
    mark("offline_inputs");
    let destination = Path::new(s25::RESTORED_OWNER_ROOT);
    let staged_path = destination.parent().ok_or(WalletError::Artifact)?;
    let (opening, slot) = RestoreOpening::begin_existing(staged_path)?;
    mark("opening");
    let credential = || Credential::Password {
        slot,
        password: &password,
    };
    let signed_context = env.genesis.ledger().context();
    let staged = opening
        .with_context([signed_context.network, signed_context.config, signed_context.profile, env.genesis.ledger().genesis_hash()])?
        .open_password(slot, &password, &checker, &helpers)?;
    mark("opened");
    require(staged.source_identity()?.ciphertext_digest == id(&selection.saved_package_sha256)?)?;
    mark("staged");
    let (directory, vault, parent, origin) = staged.promotion_material(&credential())?;
    let master = ProtectedMasterRecovery::open_v3_with_parent(
        &directory,
        vault,
        credential(),
        &parent,
        &origin,
        false,
    )?;
    let data = master.load()?;
    let [custody] = data.owners.as_slice() else {
        return Err(WalletError::RecoveryGuarded);
    };
    require(custody.operation == restore && custody.directory == destination)?;
    let records = master.diagnostic_owner_records(restore, destination)?;
    let Some(RecoveryProgressState::Selected {
        writer_generation, ..
    }) = protected_recovered_owner::recovery_progress(&records, restore, custody.binding)?
    else {
        return Err(WalletError::RecoveryGuarded);
    };
    let intended = staged.captured_intended()?;
    let [expected] = intended.accounts.as_slice() else {
        return Err(WalletError::RecoveryGuarded);
    };
    require(
        custody.allocation == expected.allocation
            && custody.association == expected.expected.association
            && expected.expected.owner == binding.owners[1].owner_key
            && old.original_sha256 == hex::encode(hash(&expected.trust.original)),
    )?;
    let current = historical.is_none().then(|| challenged_catalog(root, &master, &catalog_source)).transpose()?;
    let evidence =
        crate::receiver_endpoint::reopen_custody(&records, hash(&expected.trust.original))?;
    let (pair, _, _) =
        crate::pndr_send_protection::enrollment_context(evidence.enrollment()?).map_err(refused)?;
    require(pair.original == expected.trust.original)?;
    let old_certificate = authenticate_source_writer(&pair, &old)?;
    let fence_bytes = read(
        &destination.join("same-pair-fence"),
        pair.capacity.max_body(),
    )?;
    let fence = pndr_owner_restore::committed(&fence_bytes, &pair)?;
    let prior = old_certificate.statement();
    let cut = fence.statement();
    require(
        cut.kind == publication::FENCE
            && cut.generation == prior.generation
            && cut.session == prior.session
            && cut.native.parent == prior.native.head
            && cut.native.head == prior.native.head
            && pndr_owner_restore::epoch(&fence)?.0 == writer_generation,
    )?;
    mark("fence");
    let keyring = destination.join("reconstruction/restored/keyring");
    let indexed = destination.join("reconstruction/restored/data");
    let identity = pndr_owner_restore::read_shared_archive_opening(
        &records,
        &std::str::from_utf8(&custody.wrapping)
            .map_err(refused)?
            .parse()
            .map_err(refused)?,
    )?;
    let context = env.genesis.ledger().context();
    let head = OpenedJointHead::open_guarded_custodied(
        &keyring,
        &indexed.join("objects"),
        Context {
            network: context.network,
            config: context.config,
            profile: context.profile,
            genesis: env.genesis.ledger().genesis_hash(),
        },
        pair.original[128..].try_into().map_err(refused)?,
        identity,
        |head, identity| {
            crate::financial_custody::authenticate_selection(
                &destination.join("reconstruction/restored"),
                &keyring,
                head,
                identity,
            )
            .map_err(|_| cec_abci::joint_head::Error::Corrupt)
        },
    )
    .map_err(refused)?;
    let mut store = WalletStore::open_joint(&indexed, head)?;
    let catalog_facts = if let Some(current) = &current {
        let account = master.select_covered_account(
            expected.allocation.path, intended, &checker, Some(&helpers), current,
        )?;
        master.check_recovery_selection(&account, current)?;
        account.check_store(&mut store)?;
        let decision = current.decision();
        json!({
            "catalog_head": hex::encode(decision.head()), "catalog_epoch": decision.epoch(),
            "catalog_generation": decision.state().generation, "catalog_index": decision.floor().index,
            "catalog_lineage": hex::encode(decision.enrollment().identity().map_err(refused)?),
        })
    } else {
        let previous = historical.as_ref().ok_or(WalletError::RecoveryGuarded)?;
        json!({
            "catalog_head": previous["catalog_head"], "catalog_epoch": previous["catalog_epoch"],
            "catalog_generation": previous["catalog_generation"], "catalog_index": previous["catalog_index"],
            "catalog_lineage": previous["catalog_lineage"],
        })
    };
    mark("local_store");
    let head = store.joint_head()?;
    let private = head.selection_hash().map_err(refused)?;
    let deadline = Instant::now() + Duration::from_secs(180);
    let _scope = cec_abci::pndr_transport::request_deadline_scope(deadline);
    if let Some(previous) = &historical {
        let prior_height = previous["payment"]["independent_signed_height"]
            .as_u64()
            .filter(|height| *height > 0)
            .ok_or(WalletError::RecoveryGuarded)?;
        require(
            previous["restore_operation"] == hex::encode(restore)
                && previous["fence_sha256"] == hex::encode(hash(&fence_bytes))
                && previous["writer_generation"] == writer_generation
                && previous["saved_package_sha256"] == selection.saved_package_sha256
                && previous["source_writer_sha256"] == selection.source_writer_sha256,
        )?;
        if let Some(retained) = &selection.retained_terminal {
            require(prior_height <= head.replay_height().map_err(refused)?)?;
            check_retained_terminal_publications(&trust, retained, previous, &pair, &fence, head)?;
            mark("retained_publications_verified");
        } else {
            let checked = selection.stopped_original.as_ref().ok_or(WalletError::RecoveryGuarded)?;
            require(
                previous["private_head"] == hex::encode(private)
                    && prior_height <= checked.signed_height,
            )?;
        }
    } else {
        let reader = reader(env, &evidence, &pair)?;
        let worker = &binding.workers["verifier"];
        let verifier = Arc::new(Verifier::pin(&worker.path, worker.sha256, &scratch, 30).map_err(refused)?);
        let obsolete = observer(&pair, &old_certificate, Arc::clone(&reader), Arc::clone(&verifier))?;
        require(obsolete.verified_current_head() == Err(native_publication::Error::Stale))?;
        let current_writer = observer(&pair, &fence, reader, verifier)?;
        current_writer.check_retained_epoch(&keyring).map_err(refused)?;
        current_writer.verify_existing(private).map_err(refused)?;
    }
    let view = VerifiedIncremental::restore(&env.genesis, head, &destination.join("public-pages"))
        .map_err(refused)?;
    let recipient = field(&operational, "recipient_root_hex")?;
    let payment = if let Some(checked) = &selection.stopped_original {
        stopped_original(store, env, &source, &selection, checked, recipient, deadline)?
    } else {
        recovered_payment(store, view, env, &source, &selection, recipient, expected.trust.receive_root, deadline)?
    };
    if selection.retained_terminal.is_some() {
        let prior = &historical.as_ref().ok_or(WalletError::RecoveryGuarded)?["payment"];
        require(
            payment["candidate"] == prior["candidate"]
                && payment["request_sha256"] == prior["request_sha256"]
                && payment["inclusion_height"] == prior["signed_inclusion_height"],
        )?;
    }
    let mut report = json!({
        "schema": if original_only { "cec-wallet-gui-s25-stopped-original-accounting-v1" }
                  else { "cec-wallet-gui-s25-recovered-stopped-accounting-v1" },
        "restore_operation": hex::encode(restore), "saved_package_sha256": selection.saved_package_sha256,
        "source_writer_sha256": selection.source_writer_sha256, "source_denied": true,
        "old_writer_guard": "stale", "old_generation": prior.generation, "writer_generation": writer_generation,
        "fence_sha256": hex::encode(hash(&fence_bytes)), "private_head": hex::encode(private),
        "provider_challenged_in_this_audit": historical.is_none(),
        "payment": payment, "financial_dispatches": 0, "new_proofs": 0, "actor_started": false,
        "auditor_pid": std::process::id(),
    });
    if let Some(digest) = prior_audit {
        report["prior_owning_audit_sha256"] = json!(digest);
    }
    if let Some(retained) = &selection.retained_terminal {
        report["retained_terminal_publications"] = json!(retained.publication_sha256);
    }
    report.as_object_mut().ok_or(WalletError::Artifact)?
        .extend(catalog_facts.as_object().ok_or(WalletError::Artifact)?.clone());
    Ok(report)
}

fn authenticate_source_writer(pair: &Pair, old: &SourceWriter) -> Result<Committed> {
    require(old.schema == "cec-wallet-gui-s25-source-financial-writer-v1")?;
    let decode = |text: &str, max| cec_api::decode(text, max).map_err(refused);
    let [a, b, c, d, e] = &old.publication_records;
    let certificate = authenticate_certificate(
        pair,
        &native_publication::Publication {
            statement: decode(&old.publication_statement, pair.capacity.max_statement())?,
            records: [
                decode(a, 512)?,
                decode(b, 512)?,
                decode(c, 512)?,
                decode(d, 512)?,
                decode(e, 512)?,
            ],
        },
    )?;
    require(
        certificate.statement().kind == publication::PUBLISH
            && certificate.statement().native.head == id(&old.financial_head)?,
    )?;
    Ok(certificate)
}
