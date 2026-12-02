//! Independent stopped-custody evidence for the selected Linux S11 fixture.
//! This test opens an existing destination and sends only read requests.
use super::*;
use crate::{
    catalog_client::{self, Transport as _},
    native_restore_staging::{self, RestoreAccountGap, RestoreMaterial, RestoreOrigin},
    pndr_owner_restore,
    protected_recovered_owner::{self, RecoveryProgressState},
    wallet_store::WalletStore,
    wallet_v2::WalletV2,
    wallet_w06_w10_s05b_native as fixture,
};
use cec_abci::{
    incremental::VerifiedIncremental,
    joint_head::{Context, OpenedJointHead},
    observer::VerifiedReplay,
    pndr_archive::Verifier,
    pndr_publication::{Authority, Floor},
    pndr_transport::UnixTransport,
};
use cec_core::{pndr_publication as publication, pndr_wallet_gui_s11_binding as s11};
use ed25519_dalek::SigningKey;
use serde_json::{Value, json};
use std::{fs, time::Instant};

fn private(path: &Path, max: usize) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(crate::secret_store::read_private(path, max).expect("private audit input"))
}

fn object(path: &Path) -> Value {
    serde_json::from_slice(&private(path, 64 * 1024)).expect("audit evidence codec")
}

fn hex_id(value: &str) -> Id {
    hex::decode(value).unwrap().try_into().unwrap()
}

fn assert_source_denial(root: &Path) {
    let excluded = [
        root.join("a"),
        root.join("b"),
        root.join("w"),
        root.join("recovery"),
        root.join("inputs/a"),
        root.join("inputs/b"),
        root.join("inputs/package"),
        root.join("inputs/companion"),
        root.join("inputs/wrong-companion"),
        root.join("p/original-recovery-kit"),
        root.join("p/writer-context"),
        root.join("p/sa/config"),
        root.join("p/sb/config"),
        root.join("p/ra/config"),
        root.join("p/rb/config"),
        PathBuf::from("/inputs/a"),
        PathBuf::from("/inputs/b"),
        PathBuf::from("/inputs/package"),
        PathBuf::from("/inputs/companion"),
    ];
    assert!(excluded.iter().all(|path| fs::metadata(path).is_err()));
    for entry in fs::read_dir("/proc/self/fd").unwrap() {
        if let Ok(target) = fs::read_link(entry.unwrap().path()) {
            assert!(!excluded.iter().any(|path| target.starts_with(path)));
        }
    }
}

struct CatalogReadOnly(catalog_client::UnixTransport);

impl catalog_client::Transport for CatalogReadOnly {
    fn exchange(&self, domain: usize, frame: &[u8]) -> Result<Vec<u8>> {
        if frame.get(13) != Some(&authority::QUERY) {
            return Err(WalletError::RecoveryGuarded);
        }
        self.0.exchange(domain, frame)
    }
}

fn challenged_catalog(
    root: &Path,
    continuity: &CatalogContinuity,
    floor: Option<authority::Floor>,
) -> authority::Current {
    let enrollment = authority::Enrollment::authenticate(&continuity.enrollment).unwrap();
    let key = SigningKey::from_bytes(&continuity.device_secret);
    let client = catalog_client::CatalogClient {
        transport: CatalogReadOnly(catalog_client::UnixTransport {
            endpoints: [root.join("p/sa/m.sock"), root.join("p/sb/m.sock")],
        }),
    };
    let current = client.current(&enrollment, &key, floor).unwrap();
    current
        .authorize_writer(key.verifying_key().to_bytes())
        .unwrap();
    current
}

fn original_catalog_receipt(
    root: &Path,
    matched: &authority::VerifiedDecision,
) -> authority::Change {
    let baseline = object(&root.join("witness/expected-latest"));
    let observation = object(&root.join("witness/recover-provider-receipt.json"));
    assert!(observation["signature_and_exact_original_verified"] == true);
    assert!(observation["catalog_generation"].as_u64() == Some(matched.state().generation));
    assert!(observation["authority_epoch"].as_u64() == Some(matched.epoch()));
    assert!(observation["provider_decision_index"].as_u64() == Some(matched.floor().index));
    assert!(observation["decision_head_hex"] == hex::encode(matched.head()));
    let enrollment = matched.enrollment();
    let mut recoveries = Vec::new();
    for raw in matched.records().iter().skip(1) {
        let record = authority::Record::parse(raw, enrollment).unwrap();
        let change = authority::Change::parse(
            &record.authorization[..record.authorization.len().checked_sub(64).unwrap()],
        )
        .unwrap();
        if change.kind == authority::RECOVER {
            recoveries.push(change);
        }
    }
    assert!(recoveries.len() == 1);
    let recovered = recoveries.pop().unwrap();
    assert!(matched.change() == Some(&recovered));
    assert!(observation["predecessor_hex"] == hex::encode(recovered.predecessor));
    assert!(observation["lineage_hex"] == hex::encode(recovered.lineage));
    assert!(baseline["generation"].as_u64() == Some(recovered.before.generation));
    assert!(
        serde_json::from_value::<Id>(baseline["digest"].clone()).unwrap()
            == recovered.before.digest
    );
    recovered
}

fn audit_catalog_only(root: &Path, master: &ProtectedMasterRecovery, original: &Value) -> Value {
    let continuity = master.catalog_continuity().unwrap().unwrap();
    let enrollment = authority::Enrollment::authenticate(&continuity.enrollment).unwrap();
    master.check_catalog_enrollment(&enrollment).unwrap();
    let reader = SigningKey::from_bytes(continuity.recovery_secret.as_ref().unwrap());
    let challenge = catalog_client::random().unwrap();
    let lineage = enrollment.identity().unwrap();
    assert!(original["catalog_lineage"] == hex::encode(lineage));
    let prior = usize::try_from(original["catalog_index"].as_u64().unwrap()).unwrap();
    let prior_head = hex_id(original["catalog_head"].as_str().unwrap());
    let query = authority::Request {
        op: authority::QUERY,
        authorization: catalog_client::sign(
            &reader,
            authority::query_body(
                lineage,
                challenge,
                [0; 32],
                reader.verifying_key().to_bytes(),
            )
            .unwrap(),
        ),
        records: vec![],
        payload: vec![],
        capability: vec![],
    }
    .encode()
    .unwrap();
    let transport = CatalogReadOnly(catalog_client::UnixTransport {
        endpoints: [root.join("p/sa/m.sock"), root.join("p/sb/m.sock")],
    });
    let domain_read = |domain: usize| -> Result<Value> {
        let reply =
            authority::Reply::parse(&transport.exchange(domain, &query)?).map_err(refused)?;
        let selected =
            authority::VerifiedDecision::verify(&enrollment, &reply.records, &reply.payload)
                .map_err(refused)?;
        let body = authority::observation_body(
            &enrollment,
            domain,
            challenge,
            selected.floor().index,
            selected.head(),
        )
        .map_err(refused)?;
        require(
            authority::authenticate(&reply.observation, enrollment.providers[domain].key)
                .map_err(refused)?
                == body,
        )?;
        let predecessor = reply
            .records
            .get(prior)
            .ok_or(WalletError::RecoveryGuarded)?;
        require(
            authority::Record::parse(predecessor, &enrollment)
                .map_err(refused)?
                .identity()
                == prior_head,
        )?;
        let mut recoveries = Vec::new();
        for raw in &reply.records[prior + 1..] {
            let record = authority::Record::parse(raw, &enrollment).map_err(refused)?;
            let end = record
                .authorization
                .len()
                .checked_sub(64)
                .ok_or(WalletError::Artifact)?;
            let change = authority::Change::parse(&record.authorization[..end]).map_err(refused)?;
            if change.kind == authority::RECOVER {
                recoveries.push(json!({"index": record.index, "request": hex::encode(change.request),
                    "head": hex::encode(record.identity()), "predecessor": hex::encode(change.predecessor)}));
            }
        }
        Ok(
            json!({"status": "observed", "head": hex::encode(selected.head()),
            "index": selected.floor().index, "epoch": selected.epoch(),
            "generation": selected.state().generation, "recoveries": recoveries}),
        )
    };
    let domains = [0, 1].map(|domain| {
        domain_read(domain)
            .unwrap_or_else(|error| json!({"status": "refused", "class": error.to_string()}))
    });
    json!({"schema": "cec-wallet-gui-s11-catalog-only-audit-v1",
        "paired_current_agrees": domains[0]["status"] == "observed" && domains[0] == domains[1],
        "lineage": hex::encode(lineage), "domains": domains, "effects": 0})
}

fn checked_fence(
    records: &crate::protected_records::SelectedRecordKey,
    expected: &recovery::AccountExpectation,
) -> (publication::Pair, publication::Committed, Id) {
    let owner = records.root();
    let protected = |name: &str, max| {
        Zeroizing::new(
            crate::private_authority_store::read_selected_protected(
                &owner.join(name),
                max,
                records,
            )
            .unwrap()
            .expect("selected owner record"),
        )
    };
    let enrollment = protected("owner/enrollment", 16384);
    let (pair, _, _) = crate::pndr_send_protection::enrollment_context(&enrollment).unwrap();
    assert!(pair.original == expected.trust.original);
    let receipt = private(&owner.join("same-pair-fence"), pair.capacity.max_body());
    let fence = pndr_owner_restore::committed(&receipt, &pair).unwrap();
    assert!(fence.statement().kind == publication::FENCE);
    (pair, fence, hash(&receipt))
}

fn checked_current_head(
    root: &Path,
    keyring: &Path,
    fixture: &crate::wallet_w04_w05_s01b_native::NativeFixture,
    records: &crate::protected_records::SelectedRecordKey,
    pair: publication::Pair,
    fence: &publication::Committed,
) -> Id {
    let mut floors = [Floor::default(); 2];
    for record in fence.records() {
        let fields = record.fields();
        let floor = &mut floors[usize::from(fields.domain)];
        if fields.revision > floor.revision {
            *floor = Floor {
                revision: fields.revision,
                cut: record.identity(),
            };
        }
    }
    assert!(floors.iter().all(|floor| floor.revision != 0));
    let verifier = fixture.roles["verifier"].archive();
    let verifier = Verifier::pin(&verifier.path, verifier.sha256, &root.join("witness"), 30)
        .expect("pinned independent archive verifier");
    let endpoint = crate::receiver_endpoint::reopen_custody(records, hash(&pair.original))
        .expect("authenticated installed provider evidence");
    let transport = UnixTransport::new_for_capacity_with_receiver_evidence(
        &root.join("p/c.sock"),
        pair.capacity,
        cec_abci::pndr_transport::ArchiveCodec::DposI5LocalV1,
        std::sync::Arc::from(endpoint.bytes.as_slice()),
        endpoint.expected,
    )
    .expect("selected original provider pair route");
    let (generation, session) = pndr_owner_restore::epoch(fence).unwrap();
    let authority = Authority::connect(
        pair,
        generation,
        session,
        floors,
        Arc::new(transport),
        Arc::new(verifier),
    )
    .unwrap();
    authority.check_retained_epoch(keyring).unwrap();
    // No attach: the fresh challenged suffix remains process-local.
    authority.verified_current_head().unwrap()
}

fn owning_money(wallet: &mut WalletV2, view: &mut VerifiedIncremental) -> (Id, Value) {
    let census = wallet.store.recovered_start_inventory().unwrap();
    let notes = wallet.store.nam_notes(None, 32).unwrap();
    assert!(notes.len() == 1);
    let note = &notes[0];
    let opening = note.opening().unwrap();
    assert!(opening.asset == cec_nam::note::NATIVE && opening.amount > 0);
    assert!(wallet.store.lock_data(&note.nullifier).unwrap().is_none());
    assert!(view.spend(&note.nullifier).unwrap().is_none());
    wallet
        .pndr_eligible(view, note.nullifier)
        .expect("eligible original CEC witness");
    let metadata = wallet.store.metadata().unwrap();
    assert!(
        metadata.operation_count == 0 && metadata.receipt_count == 0 && metadata.intent_count == 0
    );
    let facts = json!({
        "eligible_native_notes": notes.len(), "eligible_native_atoms": opening.amount.to_string(),
        "funding_note_identity_sha256": hex::encode(hash(&[note.nullifier, note.commitment].concat())),
        "reserved_notes": 0, "operations": metadata.operation_count, "intents": metadata.intent_count,
        "payment_receipts": metadata.receipt_count, "complete_receive_only_inventory": true,
    });
    (census, facts)
}

fn signed_history(
    fixture: &crate::wallet_w04_w05_s01b_native::NativeFixture,
) -> (VerifiedReplay, Value) {
    let replay = VerifiedReplay::replay(
        &fixture.genesis,
        &fixture.roles["helper"].path,
        &fixture.engine,
        &fixture.history,
        2,
    )
    .expect("independent original signed history replay");
    assert!(replay.ledger().height() == 2 && replay.blocks().len() == 2);
    let mut history = Sha256::new();
    for block in replay.blocks() {
        history.update(block.height.to_be_bytes());
        history.update(block.block_file_sha256);
        history.update(block.commit_file_sha256);
    }
    let facts = json!({
        "verified_height": replay.ledger().height(),
        "public_state": hex::encode(replay.ledger().state_hash()),
        "signed_block_and_commit_sha256": hex::encode(history.finalize()),
        "signed_applied_count": replay.ledger().applied().len(),
    });
    (replay, facts)
}

fn audit_stopped_source(
    root: &Path,
    fixture: &crate::wallet_w04_w05_s01b_native::NativeFixture,
    account: &AccountExpectation,
    replay: &VerifiedReplay,
    history: &Value,
) -> Value {
    let directory = root.join("a/vault");
    let id = local_custody::read_marker(&directory).unwrap().unwrap();
    let password = private(&root.join("inputs/a"), 32);
    assert!(password.len() == 32);
    let credential = || fixture::credential(&password);
    let vault = crate::protected_setup::ProtectedSetup::open(&directory, id, credential()).unwrap();
    let selected = vault
        .verifier_diagnostic_selected_owner(
            credential(),
            &crate::pndr_owner_setup::CreateWallet {
                command_id: [0x5b; 16],
                directory: PathBuf::from(s11::OWNER_ROOT),
                transport: crate::pndr_recovery_kit::TransportMode::Off,
            },
            &fixture.environment(),
        )
        .expect("existing stopped source selection");
    assert!(selected.retained_recovery_trust().unwrap() == account.trust);
    assert!(selected.public_owner().unwrap() == account.expected.owner);
    let (pair, _, _) = crate::pndr_send_protection::enrollment_context(&private(
        &root.join("p/enrollment"),
        16384,
    ))
    .unwrap();
    assert!(pair.original == account.trust.original);
    let continuity = vault.catalog_continuity().unwrap().unwrap();
    let enrollment = authority::Enrollment::authenticate(&continuity.enrollment).unwrap();
    vault.check_catalog_enrollment(&enrollment).unwrap();
    let current = challenged_catalog(root, &continuity, None);
    let decision = current.decision();
    assert!(decision.enrollment() == &enrollment);
    let _lease = selected.setup_lease().unwrap();
    let writer = private(&root.join("p/writer-context"), 40);
    assert!(writer.len() == 40);
    let writer_generation = u64::from_be_bytes(writer[..8].try_into().unwrap());
    let mut store = selected.open_guarded_financial_store().unwrap();
    assert!(matches!(
        store.check_native_writable(),
        Err(WalletError::PersistenceUncertain)
    ));
    let head = store.joint_head().unwrap();
    let source_head = head.selection_hash().unwrap();
    let mut view = VerifiedIncremental::restore(
        &fixture.genesis,
        head,
        &selected.directory().join("public-pages"),
    )
    .unwrap();
    assert!(
        replay
            .blocks()
            .iter()
            .any(|block| block.height == view.height() && block.state_hash == view.state_hash())
    );
    let source_height = view.height();
    let (_, funds) = owning_money(&mut WalletV2::from_store(store), &mut view);
    json!({
        "schema": "cec-wallet-gui-s11-owning-source-audit-v1", "funds": funds, "signed_history": history,
        "source_verified_height": source_height, "root_binding": hex::encode(enrollment.root),
        "catalog_lineage": hex::encode(enrollment.identity().unwrap()),
        "catalog_head": hex::encode(decision.head()), "catalog_epoch": decision.epoch(),
        "catalog_index": decision.floor().index,
        "allocation_sha256": hex::encode(hash(&serde_json::to_vec(&account.allocation).unwrap())),
        "original_sha256": hex::encode(hash(&account.trust.original)),
        "source_financial_head": hex::encode(source_head),
        "provider_pair": hex::encode(pair.identity().unwrap()),
        "writer_generation": writer_generation, "writer_session_sha256": hex::encode(hash(&writer[8..])),
        "process_id": std::process::id(), "process_start_ticks": process_start_ticks(),
    })
}

fn write_witness(root: &Path, phase: &str, value: &Value) {
    pndr_owner_restore::write(
        &root.join(format!("witness/audit-{phase}.json")),
        &serde_json::to_vec_pretty(value).unwrap(),
    )
    .unwrap();
}

#[test]
#[ignore = "selected source-denied S11 stopped desktop custody and provider services"]
fn audit_installed_custody() {
    assert!(fixture::is_gui_s11() && !fixture::is_s06());
    let phase = std::env::var("CEC_WALLET_GUI_S11_AUDIT_PHASE").unwrap();
    assert!(matches!(
        phase.as_str(),
        "source-before-denial" | "catalog-only" | "after-first-close" | "after-cold-close"
    ));
    let root = Path::new(s11::RUN_ROOT);
    if phase != "source-before-denial" {
        assert_source_denial(root);
    }
    let started = Instant::now();
    let fixture = fixture::recovered_fixture();
    let expected = native_restore_staging::RestoreExpectations::read_selected(
        &root.join("trust/expectations"),
        hex_id(&std::env::var("CEC_WALLET_GUI_S11_EXPECTATIONS_SHA256").unwrap()),
    )
    .unwrap();
    let intended = expected.setup_intended();
    assert!(intended.accounts.len() == 1);
    let account = &intended.accounts[0];
    let signed = (phase != "catalog-only").then(|| signed_history(&fixture));
    if phase == "source-before-denial" {
        let (replay, signed) = signed.unwrap();
        let facts = audit_stopped_source(root, &fixture, account, &replay, &signed);
        write_witness(root, &phase, &facts);
        return;
    }
    let original = object(&root.join("witness/audit-source-before-denial.json"));
    assert!(original["schema"] == "cec-wallet-gui-s11-owning-source-audit-v1");
    let manifest = object(&root.join("trust/desktop-operational-cold.json"));
    assert!(manifest["schema"] == "peerlync-recovery-operational-v1");
    assert!(manifest["companion_opener"].is_null());
    let destination = Path::new(s11::RESTORED_OWNER_ROOT);
    assert!(manifest["restore_destination"].as_str().map(Path::new) == Some(destination));
    let operation = hex_id(manifest["restore_operation_hex"].as_str().unwrap());
    let checker = recovery::OfflineChecker {
        worker: fixture.roles["archive"].archive(),
        workspace: root.join("witness/audit-check"),
    };
    if !checker.workspace.exists() {
        setup::new_directory(&checker.workspace).unwrap();
    }
    let [crypto, scopes] = ["view_crypto", "view_scopes"].map(|name| &fixture.roles[name]);
    let helpers = cec_disclosure::account_view::PinnedHelpers::pin(
        &crypto.path,
        hex_id(&crypto.sha256_hex),
        &scopes.path,
        hex_id(&scopes.sha256_hex),
    )
    .unwrap();
    let factor = if Path::new("/inputs/c").is_file() {
        PathBuf::from("/inputs/c")
    } else {
        root.join("inputs/c")
    };
    let password = private(&factor, 32);
    assert!(password.len() == 32);
    let (opening, slot) =
        native_restore_staging::RestoreOpening::begin_existing(&root.join("c/vault"))
            .expect("installed staged destination");
    let secret = || Credential::Password {
        slot,
        password: &password,
    };
    let staged = opening
        .open_password(slot, &password, &checker, &helpers)
        .unwrap();
    let source = staged.source_identity().unwrap();
    assert!(
        source.ciphertext_digest
            == hex_id(&std::env::var("CEC_WALLET_GUI_S11_PACKAGE_SHA256").unwrap())
    );
    let (directory, id, parent, origin) = staged.promotion_material(&secret()).unwrap();
    let master = ProtectedMasterRecovery::open_v3_with_parent(
        &directory,
        id,
        secret(),
        &parent,
        &origin,
        false,
    )
    .expect("authenticated promoted master and parent");
    let data = master.load().unwrap();
    if phase == "catalog-only" {
        write_witness(root, &phase, &audit_catalog_only(root, &master, &original));
        return;
    }
    let (replay, signed) = signed.unwrap();
    assert!(original["signed_history"] == signed);
    assert!(data.captured == intended.catalog && data.owners.len() == 1);
    let custody = &data.owners[0];
    assert!(custody.operation == operation && custody.allocation == account.allocation);
    assert!(
        custody.association == account.expected.association && custody.directory == destination
    );
    let progress = staged.progress().unwrap();
    assert!(progress.rows.len() == 2);
    assert!(progress.rows[1].origin == RestoreOrigin::Derived);
    assert!(progress.rows[1].material == RestoreMaterial::Missing);
    assert!(progress.rows[1].recovery.gap == Some(RestoreAccountGap::MissingFactor));
    let personal = master.promoted_personal(&data).unwrap().unwrap().summary();
    assert!(intended.personal.as_ref().unwrap().snapshot == personal && personal.tombstones == 1);
    let observed = object(&root.join("witness/recover-provider-receipt.json"));
    let current = challenged_catalog(
        root,
        &data.continuity,
        Some(authority::Floor {
            index: observed["provider_decision_index"].as_u64().unwrap(),
            head: hex_id(observed["decision_head_hex"].as_str().unwrap()),
        }),
    );
    master
        .check_catalog_enrollment(current.decision().enrollment())
        .unwrap();
    let recovery = original_catalog_receipt(root, current.decision());
    assert!(original["root_binding"] == hex::encode(data.root_binding));
    assert!(original["catalog_lineage"] == hex::encode(recovery.lineage));
    assert!(original["catalog_head"] == hex::encode(recovery.predecessor));
    assert!(original["catalog_epoch"].as_u64() == Some(recovery.epoch));
    assert!(
        original["catalog_index"].as_u64().unwrap().checked_add(1)
            == Some(current.decision().floor().index)
    );
    assert!(
        original["allocation_sha256"]
            == hex::encode(hash(&serde_json::to_vec(&custody.allocation).unwrap()))
    );
    assert!(original["original_sha256"] == hex::encode(hash(&account.trust.original)));
    let catalog = master.catalog(&current).unwrap();
    let rows = catalog.accounts().unwrap();
    assert!(rows.len() == 2 && rows[1].label == "current missing-factor sibling");
    let sibling = rows[1].path;
    assert!(catalog.lookup_request([0xb3; 32]).unwrap().unwrap().path == sibling);
    // Covered-account validation opens this exact Catalog itself.
    drop(catalog);
    let selection = master
        .select_covered_account(
            account.allocation.path,
            intended,
            &checker,
            Some(&helpers),
            &current,
        )
        .unwrap();
    master
        .check_recovery_selection(&selection, &current)
        .unwrap();
    assert!(
        master
            .select_covered_account(sibling, intended, &checker, Some(&helpers), &current)
            .is_err()
    );

    let records = master
        .diagnostic_owner_records(operation, destination)
        .unwrap();
    let Some(RecoveryProgressState::Selected {
        verified_height,
        writer_generation,
    }) =
        protected_recovered_owner::recovery_progress(&records, operation, custody.binding).unwrap()
    else {
        panic!("authenticated original FENCE selection missing");
    };
    let (pair, fence, fence_digest) = checked_fence(&records, account);
    assert!(original["provider_pair"] == hex::encode(pair.identity().unwrap()));
    let statement = fence.statement();
    assert!(original["writer_generation"].as_u64() == Some(statement.generation));
    assert!(original["writer_session_sha256"] == hex::encode(hash(&statement.session)));
    assert!(original["source_financial_head"] == hex::encode(statement.native.parent));
    let keyring = destination.join("reconstruction/restored/keyring");
    let indexed = destination.join("reconstruction/restored/data");
    let identity = pndr_owner_restore::read_shared_archive_opening(
        &records,
        &std::str::from_utf8(&custody.wrapping)
            .unwrap()
            .parse()
            .unwrap(),
    )
    .expect("original archive opens from installed wrapping custody");
    let native = fixture.genesis.ledger();
    let actual = native.context();
    let context = Context {
        network: actual.network,
        config: actual.config,
        profile: actual.profile,
        genesis: native.genesis_hash(),
    };
    assert!(
        [
            context.network,
            context.config,
            context.profile,
            context.genesis
        ] == selection.summary().native_context
    );
    let wallet_id: Id = pair.original[128..].try_into().unwrap();
    let head = OpenedJointHead::open_guarded_custodied(
        &keyring,
        &indexed.join("objects"),
        context,
        wallet_id,
        identity,
        |head, identity| {
            crate::financial_custody::authenticate_selection(
                indexed.parent().unwrap(),
                &keyring,
                head,
                identity,
            )
            .map_err(|_| cec_abci::joint_head::Error::Corrupt)
        },
    )
    .expect("sole stopped financial head lease");
    let mut store = WalletStore::open_joint(&indexed, head).unwrap();
    assert!(matches!(
        store.check_native_writable(),
        Err(WalletError::PersistenceUncertain)
    ));
    selection.check_store(&mut store).unwrap();
    let head = store.joint_head().unwrap();
    let private_head = head.selection_hash().unwrap();
    assert!(checked_current_head(root, &keyring, &fixture, &records, pair, &fence) == private_head);
    let retained_history = head.public_history_inventory().unwrap();
    assert!(retained_history.engine_genesis == fixture.genesis.engine_sha256());
    assert!(verified_height == 2 && retained_history.height == verified_height);
    let mut history = Sha256::new();
    for item in &retained_history.objects {
        let filename = item.kind.file_name(item.height);
        let original = fs::read(fixture.history.join(&filename)).unwrap();
        let installed = fs::read(destination.join("history-cache").join(filename)).unwrap();
        assert!(original.len() as u64 == item.length && hash(&original) == item.sha256);
        assert!(installed == original);
        history.update(item.encode());
    }
    let mut view =
        VerifiedIncremental::restore(&fixture.genesis, head, &destination.join("public-pages"))
            .expect("authenticated selected public view");
    assert!(
        replay.ledger().height() == view.height()
            && replay.ledger().state_hash() == view.state_hash()
    );
    assert!(replay.ledger().root() == view.root());
    let (audit, funds) = owning_money(&mut WalletV2::from_store(store), &mut view);
    assert!(
        original["funds"] == funds,
        "original monetary inventory changed"
    );
    let facts = json!({
        "schema": "cec-wallet-gui-s11-owning-audit-v1",
        "catalog": {
            "lineage": hex::encode(recovery.lineage), "root_binding": hex::encode(data.root_binding),
            "generation": current.decision().state().generation, "head": hex::encode(current.decision().head()),
            "recover_request": hex::encode(recovery.request), "recoveries": 1,
            "personal_digest": hex::encode(personal.digest), "personal_generation": personal.generation,
            "personal_tombstones": personal.tombstones, "sibling_missing_factor": true,
            "saved_source_identity_sha256": hex::encode(hash(&serde_json::to_vec(&source).unwrap()))
        },
        "owner": {
            "allocation_sha256": hex::encode(hash(&serde_json::to_vec(&custody.allocation).unwrap())),
            "restore_operation": hex::encode(operation), "kit_sha256": hex::encode(account.kit_digest),
            "card_sha256": hex::encode(account.card_digest), "archive_original_sha256": hex::encode(hash(&account.trust.original)),
            "archive_digest": hex::encode(statement.native.archive_digest),
            "writer_generation": writer_generation, "writer_session_sha256": hex::encode(hash(&statement.next_session)),
            "fence_sha256": hex::encode(fence_digest)
        },
        "monetary": {
            "signed_history": signed, "signed_payment_rows": view.payment_count(),
            "installed_signed_manifest_sha256": hex::encode(history.finalize()), "funds": funds,
        }
    });
    let witness = root.join("witness");
    if phase == "after-cold-close" {
        let prior = object(&witness.join("audit-after-first-close.json"));
        assert!(
            prior["facts"] == facts,
            "first and cold custody or monetary facts differ"
        );
        assert!(
            prior["process_id"].as_u64() != Some(u64::from(std::process::id()))
                || prior["process_start_ticks"] != process_start_ticks()
        );
    }
    write_witness(
        root,
        &phase,
        &json!({
            "phase": phase, "facts": facts, "process_id": std::process::id(),
            "process_start_ticks": process_start_ticks(), "elapsed_ms": started.elapsed().as_millis(),
            "authenticated_private_head": hex::encode(private_head),
            "complete_inventory_sha256": hex::encode(audit),
            "leases": "authenticated stopped selection; guarded financial head",
        }),
    );
}

fn process_start_ticks() -> String {
    let stat = fs::read_to_string("/proc/self/stat").unwrap();
    stat.rsplit_once(')')
        .unwrap()
        .1
        .split_whitespace()
        .nth(19)
        .unwrap()
        .into()
}
