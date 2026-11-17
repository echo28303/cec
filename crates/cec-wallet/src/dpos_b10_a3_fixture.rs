//! A3's original genuine partial delegation, with separate custody and permit.
use super::*;
use cec_core::pndr_dpos_b10_a3_binding as a3;
use cec_nam::dpos::{Action, Class, Shares, Units};
pub(super) fn retained_h10() -> bool {
    match std::env::var("CEC_B10_A3_RETAINED_H10").as_deref() {
        Err(std::env::VarError::NotPresent) => false,
        Ok("1") => true,
        _ => panic!("unselected A3 retained phase"),
    }
}
pub(super) fn retained_h18() -> bool {
    match std::env::var("CEC_B10_A3_RETAINED_H18").as_deref() {
        Err(std::env::VarError::NotPresent) => false,
        Ok("1") => true,
        _ => panic!("unselected A3 retained H18 phase"),
    }
}
pub(super) fn remaining_work() -> u64 {
    let path = PathBuf::from(std::env::var_os("CEC_B10_A3_INVOCATION_PATH").unwrap());
    let root = Path::new(a3::RUN_ROOT);
    assert!(!(retained_h10() && retained_h18()));
    let sequence = if retained_h18() {
        4
    } else if retained_h10() {
        match path.file_name().and_then(|s| s.to_str()) {
            Some("02.json") => 2,
            Some("03.json") => 3,
            _ => panic!("unselected H10 continuation"),
        }
    } else {
        1
    };
    assert_eq!(path, root.join(format!("invocations/{sequence:02}.json")));
    let meta = fs::symlink_metadata(&path).unwrap();
    assert!(meta.is_file() && !meta.file_type().is_symlink());
    assert_eq!(meta.mode() & 0o777, 0o600);
    assert_eq!(meta.nlink(), 1);
    assert_eq!(meta.uid(), unsafe { libc::geteuid() });
    let raw = fs::read(path).unwrap();
    assert_eq!(
        hex::encode(Sha256::digest(&raw)),
        std::env::var("CEC_B10_A3_INVOCATION_SHA256").unwrap()
    );
    let value = cec_core::cj::parse(&raw, 8192).unwrap();
    assert_eq!(cec_core::cj::encode(&value).unwrap(), raw);
    let fields = cec_core::cj::exact_fields(
        &value,
        &[
            "schema",
            "run_root",
            "source_commit",
            "sequence",
            "not_before_unix",
            "work_expires_unix",
            "expires_unix",
            "max_native_height",
            "max_fresh_work",
            "max_originals",
            "max_admission_markers",
            "max_handovers",
        ],
    )
    .unwrap();
    assert_eq!(fields["schema"], "cec-dpos-b10-a3-invocation-v1");
    assert_eq!(fields["run_root"], a3::RUN_ROOT);
    assert_eq!(
        fields["source_commit"],
        std::env::var("CEC_B10_A3_SOURCE_COMMIT").unwrap()
    );
    assert_eq!(fields["sequence"], sequence);
    for (key, expected) in [
        ("max_native_height", 64),
        ("max_fresh_work", 2),
        ("max_originals", 12),
        ("max_admission_markers", 8),
        ("max_handovers", 8),
    ] {
        assert_eq!(fields[key], expected);
    }
    let start = fields["not_before_unix"].as_u64().unwrap();
    let end = fields["work_expires_unix"].as_u64().unwrap();
    let absolute = fields["expires_unix"].as_u64().unwrap();
    assert!(end > start && end - start <= 1500);
    if retained_h18() {
        assert_eq!(end - start, 1500);
    }
    assert_eq!(absolute.checked_sub(end), Some(300));
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert!(now >= start && now < end);
    let remaining = end.checked_sub(now).unwrap().saturating_sub(1);
    assert!(remaining > 0);
    preflight_shape();
    remaining
}

fn preflight_shape() {
    let cap = cec_core::handover::Capacity::DposB03Local;
    assert!(2 <= a3::PRIMARY_MAX_FRESH_WORK);
    assert!(5 <= a3::PRIMARY_MAX_ORIGINALS);
    assert!(32 <= a3::PRIMARY_MAX_HEIGHT);
    assert!(6 <= cap.max_transitions());
    assert!(7 + 2 < a1::MONETARY_COMPLEX_ORIGINS);
    let facts = 10usize; // Two originals, exit3, Active residual4 and carry Merge1.
    let slots = cap.max_slots();
    let certificate =
        41 + cec_core::certificate::AuthorityTag::SIZE + slots.div_ceil(8) + slots * 64;
    let per = cec_ledger::descriptor::P8_OWNER_CANDIDATE_BYTES + 3 * certificate + 128;
    assert!(facts <= cap.max_local_payments() && facts <= cap.max_payments());
    assert!(facts * per <= cap.max_origin_dependency_bytes());
    assert!(
        facts * per <= cap.local_dependency_bytes() && facts * per <= cap.global_dependency_bytes()
    );
    assert!(5 < crate::wallet_store::dpos_owner_store::MAX_PLANS);
    assert!(7 + 2 < a1::MONETARY_RESIDENT_BRANCHES);
}
#[test]
fn a3_selected_partial_shape_fits_unchanged_limits() {
    preflight_shape();
}

pub(super) fn retain_execution(root: &Path, init: &Value, app: &[u8]) {
    let value = json!({"schema":"cec-dpos-b10-a3-execution-v1","run_root":a3::RUN_ROOT,
      "source_commit":std::env::var("CEC_B10_A3_SOURCE_COMMIT").unwrap(),
      "local_profile_hex":hex::encode(a1::profile()),
      "init_request_sha256":hex::encode(Sha256::digest(serde_json::to_vec(init).unwrap())),
      "app_state_sha256":hex::encode(Sha256::digest(app)),"max_native_height":64,
      "max_fresh_work":2,"max_originals":12,"max_admission_markers":8,"max_handovers":8});
    retain(
        &root.join("execution.json"),
        &cec_core::cj::encode(&value).unwrap(),
    );
}

pub(super) async fn certify_all(
    nodes: &[Arc<cec_node::Node>],
    ledger: &Ledger,
    bytes: &[u8],
) -> (Vec<u8>, Vec<u8>) {
    // Delegation changes actual powers. All four current participants guarantee
    // the owning weighted quorum; a positional first-three shortcut does not.
    let mut reserve = Vec::new();
    for node in nodes {
        reserve.push(
            component_fixture::peer_vote(node, bytes, None)
                .await
                .unwrap(),
        );
    }
    let rc = certificate(ledger, Phase::Reserve, &reserve);
    let mut publish = Vec::new();
    let raw = rc.encode().unwrap();
    for node in nodes {
        publish.push(
            component_fixture::peer_vote(node, bytes, Some(&raw))
                .await
                .unwrap(),
        );
    }
    receipt(bytes, &rc, &certificate(ledger, Phase::Publish, &publish))
}

pub(super) fn low_space_refuses(history: &History, bytes: &[u8]) {
    let writer = &history.writers[1];
    let tx = Candidate::decode(bytes).unwrap().identity().unwrap();
    let before = writer.status().unwrap();
    let ledger = writer.snapshot().unwrap().state_hash();
    let duties = writer.historical_payment_duties(tx).unwrap();
    writer.test_set_retained_space_unavailable(true).unwrap();
    assert!(matches!(
        writer.continue_financial(Phase::Reserve, bytes, None),
        Err(cec_store::StoreError::Busy)
    ));
    writer.test_set_retained_space_unavailable(false).unwrap();
    let after = writer.status().unwrap();
    assert_eq!(before.durable_sequence, after.durable_sequence);
    assert_eq!(before.reserve_count, after.reserve_count);
    assert_eq!(before.reserve_budget, after.reserve_budget);
    assert_eq!(writer.snapshot().unwrap().state_hash(), ledger);
    assert!(writer.historical_payment_duties(tx).unwrap() == duties);
    retain_json(
        &history.root.join("partial-low-space-refusal.json"),
        &json!({"candidate":hex::encode(tx),
      "before_effects":true,"durable_sequence":before.durable_sequence,"state_duties_reservations_unchanged":true}),
    );
}

pub(super) async fn run_trace(
    mut h: A1History,
    seed: [u8; 32],
    finalizer: SigningKey,
    issuer: SigningKey,
    started: Instant,
    api: TcpListener,
) {
    let root = h.inner.root.clone();
    assert_eq!(root, Path::new(a3::RUN_ROOT));
    let genesis = h.inner.genesis.clone();
    let blocks = root.join("public/blocks");
    let deadline = lifetime_work_deadline();
    // This zero-fee staking path has no contacted recipient. Use normal
    // protected creation directly; contact setup cannot grant staking rights.
    private_dir(&root.join("owner"));
    let (mut wallet, mut view) = crate::pndr_import_history::create_fresh_local_network_until(
        &root.join("owner/wallet"),
        &root.join("owner/keyring"),
        zeroize::Zeroizing::new(seed),
        &genesis,
        &crate::pndr_import_history::HistoryPaths {
            helper: &h.inner.helper,
            engine_genesis: &h.inner.engine,
            blocks: &blocks,
            pages: &root.join("owner/public-pages"),
        },
        9,
        Arc::new(std::sync::atomic::AtomicBool::new(false)),
        deadline,
    )
    .unwrap();
    wallet
        .provision_nam_authority(crate::NamAuthorityPurpose::Admission, finalizer.to_bytes())
        .unwrap();
    wallet
        .provision_nam_authority(crate::NamAuthorityPurpose::Issuer, issuer.to_bytes())
        .unwrap();
    wallet.refresh_view(&mut view).unwrap();
    let owner = CurrentWallet {
        wallet,
        view,
        config: crate::cli::Config {
            wallet_dir: root.join("owner/wallet"),
            api_address: api.local_addr().unwrap(),
            native_observer: h.inner.helper.clone(),
            engine_genesis_file: h.inner.engine.clone(),
            history_cache: blocks,
            public_pages_v2: Some(root.join("owner/public-pages")),
        },
        genesis,
    };
    run_owner_trace(h, owner, started).await;
}

async fn run_owner_trace(mut h: A1History, mut owner: CurrentWallet, started: Instant) {
    let root = h.inner.root.clone();
    let genesis = h.inner.genesis.clone();
    let deadline = lifetime_work_deadline();
    let own = owner.wallet.nam_owner().unwrap();
    let initial = h.inner.writers[0].snapshot().unwrap();
    let entitlement = initial
        .descriptor()
        .nam_genesis()
        .partition()
        .entitlements()
        .iter()
        .filter(|e| e.owner == own && e.role == cec_nam::genesis_partition::Role::Delegation)
        .max_by_key(|e| e.amount)
        .unwrap()
        .clone();
    assert_eq!(entitlement.amount, 69);
    assert!(
        initial
            .staking()
            .unwrap()
            .financial_owner(entitlement.pool)
            .unwrap()
            != own
    );
    let entitlement_id = entitlement.identity;
    let (adopt, _, _) = execute(
        &mut owner,
        &mut h,
        Command::Adopt {
            admission: WalletAdmissionPolicy::NoExpiration,
            fee: 0,
            entitlement: hex::encode(entitlement_id),
        },
        11,
        0,
    )
    .await;
    assert_eq!(adopt.action, Action::Adopt);
    assert_eq!(adopt.outputs.len(), 1);
    let original = &adopt.outputs[0];
    assert!(original.1.role == cec_nam::genesis_partition::Role::Delegation);
    assert_eq!(original.1.class, Class::Active);
    let total = original.1.units.get();
    let requested = total / 2;
    assert!(requested > 0 && requested < total);
    while h.height() < 18 {
        h.advance(vec![], false, None);
    }
    owner
        .advance_to_until(&NativeCrypto::new(), 17, None, deadline)
        .unwrap();
    let prepared = command(
        &mut owner,
        Command::Request {
            admission: WalletAdmissionPolicy::NoExpiration,
            fee: 0,
            claim: hex::encode(original.0.bytes()),
            units: requested,
        },
    );
    let plan = prepared["plan"].as_str().unwrap().to_owned();
    command(&mut owner, Command::Prove { plan: plan.clone() });
    select_original_h19(&mut h);
    let (request, _, _) = execute_plan(&mut owner, &mut h, &plan, 20, 0).await;
    run_after_request(h, owner, started, adopt, request).await;
}

fn select_original_h19(h: &mut A1History) {
    assert_eq!(h.inner.root, Path::new(a3::RUN_ROOT));
    let cut = h.inner.writers[0].snapshot().unwrap();
    assert_eq!(cut.height(), 18);
    let prior = h.inner.writers[0].checkpoint_record(18).unwrap().unwrap();
    let native = cec_ledger::NativeBlockInput {
        current: powers(&cut, 19),
        next: powers(&cut, 20),
        evidence_hash: prior.native_input.as_ref().unwrap().evidence_hash,
        evidence: vec![],
    };
    let entry = cec_ledger::retained_lifetime::Transition::prepare(&cut, &native)
        .unwrap()
        .encode()
        .unwrap();
    // The failed combined proposal already retained this exact selector. Never
    // replace it or the original Request's candidate/proof/certificates.
    retain(
        &h.inner.root.join("requests/segment-selection.entry"),
        &entry,
    );
    h.advance(vec![entry], false, Some(seconds(19, 0)));
    assert_eq!(h.height(), 19);
}

async fn run_after_request(
    mut h: A1History,
    mut owner: CurrentWallet,
    started: Instant,
    adopt: cec_nam::dpos::Statement,
    request: cec_nam::dpos::Statement,
) {
    let root = h.inner.root.clone();
    let genesis = h.inner.genesis.clone();
    let deadline = lifetime_work_deadline();
    assert_eq!(adopt.action, Action::Adopt);
    assert_eq!(adopt.outputs.len(), 1);
    let original = &adopt.outputs[0];
    let entitlement_id = adopt.entitlement;
    let total = original.1.units.get();
    let requested = total / 2;
    assert_eq!(h.height(), 21);
    assert_eq!(request.outputs.len(), 2);
    let residual = request
        .outputs
        .iter()
        .find(|(_, m)| m.class == Class::Active)
        .unwrap()
        .clone();
    let pending = request
        .outputs
        .iter()
        .find(|(_, m)| m.class == Class::Reserved)
        .unwrap()
        .clone();
    assert_eq!(residual.1.units.get(), total - requested);
    assert_eq!(pending.1.units.get(), requested);
    assert!(residual.1.role == cec_nam::genesis_partition::Role::Delegation);
    for (_, metadata) in [&residual, &pending] {
        assert_eq!(
            metadata.exposures[0].history,
            original.1.exposures[0].history
        );
    }
    while h.height() < 22 {
        h.advance(vec![], false, None);
    }
    let at_e = h.inner.writers[0].snapshot().unwrap();
    let residual_assets_e = at_e.staking().unwrap().owned_assets(&residual.1).unwrap();
    let pending_assets_e = at_e.staking().unwrap().owned_assets(&pending.1).unwrap();
    assert!(residual_assets_e > Units::ZERO && pending_assets_e > Units::ZERO);
    while h.height() < 24 {
        h.advance(vec![], false, None);
    }
    owner
        .advance_to_until(&NativeCrypto::new(), 23, None, deadline)
        .unwrap();
    let current = h.inner.writers[0].snapshot().unwrap();
    let result = current
        .staking()
        .unwrap()
        .result(pending.1.reservation)
        .unwrap()
        .clone();
    assert_eq!(result.effective_height, 22);
    assert_eq!(result.requested_units.get(), requested);
    assert_eq!(
        u128::from(pending_assets_e.get()),
        result.metadata.units.get()
    );
    let clear = u64::try_from(result.metadata.maturity_seconds)
        .unwrap()
        .max(result.liability_deadline.checked_add(1).unwrap());
    let age = clear.saturating_sub(seconds(25, 0));
    retain_json(
        &root.join("partial-effective-and-aging.json"),
        &json!({"E":result.effective_height,
      "E_seconds":result.effective_seconds,"maturity_seconds":result.metadata.maturity_seconds,
      "liability_deadline":result.liability_deadline,"component_age_offset":age,"original_units":total,
      "requested_units":requested,"residual_units":residual.1.units.get(),"scope":"signed-offline component, not elapsed live maturity"}),
    );
    let (realized, _, _) = execute(
        &mut owner,
        &mut h,
        Command::Realize {
            admission: WalletAdmissionPolicy::NoExpiration,
            fee: 0,
            claim: hex::encode(pending.0.bytes()),
        },
        25,
        age,
    )
    .await;
    let (closed, _, _) = execute(
        &mut owner,
        &mut h,
        Command::Close {
            admission: WalletAdmissionPolicy::NoExpiration,
            fee: 0,
            claim: hex::encode(realized.outputs[0].0.bytes()),
        },
        27,
        age,
    )
    .await;
    let (redeem, _, bytes) = execute(
        &mut owner,
        &mut h,
        Command::Redeem {
            admission: WalletAdmissionPolicy::NoExpiration,
            fee: 0,
            claim: hex::encode(closed.outputs[0].0.bytes()),
        },
        29,
        age,
    )
    .await;
    assert!(redeem.payout_atoms > 0);
    let carry = redeem.outputs[0].1.units.get();
    assert_eq!(
        u128::from(redeem.payout_atoms) * 4096 + carry,
        result.metadata.units.get()
    );
    audit_native_payout_with_count(
        &mut h, &mut owner, &redeem, &bytes, 25, age, deadline, false, 5,
    );
    let final_state = h.inner.writers[0].snapshot().unwrap();
    let residual_assets_f = final_state
        .staking()
        .unwrap()
        .owned_assets(&residual.1)
        .unwrap();
    assert!(residual_assets_f > Units::ZERO);
    retain_json(
        &root.join("partial-branch-accounting.json"),
        &json!({
      "original_entitlement":hex::encode(entitlement_id),"genesis_delegation_atoms":69,
      "origin":hex::encode(original.1.exposures[0].history),"original_shares":total,
      "exit_shares":requested,"residual_shares":residual.1.units.get(),
      "E":result.effective_height,"residual_assets_at_E":residual_assets_e.get(),
      "exit_assets_at_E":pending_assets_e.get(),"residual_assets_at_F":residual_assets_f.get(),
      "payout_atoms":redeem.payout_atoms,"exit_carry_quanta":carry,
      "both_original_lineages_preserved":true,"exit_payout_plus_carry_equals_frozen_assets":true}),
    );
    let residual_row = owner.wallet.store.dpos_claim(&residual.0.bytes()).unwrap();
    let residual_opening = residual_row.opening().unwrap();
    assert!(residual_opening.metadata == residual.1);
    let nf = residual_opening
        .nullifier(
            residual_row.binding,
            residual_row.profile,
            owner.wallet.nam_secret().unwrap().field(),
        )
        .unwrap();
    assert!(!final_state.staking().unwrap().claim_spent(nf.bytes()));
    assert!(!owner.wallet.store.dpos_claim_locked(&nf.bytes()).unwrap());
    let witness = crate::dpos_owner::continuation_witness(
        final_state.staking().unwrap(),
        owner.wallet.nam_secret().unwrap(),
        vec![residual_opening],
        Action::RequestExit,
        Some(residual.1.units.get()),
        final_state.descriptor().nam_context().identity(),
        final_state.root(),
    )
    .unwrap();
    final_state
        .staking()
        .unwrap()
        .check(&witness.statement)
        .unwrap();
    // No residual operation is prepared, proved or signed: the ordinary owner
    // composition and owning current check establish its surviving usability.
    let plans = owner.wallet.store.dpos_plans().unwrap();
    assert_eq!(plans.len(), 5);
    let original_plans = plans
        .iter()
        .map(|p| {
            let plan = hex::encode(p.id);
            (
                plan.clone(),
                command(&mut owner, Command::LookupPlan { plan: plan.clone() }),
                command(
                    &mut owner,
                    Command::LookupConfirmation { plan: plan.clone() },
                ),
                candidate(&mut owner, &plan),
            )
        })
        .collect::<Vec<_>>();
    let CurrentWallet {
        wallet,
        view,
        config,
        ..
    } = owner;
    drop(view);
    drop(wallet);
    let (wallet, view) = crate::pndr_import_history::reopen(
        &root.join("owner/wallet"),
        &root.join("owner/keyring"),
        &genesis,
        &root.join("owner/public-pages"),
    )
    .unwrap();
    owner = CurrentWallet {
        wallet,
        view,
        config,
        genesis: genesis.clone(),
    };
    let mut transactions = Vec::new();
    for (plan, prepared, confirmed, raw) in original_plans {
        assert_eq!(
            command(&mut owner, Command::LookupPlan { plan: plan.clone() }),
            prepared
        );
        assert_eq!(
            command(
                &mut owner,
                Command::LookupConfirmation { plan: plan.clone() }
            ),
            confirmed
        );
        assert_eq!(candidate(&mut owner, &plan), raw);
        transactions.push(Candidate::decode(&raw).unwrap().identity().unwrap());
    }
    let reopened = owner
        .wallet
        .store
        .dpos_claim(&residual.0.bytes())
        .unwrap()
        .opening()
        .unwrap();
    assert!(reopened.metadata == residual.1);
    assert!(!owner.wallet.store.dpos_claim_locked(&nf.bytes()).unwrap());
    let mut counts = Vec::new();
    for i in 0..4 {
        let before = h.inner.writers[i]
            .financial_handover_status()
            .unwrap()
            .lifetime_known_originals;
        let duties = transactions
            .iter()
            .map(|tx| h.inner.writers[i].historical_payment_duties(*tx).unwrap())
            .collect::<Vec<_>>();
        h.inner.reopen(i);
        assert_eq!(
            h.inner.writers[i]
                .financial_handover_status()
                .unwrap()
                .lifetime_known_originals,
            before
        );
        assert_eq!(
            h.inner.writers[i].snapshot().unwrap().state_hash(),
            final_state.state_hash()
        );
        assert!(
            transactions
                .iter()
                .zip(duties)
                .all(|(tx, d)| h.inner.writers[i].historical_payment_duties(*tx).unwrap() == d)
        );
        counts.push(before);
    }
    h.inner.driver.finish();
    retain_json(
        &root.join("RESULT.json"),
        &json!({"status":"A3_NATIVE_PARTIAL_DELEGATION_PAYOUT_PASS",
      "F":30,"signed_follow_on":31,"next_authority":32,"ordinary_payout_atoms":redeem.payout_atoms,
      "original_units":total,"requested_units":requested,"active_residual_units":residual.1.units.get(),
      "residual_valid_unspent_unlocked":true,"owner_originals_reopened":5,"writer_original_counts":counts,
      "fee_atoms":0,"seconds":started.elapsed().as_secs_f64(),"component_time_only":true}),
    );
}

pub(super) async fn run_retained_h10() {
    run_retained(10).await;
}

/// Completed-only owner audit. It opens no Guard, producer, provider or RPC,
/// selects no new invocation, and issues no financial command or proof job.
pub(super) fn completed_owner_payout_reopen() {
    let deadline = Instant::now() + Duration::from_secs(120);
    let root = PathBuf::from(a3::RUN_ROOT);
    assert_eq!(root.canonicalize().unwrap(), root);
    let result: Value =
        serde_json::from_slice(&fs::read(root.join("RESULT.json")).unwrap()).unwrap();
    assert_eq!(result["status"], "A3_NATIVE_PARTIAL_DELEGATION_PAYOUT_PASS");
    assert_eq!(result["F"], 30);
    assert_eq!(result["signed_follow_on"], 31);
    assert_eq!(result["next_authority"], 32);
    let payout_record: Value =
        serde_json::from_slice(&fs::read(root.join("ordinary-payout.json")).unwrap()).unwrap();
    assert_eq!(payout_record["verified_owning_intake"], true);
    let tx = id(&payout_record["transaction"]);
    let profile = cec_abci::cli::NamProfileFiles::load(&root.join("proof-profile")).unwrap();
    let permit = fs::read(root.join("authorization.json")).unwrap();
    let fields: Value = serde_json::from_slice(&permit).unwrap();
    let helper = PathBuf::from(std::env::var_os("CEC_B10_A3_HELPER").unwrap());
    let genesis = ApplicationGenesis::load_b10_retained_local(
        &helper,
        &root.join("engine/config/genesis.json"),
        &root.join("public/blocks"),
        id(&fields["engine_genesis_sha256"]),
        id(&fields["config_hash_hex"]),
        profile.artifacts(),
        profile.trust(),
        &permit,
        &root,
    )
    .unwrap();
    assert!(Instant::now() < deadline);
    let (wallet, view) = crate::pndr_import_history::reopen(
        &root.join("owner/wallet"),
        &root.join("owner/keyring"),
        &genesis,
        &root.join("owner/public-pages"),
    )
    .unwrap();
    assert!(matches!(view.height(), 29 | 30));
    let starting_height = view.height();
    let genesis = Arc::new(genesis);
    let mut owner = CurrentWallet {
        wallet,
        view,
        config: crate::cli::Config {
            wallet_dir: root.join("owner/wallet"),
            api_address: fields["nodes"][0]["api_address"]
                .as_str()
                .unwrap()
                .parse()
                .unwrap(),
            native_observer: helper,
            engine_genesis_file: root.join("engine/config/genesis.json"),
            history_cache: root.join("public/blocks"),
            public_pages_v2: Some(root.join("owner/public-pages")),
        },
        genesis: genesis.clone(),
    };
    let observed: Value =
        serde_json::from_slice(&fs::read(root.join("observed-H30.json")).unwrap()).unwrap();
    // The completed trace confirmed Redeem29 using signed30. Consume only the
    // already retained signed31 to authenticate F30 through the normal suffix
    // path, then reopen that durable selection. No header or payment is made.
    owner
        .advance_to_until(
            &NativeCrypto::new(),
            30,
            Some(id(&observed["state"])),
            deadline,
        )
        .unwrap();
    let CurrentWallet { wallet, view, .. } = owner;
    drop(view);
    drop(wallet);
    let (mut wallet, mut view) = crate::pndr_import_history::reopen(
        &root.join("owner/wallet"),
        &root.join("owner/keyring"),
        &genesis,
        &root.join("owner/public-pages"),
    )
    .unwrap();
    assert_eq!(view.height(), 30);
    let plans = wallet.store.dpos_plans().unwrap();
    assert_eq!(plans.len(), 5);
    let redeem_plan = plans
        .iter()
        .find(|plan| plan.public().unwrap().action == Action::Redeem)
        .unwrap();
    assert_eq!(
        wallet
            .store
            .dpos_status(&redeem_plan.id)
            .unwrap()
            .confirmed
            .unwrap()
            .0,
        29
    );
    let retained_candidate = wallet
        .store
        .dpos_candidate(&redeem_plan.id)
        .unwrap()
        .unwrap();
    let bytes =
        cec_api::decode(&retained_candidate.bytes, cec_nam::operation::MAX_CANDIDATE).unwrap();
    let candidate = Candidate::decode(&bytes).unwrap();
    assert_eq!(candidate.identity().unwrap(), tx);
    let Kind::DposClaim { statement } = candidate.body.kind else {
        panic!("original Redeem")
    };
    let redeem = cec_nam::dpos::Statement::decode(&statement).unwrap();
    assert_eq!(redeem.action, Action::Redeem);
    assert!(redeem.payout_atoms > 0);
    assert_eq!(result["ordinary_payout_atoms"], redeem.payout_atoms);
    assert_eq!(payout_record["amount"], redeem.payout_atoms);
    assert_eq!(view.applied(&tx).unwrap().unwrap().0, 29);
    let notes = wallet.store.nam_notes(None, 128).unwrap();
    let matching = notes
        .iter()
        .filter(|note| note.origin == tx && note.output_index == 0)
        .collect::<Vec<_>>();
    assert_eq!(matching.len(), 1);
    let payout = matching[0];
    let opening = payout.opening().unwrap();
    assert_eq!(opening.asset, NATIVE);
    assert_eq!(opening.amount, redeem.payout_atoms);
    assert!(opening.owner == wallet.nam_owner().unwrap());
    let commitment = opening.commitment().unwrap();
    assert!(Some(commitment) == redeem.payout_commitment);
    assert_eq!(commitment.bytes(), payout.commitment);
    assert_eq!(view.commitment(payout.position).unwrap(), payout.commitment);
    assert_eq!(payout_record["position"], payout.position);
    assert_eq!(payout_record["output_index"], payout.output_index);
    assert!(
        opening
            .nullifier(wallet.nam_secret().unwrap().field())
            .unwrap()
            .bytes()
            == payout.nullifier,
        "private payout nullifier mismatch"
    );
    assert!(view.spend(&payout.nullifier).unwrap().is_none());
    assert!(wallet.store.lock_data(&payout.nullifier).unwrap().is_none());
    assert!(Instant::now() < deadline);
    // Public result coordinates only. The original opening, owner secret and
    // unspent note's private nullifier remain in the owning encrypted store.
    retain_json(
        &root.join("completed-owner-payout-reopen.json"),
        &json!({
            "status":"COMPLETED_NORMAL_OWNER_PAYOUT_REOPEN_PASS", "F":30,
            "starting_owner_height":starting_height, "existing_signed_follow_on":31,
            "transaction":hex::encode(tx), "amount":opening.amount, "position":payout.position,
            "output_index":payout.output_index, "normal_owner_reopened":true,
            "original_redeem_confirmed_height":29, "original_opening_authenticated":true,
            "native_asset_owner_amount_commitment_nullifier_position_checked":true,
            "current_view_unspent_unlocked":true, "owner_original_plans":5,
            "new_native_invocations":0, "new_guard_opens":0,
            "new_proofs":0, "new_financial_commands":0,
        }),
    );
}
pub(super) async fn run_retained_h18() {
    run_retained(18).await;
}
async fn run_retained(height: u64) {
    assert!(
        (height == 10 && retained_h10() && !retained_h18())
            || (height == 18 && retained_h18() && !retained_h10())
    );
    let started = Instant::now();
    let remaining = remaining_work();
    WORK_END
        .set(started + Duration::from_secs(remaining))
        .unwrap();
    let root = PathBuf::from(a3::RUN_ROOT);
    let original: Value =
        serde_json::from_slice(&fs::read(root.join("invocation-01-result.json")).unwrap()).unwrap();
    assert_eq!(original["exit_code"], 101);
    assert_eq!(original["remaining_group_members"], json!([]));
    let profile = cec_abci::cli::NamProfileFiles::load(&root.join("proof-profile")).unwrap();
    let permit = fs::read(root.join("authorization.json")).unwrap();
    let fields: Value = serde_json::from_slice(&permit).unwrap();
    let helper = PathBuf::from(std::env::var_os("CEC_B10_A3_HELPER").unwrap());
    let producer = PathBuf::from(std::env::var_os("CEC_B10_A3_FIXTURE_BIN").unwrap());
    let engine = root.join("engine/config/genesis.json");
    let blocks = root.join("public/blocks");
    let mut loaded = ApplicationGenesis::load_b10_retained_local(
        &helper,
        &engine,
        &blocks,
        id(&fields["engine_genesis_sha256"]),
        id(&fields["config_hash_hex"]),
        profile.artifacts(),
        profile.trust(),
        &permit,
        &root,
    )
    .unwrap();
    let rpc = signed::PublicRpc::new(blocks.clone());
    loaded
        .bind_b10_local_rpc(&engine, id(&fields["engine_genesis_sha256"]), &rpc.url())
        .unwrap();
    let replay = loaded.ledger().replay_history_verifier(&blocks).unwrap();
    let genesis = Arc::new(loaded);
    let observed: Value =
        serde_json::from_slice(&fs::read(root.join(format!("observed-H{height}.json"))).unwrap())
            .unwrap();
    let writers = (0..4)
        .map(|i| {
            Arc::new(
                DurableWriter::open_nam_with_limits_and_replay_history(
                    config(&root, i),
                    genesis.ledger().clone(),
                    limits(),
                    &replay,
                )
                .unwrap(),
            )
        })
        .collect::<Vec<_>>();
    for writer in &writers {
        assert_eq!(writer.snapshot().unwrap().height(), height);
        assert_eq!(
            hex::encode(writer.snapshot().unwrap().state_hash()),
            observed["state"]
        );
        assert!(writer.financial_handover_status().unwrap().ready);
        assert_eq!(
            writer
                .financial_handover_status()
                .unwrap()
                .lifetime_known_originals,
            if height == 18 { 2 } else { 0 }
        );
    }
    let (mut wallet, view) = crate::pndr_import_history::reopen(
        &root.join("owner/wallet"),
        &root.join("owner/keyring"),
        &genesis,
        &root.join("owner/public-pages"),
    )
    .unwrap();
    assert_eq!(
        wallet.store.dpos_plans().unwrap().len(),
        if height == 18 { 2 } else { 0 }
    );
    let mut owner = CurrentWallet {
        wallet,
        view,
        config: crate::cli::Config {
            wallet_dir: root.join("owner/wallet"),
            api_address: fields["nodes"][0]["api_address"]
                .as_str()
                .unwrap()
                .parse()
                .unwrap(),
            native_observer: helper.clone(),
            engine_genesis_file: engine.clone(),
            history_cache: blocks,
            public_pages_v2: Some(root.join("owner/public-pages")),
        },
        genesis: genesis.clone(),
    };
    // The exact existing keyring, contact bundles and enrollments remain. No
    // contacted recipient is used by this staking-only continuation.
    if height == 10 {
        retain_json(
            &root.join("h10-original-reopen.json"),
            &json!({"height":10,"writers":4,
        "financial_originals":0,"owner_staking_plans":0,"same_custody":true,"contact_acceptance_not_requested":true}),
        );
    }
    let retained = if height == 18 {
        let stopped: Value =
            serde_json::from_slice(&fs::read(root.join("invocation-03-result.json")).unwrap())
                .unwrap();
        assert_eq!(stopped["exit_code"], 78);
        assert_eq!(stopped["remaining_group_members"], json!([]));
        let plans = owner.wallet.store.dpos_plans().unwrap();
        let adopted = plans
            .iter()
            .find(|p| p.public().unwrap().action == Action::Adopt)
            .unwrap();
        let requested = plans
            .iter()
            .find(|p| p.public().unwrap().action == Action::RequestExit)
            .unwrap();
        assert_ne!(adopted.id, requested.id);
        let adopted_plan = hex::encode(adopted.id);
        let request_plan = hex::encode(requested.id);
        assert_eq!(
            command(
                &mut owner,
                Command::LookupConfirmation {
                    plan: adopted_plan.clone()
                }
            )["height"],
            11
        );
        assert!(
            owner
                .wallet
                .store
                .dpos_status(&requested.id)
                .unwrap()
                .confirmed
                .is_none()
        );
        let adopted_bytes = candidate(&mut owner, &adopted_plan);
        let request_bytes = candidate(&mut owner, &request_plan);
        assert_eq!(
            request_bytes,
            fs::read(root.join(format!("requests/{request_plan}.candidate"))).unwrap()
        );
        let request_tx = Candidate::decode(&request_bytes)
            .unwrap()
            .identity()
            .unwrap();
        let adopted_candidate = Candidate::decode(&adopted_bytes).unwrap();
        let adopted_tx = adopted_candidate.identity().unwrap();
        let Kind::DposClaim { statement } = adopted_candidate.body.kind else {
            panic!("original Adopt")
        };
        let adopted_statement = cec_nam::dpos::Statement::decode(&statement).unwrap();
        assert_eq!(adopted_statement.action, Action::Adopt);
        for writer in &writers {
            let state = writer.snapshot().unwrap();
            assert!(!state.applied().contains_key(&request_tx));
            assert!(
                writer
                    .historical_payment_duties(request_tx)
                    .unwrap()
                    .has_duty()
            );
            assert!(state.applied().contains_key(&adopted_tx));
        }
        // Authenticate the exact original receipt before any successor header.
        // execute_plan rechecks it against the actual H20 authority after H19.
        let state = writers[0].snapshot().unwrap();
        let receipt_bytes =
            fs::read(root.join(format!("requests/{request_plan}.receipt"))).unwrap();
        let receipt = Receipt::decode_selected(
            &receipt_bytes,
            &state.context(),
            &state.cec_roster_at(19).unwrap(),
            state.descriptor().limits().max_transaction_bytes,
            state.descriptor().receipt_profile(),
        )
        .unwrap();
        assert_eq!(receipt.payment, request_bytes);
        command(
            &mut owner,
            Command::LookupPlan {
                plan: request_plan.clone(),
            },
        );
        retain_json(
            &root.join("h18-original-reopen.json"),
            &json!({"height":18,"writers":4,
            "known_originals_per_writer":2,"owner_plans":2,"adopt_confirmed_height":11,
            "request_plan":request_plan,"request_candidate":hex::encode(request_tx),
            "request_proof_sha256":hex::encode(Sha256::digest(&request_bytes)),
            "receipt_sha256":hex::encode(Sha256::digest(&receipt_bytes)),
            "request_unconfirmed":true,"same_custody":true,"new_proofs":0,"new_certificates":0}),
        );
        Some((request_plan, adopted_statement))
    } else {
        None
    };
    let remaining = lifetime_work_deadline()
        .saturating_duration_since(Instant::now())
        .as_secs();
    assert!(remaining > 0);
    let driver = if height == 18 {
        signed::Driver::with_a3_h18_continuation(
            &producer,
            &root.join("public"),
            Duration::from_secs(remaining),
            id(&fields["engine_genesis_sha256"]),
            id(&observed["block"]),
            &writers,
        )
    } else {
        signed::Driver::with_a3_h10_continuation(
            &producer,
            &root.join("public"),
            Duration::from_secs(remaining),
            id(&fields["engine_genesis_sha256"]),
            id(&observed["block"]),
            &writers,
        )
    };
    let mut h = A1History {
        current: Default::default(),
        inner: History {
            root,
            engine,
            helper,
            genesis,
            rpc,
            driver,
            writers,
        },
    };
    if let Some((plan, adopted)) = retained {
        select_original_h19(&mut h);
        let (request, _, _) = execute_plan(&mut owner, &mut h, &plan, 20, 0).await;
        run_after_request(h, owner, started, adopted, request).await;
    } else {
        run_owner_trace(h, owner, started).await;
    }
}
