use crate::wallet_store::dpos_owner_store::PlanData;
use cec_nam::{
    dpos::{Artifacts, Class, Metadata, Units, Witness},
    genesis_partition::Role,
    note::{self, FieldBytes},
};
fn field(n: u8) -> FieldBytes {
    let mut bytes = [0; 32];
    bytes[0] = n;
    FieldBytes::new(bytes).unwrap()
}
fn plan() -> PlanData {
    plan_with_role(Role::Delegation)
}
fn plan_with_role(role: Role) -> PlanData {
    let metadata = Metadata {
        pool: [1; 32],
        role,
        class: Class::Active,
        units: Units::from_atoms(1).unwrap().into(),
        effective_height: 1,
        maturity_seconds: 0,
        reservation: [0; 32],
        target_lineage: [0; 32],
        move_lineage: [0; 32],
        exposures: vec![],
    };
    let witness = Witness::adoption(
        [2; 32],
        [3; 32],
        [4; 32],
        field(7).field(),
        metadata,
        [5; 32],
        field(9),
    )
    .unwrap();
    PlanData::from_witness(&witness, field(9).bytes()).unwrap()
}
#[test]
fn retained_randomized_plan_roundtrip_wrong_owner_and_missing_dependency_refuse() {
    let plan = plan();
    let secret = field(7);
    let witness = plan.witness(secret).unwrap();
    assert_eq!(witness.statement.profile, Artifacts::profile());
    assert!(plan.witness(field(8)).is_err());
    let encoded = serde_json::to_vec(&plan).unwrap();
    let decoded: PlanData = serde_json::from_slice(&encoded).unwrap();
    assert!(decoded.witness(secret).unwrap().statement == witness.statement);
    assert!(
        decoded.witness(secret).unwrap().output_claims()[0]
            .commitment([2; 32], Artifacts::profile())
            .unwrap()
            == witness.output_claims()[0]
                .commitment([2; 32], Artifacts::profile())
                .unwrap()
    );
    let mut missing = plan.clone();
    missing.outputs.clear();
    assert!(missing.witness(secret).is_err());
    let mut substituted = plan.clone();
    substituted.native_root = field(10).bytes();
    assert!(substituted.witness(secret).is_err());
    let mut substituted = plan;
    substituted.outputs[0] = cec_api::encode(&[0; 207]);
    assert!(substituted.witness(secret).is_err());
}
#[test]
fn owner_commands_accept_no_private_witness_or_selected_settlement_data() {
    use crate::dpos_owner::Command;
    assert!(
        serde_json::from_str::<Command>(r#"{"op":"close","admission":{"policy":"no_expiration"},"fee":0,"claim":"00","settlement":{}}"#)
            .is_err()
    );
    assert!(
        serde_json::from_str::<Command>(
            r#"{"op":"redeem","admission":{"policy":"no_expiration"},"fee":0,"claim":"00","payout_owner":"other"}"#
        )
        .is_err()
    );
    assert!(
        serde_json::from_str::<Command>(r#"{"op":"request","admission":{"policy":"no_expiration"},"fee":0,"claim":"00","units":1}"#)
            .is_ok()
    );
    assert!(
        serde_json::from_str::<Command>(
            r#"{"op":"request","admission":{"policy":"no_expiration"},"claim":"00","units":1}"#
        )
        .is_err()
    );
    assert!(
        serde_json::from_str::<Command>(r#"{"op":"request","admission":{"policy":"no_expiration"},"fee":3,"claim":"00","units":1}"#)
            .is_ok()
    );
    assert!(note::owner(field(7).field()).unwrap() != note::owner(field(8).field()).unwrap());
}

#[test]
fn commission_command_selects_only_public_cutoff_and_pool() {
    use crate::dpos_owner::Command;
    assert!(
        serde_json::from_str::<Command>(
            r#"{"op":"commission","admission":{"policy":"no_expiration"},"fee":0,"pool":"00","through_height":240}"#
        )
        .is_ok()
    );
    for field in ["units", "owner", "opening", "predecessor", "candidate"] {
        let mut value = serde_json::json!({"op":"commission","admission":{"policy":"no_expiration"},"fee":0,"pool":"00","through_height":240});
        value[field] = serde_json::json!(1);
        assert!(serde_json::from_value::<Command>(value).is_err(), "{field}");
    }
}

#[test]
fn retained_commission_selection_and_opening_roundtrip_together() {
    let original = plan_with_role(Role::SelfBond);
    let secret = field(7);
    let selected = original
        .witness(secret)
        .unwrap()
        .with_commission_selection(cec_nam::dpos::CommissionSelection {
            predecessor: 0,
            through_height: 12,
        })
        .unwrap();
    // The actual Commission constructor uses adoption plus its authenticated
    // commission selection, rather than the separate AdoptCommission action.
    let command = crate::dpos_owner::Command::Commission {
        admission: crate::WalletAdmissionPolicy::ThroughHeight(100),
        fee: 0,
        pool: hex::encode(selected.statement.outputs[0].1.pool),
        through_height: 12,
    };
    assert_eq!(command.owner_action(), Some(cec_nam::dpos::Action::Adopt));
    assert!(selected.statement.action == cec_nam::dpos::Action::Adopt);
    let bound = PlanData::from_witness_with_admission(
        &selected,
        field(9).bytes(),
        crate::WalletAdmissionPolicy::ThroughHeight(100),
        true,
    )
    .unwrap()
    .with_owner_command(&command)
    .unwrap();
    assert!(bound.witness(secret).unwrap().statement == selected.statement);
    for wrong in [
        crate::dpos_owner::Command::Commission {
            admission: crate::WalletAdmissionPolicy::ThroughHeight(100),
            fee: 0,
            pool: hex::encode(selected.statement.outputs[0].1.pool),
            through_height: 13,
        },
        crate::dpos_owner::Command::Commission {
            admission: crate::WalletAdmissionPolicy::ThroughHeight(100),
            fee: 0,
            pool: hex::encode([99; 32]),
            through_height: 12,
        },
        crate::dpos_owner::Command::Adopt {
            admission: crate::WalletAdmissionPolicy::ThroughHeight(100),
            fee: 0,
            entitlement: hex::encode(selected.statement.entitlement),
        },
    ] {
        assert!(
            PlanData::from_witness_with_admission(
                &selected,
                field(9).bytes(),
                crate::WalletAdmissionPolicy::ThroughHeight(100),
                true
            )
            .unwrap()
            .with_owner_command(&wrong)
            .is_err()
        );
    }
    let wrong_command = crate::dpos_owner::Command::CaptureReserve {
        admission: crate::WalletAdmissionPolicy::ThroughHeight(100),
        fee: 0,
        pool: hex::encode(selected.statement.outputs[0].1.pool),
    };
    assert!(
        PlanData::from_witness_with_admission(
            &selected,
            field(9).bytes(),
            crate::WalletAdmissionPolicy::ThroughHeight(100),
            true
        )
        .unwrap()
        .with_owner_command(&wrong_command)
        .is_err()
    );
    let retained = PlanData::from_witness(&selected, field(9).bytes()).unwrap();
    let decoded: PlanData =
        serde_json::from_slice(&serde_json::to_vec(&retained).unwrap()).unwrap();
    assert!(decoded.witness(secret).unwrap().statement == selected.statement);
    assert!(decoded.witness(field(8)).is_err());
    let mut changed = decoded;
    let mut statement = changed.public().unwrap();
    statement
        .commission_selection
        .as_mut()
        .unwrap()
        .through_height += 1;
    changed.statement = cec_api::encode(&statement.encode().unwrap());
    assert!(changed.witness(secret).is_err());
}

#[test]
fn reserve_commands_take_only_pool_or_finalized_result() {
    use crate::dpos_owner::Command;
    for command in [
        serde_json::json!({"op":"capture_reserve","admission":{"policy":"no_expiration"},"fee":0,"pool":"00"}),
        serde_json::json!({"op":"realize_reserve","admission":{"policy":"no_expiration"},"fee":0,"result":"00"}),
    ] {
        assert!(serde_json::from_value::<Command>(command.clone()).is_ok());
        for field in [
            "amount",
            "units",
            "owner",
            "opening",
            "predecessor",
            "height",
            "candidate",
            "protected",
            "ready",
        ] {
            let mut extra = command.clone();
            extra[field] = serde_json::json!(1);
            assert!(serde_json::from_value::<Command>(extra).is_err(), "{field}");
        }
    }
}

/// Fresh disposable encrypted owner, real proofs and ordinary guarded private
/// commits. Result economics are synthetic component DATA; this is deliberately
/// neither a native capture nor provider/two-copy qualification. Public genesis
/// and executable bytes are the only reused inputs; no retained private store,
/// signer, kit, wallet or provider is opened.
#[test]
#[ignore = "P9 genuine wallet plans, pending-result durable interruption/reentry; primary supplies public genesis/helper"]
fn genuine_reserve_wallet_pending_result_reentry_and_exact_realization() {
    use crate::{
        indexed_store::Failpoint,
        pndr_import_history::{HistoryPaths, create_fresh, reopen},
        wallet_store::dpos_owner_store::{ResultData, financial_source},
    };
    use cec_nam::dpos::{Action, ReserveSelection};
    use rand_core::RngCore;
    use std::{fs, path::PathBuf};
    let native =
        PathBuf::from(std::env::var_os("CEC_DPOS_P9_COMPONENT_NATIVE").expect("PUBLIC_NATIVE"));
    let helper =
        PathBuf::from(std::env::var_os("CEC_DPOS_P9_COMPONENT_HELPER").expect("PUBLIC_HELPER"));
    let manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(native.join("manifest.json")).unwrap()).unwrap();
    let profile = cec_abci::cli::NamProfileFiles::load(&native.join("profile")).unwrap();
    let genesis = cec_abci::genesis::ApplicationGenesis::load_nam(
        &helper,
        &native.join("engine-genesis.json"),
        cec_api::id(manifest["engine_genesis_sha256"].as_str().unwrap()).unwrap(),
        cec_api::id(manifest["config_hash_hex"].as_str().unwrap()).unwrap(),
        profile.artifacts(),
        profile.trust(),
    )
    .unwrap();
    let root = crate::tests::scratch();
    let wallet_dir = root.join("wallet");
    let keyring = root.join("keyring");
    let blocks = root.join("empty-history");
    let pages = root.join("public-pages");
    crate::secret_store::create_private_dir(&blocks).unwrap();
    crate::secret_store::create_private_dir(&pages).unwrap();
    let mut seed = zeroize::Zeroizing::new([0u8; 32]);
    rand_core::OsRng.fill_bytes(seed.as_mut());
    let secret = crate::nam_spending_secret(&seed).unwrap();
    let engine = native.join("engine-genesis.json");
    let paths = HistoryPaths {
        helper: &helper,
        engine_genesis: &engine,
        blocks: &blocks,
        pages: &pages,
    };
    let (mut wallet, view) =
        create_fresh(&wallet_dir, &keyring, seed, &genesis, &paths, 0).unwrap();
    let pool = [41; 32];
    let capture = Witness::reserve_capture(
        [42; 32],
        [43; 32],
        ReserveSelection {
            pool,
            predecessor: 0,
        },
        secret.field(),
        genesis.ledger().descriptor().nam_context().identity(),
        FieldBytes::new(view.root()).unwrap(),
    )
    .unwrap();
    let plan = PlanData::from_witness(&capture, view.root()).unwrap();
    assert!(plan.outputs.is_empty() && plan.inputs.is_empty() && plan.payout.is_none());
    assert!(plan.witness(field(1)).is_err());
    let restored: PlanData = serde_json::from_slice(&serde_json::to_vec(&plan).unwrap()).unwrap();
    assert!(restored.witness(secret).unwrap().statement == capture.statement);
    let source = financial_source(&capture.statement).unwrap().unwrap();
    assert_eq!(source, capture.statement.entitlement);
    wallet.store.dpos_reserve(&plan).unwrap();
    assert!(wallet.store.dpos_source_locked(&source).unwrap());
    let mut replacement = capture.statement.clone();
    replacement.checkpoint = [44; 32];
    let replacement =
        Witness::retained(replacement, secret.field(), vec![], vec![], vec![], None).unwrap();
    let replacement = PlanData::from_witness(&replacement, view.root()).unwrap();
    assert!(wallet.store.dpos_reserve(&replacement).is_err());
    let artifacts = Artifacts::shared().unwrap();
    let evidence = artifacts.prove(&restored.witness(secret).unwrap()).unwrap();
    assert_eq!(
        artifacts.verify(&evidence).unwrap().statement().action,
        Action::CaptureReserve
    );
    let prover =
        cec_nam::proof::Prover::new(genesis.ledger().descriptor().nam_artifacts()).unwrap();
    let make_candidate = |witness: &Witness| {
        prover
            .fund_claim(
                genesis.ledger().descriptor().nam_context(),
                &artifacts,
                witness,
                vec![],
                &[],
                0,
            )
            .unwrap()
    };
    let candidate = make_candidate(&restored.witness(secret).unwrap());
    let tx = candidate.identity().unwrap();
    wallet
        .store
        .dpos_retain_candidate(&plan, &candidate)
        .unwrap();
    let retained_candidate = wallet.store.dpos_candidate(&plan.id).unwrap().unwrap();
    let head = wallet.store.joint_head().unwrap();
    let publication_context = head.expected_context().clone();
    let publication_wallet = head.wallet_identity().unwrap();
    let retained_key = |prefix: &[u8], id: &[u8; 32]| [prefix, id.as_slice()].concat();
    let candidate_key = retained_key(b"p/dpos-candidate/", &plan.id);
    let source_key =
        crate::indexed_store::CurrentIndexKey::new(&retained_key(b"dpos-adopt/", &source)).unwrap();
    wallet
        .store
        .prepare_export()
        .unwrap()
        .dpos_fixture_publication_audit(
            &publication_context,
            publication_wallet,
            &[
                (
                    retained_key(b"p/dpos-plan/", &plan.id),
                    serde_json::to_value(&plan).unwrap(),
                ),
                (
                    candidate_key.clone(),
                    serde_json::to_value(&retained_candidate).unwrap(),
                ),
                (
                    source_key.as_bytes().to_vec(),
                    serde_json::to_value(plan.id).unwrap(),
                ),
            ],
            &candidate_key,
        )
        .unwrap();
    let result = cec_ledger::staking::ReserveResult {
        identity: [45; 32],
        source,
        statement: cec_nam::digest(
            b"CEC/DPoS/reserve-owner-request/v1",
            &[&capture.statement.encode().unwrap()],
        ),
        pool,
        predecessor: 0,
        applied_height: 1,
        applied_seconds: 100,
        applied_nanos: 0,
        block: [46; 32],
        origin: [47; 32],
        origin_height: 1,
        amount: Units::new(17).unwrap(),
        realized_height: None,
    };
    let pending = ResultData::authenticated(&plan, tx, (1, 0), &result).unwrap();
    wallet.store.fail_once(Failpoint::HeadDurable);
    assert!(
        wallet
            .store
            .dpos_confirm_rows(&plan, tx, (1, 0), None, Some(&pending))
            .is_err()
    );
    drop(view);
    drop(wallet);
    let (mut wallet, view) = reopen(&wallet_dir, &keyring, &genesis, &pages).unwrap();
    let generation = wallet.store.generation();
    assert_eq!(
        wallet.store.dpos_result(&result.identity).unwrap().amount,
        17
    );
    assert!(wallet.store.dpos_source_locked(&source).unwrap());
    assert!(wallet.store.dpos_candidate(&plan.id).unwrap().unwrap() == retained_candidate);
    assert!(wallet.store.dpos_claims().unwrap().is_empty());
    wallet.store.audit_dpos_owner().unwrap();
    // The actual positive pending result, its zero-output request/proof and
    // source lock must all survive the same ordinary archive dependency audit.
    // Run each negative against detached encrypted DATA, never the selected
    // wallet or either protected provider copy.
    let expected_pending = [
        (
            retained_key(b"p/dpos-plan/", &plan.id),
            serde_json::to_value(&plan).unwrap(),
        ),
        (
            candidate_key.clone(),
            serde_json::to_value(&retained_candidate).unwrap(),
        ),
        (
            source_key.as_bytes().to_vec(),
            serde_json::to_value(plan.id).unwrap(),
        ),
        (
            retained_key(b"p/dpos-reserve-result/", &pending.identity),
            serde_json::to_value(&pending).unwrap(),
        ),
    ];
    for missing in [
        candidate_key.clone(),
        retained_key(b"p/dpos-reserve-result/", &pending.identity),
    ] {
        wallet
            .store
            .prepare_export()
            .unwrap()
            .dpos_fixture_publication_audit(
                &publication_context,
                publication_wallet,
                &expected_pending,
                &missing,
            )
            .unwrap();
    }
    wallet.store.audit_p10_empty_ordinary_rows().unwrap();
    // This NAM component has genuine owner proofs but no P10 admission. It
    // exercises the shared empty-row guard, never fabricates P10 authority.
    assert!(
        wallet
            .store
            .audit_p10_zero_ordinary_state(&genesis, view.root(), view.tree_size())
            .is_err()
    );
    let ordinary = cec_nam::note::Opening::new(
        note::NATIVE,
        1,
        note::owner(secret.field())
            .map(FieldBytes::from_field)
            .unwrap(),
    )
    .unwrap();
    let ordinary_note = crate::wallet_store::NamNoteData {
        origin: genesis.ledger().genesis_hash(),
        output_index: 0,
        nullifier: ordinary.nullifier(secret.field()).unwrap().bytes(),
        commitment: ordinary.commitment().unwrap().bytes(),
        opening: ordinary.encode().unwrap().to_vec(),
        internal: false,
        position: 0,
    };
    let delivery_state = crate::wallet_store::pndr_import::DeliveryState {
        disposition: crate::wallet_store::pndr_import::ImportDisposition::Pending,
        next_payment: 0,
        nullifier: None,
    };
    let mut delivery_key = b"nam-delivery-state/".to_vec();
    delivery_key.extend(1u64.to_be_bytes());
    wallet
        .store
        .prepare_export()
        .unwrap()
        .dpos_fixture_zero_ordinary_audit(
            &publication_context,
            publication_wallet,
            &[
                (
                    retained_key(b"p/nam-note/", &ordinary_note.nullifier),
                    serde_json::to_value(&ordinary_note).unwrap(),
                ),
                (
                    crate::indexed_store::CurrentIndexKey::new(&delivery_key)
                        .unwrap()
                        .as_bytes()
                        .to_vec(),
                    serde_json::to_value(&delivery_state).unwrap(),
                ),
            ],
        )
        .unwrap();
    wallet
        .store
        .dpos_confirm_rows(&plan, tx, (1, 0), None, Some(&pending))
        .unwrap();
    assert_eq!(wallet.store.generation(), generation);
    for field in ["amount", "pool", "nam_context", "identity", "origin"] {
        let mut tampered = serde_json::to_value(&pending).unwrap();
        if field == "amount" {
            tampered[field] = serde_json::json!(18);
        } else {
            tampered[field] = serde_json::json!([48u8; 32].to_vec());
        }
        let tampered: ResultData = serde_json::from_value(tampered).unwrap();
        assert!(!tampered.matches(&result) || tampered.nam_context != pending.nam_context);
        assert!(
            wallet
                .store
                .dpos_confirm_rows(&plan, tx, (1, 0), None, Some(&tampered))
                .is_err()
        );
    }
    let realization = Witness::reserve_realization(
        capture.statement.binding,
        [49; 32],
        result.identity,
        secret.field(),
        result.metadata().unwrap(),
        capture.statement.nam_context,
        FieldBytes::new(view.root()).unwrap(),
    )
    .unwrap();
    let realization_plan = PlanData::from_witness(&realization, view.root()).unwrap();
    wallet.store.dpos_reserve(&realization_plan).unwrap();
    let restored: PlanData =
        serde_json::from_slice(&serde_json::to_vec(&realization_plan).unwrap()).unwrap();
    let realization_evidence = artifacts.prove(&restored.witness(secret).unwrap()).unwrap();
    assert_eq!(
        artifacts
            .verify(&realization_evidence)
            .unwrap()
            .statement()
            .action,
        Action::RealizeReserve
    );
    let mut substituted = realization_evidence.clone();
    substituted.statement.outputs[0].1.units = Units::new(18).unwrap().into();
    assert!(artifacts.verify(&substituted).is_err());
    let alternative = Witness::reserve_realization(
        capture.statement.binding,
        [49; 32],
        result.identity,
        secret.field(),
        result.metadata().unwrap(),
        capture.statement.nam_context,
        FieldBytes::new(view.root()).unwrap(),
    )
    .unwrap();
    let alternative = PlanData::from_witness(&alternative, view.root()).unwrap();
    assert!(wallet.store.dpos_reserve(&alternative).is_err());
    let candidate = make_candidate(&restored.witness(secret).unwrap());
    let tx = candidate.identity().unwrap();
    wallet
        .store
        .dpos_retain_candidate(&realization_plan, &candidate)
        .unwrap();
    wallet
        .store
        .dpos_confirm_rows(&realization_plan, tx, (2, 0), None, None)
        .unwrap();
    wallet.store.audit_dpos_owner().unwrap();
    let generation = wallet.store.generation();
    wallet
        .store
        .dpos_confirm_rows(&realization_plan, tx, (2, 0), None, None)
        .unwrap();
    assert_eq!(wallet.store.generation(), generation);
    let claims = wallet.store.dpos_claims().unwrap();
    assert_eq!(claims.len(), 1);
    let claim = claims[0].opening().unwrap();
    assert_eq!(claim.metadata.class, Class::BondedReserve);
    assert_eq!(claim.metadata.units, result.amount);
    assert_eq!(claim.origin(), result.identity);
    drop(view);
    drop(wallet);
    let (mut wallet, _) = reopen(&wallet_dir, &keyring, &genesis, &pages).unwrap();
    wallet.store.audit_dpos_owner().unwrap();
    assert_eq!(wallet.store.generation(), generation);
    assert_eq!(wallet.store.dpos_claims().unwrap().len(), 1);
    assert!(
        wallet
            .store
            .dpos_result(&result.identity)
            .unwrap()
            .matches(&result)
    );
    drop(wallet);
    fs::remove_dir_all(root).unwrap();
    eprintln!(
        "P9 wallet component PASS: 2 genuine proofs; synthetic result17; actual no-output snapshot publication audit/full archive dependency walk; missing candidate refuses; pending HeadDurable reentry; exact source/candidate/protection generation; one nonspendable claim; disposable tamper refusals; native/provider qualification NOT_RUN"
    );
}

/// Fresh encrypted owner and a genuine SHARE proof. The prefix/native position
/// is synthetic component DATA; actual four-signer inclusion is the P11 journey.
/// Public genesis/helper bytes are reused, never an old owner or signing state.
#[test]
#[ignore = "P11 genuine SHARE archive/private boundary; primary supplies public genesis/helper"]
fn genuine_share_wallet_archive_opening_cursor_and_reentry() {
    use crate::{
        pndr_import_history::{HistoryPaths, create_fresh, reopen},
        wallet_store::dpos_owner_store::{ClaimData, financial_source},
    };
    use cec_nam::dpos::CommissionSelection;
    use rand_core::RngCore;
    use std::{fs, path::PathBuf};
    let native =
        PathBuf::from(std::env::var_os("CEC_DPOS_P11_COMPONENT_NATIVE").expect("PUBLIC_NATIVE"));
    let helper =
        PathBuf::from(std::env::var_os("CEC_DPOS_P11_COMPONENT_HELPER").expect("PUBLIC_HELPER"));
    let manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(native.join("manifest.json")).unwrap()).unwrap();
    let profile = cec_abci::cli::NamProfileFiles::load(&native.join("profile")).unwrap();
    let genesis = cec_abci::genesis::ApplicationGenesis::load_nam(
        &helper,
        &native.join("engine-genesis.json"),
        cec_api::id(manifest["engine_genesis_sha256"].as_str().unwrap()).unwrap(),
        cec_api::id(manifest["config_hash_hex"].as_str().unwrap()).unwrap(),
        profile.artifacts(),
        profile.trust(),
    )
    .unwrap();
    let root = crate::tests::scratch();
    let wallet_dir = root.join("wallet");
    let keyring = root.join("keyring");
    let blocks = root.join("empty-history");
    let pages = root.join("public-pages");
    crate::secret_store::create_private_dir(&blocks).unwrap();
    crate::secret_store::create_private_dir(&pages).unwrap();
    let mut seed = zeroize::Zeroizing::new([0u8; 32]);
    rand_core::OsRng.fill_bytes(seed.as_mut());
    let secret = crate::nam_spending_secret(&seed).unwrap();
    let engine = native.join("engine-genesis.json");
    let paths = HistoryPaths {
        helper: &helper,
        engine_genesis: &engine,
        blocks: &blocks,
        pages: &pages,
    };
    let (mut wallet, view) =
        create_fresh(&wallet_dir, &keyring, seed, &genesis, &paths, 0).unwrap();
    let metadata = Metadata {
        pool: [71; 32],
        role: Role::SelfBond,
        class: Class::Active,
        units: Units::new(17).unwrap().into(),
        effective_height: 1,
        maturity_seconds: 0,
        reservation: [0; 32],
        target_lineage: [0; 32],
        move_lineage: [0; 32],
        exposures: vec![cec_nam::dpos::Exposure::new(
            [72; 32],
            Units::new(17).unwrap(),
        )],
    };
    let witness = Witness::adoption(
        [73; 32],
        [74; 32],
        [72; 32],
        secret.field(),
        metadata.clone(),
        genesis.ledger().descriptor().nam_context().identity(),
        FieldBytes::new(view.root()).unwrap(),
    )
    .unwrap()
    .with_commission_selection(CommissionSelection {
        predecessor: 0,
        through_height: 12,
    })
    .unwrap();
    let plan = PlanData::from_witness(&witness, view.root()).unwrap();
    let source = financial_source(&witness.statement).unwrap().unwrap();
    wallet.store.dpos_reserve(&plan).unwrap();
    // Different cutoffs/randomness for the same predecessor share one lock.
    for through_height in [12, 13] {
        let competing = Witness::adoption(
            [73; 32],
            [74; 32],
            [72; 32],
            secret.field(),
            metadata.clone(),
            genesis.ledger().descriptor().nam_context().identity(),
            FieldBytes::new(view.root()).unwrap(),
        )
        .unwrap()
        .with_commission_selection(CommissionSelection {
            predecessor: 0,
            through_height,
        })
        .unwrap();
        let competing = PlanData::from_witness(&competing, view.root()).unwrap();
        assert_eq!(
            financial_source(&competing.public().unwrap()).unwrap(),
            Some(source)
        );
        assert!(wallet.store.dpos_reserve(&competing).is_err());
    }
    let artifacts = Artifacts::shared().unwrap();
    let evidence = artifacts.prove(&plan.witness(secret).unwrap()).unwrap();
    artifacts.verify(&evidence).unwrap();
    let mut invalid = evidence.clone();
    invalid.statement.outputs[0].1.units = Units::new(18).unwrap().into();
    assert!(artifacts.verify(&invalid).is_err());
    let candidate = cec_nam::proof::Prover::new(genesis.ledger().descriptor().nam_artifacts())
        .unwrap()
        .fund_claim(
            genesis.ledger().descriptor().nam_context(),
            &artifacts,
            &plan.witness(secret).unwrap(),
            vec![],
            &[],
            0,
        )
        .unwrap();
    wallet
        .store
        .dpos_retain_candidate(&plan, &candidate)
        .unwrap();
    let tx = candidate.identity().unwrap();
    let retained = wallet.store.dpos_candidate(&plan.id).unwrap().unwrap();
    let key = |prefix: &[u8], id: &[u8; 32]| [prefix, id.as_slice()].concat();
    let candidate_key = key(b"p/dpos-candidate/", &plan.id);
    let source_key = crate::indexed_store::CurrentIndexKey::new(&key(b"dpos-adopt/", &source))
        .unwrap()
        .as_bytes()
        .to_vec();
    let status_key = crate::indexed_store::CurrentIndexKey::new(&key(b"dpos-status/", &plan.id))
        .unwrap()
        .as_bytes()
        .to_vec();
    let head = wallet.store.joint_head().unwrap();
    let context = head.expected_context().clone();
    let identity = head.wallet_identity().unwrap();
    let expected_pending = vec![
        (
            key(b"p/dpos-plan/", &plan.id),
            serde_json::to_value(&plan).unwrap(),
        ),
        (
            candidate_key.clone(),
            serde_json::to_value(&retained).unwrap(),
        ),
        (source_key.clone(), serde_json::to_value(plan.id).unwrap()),
    ];
    // A protected genuine proof precedes inclusion and ClaimData installation.
    wallet
        .store
        .prepare_export()
        .unwrap()
        .dpos_fixture_publication_audit(&context, identity, &expected_pending, &candidate_key)
        .unwrap();
    wallet
        .store
        .dpos_confirm_rows(&plan, tx, (13, 0), None, None)
        .unwrap();
    let generation = wallet.store.generation();
    let commitment = evidence.statement.outputs[0].0.bytes();
    let claim_key = key(b"p/dpos-claim/", &commitment);
    let claim = wallet.store.dpos_claim(&commitment).unwrap();
    let mut expected = expected_pending;
    expected.push((claim_key.clone(), serde_json::to_value(&claim).unwrap()));
    let alternative = Witness::adoption(
        [73; 32],
        [74; 32],
        [72; 32],
        secret.field(),
        metadata.clone(),
        genesis.ledger().descriptor().nam_context().identity(),
        FieldBytes::new(view.root()).unwrap(),
    )
    .unwrap()
    .with_commission_selection(CommissionSelection {
        predecessor: 0,
        through_height: 12,
    })
    .unwrap();
    let other = PlanData::from_witness(&alternative, view.root()).unwrap();
    let changed_opening = ClaimData {
        claim: other.outputs[0].clone(),
        ..claim.clone()
    };
    let mut cross_pool_metadata = metadata;
    cross_pool_metadata.pool = [75; 32];
    let other_pool = Witness::adoption(
        [73; 32],
        [74; 32],
        [72; 32],
        secret.field(),
        cross_pool_metadata,
        genesis.ledger().descriptor().nam_context().identity(),
        FieldBytes::new(view.root()).unwrap(),
    )
    .unwrap()
    .with_commission_selection(CommissionSelection {
        predecessor: 0,
        through_height: 12,
    })
    .unwrap();
    let other_pool = PlanData::from_witness(&other_pool, view.root()).unwrap();
    let changed_pool = ClaimData {
        claim: other_pool.outputs[0].clone(),
        ..claim.clone()
    };
    let mut reset_cursor = plan.clone();
    let mut statement = reset_cursor.public().unwrap();
    statement.commission_selection.as_mut().unwrap().predecessor = 1;
    reset_cursor.statement = cec_api::encode(&statement.encode().unwrap());
    let altered = vec![
        (
            claim_key.clone(),
            serde_json::to_value(&changed_opening).unwrap(),
        ),
        (
            claim_key.clone(),
            serde_json::to_value(&changed_pool).unwrap(),
        ),
        (
            key(b"p/dpos-plan/", &plan.id),
            serde_json::to_value(&reset_cursor).unwrap(),
        ),
        (
            source_key.clone(),
            serde_json::to_value([76u8; 32]).unwrap(),
        ),
    ];
    for missing in [&claim_key, &candidate_key, &source_key, &status_key] {
        wallet
            .store
            .prepare_export()
            .unwrap()
            .dpos_share_fixture_publication_audit(&context, identity, &expected, missing, &altered)
            .unwrap();
    }
    wallet.store.audit_p10_empty_ordinary_rows().unwrap();
    assert!(
        wallet
            .store
            .audit_p11_zero_ordinary_state(&genesis, view.root(), view.tree_size())
            .is_err()
    );
    wallet
        .store
        .dpos_confirm_rows(&plan, tx, (13, 0), None, None)
        .unwrap();
    assert_eq!(wallet.store.generation(), generation);
    drop(view);
    drop(wallet);
    let (mut wallet, _) = reopen(&wallet_dir, &keyring, &genesis, &pages).unwrap();
    wallet.store.audit_dpos_owner().unwrap();
    assert_eq!(wallet.store.generation(), generation);
    assert_eq!(wallet.store.dpos_claims().unwrap().len(), 1);
    assert!(wallet.store.dpos_source_locked(&source).unwrap());
    assert!(wallet.store.dpos_candidate(&plan.id).unwrap().unwrap() == retained);
    assert!(wallet.store.dpos_claim(&commitment).unwrap().claim == claim.claim);
    drop(wallet);
    fs::remove_dir_all(root).unwrap();
    eprintln!(
        "P11 SHARE component PASS: 1 genuine proof; altered proof refuses; real encrypted archive stream and full private dependency audit; protected pending plan and confirmed opening; missing claim/candidate/source/status, changed opening/cross-pool/cursor/source refuse; competing cutoff lock; duplicate Confirm and normal reopen; synthetic inclusion only, native/provider qualification NOT_RUN"
    );
}

#[test]
#[ignore = "P11 final restored successor only; genuine current native view, detached encrypted negative copies"]
fn genuine_p11_restored_native_view_refuses_private_opening_and_cursor_substitution() {
    use std::path::PathBuf;
    let config = PathBuf::from(
        std::env::var_os("CEC_DPOS_P11_NATIVE_OWNER_CONFIG").expect("EXACT_RESTORED_P11_CONFIG"),
    );
    let restored = std::path::Path::new(cec_core::pndr_p11_binding::RESTORED_OWNER_ROOT);
    assert!(config.starts_with(restored));
    assert_eq!(std::fs::canonicalize(&config).unwrap(), config);
    let (mut owner, services) = crate::dpos_i5_native::open_with_services(&config).unwrap();
    assert!(owner.genesis.ledger().descriptor().dpos_share_recovery());
    let selected = owner.view.selection_hash();
    let generation = owner.wallet.store.generation();
    let summary = crate::wallet_store::pndr_recovery::audit_p11_share_recovery_summary(
        &mut owner.wallet.store,
        &mut owner.view,
        &owner.genesis,
    )
    .unwrap();
    assert_eq!(summary["claims"].as_array().unwrap().len(), 2);
    owner
        .wallet
        .store
        .prepare_export()
        .unwrap()
        .dpos_share_native_fixture_audit(&mut owner.view, &owner.genesis)
        .unwrap();
    assert_eq!(owner.wallet.store.generation(), generation);
    assert_eq!(owner.view.selection_hash(), selected);
    drop(owner);
    drop(services);
    eprintln!(
        "P11 genuine native-view/private join PASS: original restored successor positive; detached encrypted exact-copy positive; missing/changed opening, missing candidate/source lock, wrong native position/signed inclusion, internally valid C1-only stale source-cursor reset refused against unchanged genuine native C1/C2 credits; no selected generation/protocol effect or new proof/candidate"
    );
}

#[test]
fn live_owner_keeps_self_bond_withdrawals_closed_when_core_composes_them() {
    use cec_nam::dpos::Action;
    let mut statement = plan_with_role(Role::SelfBond).public().unwrap();
    // Policy DATA: the common constructor/proof/evaluator checks the complete
    // shape. This guard preserves the earlier live action set at prepare,
    // proof, candidate checking/submission and confirmation entry points.
    crate::dpos_owner::check_live_claim_actions(&statement).unwrap();
    let active = statement.outputs[0].1.clone();
    statement.inputs = vec![active];
    for action in [
        Action::RequestExit,
        Action::RealizeExit,
        Action::Settle,
        Action::Redeem,
        Action::Merge,
    ] {
        statement.action = action;
        assert!(matches!(
            crate::dpos_owner::check_live_claim_actions(&statement),
            Err(crate::WalletError::Network)
        ));
        statement.inputs[0].role = Role::Delegation;
        assert!(crate::dpos_owner::check_live_claim_actions(&statement).is_err());
        statement.outputs[0].1.role = Role::Delegation;
        crate::dpos_owner::check_live_claim_actions(&statement).unwrap();
        statement.inputs[0].role = Role::SelfBond;
        statement.outputs[0].1.role = Role::SelfBond;
    }
    // Existing initial ownership and split operations do not gain or lose
    // authority from this withdrawal-only policy guard.
    for action in [Action::Adopt, Action::Split] {
        statement.action = action;
        crate::dpos_owner::check_live_claim_actions(&statement).unwrap();
    }
    for action in [Action::RequestTarget, Action::RealizeTarget] {
        statement.action = action;
        for role in [Role::SelfBond, Role::Delegation] {
            statement.inputs[0].role = role;
            statement.outputs[0].1.role = role;
            assert!(matches!(
                crate::dpos_owner::check_live_claim_actions(&statement),
                Err(crate::WalletError::Network)
            ));
        }
    }
}

#[test]
fn b10_current_owner_command_policy_is_required_and_all_preparation_routes_preserve_it() {
    use crate::{WalletAdmissionPolicy::ThroughHeight, dpos_owner::Command};
    use serde_json::json;
    let claim = hex::encode([6; 32]);
    let pool = hex::encode([7; 32]);
    let variants = [
        json!({"op":"deposit","fee":0,"pool":pool,"role":"delegation","principal_atoms":1,"source":claim}),
        json!({"op":"lookup_deposit","fee":0,"pool":pool,"role":"delegation","principal_atoms":1,"source":claim}),
        json!({"op":"adopt","fee":0,"entitlement":claim}),
        json!({"op":"lookup_adopt","fee":0,"entitlement":claim}),
        json!({"op":"realize_entry","fee":0,"claim":claim}),
        json!({"op":"refund_entry","fee":0,"claim":claim}),
        json!({"op":"move","fee":0,"claim":claim,"units":1,"destination":pool}),
        json!({"op":"realize_move","fee":0,"claim":claim}),
        json!({"op":"commission","fee":0,"pool":pool,"through_height":1}),
        json!({"op":"capture_reserve","fee":0,"pool":pool}),
        json!({"op":"realize_reserve","fee":0,"result":claim}),
        json!({"op":"split","fee":0,"claim":claim,"units":1}),
        json!({"op":"request","fee":0,"claim":claim,"units":1}),
        json!({"op":"withdraw_reserve","fee":0,"claim":claim}),
        json!({"op":"withdraw_above_target","fee":0,"claim":claim,"target_atoms":1}),
        json!({"op":"realize_target","fee":0,"claim":claim}),
        json!({"op":"realize","fee":0,"claim":claim}),
        json!({"op":"close","fee":0,"claim":claim}),
        json!({"op":"redeem","fee":0,"claim":claim}),
        json!({"op":"merge","fee":0,"left":claim,"right":pool}),
    ];
    assert_eq!(variants.len(), 20);
    for raw in variants {
        assert!(serde_json::from_value::<Command>(raw.clone()).is_err());
        for policy in [
            json!({"policy":"no_expiration"}),
            json!({"policy":"through_height","height":7}),
            json!({"policy":"through_height","height":u64::MAX}),
        ] {
            let mut selected = raw.clone();
            selected["admission"] = policy.clone();
            let command: Command = serde_json::from_value(selected.clone()).unwrap();
            assert!(command.valid());
            assert_eq!(serde_json::to_value(&command).unwrap(), selected);
            if command.prepares_plan() {
                assert!(command.preparation_lookup().is_some());
            }
            if let Some(lookup) = command.preparation_lookup() {
                let lookup = serde_json::to_value(lookup).unwrap();
                assert_eq!(
                    lookup
                        .get("admission")
                        .unwrap_or(&lookup["original"]["admission"]),
                    &policy
                );
            }
        }
        for policy in [
            json!(null),
            json!({"policy":"through_height"}),
            json!({"policy":"through_height","height":0}),
            json!({"policy":"through_height","height":-1}),
            json!({"policy":"through_height","height":"18446744073709551616"}),
            json!({"policy":"no_expiration","height":1}),
            json!({"policy":"through_height","height":7,"extra":1}),
            json!({"policy":"unknown"}),
        ] {
            let mut selected = raw.clone();
            selected["admission"] = policy;
            assert!(serde_json::from_value::<Command>(selected).is_err());
        }
    }
    // Prove/Check/Submit and completion references cannot rewrite the choice.
    for op in ["prove", "check", "submit", "confirm", "lookup_plan"] {
        let raw = json!({"op":op,"plan":claim});
        assert!(
            serde_json::from_value::<Command>(raw.clone())
                .unwrap()
                .valid()
        );
        let mut changed = raw;
        changed["admission"] = serde_json::to_value(ThroughHeight(8)).unwrap();
        assert!(serde_json::from_value::<Command>(changed).is_err());
    }
}

#[test]
fn b10_plan_identity_binds_policy_and_explicit_selected_wire_grammar_without_old_conversion() {
    use crate::WalletAdmissionPolicy::{NoExpiration, ThroughHeight};
    use cec_nam::operation::AdmissionPolicy;
    let historical = plan();
    let witness = historical.witness(field(7)).unwrap();
    assert_eq!(
        historical.native_admission(),
        AdmissionPolicy::HistoricalNam2
    );
    let make = |policy| {
        PlanData::from_witness_with_admission(&witness, historical.native_root, policy, true)
            .unwrap()
            .with_owner_command(&crate::dpos_owner::Command::Adopt {
                admission: policy,
                fee: 0,
                entitlement: hex::encode(witness.statement.entitlement),
            })
            .unwrap()
    };
    let current = make(NoExpiration);
    assert_ne!(historical.id, current.id);
    assert_eq!(current.native_admission(), AdmissionPolicy::NoExpiration);
    let finite = make(ThroughHeight(7));
    assert_ne!(finite.id, current.id);
    assert_eq!(finite.native_admission(), AdmissionPolicy::ThroughHeight(7));
    assert!(finite.public().unwrap() == current.public().unwrap());
    assert!(
        PlanData::from_witness_with_admission(
            &witness,
            historical.native_root,
            ThroughHeight(7),
            false
        )
        .is_err()
    );
    assert!(
        PlanData::from_witness_with_admission(
            &witness,
            historical.native_root,
            ThroughHeight(0),
            true
        )
        .is_err()
    );
    let bytes = serde_json::to_vec(&finite).unwrap();
    let decoded: PlanData = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(decoded.id, finite.id);
    assert_eq!(decoded.admission, ThroughHeight(7));
    assert!(decoded.witness(field(7)).unwrap().statement == witness.statement);
    for mode in 0..3 {
        let mut tampered = decoded.clone();
        match mode {
            0 => tampered.admission = ThroughHeight(8),
            1 => tampered.admission = NoExpiration,
            _ => tampered.nam3 = false,
        }
        assert!(tampered.witness(field(7)).is_err());
    }
    for field in ["admission", "nam3", "owner_command"] {
        let mut missing = serde_json::to_value(&decoded).unwrap();
        missing.as_object_mut().unwrap().remove(field);
        assert!(serde_json::from_value::<PlanData>(missing).is_err());
    }
    let mut old = decoded;
    old.schema = "cec-dpos-owner-plan-v2".into();
    assert!(old.witness(field(7)).is_err());
}

#[test]
fn b10_native_consent_binds_actual_owner_policy_and_rejects_transport_only_authority() {
    use crate::{
        WalletAdmissionPolicy::ThroughHeight, dpos_owner::Command,
        interactive_authority::InteractiveAuthority, runtime_ipc::TypedRuntimeCommand,
    };
    let authority = InteractiveAuthority::new([31; 32], false, [32; 32]).unwrap();
    let stamp = authority.authentication_stamp().unwrap();
    let session = authority.open_session_if(&stamp).unwrap();
    let original = TypedRuntimeCommand::Staking {
        operation: Command::Adopt {
            admission: ThroughHeight(7),
            fee: 0,
            entitlement: hex::encode([33; 32]),
        },
    };
    let changed = TypedRuntimeCommand::Staking {
        operation: Command::Adopt {
            admission: ThroughHeight(8),
            fee: 0,
            entitlement: hex::encode([33; 32]),
        },
    };
    let transport = authority.session_wire(&session).unwrap();
    assert!(
        authority
            .admit_runtime(Some(&transport), &original)
            .is_err()
    );
    let preview = authority
        .preview_runtime(&session, &TypedRuntimeCommand::Sync)
        .unwrap();
    let transport_approval = authority.approve_ordinary(&session, &preview).unwrap();
    assert!(
        authority
            .admit_runtime(Some(&transport_approval), &original)
            .is_err()
    );
    let preview = authority.preview_runtime(&session, &original).unwrap();
    let approval = authority.approve_ordinary(&session, &preview).unwrap();
    assert!(authority.check_runtime_grant(&approval, &changed).is_err());
    assert!(authority.check_runtime_grant(&approval, &original).is_ok());
    authority.admit_runtime(Some(&approval), &original).unwrap();
    assert!(authority.admit_runtime(Some(&approval), &original).is_err());
}

#[test]
fn b10_selected_prepare_handler_profile_uses_full_current_economics_and_keeps_old_limits() {
    use crate::{
        WalletAdmissionPolicy::NoExpiration,
        dpos_owner::{Command, check_owner_preparation_profile},
    };
    use cec_ledger::staking::Config;
    let selected = Config {
        initial_height: 1,
        protocol_minimum: 1,
        trust_seconds: cec_ledger::staking::TRUST_SECONDS,
        evidence_seconds: cec_ledger::staking::EVIDENCE_SECONDS,
        unbonding_seconds: cec_ledger::staking::UNBONDING_SECONDS,
        local_profile: cec_core::pndr_dpos_b10_p2_binding::profile(),
    };
    assert!(selected.admission_deadlines_p2() && selected.pr01_h() && selected.funded_entry());
    assert!(!selected.native_commission_shares() && !selected.native_reserve_capture());
    let commands = [
        Command::Commission {
            admission: NoExpiration,
            fee: 0,
            pool: hex::encode([1; 32]),
            through_height: 12,
        },
        Command::CaptureReserve {
            admission: NoExpiration,
            fee: 0,
            pool: hex::encode([1; 32]),
        },
        Command::RealizeReserve {
            admission: NoExpiration,
            fee: 0,
            result: hex::encode([2; 32]),
        },
    ];
    // This is the same config-owned gate called by dpos_prepare before the
    // handlers perform their genuine owner, accrued-credit and retained-result checks.
    for command in &commands {
        assert!(check_owner_preparation_profile(selected, command).is_ok());
    }
    let p1 = Config {
        local_profile: cec_core::pndr_dpos_b10_binding::profile(),
        ..selected
    };
    for command in &commands {
        assert!(check_owner_preparation_profile(p1, command).is_err());
    }
    let old_commission = Config {
        local_profile: cec_core::pndr_s28_capacity::DposP7Local::identity(),
        ..selected
    };
    assert!(check_owner_preparation_profile(old_commission, &commands[0]).is_ok());
    assert!(check_owner_preparation_profile(old_commission, &commands[1]).is_err());
    let old_reserve = Config {
        local_profile: cec_core::pndr_s28_capacity::DposP9Local::identity(),
        ..selected
    };
    assert!(check_owner_preparation_profile(old_reserve, &commands[0]).is_err());
    for command in &commands[1..] {
        assert!(check_owner_preparation_profile(old_reserve, command).is_ok());
    }
}
