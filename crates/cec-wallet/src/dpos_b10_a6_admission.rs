//! Current A6 checks at the existing owner, node and locked writer boundaries.
//! No new policy grammar, proof relation, admission service or signing engine.
use super::*;
use cec_nam::operation::AdmissionPolicy;

fn owned_locks(owner: &mut CurrentWallet, plan: &str) -> Vec<bool> {
    let bytes = candidate(owner, plan);
    let c = Candidate::decode(&bytes).unwrap();
    let Kind::DposClaim { statement } = c.body.kind else {
        panic!("owner claim")
    };
    let s = cec_nam::dpos::Statement::decode(&statement).unwrap();
    if s.action == cec_nam::dpos::Action::Adopt {
        vec![
            owner
                .wallet
                .store
                .dpos_source_locked(&s.entitlement)
                .unwrap(),
        ]
    } else {
        s.nullifiers
            .iter()
            .map(|n| owner.wallet.store.dpos_claim_locked(&n.bytes()).unwrap())
            .collect()
    }
}

pub(super) fn permit_refusals(h: &A1History) {
    let root = &h.inner.root;
    let raw = fs::read(root.join("authorization.json")).unwrap();
    let original = cec_core::cj::parse(&raw, 65_536).unwrap();
    let genesis = h.inner.genesis.ledger();
    let mut valid = genesis.clone();
    valid.authorize_dpos_b10_retained_local(&raw, root).unwrap();
    let selected_api = original["nodes"][0]["api_address"].as_str().unwrap();
    let authorization: [u8; 32] = Sha256::digest(&raw).into();
    crate::pndr_owner_runtime::CheckedLocalSelection::check(
        &h.inner.genesis,
        authorization,
        selected_api,
    )
    .unwrap();
    assert!(
        crate::pndr_owner_runtime::CheckedLocalSelection::check(
            &h.inner.genesis,
            [0; 32],
            selected_api
        )
        .is_err()
    );
    assert!(
        crate::pndr_owner_runtime::CheckedLocalSelection::check(
            &h.inner.genesis,
            authorization,
            "192.0.2.1:40000"
        )
        .is_err()
    );
    let before = valid
        .descriptor()
        .local_pndr_authorization()
        .unwrap()
        .manifest()
        .clone();
    // Configuration is independently supplied: an otherwise canonical parent
    // cannot appoint the root named by untrusted manifest bytes.
    assert!(
        valid
            .authorize_dpos_b10_retained_local(&raw, root.parent().unwrap())
            .is_err()
    );
    assert_eq!(
        valid
            .descriptor()
            .local_pndr_authorization()
            .unwrap()
            .manifest(),
        &before
    );
    for (field, value) in [
        ("schema_version", json!("unknown")),
        ("capability", json!("public-network")),
        ("run_root", json!(root.parent().unwrap().to_str().unwrap())),
        ("network_id_hex", json!(hex::encode([7; 32]))),
        ("config_hash_hex", json!(hex::encode([7; 32]))),
        ("genesis_hash_hex", json!(hex::encode([7; 32]))),
        ("engine_genesis_sha256", json!(hex::encode([7; 32]))),
        ("local_profile_hex", json!(hex::encode([7; 32]))),
        ("owner_key_hex", original["claimant_key_hex"].clone()),
        ("owner_root", original["claimant_root"].clone()),
        ("nodes", json!([{"api_address":"192.0.2.1:40000"}])),
    ] {
        let mut wrong = original.clone();
        wrong[field] = value;
        assert!(
            valid
                .authorize_dpos_b10_retained_local(&cec_core::cj::encode(&wrong).unwrap(), root)
                .is_err(),
            "{field}"
        );
        assert_eq!(
            valid
                .descriptor()
                .local_pndr_authorization()
                .unwrap()
                .manifest(),
            &before
        );
    }
    for field in [
        "max_native_height",
        "max_fresh_work",
        "max_originals",
        "max_admission_markers",
        "work_seconds",
        "cleanup_seconds",
    ] {
        for value in [
            json!(0),
            json!(-1),
            json!(u64::MAX),
            json!("18446744073709551616"),
            json!(null),
        ] {
            let mut wrong = original.clone();
            wrong["execution"][field] = value;
            assert!(
                valid
                    .authorize_dpos_b10_retained_local(&cec_core::cj::encode(&wrong).unwrap(), root)
                    .is_err(),
                "{field}"
            );
        }
    }
    for field in [
        "max_originals",
        "max_admission_markers",
        "work_seconds",
        "cleanup_seconds",
    ] {
        let mut lower_shape = original.clone();
        lower_shape["execution"][field] = json!(original["execution"][field].as_u64().unwrap() - 1);
        assert!(
            valid
                .authorize_dpos_b10_retained_local(
                    &cec_core::cj::encode(&lower_shape).unwrap(),
                    root
                )
                .is_err(),
            "{field} cannot advertise an unenforced lower runtime limit"
        );
    }
    second_configured_data_root(h, &original);
    retain_json(
        &root.join("a6-permit-refusals.json"),
        &json!({"exact_configured_root_context_genesis_owners_and_loopback":true,"nonfinite_and_overbudget_execution_refused":true,"failed_reauthorization_preserves_original":true,"scope":"closed inactive synthetic loader; no public activation"}),
    );
}

/// Exercise the normal non-fault ApplicationGenesis loader at a separately
/// configured fresh DATA root. Only public genesis/permit facts are reused;
/// no private key, writer, owner store, Guard or signing duty is copied/opened.
fn second_configured_data_root(h: &A1History, original: &Value) {
    let root = h.inner.root.join(format!(
        "current-loader-data-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    assert!(
        !root.exists(),
        "a DATA loader test never reuses an existing root"
    );
    private_dir(&root);
    for directory in ["engine", "engine/config", "public", "public/blocks"] {
        private_dir(&root.join(directory));
    }
    let engine = root.join("engine/config/genesis.json");
    retain(&engine, &fs::read(&h.inner.engine).unwrap());
    let mut permit = original.clone();
    permit["run_root"] = json!(root.to_str().unwrap());
    permit["owner_root"] = json!(root.join("owner").to_str().unwrap());
    permit["claimant_root"] = json!(root.join("claimant").to_str().unwrap());
    let raw = cec_core::cj::encode(&permit).unwrap();
    retain(&root.join("authorization.json"), &raw);
    let load = |authorization: &[u8]| {
        ApplicationGenesis::load_b10_retained_local(
            &h.inner.helper,
            &engine,
            &root.join("public/blocks"),
            h.inner.genesis.engine_sha256(),
            h.inner.genesis.ledger().context().config,
            h.inner.genesis.ledger().descriptor().nam_artifacts(),
            h.inner.genesis.initialization_trust(),
            authorization,
            &root,
        )
    };
    // The configured root cannot be appointed by bytes naming the original.
    assert!(load(&cec_core::cj::encode(original).unwrap()).is_err());
    let genesis = load(&raw).unwrap();
    assert_eq!(genesis.ledger().height(), 0);
    assert_eq!(
        genesis.ledger().state_hash(),
        h.inner.genesis.ledger().state_hash()
    );
    let selected_api = permit["nodes"][0]["api_address"].as_str().unwrap();
    crate::pndr_owner_runtime::CheckedLocalSelection::check(
        &genesis,
        Sha256::digest(&raw).into(),
        selected_api,
    )
    .unwrap();
    // Bare decoding still has no local network permit. Only the owning complete
    // authorization accepted above may install current closed local admission.
    assert_eq!(
        genesis
            .ledger()
            .descriptor()
            .local_pndr_authorization()
            .unwrap()
            .manifest(),
        &permit
    );
    retain_json(
        &h.inner.root.join("a6-second-configured-loader.json"),
        &json!({
        "normal_loader_second_fresh_data_root":true,"complete_checked_current_capability":true,
        "crossed_original_root_refused":true,"matching_genesis_and_runtime_selection":true,
        "private_keys_writers_guards_services_or_signatures":0,
        "scope":"current inactive local loader; no provider/GUI/public activation"}),
    );
}

pub(super) fn before_marker(h: &A1History, owner: &mut CurrentWallet, plan: &str) -> Vec<u8> {
    assert_eq!(h.height(), 17);
    let raw = candidate(owner, plan);
    let parsed = Candidate::decode(&raw).unwrap();
    assert_eq!(parsed.body.admission, AdmissionPolicy::ThroughHeight(18));
    let locks = owned_locks(owner, plan);
    assert!(!locks.is_empty() && locks.iter().all(|v| *v));
    let generation = owner.wallet.store.generation();
    for writer in &h.inner.writers {
        let ledger = writer.snapshot().unwrap();
        ledger
            .verify_payment_admission(&writer.crypto(), &raw)
            .unwrap();
        assert!(!writer.reservation_admitted(&raw).unwrap());
        let status = writer.status().unwrap();
        let duties = writer
            .historical_payment_duties(parsed.identity().unwrap())
            .unwrap();
        assert!(!duties.has_duty());
        assert!(matches!(
            writer.reserve(&raw),
            Err(cec_store::StoreError::Ledger(
                LedgerError::AdmissionRequired
            ))
        ));
        for policy in [
            AdmissionPolicy::HistoricalNam2,
            AdmissionPolicy::NoExpiration,
            AdmissionPolicy::ThroughHeight(20),
        ] {
            let mut changed = parsed.clone();
            changed.body.admission = policy;
            if let Ok(bytes) = changed.encode() {
                assert!(writer.reserve(&bytes).is_err());
            }
        }
        let mut crossed = parsed.clone();
        crossed.body.context.bootstrap[0] ^= 1;
        if let Ok(bytes) = crossed.encode() {
            assert!(writer.reserve(&bytes).is_err());
        }
        assert_eq!(writer.status().unwrap(), status);
        assert_eq!(writer.snapshot().unwrap().state_hash(), ledger.state_hash());
        assert_eq!(
            writer
                .historical_payment_duties(parsed.identity().unwrap())
                .unwrap(),
            duties
        );
    }
    assert_eq!(owner.wallet.store.generation(), generation);
    assert_eq!(owned_locks(owner, plan), locks);
    cec_ledger::admission::encode(&raw).unwrap()
}

pub(super) async fn equality_and_expired(
    h: &A1History,
    owner: &mut CurrentWallet,
    finite_plan: &str,
    expired_plan: &str,
) -> Vote {
    assert_eq!(h.height(), 18);
    let finite = candidate(owner, finite_plan);
    let expired = candidate(owner, expired_plan);
    let parsed = Candidate::decode(&finite).unwrap();
    let expired_c = Candidate::decode(&expired).unwrap();
    assert_eq!(expired_c.body.admission, AdmissionPolicy::ThroughHeight(17));
    let finite_locks = owned_locks(owner, finite_plan);
    let expired_locks = owned_locks(owner, expired_plan);
    assert!(finite_locks.iter().chain(&expired_locks).all(|v| *v));
    let generation = owner.wallet.store.generation();
    for writer in &h.inner.writers {
        let ledger = writer.snapshot().unwrap();
        ledger
            .verify_payment_admission(&writer.crypto(), &expired)
            .unwrap();
        assert_eq!(
            ledger
                .staking()
                .unwrap()
                .admission_permission(&parsed.identity().unwrap())
                .unwrap(),
            Some(18)
        );
        assert!(writer.reservation_admitted(&finite).unwrap());
        let status = writer.status().unwrap();
        let duties = writer
            .historical_payment_duties(expired_c.identity().unwrap())
            .unwrap();
        assert!(!duties.has_duty());
        assert!(matches!(
            writer.reserve(&expired),
            Err(cec_store::StoreError::Ledger(LedgerError::AdmissionExpired))
        ));
        assert_eq!(writer.status().unwrap(), status);
        assert_eq!(writer.snapshot().unwrap().state_hash(), ledger.state_hash());
        assert_eq!(
            writer
                .historical_payment_duties(expired_c.identity().unwrap())
                .unwrap(),
            duties
        );
    }
    let queue = SubmissionQueue::new();
    let connected = cluster(&h.inner, &queue).await;
    // The real peer handler performs the first financial reservation. The native
    // marker was committed at equality; neither queueing nor Stage granted it.
    assert!(
        component_fixture::peer_vote(&connected.nodes[1], &expired, None)
            .await
            .is_err()
    );
    let vote = component_fixture::peer_vote(&connected.nodes[0], &finite, None)
        .await
        .unwrap();
    let status = h.inner.writers[0].status().unwrap();
    let duplicate = component_fixture::peer_vote(&connected.nodes[0], &finite, None)
        .await
        .unwrap();
    assert_eq!(duplicate.encode(), vote.encode());
    assert_eq!(h.inner.writers[0].status().unwrap(), status);
    connected.shutdown().await.unwrap();
    assert_eq!(owner.wallet.store.generation(), generation);
    assert_eq!(owned_locks(owner, finite_plan), finite_locks);
    assert_eq!(owned_locks(owner, expired_plan), expired_locks);
    retain(
        &h.inner.root.join("requests/a6-target-partial.vote"),
        &vote.encode(),
    );
    retain_json(
        &h.inner.root.join("a6-first-reserve.json"),
        &json!({"committed_permission_equality":18,"expired_independent_original":17,"otherwise_valid_expired_proof":true,"expired_writer_duties_and_owner_locks_unchanged":true,"exact_duplicate_vote_no_new_sequence":true}),
    );
    vote
}

pub(super) fn late_retry(h: &A1History, owner: &mut CurrentWallet, plan: &str, _original: &Vote) {
    assert!(h.height() > 18);
    let raw = candidate(owner, plan);
    let parsed = Candidate::decode(&raw).unwrap();
    assert_eq!(parsed.body.admission, AdmissionPolicy::ThroughHeight(18));
    for writer in &h.inner.writers {
        let status = writer.status().unwrap();
        let hash = writer.snapshot().unwrap().state_hash();
        assert!(matches!(
            writer.reserve(&raw).unwrap(),
            cec_store::VoteOutcome::AlreadyCheckpointed
        ));
        assert_eq!(writer.status().unwrap(), status);
        assert_eq!(writer.snapshot().unwrap().state_hash(), hash);
    }
    retain_json(
        &h.inner.root.join("a6-late-exact-retry.json"),
        &json!({"height":h.height(),"original_deadline":18,"already_checkpointed_no_new_sequence_or_money":true,"same_owner_candidate":true}),
    );
}
