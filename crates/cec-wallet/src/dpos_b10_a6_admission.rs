//! Current A6 checks at the existing owner, node and locked writer boundaries.
//! No new policy grammar, proof relation, admission service or signing engine.
use super::*;
use cec_nam::operation::AdmissionPolicy;

// Canonical-format refusal is already a refusal; only encodable malformed
// values reach the normal loader, which must reject them without mutation.
fn invalid_manifest_refused(value: &Value, loader_refuses: impl FnOnce(&[u8]) -> bool) -> bool {
    match cec_core::cj::encode(value) {
        Ok(raw) => loader_refuses(&raw),
        Err(_) => true,
    }
}

#[test]
fn a6_negative_permit_encoding_refuses_or_reaches_loader() {
    for (value, encodable) in [
        (json!(0), true),
        (json!(-1), true),
        (json!(u64::MAX), false),
        (json!("18446744073709551616"), true),
        (json!(null), true),
    ] {
        let malformed = json!({"execution":{"max_native_height":value}});
        let mut called = false;
        assert!(invalid_manifest_refused(&malformed, |_| {
            called = true;
            true
        }));
        assert_eq!(called, encodable);
    }
    // An encodable value never gets an automatic refusal result: the actual
    // loader's acceptance/rejection remains decisive.
    assert!(!invalid_manifest_refused(
        &json!({"execution":{"max_native_height":1}}),
        |_| false
    ));
}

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
    if h.inner
        .genesis
        .ledger()
        .staking()
        .unwrap()
        .config()
        .local_profile
        == cec_core::pndr_dpos_b10_a6_binding::owner_frontier_profile()
    {
        native_projection_check::check(
            h.inner.genesis.ledger(),
            &h.inner.root.join("data-native-projection"),
        );
    }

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
                invalid_manifest_refused(&wrong, |raw| valid
                    .authorize_dpos_b10_retained_local(raw, root)
                    .is_err()),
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
    let data_root = second_configured_data_root(h, &original);
    if (h.inner.root == Path::new(cec_core::pndr_dpos_b10_a6_binding::OWNER_FRONTIER_RUN_ROOT)
        || h.inner.root
            == Path::new(cec_core::pndr_dpos_b10_a6_binding::CURRENT_AUTHORITY_RUN_ROOT))
    {
        normal_node_preflight(h, &original, &data_root);
    }
    retain_json(
        &root.join("a6-permit-refusals.json"),
        &json!({"exact_configured_root_context_genesis_owners_and_loopback":true,"nonfinite_and_overbudget_execution_refused":true,"failed_reauthorization_preserves_original":true,"scope":"closed inactive synthetic loader; no public activation"}),
    );
}

/// Exercise the normal non-fault ApplicationGenesis loader at a separately
/// configured fresh DATA root. Only public genesis/permit facts are reused;
/// no private key, writer, owner store, Guard or signing duty is copied/opened.
fn second_configured_data_root(h: &A1History, original: &Value) -> PathBuf {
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
    for directory in [
        "engine",
        "engine/config",
        "public",
        "public/blocks",
        "proof-profile",
    ] {
        private_dir(&root.join(directory));
    }
    let engine = root.join("engine/config/genesis.json");
    retain(&engine, &fs::read(&h.inner.engine).unwrap());
    let mut permit = original.clone();
    permit["run_root"] = json!(root.to_str().unwrap());
    permit["owner_root"] = json!(root.join("owner").to_str().unwrap());
    permit["claimant_root"] = json!(root.join("claimant").to_str().unwrap());
    // This independent H0 DATA loader has the ordinary smaller execution
    // envelope; it never inherits a wide run's additional actor allowance.
    permit["execution"]["max_native_height"] = json!(
        permit["execution"]["max_native_height"]
            .as_u64()
            .unwrap()
            .min(a1::PRIMARY_MAX_HEIGHT)
    );
    let raw = cec_core::cj::encode(&permit).unwrap();
    retain(&root.join("authorization.json"), &raw);
    for name in [
        "initialization-trust.json",
        "nam-parameters.bin",
        "nam-verifier.bin",
        "Cargo.lock",
    ] {
        retain(
            &root.join("proof-profile").join(name),
            &fs::read(h.inner.root.join("proof-profile").join(name)).unwrap(),
        );
    }
    let profile = cec_abci::cli::NamProfileFiles::load(&root.join("proof-profile")).unwrap();
    let load = |authorization: &[u8]| {
        profile.load_application(
            &h.inner.helper,
            &engine,
            h.inner.genesis.engine_sha256(),
            h.inner.genesis.ledger().context().config,
            Some(authorization),
            lifetime_work_deadline(),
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
        "normal_profile_load_application_second_fresh_data_root":true,"complete_checked_current_capability":true,
        "crossed_original_root_refused":true,"matching_genesis_and_runtime_selection":true,
        "private_keys_writers_guards_services_or_signatures":0,
        "scope":"current inactive local loader; no provider/GUI/public activation"}),
    );
    root
}

fn independent_pin(h: &A1History, height: u64, hash: [u8; 32]) -> Vec<u8> {
    let ledger = h.inner.genesis.ledger();
    let bytes = serde_json::to_vec(&json!({"schema":"cec-s07-independent-header-pin-v1",
        "chain_id":ledger.chain_id(),"engine_genesis_sha256":hex::encode(h.inner.genesis.engine_sha256()),
        "cec_genesis_hash":hex::encode(ledger.genesis_hash()),"descriptor":hex::encode(cec_ledger::descriptor_digest(ledger.descriptor().bytes())),
        "config_hash":hex::encode(ledger.context().config),"local_profile":hex::encode(ledger.staking().unwrap().config().local_profile),
        "header_height":height,"header_hash":hex::encode(hash)})).unwrap();
    retain(
        &h.inner.root.join(format!("independent-pin-{height}.json")),
        &bytes,
    );
    bytes
}

/// The actual public-material loader and node startup admission checker. This
/// does not open a private writer/key, bind a listener, or start an engine.
fn normal_node_preflight(h: &A1History, permit: &Value, data_root: &Path) {
    use cec_core::pndr_dpos_b10_a6_binding as a6;
    assert_eq!(h.height(), 10);
    let root = &h.inner.root;
    let observed: Value =
        serde_json::from_slice(&fs::read(root.join("observed-H10.json")).unwrap()).unwrap();
    let pin = independent_pin(h, 10, id(&observed["block"]));
    let routes=h.inner.genesis.ledger().descriptor().members().iter().enumerate().map(|(index,member)|
        json!({"peer_id":member.transport_peer_id.to_string(),"address":format!("/ip4/127.0.0.1/tcp/{}",47000+index)})).collect::<Vec<_>>();
    let value = json!({"schema":"cec-node-config-v1","pndr_local_authorization":root.join("authorization.json"),
        "current_financial_history":{"schema":a6::OWNER_FRONTIER_FINANCIAL_HISTORY_SCHEMA,
        "acquisition_source":"native-selected-independent-header-pin","blocks":root.join("public/blocks"),
        "independent_pin":root.join("independent-pin-10.json"),"independent_pin_sha256_hex":hex::encode(Sha256::digest(&pin)),
        "expected_anchor_height":10,"verification_budget_ms":60000},
        "engine_genesis":&h.inner.engine,"engine_genesis_sha256_hex":hex::encode(h.inner.genesis.engine_sha256()),
        "config_hash_hex":permit["config_hash_hex"],"native_observer":&h.inner.helper,"profile_dir":root.join("proof-profile"),
        "database":root.join("db-v0"),"identity":root.join("writer-v0"),
        "transport_key":root.join("genesis-signing/transport-key-0.request"),"metrics_token":root.join("metrics-v0.token"),
        "abci_address":"127.0.0.1:50101","api_address":permit["nodes"][0]["api_address"],"engine_rpc":"127.0.0.1:50103",
        "engine_node_id":"22".repeat(20),"anchor_sync":{"run_id":"11".repeat(16),"guard_directory":root.join("guard-v0"),"sources":[]},
        "routes":routes,"verification_workers":1,"proof_threads":2,"collector_workers":1,"max_pending":4,"max_per_peer":4,"request_timeout_ms":1000});
    let config: cec_node::runtime::Config = serde_json::from_value(value.clone()).unwrap();
    cec_node::runtime::preflight(&config).unwrap();
    let mut refusals = 0;
    for (field, replacement) in [
        ("identity", json!(root.join("foreign-writer"))),
        (
            "engine_genesis",
            json!(data_root.join("engine/config/genesis.json")),
        ),
        ("engine_genesis_sha256_hex", json!(hex::encode([0; 32]))),
        ("current_financial_history", Value::Null),
    ] {
        let mut crossed = value.clone();
        crossed[field] = replacement;
        let config: cec_node::runtime::Config = serde_json::from_value(crossed).unwrap();
        assert!(cec_node::runtime::preflight(&config).is_err(), "{field}");
        refusals += 1;
    }
    // Refusal permits are separate public DATA files; the original permit is
    // neither rewritten nor re-labelled, and no private state is copied.
    for (field, replacement) in [
        ("schema_version", json!("unselected-current-schema")),
        ("local_profile_hex", json!(hex::encode([0; 32]))),
        ("run_root", json!(data_root.to_str().unwrap())),
    ] {
        let mut wrong = permit.clone();
        wrong[field] = replacement;
        let path = root.join(format!("normal-node-refuse-{field}.json"));
        retain(&path, &cec_core::cj::encode(&wrong).unwrap());
        let mut crossed = value.clone();
        crossed["pndr_local_authorization"] = json!(path);
        let config: cec_node::runtime::Config = serde_json::from_value(crossed).unwrap();
        assert!(cec_node::runtime::preflight(&config).is_err(), "{field}");
        refusals += 1;
    }
    retain_json(&root.join("normal-node-configuration.json"), &value);
    normal_current_cut(h, &value);
    retain_json(
        &root.join("a6-normal-node-preflight.json"),
        &json!({"normal_runtime_preflight":true,"normal_profile_load_application":true,"specific_refusals":refusals,
        "private_keys_opened":0,"services_started":0,"native_signatures":0,"scope":"actual nonserving startup admission; current authority separately uses signed-offline authenticated coordinates"}),
    );
}

struct SignedOfflineClock(cec_core::block_context::ConsensusTime);
impl cec_abci::client_trust::ClientClock for SignedOfflineClock {
    fn now(
        &mut self,
    ) -> std::result::Result<
        cec_core::block_context::ConsensusTime,
        cec_abci::client_trust::ClientTrustError,
    > {
        Ok(self.0)
    }
}
fn offline_clock(height: u64) -> SignedOfflineClock {
    SignedOfflineClock(cec_core::block_context::ConsensusTime {
        seconds: seconds(height, 0) as i64,
        nanos: 124,
    })
}
fn normal_current_cut(h: &A1History, value: &Value) {
    assert_eq!(h.height(), 10);
    let deadline = lifetime_work_deadline();
    let config: cec_node::runtime::Config = serde_json::from_value(value.clone()).unwrap();
    let replay = VerifiedReplay::replay_until(
        &h.inner.genesis,
        &h.inner.helper,
        &h.inner.engine,
        &h.inner.root.join("public/blocks"),
        9,
        deadline,
    )
    .unwrap();
    let statuses = h
        .inner
        .writers
        .iter()
        .map(|w| w.status().unwrap())
        .collect::<Vec<_>>();
    cec_node::test_current_financial_cut(
        &config,
        &h.inner.genesis,
        replay.ledger(),
        deadline,
        &mut offline_clock(10),
    )
    .unwrap();
    // H10 authenticates9; it must not appoint the later live writer10.
    assert!(
        cec_node::test_current_financial_selection(
            &config,
            &h.inner.genesis,
            &h.inner.writers[0],
            deadline,
            &mut offline_clock(10)
        )
        .is_err()
    );
    let mut crossed = value.clone();
    crossed["current_financial_history"]["independent_pin_sha256_hex"] =
        json!(hex::encode([0; 32]));
    let crossed: cec_node::runtime::Config = serde_json::from_value(crossed).unwrap();
    assert!(
        cec_node::test_current_financial_cut(
            &crossed,
            &h.inner.genesis,
            replay.ledger(),
            deadline,
            &mut offline_clock(10)
        )
        .is_err()
    );
    let mut expired = offline_clock(10);
    expired.0.seconds += 5 * 86400 + 1;
    assert!(
        cec_node::test_current_financial_cut(
            &config,
            &h.inner.genesis,
            replay.ledger(),
            deadline,
            &mut expired
        )
        .is_err()
    );
    for (writer, status) in h.inner.writers.iter().zip(statuses) {
        assert_eq!(writer.status().unwrap(), status);
    }
    retain_json(
        &h.inner.root.join("a6-normal-current-cut-H10.json"),
        &json!({"actual_normal_selection":true,"signed_header":10,"accepted_public_cut":9,"later_live_writer10_refused":true,"wrong_pin_digest_refused":true,"expired_coordinate_refused":true,"private_effects":0,"scope":"genuine signed history with explicit signed-offline clock; no SystemClock or wall-time freshness claim"}),
    );
}

/// Called only once the selected existing H12 successor was signed, before
/// Stage/Commit advances any Guard from11. No extra native work is requested.
pub(super) fn normal_live_selection(h: &A1History, height: u64, hash: [u8; 32]) {
    assert!(matches!(height, 12 | 13));
    assert_eq!(h.height() + 1, height);
    let pin = independent_pin(h, height, hash);
    let mut value: Value = serde_json::from_slice(
        &fs::read(h.inner.root.join("normal-node-configuration.json")).unwrap(),
    )
    .unwrap();
    value["current_financial_history"]["independent_pin"] =
        json!(h.inner.root.join(format!("independent-pin-{height}.json")));
    value["current_financial_history"]["independent_pin_sha256_hex"] =
        json!(hex::encode(Sha256::digest(&pin)));
    value["current_financial_history"]["expected_anchor_height"] = json!(height);
    let config: cec_node::runtime::Config = serde_json::from_value(value).unwrap();
    let before = h.inner.writers[0].status().unwrap();
    cec_node::test_current_financial_selection(
        &config,
        &h.inner.genesis,
        &h.inner.writers[0],
        lifetime_work_deadline(),
        &mut offline_clock(height),
    )
    .unwrap();
    assert_eq!(h.inner.writers[0].status().unwrap(), before);
    retain_json(
        &h.inner
            .root
            .join(format!("a6-normal-current-writer-H{}.json", height - 1)),
        &json!({"actual_normal_selection":true,"signed_successor":height,"accepted_existing_writer":height-1,"native_extra_signatures":0,"proofs_generated":0,"private_duty_or_sequence_effects":0,"scope":"same full production Selection path with explicit signed-offline clock; no live SystemClock claim"}),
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
