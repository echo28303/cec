//! Independent enrollment-only signed component. Three genuine originals and
//! the original four Guards feed one fresh enrolled Guard; no payout is made.
use super::*;
use cec_core::{
    handover::{Capacity, Completion, Manifest},
    pndr_dpos_b10_a6_binding as a6,
};
use cec_nam::{
    dpos::{
        self,
        admin::{ControlAction, ControlRequest},
        Class, Exposure, Metadata, Units, Witness,
    },
    genesis_partition::{Registration, Role},
    proof::SpendWitness,
};
use cec_store::EnrolledWriterAdmission;
use std::os::unix::fs::PermissionsExt;

const ENTRY_HEIGHTS: [u64; 3] = [12, 14, 18];

fn random() -> [u8; 32] {
    let mut bytes = [0; 32];
    rand_core::OsRng.fill_bytes(&mut bytes);
    bytes
}

pub(super) fn selected(root: &Path) -> bool {
    root == Path::new(a6::ENROLLMENT_RUN_ROOT)
}
pub(super) fn remaining_work() -> u64 {
    preflight();
    target_fixture::checked_remaining_work(
        "CEC_B10_A6_ENROLLMENT",
        Path::new(a6::ENROLLMENT_RUN_ROOT),
        "cec-dpos-b10-a6-enrollment-invocation-v1",
        64,
        8,
        3,
    )
}
fn preflight() {
    assert_eq!(Capacity::DposB03Local.max_local_payments(), 16);
    assert_eq!(
        Capacity::DposB03Local.max_origin_dependency_bytes(),
        524_288
    );
    assert!(10 * 22_911 <= Capacity::DposB03Local.max_origin_dependency_bytes());
    assert!(10 * 22_911 <= Capacity::DposB03Local.local_dependency_bytes());
    assert!(10 * 22_911 <= Capacity::DposB03Local.global_dependency_bytes());
    assert_eq!(a6::ENROLLMENT_MAX_FRESH_WORK, 3);
    assert_eq!(ENTRY_HEIGHTS, [12, 14, 18]);
    // Certify against F under a known empty signed F+1, then include at F+2.
    assert_eq!(ENTRY_HEIGHTS.map(|height| height - 2), [10, 12, 16]);
    assert!(22 < 28);
}
#[test]
fn a6_enrollment_shape_retains_origin_and_dependency_limits() {
    preflight();
}
pub(super) fn retain_execution(root: &Path, init: &Value, app: &[u8]) {
    assert!(selected(root));
    retain(&root.join("execution.json"),&cec_core::cj::encode(&json!({"schema":"cec-dpos-b10-a6-enrollment-execution-v1","run_root":root.to_str().unwrap(),
        "source_commit":std::env::var("CEC_B10_A6_ENROLLMENT_SOURCE_COMMIT").unwrap(),"local_profile_hex":hex::encode(a6::owner_frontier_profile()),
        "init_request_sha256":hex::encode(Sha256::digest(serde_json::to_vec(init).unwrap())),"app_state_sha256":hex::encode(Sha256::digest(app)),
        "max_native_height":64,"max_fresh_work":3,"max_originals":12,"max_admission_markers":8,"max_handovers":8})).unwrap());
}
/// Complete only cuts served by the original four intact private Guards. A
/// genuinely new target remains unjoined for the bootstrap test below.
pub(super) fn finish_existing(h: &A1History) {
    if h.inner
        .writers
        .iter()
        .all(|w| w.financial_handover_status().unwrap().ready)
    {
        return;
    }
    let transition = h.inner.writers[0].handover_transition().unwrap();
    if transition.target.active_signers().any(|slot| slot >= 4) {
        return;
    }
    finish_handover(&h.inner);
}
pub(super) fn prepare_offered(h: &A1History, height: u64, offered: &mut Vec<Vec<u8>>) {
    if height % 20 == 19 {
        assert!(offered.is_empty());
        let cut = h.inner.writers[0].snapshot().unwrap();
        let prior = h.inner.writers[0]
            .checkpoint_record(cut.height())
            .unwrap()
            .unwrap();
        let native = cec_ledger::NativeBlockInput {
            current: powers(&cut, height),
            next: powers(&cut, height + 1),
            evidence_hash: prior.native_input.as_ref().unwrap().evidence_hash,
            evidence: vec![],
        };
        offered.push(
            cec_ledger::retained_lifetime::Transition::prepare(&cut, &native)
                .unwrap()
                .encode()
                .unwrap(),
        );
    }
    if ENTRY_HEIGHTS.contains(&height) {
        assert_eq!(offered.len(), 1);
    } else if height % 20 != 19 {
        assert!(offered.is_empty());
    }
}
fn request(
    ledger: &Ledger,
    pool: [u8; 32],
    sequence: u64,
    action: ControlAction,
) -> ControlRequest {
    ControlRequest {
        context: ledger
            .descriptor()
            .retirement_context(ledger.staking().unwrap()),
        nam_context: ledger.descriptor().nam_context().identity(),
        pool,
        request_id: random(),
        sequence,
        action,
    }
}
fn admin_candidate(
    f: &base::Fixture,
    ledger: &Ledger,
    request: &ControlRequest,
    operator: &SigningKey,
) -> Vec<u8> {
    let mut c = f
        .prover
        .funded_with_admission(
            ledger.descriptor().nam_context(),
            Kind::DposAdmin {
                statement: request.encode().unwrap(),
            },
            vec![],
            &[],
            0,
            FieldBytes::new(ledger.root()).unwrap(),
            AdmissionPolicy::NoExpiration,
        )
        .unwrap();
    c.signature = Some(
        operator
            .sign(&c.authorization_message().unwrap())
            .to_bytes(),
    );
    c.encode().unwrap()
}
async fn include(h: &mut A1History, name: &str, bytes: &[u8], expected: u64) {
    let certified_at = h.height();
    assert_eq!(certified_at + 2, expected);
    // Authenticate the actual current F with the known exact empty F+1.
    // Certification cannot depend on signing the candidate's own F+2 block.
    h.lookahead(vec![], None);
    assert!(h
        .inner
        .writers
        .iter()
        .all(|w| w.financial_handover_status().unwrap().ready));
    retain(
        &h.inner.root.join(format!("requests/{name}.candidate")),
        bytes,
    );
    for w in &h.inner.writers {
        let (future, _, cap, refusal, _) = w.test_retained_claim_capacity_quote(bytes).unwrap();
        assert_eq!(cap, 16);
        assert!(refusal.is_none());
        assert!(
            w.financial_handover_status()
                .unwrap()
                .lifetime_known_originals
                + future
                <= cap
        );
    }
    let queue = SubmissionQueue::new();
    let connected = cluster(&h.inner, &queue).await;
    let ledger = h.inner.writers[0].snapshot().unwrap();
    let (receipt, entry) = partial_fixture::certify_all(&connected.nodes, &ledger, bytes).await;
    retain(
        &h.inner.root.join(format!("requests/{name}.receipt")),
        &receipt,
    );
    connected.shutdown().await.unwrap();
    drop(queue);
    h.advance(vec![], false, None);
    assert_eq!(h.height(), certified_at + 1);
    h.advance(vec![entry], false, None);
    assert_eq!(h.height(), expected);
    retain_json(
        &h.inner
            .root
            .join(format!("requests/{name}.chronology.json")),
        &json!({"certified_at":certified_at,"independent_signed_successor":certified_at+1,"native_inclusion":expected,"same_exact_candidate":true}),
    );
}
fn stream(path: &Path, header: &[u8], frames: impl IntoIterator<Item = Vec<u8>>) {
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    file.write_all(header).unwrap();
    for frame in frames {
        file.write_all(&frame).unwrap();
    }
    file.sync_all().unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o400)).unwrap();
}
fn frame(bytes: Vec<u8>) -> Vec<u8> {
    let mut out = u32::try_from(bytes.len()).unwrap().to_le_bytes().to_vec();
    out.extend(bytes);
    out
}
struct OfflineClock(cec_core::block_context::ConsensusTime);
impl cec_abci::client_trust::ClientClock for OfflineClock {
    fn now(
        &mut self,
    ) -> std::result::Result<
        cec_core::block_context::ConsensusTime,
        cec_abci::client_trust::ClientTrustError,
    > {
        Ok(self.0)
    }
}
fn clock(height: u64) -> Arc<Mutex<OfflineClock>> {
    Arc::new(Mutex::new(OfflineClock(
        cec_core::block_context::ConsensusTime {
            seconds: seconds(height, 0) as i64,
            nanos: 124,
        },
    )))
}
fn node_config(h: &A1History, height: u64, hash: [u8; 32]) -> cec_node::runtime::Config {
    let root = &h.inner.root;
    let ledger = h.inner.genesis.ledger();
    let raw=serde_json::to_vec(&json!({"schema":"cec-s07-independent-header-pin-v1","chain_id":ledger.chain_id(),"engine_genesis_sha256":hex::encode(h.inner.genesis.engine_sha256()),"cec_genesis_hash":hex::encode(ledger.genesis_hash()),"descriptor":hex::encode(cec_ledger::descriptor_digest(ledger.descriptor().bytes())),"config_hash":hex::encode(ledger.context().config),"local_profile":hex::encode(a6::owner_frontier_profile()),"header_height":height,"header_hash":hex::encode(hash)})).unwrap();
    retain(&root.join(format!("independent-pin-{height}.json")), &raw);
    let permit: Value =
        serde_json::from_slice(&fs::read(root.join("authorization.json")).unwrap()).unwrap();
    let routes=ledger.descriptor().members().iter().enumerate().map(|(i,m)|json!({"peer_id":m.transport_peer_id.to_string(),"address":format!("/ip4/127.0.0.1/tcp/{}",47000+i)})).collect::<Vec<_>>();
    serde_json::from_value(json!({"schema":"cec-node-config-v1","pndr_local_authorization":root.join("authorization.json"),
        "current_financial_history":{"schema":a6::OWNER_FRONTIER_FINANCIAL_HISTORY_SCHEMA,"acquisition_source":"native-selected-independent-header-pin","blocks":root.join("public/blocks"),"independent_pin":root.join(format!("independent-pin-{height}.json")),"independent_pin_sha256_hex":hex::encode(Sha256::digest(raw)),"expected_anchor_height":height,"verification_budget_ms":60000},
        "engine_genesis":&h.inner.engine,"engine_genesis_sha256_hex":hex::encode(h.inner.genesis.engine_sha256()),"config_hash_hex":hex::encode(ledger.context().config),"native_observer":&h.inner.helper,"profile_dir":root.join("proof-profile"),"database":root.join("db-v0"),"identity":root.join("writer-v0"),"transport_key":root.join("genesis-signing/transport-key-0.request"),"metrics_token":root.join("metrics-v0.token"),"abci_address":"127.0.0.1:50101","api_address":permit["nodes"][0]["api_address"],"engine_rpc":"127.0.0.1:50103","engine_node_id":"22".repeat(20),"anchor_sync":{"run_id":"11".repeat(16),"guard_directory":root.join("guard-v0"),"sources":[]},"routes":routes,"verification_workers":1,"proof_threads":2,"collector_workers":1,"max_pending":4,"max_per_peer":4,"request_timeout_ms":1000})).unwrap()
}

pub(super) async fn run_trace(
    mut h: A1History,
    f: base::Fixture,
    seed: [u8; 32],
    started: Instant,
) {
    let root = h.inner.root.clone();
    assert!(selected(&root));
    assert_eq!(h.height(), 10);
    let identity = ProvisionedIdentity::provision(&config(&root, 4).identity).unwrap();
    let joining = identity.public_key();
    let operator = SigningKey::from_bytes(&random());
    retain(
        &root.join("custody/enrollment-operator.seed"),
        &operator.to_bytes(),
    );
    let native = SigningKey::from_bytes(
        &fs::read(root.join("custody/unused-successor.seed"))
            .unwrap()
            .try_into()
            .unwrap(),
    );
    let secret = crate::nam_spending_secret(&seed).unwrap();
    let own = FieldBytes::from_field(note::owner(secret.field()).unwrap());
    let initial = h.inner.writers[0].snapshot().unwrap();
    assert_eq!(
        initial.staking().unwrap().authority_at(11).unwrap().len(),
        4
    );
    assert_eq!(cec_core::pndr_s28_capacity::DposP3Local::MEMBERS, 4);
    retain_json(
        &root.join("enrollment-preflight.json"),
        &json!({"selected_fresh_work":3,"selected_originals":3,"active_validator_limit":4,"target_slot_inventory":5,"source_native_height":10,"known_origin_limit":16,"per_origin_bytes":524288,"native_work_seconds":1500,"cleanup_seconds":300,"target_height_watchdog":28,"register_height":ENTRY_HEIGHTS[0],"enroll_height":ENTRY_HEIGHTS[1],"deposit_height":ENTRY_HEIGHTS[2],"expected_public_cut":21,"expected_signed_follow_on":22,"expected_completed_financial_prefix":3,"scope":"normal top-four replacement, no active-roster limit increase"}),
    );
    let pool = cec_nam::genesis_partition::stable_pool_id(
        initial.descriptor().network_id(),
        operator.verifying_key().to_bytes(),
    );
    let registration = Registration {
        pool,
        operator: operator.verifying_key().to_bytes(),
        consensus: native.verifying_key().to_bytes(),
        financial_owner: own,
        initial_commission: 250_000,
        commission: 250_000,
        maximum_commission: 250_000,
        self_bond_minimum: 10,
        metadata: "A6 independent enrolled writer".into(),
        sequence: 0,
        paused: false,
        retired: false,
    };
    let mut register = request(
        &initial,
        pool,
        1,
        ControlAction::Register {
            registration,
            consensus_pop: [0; 64],
        },
    );
    let pop = native
        .sign(&register.registration_pop_message().unwrap())
        .to_bytes();
    if let ControlAction::Register { consensus_pop, .. } = &mut register.action {
        *consensus_pop = pop;
    }
    include(
        &mut h,
        "register",
        &admin_candidate(&f, &initial, &register, &operator),
        ENTRY_HEIGHTS[0],
    )
    .await;
    let ledger = h.inner.writers[0].snapshot().unwrap();
    let mut enroll = request(
        &ledger,
        pool,
        2,
        ControlAction::FinancialEnroll {
            financial_key: joining,
            possession: [0; 64],
        },
    );
    let pop = identity.prove_financial_enrollment(&enroll).unwrap();
    if let ControlAction::FinancialEnroll { possession, .. } = &mut enroll.action {
        *possession = pop;
    }
    include(
        &mut h,
        "enroll",
        &admin_candidate(&f, &ledger, &enroll, &operator),
        ENTRY_HEIGHTS[1],
    )
    .await;
    // The E17 old-only cut must close before this original is certified, so
    // Deposit18 remains absent from the imported completed financial prefix.
    while h.height() < ENTRY_HEIGHTS[2] - 2 {
        h.advance(vec![], false, None);
    }
    let ledger = h.inner.writers[0].snapshot().unwrap();
    assert_eq!(ledger.height(), 16);
    let principal = 100_000_000;
    let (position, opening) = (0..ledger.tree_size())
        .filter_map(|p| {
            f.genesis
                .opening(usize::try_from(p).unwrap())
                .ok()
                .map(|o| (p, o))
        })
        .find(|(_, o)| o.asset == NATIVE && o.owner == own && o.amount > principal)
        .unwrap();
    let path = ledger.nam_witness_checked(position).unwrap();
    assert_eq!(
        path.root(opening.commitment().unwrap()).bytes(),
        ledger.root()
    );
    let amount = opening.amount;
    let spend = SpendWitness::new(opening, secret.field(), path).unwrap();
    let source = random();
    let units = Units::from_atoms(principal).unwrap();
    let pending = Metadata {
        pool,
        role: Role::SelfBond,
        class: Class::PendingEntry,
        units: units.into(),
        effective_height: 1,
        maturity_seconds: 0,
        reservation: source,
        target_lineage: [0; 32],
        move_lineage: [0; 32],
        exposures: vec![Exposure::new(source, units)],
    };
    let witness = Witness::deposit(
        ledger.staking().unwrap().binding(),
        ledger.staking().unwrap().checkpoint(),
        source,
        secret.field(),
        pending,
        ledger.descriptor().nam_context().identity(),
        FieldBytes::new(ledger.root()).unwrap(),
    )
    .unwrap();
    retain(
        &root.join("custody/enrollment-deposit.claim"),
        &witness.output_claims()[0].encode().unwrap(),
    );
    let change = Opening::new(NATIVE, amount - principal, own).unwrap();
    let deposit = f
        .prover
        .fund_claim_with_admission(
            ledger.descriptor().nam_context(),
            &dpos::Artifacts::derive().unwrap(),
            &witness,
            vec![spend],
            &[change],
            0,
            AdmissionPolicy::NoExpiration,
        )
        .unwrap()
        .encode()
        .unwrap();
    include(&mut h, "deposit", &deposit, ENTRY_HEIGHTS[2]).await;
    let entered = h.inner.writers[0].snapshot().unwrap();
    let entry = entered
        .staking()
        .unwrap()
        .entry_record_checked(source)
        .unwrap()
        .unwrap();
    assert_eq!(entry.accepted_height, ENTRY_HEIGHTS[2]);
    resume_after_deposit(h, identity, source, started).await;
}

/// Reopen the same slot4 identity and resume after the three applied originals.
/// No registration, enrollment, Deposit, key provisioning or proof is repeated.
pub(super) async fn resume_after_deposit(
    mut h: A1History,
    identity: ProvisionedIdentity,
    source: [u8; 32],
    started: Instant,
) {
    let root = h.inner.root.clone();
    assert!(selected(&root));
    assert!(matches!(h.height(), 18 | 20 | 21));
    let joining = identity.public_key();
    // Stop at the actual promised target boundary, not an invented E. The four
    // original Guards retain every earlier completed cut under their own keys.
    loop {
        let transition = h.inner.writers[0].handover_transition();
        if let Ok(t) = transition {
            if t.target
                .members
                .iter()
                .enumerate()
                .any(|(i, (key, power))| *key == joining && *power > 0 && i == 4)
            {
                break;
            }
        }
        assert!(h.height() < 28, "finite selected enrollment E watchdog");
        h.advance(vec![], false, None);
    }
    // Sign/cache the actual next empty native header once. It authenticates
    // this still-uncommitted target boundary for all subsequent private effects.
    h.lookahead(vec![], None);
    let ledger = h.inner.writers[0].snapshot().unwrap();
    let transition = h.inner.writers[0].handover_transition().unwrap();
    assert_eq!(ledger.height(), 21);
    assert_eq!(transition.target.tag.effective_height, 22);
    assert_eq!(
        ledger
            .staking()
            .unwrap()
            .entry_record_checked(source)
            .unwrap()
            .unwrap()
            .effective_height,
        Some(22)
    );
    assert_eq!(ledger.payment_count(), 3);
    assert_eq!(ledger.fees(), 0);
    // The selected live registry retains every eligible candidate up to 32;
    // four is the immutable genesis width, not a later target-roster cap.
    assert_eq!(
        transition.target.active_signers().collect::<Vec<_>>(),
        vec![0, 1, 2, 3, 4]
    );
    assert_eq!(transition.old.active_signers().count(), 4);
    assert!(!transition.old.contains_signer(4) && transition.target.contains_signer(4));
    assert_eq!(ledger.height() + 1, transition.target.tag.effective_height);
    let sources = root.join("enrollment-sources");
    private_dir(&sources);
    let records = (1..=ledger.height())
        .map(|height| {
            h.inner.writers[0]
                .checkpoint_record(height)
                .unwrap()
                .unwrap()
        })
        .collect::<Vec<_>>();
    let native_file = sources.join("native-prefix.bin");
    stream(
        &native_file,
        cec_store::NATIVE_ADMISSION_STREAM_HEADER,
        records
            .iter()
            .map(|r| r.encode_native_admission_frame().unwrap()),
    );
    let bad_native = sources.join("native-missing-first.bin");
    stream(
        &bad_native,
        cec_store::NATIVE_ADMISSION_STREAM_HEADER,
        records
            .iter()
            .skip(1)
            .map(|r| r.encode_native_admission_frame().unwrap()),
    );
    let mut cuts = fs::read_dir(&root)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| {
            p.file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with("handover-")
                && p.extension().is_some_and(|e| e == "bin")
        })
        .map(|p| {
            let bytes = fs::read(p).unwrap();
            let c = Completion::decode_with_capacity(&bytes, Capacity::DposB03Local).unwrap();
            (
                c.manifest.transition().unwrap().target.tag.effective_height,
                bytes,
            )
        })
        .collect::<Vec<_>>();
    cuts.sort_by_key(|(e, _)| *e);
    assert_eq!(records.len(), 21);
    assert_eq!(
        cuts.iter().map(|(height, _)| *height).collect::<Vec<_>>(),
        vec![7, 12, 17]
    );
    assert!(cuts
        .iter()
        .all(|(e, _)| *e < transition.target.tag.effective_height));
    let financial_file = sources.join("financial-prefix.bin");
    stream(
        &financial_file,
        b"CEC-PRIVATE-FINANCIAL-BOOTSTRAP-v1\0",
        cuts.iter().map(|(_, bytes)| frame(bytes.clone())),
    );
    let bad_financial = sources.join("financial-missing-first.bin");
    stream(
        &bad_financial,
        b"CEC-PRIVATE-FINANCIAL-BOOTSTRAP-v1\0",
        cuts.iter().skip(1).map(|(_, bytes)| frame(bytes.clone())),
    );
    let replay = h
        .inner
        .genesis
        .ledger()
        .replay_history_verifier(&root.join("public/blocks"))
        .unwrap();
    for (n, f) in [
        (&bad_native, Some(financial_file.as_path())),
        (&native_file, Some(bad_financial.as_path())),
        (&native_file, None),
    ] {
        assert!(EnrolledWriterAdmission::verify_with_retained_history_files(
            h.inner.genesis.ledger().clone(),
            n,
            transition.clone(),
            joining,
            f,
            Some(&replay)
        )
        .is_err());
    }
    let admission = EnrolledWriterAdmission::verify_with_retained_history_files(
        h.inner.genesis.ledger().clone(),
        &native_file,
        transition.clone(),
        joining,
        Some(&financial_file),
        Some(&replay),
    )
    .unwrap();
    assert!(admission.encode_public().is_err());
    // The already selected next signed header supplies genuine independent
    // current authority for the exact imported native cut. It is never committed
    // as a substitute for finishing this private financial bootstrap.
    let follow = ledger.height() + 1;
    let signed = current_fixture::response(&h, &[], seconds(follow, 0));
    let config_node = node_config(&h, follow, id(&signed["block_hash_hex"]));
    cec_node::runtime::preflight(&config_node).unwrap();
    let mut join =
        DurableWriter::create_nam_enrolled(config(&root, 4), identity, &admission, limits())
            .unwrap();
    assert_eq!(join.snapshot().unwrap().state_hash(), ledger.state_hash());
    assert!(!join.financial_handover_status().unwrap().ready);
    assert_eq!(join.checkpoint_record(1).unwrap().unwrap(), records[0]);
    // Financial imports legitimately materialize their exact dependencies.
    // Select an actual committed original absent from that earlier prefix so
    // this assertion exercises the native-source fallback, not a DB fast path.
    let mut imported = std::collections::BTreeSet::new();
    for (_, bytes) in &cuts {
        let c = Completion::decode_with_capacity(bytes, Capacity::DposB03Local).unwrap();
        for report in c.manifest.reports {
            for facts in report.projection.facts {
                imported.insert(facts.tx);
            }
        }
    }
    let original = fs::read(root.join("requests/deposit.candidate")).unwrap();
    let tx = Candidate::decode(&original).unwrap().identity().unwrap();
    assert!(
        !imported.contains(&tx),
        "Deposit18 is certified only after the E17 prefix is complete"
    );
    assert_eq!(join.artifact("tx", &tx).unwrap().unwrap(), original);
    let before = join.status().unwrap();
    assert!(join.finish_enrollment_bootstrap(&admission).is_err());
    assert_eq!(join.status().unwrap(), before);
    // Independent expired-coordinate refusal grants no binding and advances no
    // live checker clock. The later positive check does not rewind a checker.
    let expired = clock(follow);
    expired.lock().unwrap().0.seconds += 5 * 86400 + 1;
    assert!(cec_node::test_bind_current_financial_selection(
        &config_node,
        &h.inner.genesis,
        &join,
        lifetime_work_deadline(),
        expired
    )
    .is_err());
    assert_eq!(join.status().unwrap(), before);
    drop(join);
    let original_guard = config(&root, 4).identity.join("cec-continuity.bin");
    let held = config(&root, 4).identity.join("cec-continuity-held.bin");
    fs::rename(&original_guard, &held).unwrap();
    assert!(DurableWriter::open_nam_enrolled_with_history_verifier(
        config(&root, 4),
        &admission,
        limits(),
        &replay
    )
    .is_err());
    fs::rename(&held, &original_guard).unwrap();
    let forensic = cec_store::ForensicStore::open_existing(
        &config(&root, 4).database,
        &root.join("enrollment-db-inspection"),
    )
    .unwrap();
    assert!(forensic.get("tx", &tx).unwrap().is_none());
    drop(forensic);
    join = DurableWriter::open_nam_enrolled_with_history_verifier(
        config(&root, 4),
        &admission,
        limits(),
        &replay,
    )
    .unwrap();
    assert_eq!(join.status().unwrap(), before);
    cec_node::test_bind_current_financial_selection(
        &config_node,
        &h.inner.genesis,
        &join,
        lifetime_work_deadline(),
        clock(follow),
    )
    .unwrap();
    let old = ledger
        .cec_roster_at(transition.old.tag.effective_height)
        .unwrap();
    let target = ledger
        .cec_roster_at(transition.target.tag.effective_height)
        .unwrap();
    let reports = h
        .inner
        .writers
        .iter()
        .map(|w| w.seal_financial(&transition).unwrap())
        .collect();
    let manifest =
        Manifest::new_with_capacity(reports, &old, &target, Capacity::DposB03Local).unwrap();
    let unjoined = join.status().unwrap();
    assert!(join.install_financial(&manifest).is_err());
    assert_eq!(join.status().unwrap(), unjoined);
    join.finish_enrollment_bootstrap(&admission).unwrap();
    assert!(join.status().unwrap().durable_sequence > before.durable_sequence);
    let acks = transition
        .target
        .active_signers()
        .map(|slot| {
            if slot == 4 {
                join.install_financial(&manifest).unwrap()
            } else {
                h.inner.writers[slot as usize]
                    .install_financial(&manifest)
                    .unwrap()
            }
        })
        .collect();
    let completion = Completion { manifest, acks };
    completion
        .verify_with_capacity(&old, &target, Capacity::DposB03Local)
        .unwrap();
    for (slot, w) in h.inner.writers.iter().enumerate() {
        if transition.target.contains_signer(slot as u32) {
            w.release_financial(&completion).unwrap();
        } else {
            // An excluded old signer retains all-old completion without
            // fabricating a target installation or its nonexistent ACK.
            w.observe_financial_completion(&completion).unwrap();
        }
    }
    join.release_financial(&completion).unwrap();
    assert!(join.financial_handover_status().unwrap().ready);
    assert_eq!(
        join.financial_handover_status()
            .unwrap()
            .lifetime_known_originals,
        3
    );
    assert_eq!(join.snapshot().unwrap().resident_history_entries(), 0);
    assert_eq!(join.snapshot().unwrap().root_count(), ledger.height() + 1);
    let joined = join.status().unwrap();
    drop(join);
    join = DurableWriter::open_nam_enrolled_with_history_verifier(
        config(&root, 4),
        &admission,
        limits(),
        &replay,
    )
    .unwrap();
    assert_eq!(join.status().unwrap(), joined);
    assert!(join.financial_handover_status().unwrap().ready);
    h.inner.driver.finish();
    retain_json(
        &root.join("RESULT.json"),
        &json!({"status":"A6_V2_ENROLLMENT_BOOTSTRAP_PASS","public_cut":ledger.height(),"signed_follow_on":follow,"active_old":transition.old.active_signers().count(),"active_target":transition.target.active_signers().count(),"slot_inventory":transition.target.members.len(),"originals":3,"register_height":ENTRY_HEIGHTS[0],"enroll_height":ENTRY_HEIGHTS[1],"deposit_height":ENTRY_HEIGHTS[2],"native_prefix_records":records.len(),"completed_financial_prefix":cuts.len(),"missing_native_and_financial_prefix_refused":true,"missing_own_guard_refused":true,"without_current_authority_and_expired_refused":true,"unjoined_until_finish":true,"completed_and_reopened":true,"old_native_artifact_fallback":true,"native_fallback_original":"deposit","native_fallback_inclusion":ENTRY_HEIGHTS[2],"completed_financial_effective_heights":[7,12,17],"current_b06":"actual Node Selection/ClientTrust with signed-offline clock","elapsed_seconds":started.elapsed().as_secs_f64(),"native_payouts":0,"real_comet_operator_or_T03":false}),
    );
}
