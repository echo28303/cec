//! Actual callbacks over exact hash-bound genuine public fixtures generated once by
//! the wallet efficiency_02_fixture example. No engine, signer store or network.
//! Fixture loading, setup and strict-oracle verification are outside timing.
use super::*;
#[cfg(feature = "pndr-local-network-candidate")]
use cec_core::cj;
use cec_crypto::{NativeCrypto, VerificationStats};
use cec_ledger::PreparedCheckpoint;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{fs, path::PathBuf, time::Instant};
pub(super) struct Fixture {
    descriptor: Vec<u8>,
    metadata: Vec<u8>,
    bundles: Vec<u8>,
    pub(super) entries: Vec<Vec<u8>>,
    alternate: Vec<u8>,
    pndr: bool,
}

#[cfg(feature = "pndr-local-network-candidate")]
fn authorize(ledger: &mut Ledger) {
    let descriptor = ledger.descriptor();
    // This is the existing checked local permit, with public component-only
    // configuration pins. No listener or native engine is instantiated.
    let nodes = descriptor
        .members()
        .iter()
        .enumerate()
        .map(|(i, m)| {
            let port = 41000 + i * 5;
            json!({"cec_public_key_hex":hex::encode(m.cec_public_key),
            "comet_public_key_hex":hex::encode(m.comet_public_key),
            "transport_peer_id":m.transport_peer_id.to_string(),
            "engine_node_id":format!("{:040x}",i+1),
            "api_address":format!("127.0.0.1:{port}"),
            "abci_address":format!("127.0.0.1:{}",port+1),
            "engine_rpc":format!("127.0.0.1:{}",port+2),
            "engine_p2p_address":format!("127.0.0.1:{}",port+3),
            "transport_address":format!("/ip4/127.0.0.1/tcp/{}",port+4),
            "engine_config_path":format!("/public-component-only/efficiency-02-{i}.toml"),
            "engine_config_sha256_hex":hex::encode([4;32])})
        })
        .collect::<Vec<_>>();
    let raw = cj::encode(&json!({
        "schema_version":"cec-pndr-local-network-authorization-v1",
        "run_id":"e202".repeat(8),
        "network_id_hex":hex::encode(descriptor.network_id()),
        "config_hash_hex":hex::encode(ledger.context().config),
        "genesis_hash_hex":hex::encode(ledger.genesis_hash()),
        "engine_genesis_sha256_hex":hex::encode([3;32]),
        "base_profile_id_hex":hex::encode(descriptor.base_profile_id()),
        "payment_profile_id_hex":hex::encode(descriptor.profile_id()),
        "nodes":nodes
    }))
    .unwrap();
    ledger.authorize_pndr_local(&raw, [3; 32]).unwrap();
}

fn initialize(
    crypto: &NativeCrypto,
    raw: &[u8],
    metadata: &[u8],
    bundles: &[u8],
    pndr: bool,
) -> Ledger {
    if pndr {
        #[cfg(feature = "pndr-local-network-candidate")]
        {
            let mut ledger =
                Ledger::initialize_pndr_evaluation(crypto, raw, metadata, bundles).unwrap();
            authorize(&mut ledger);
            return ledger;
        }
        #[cfg(not(feature = "pndr-local-network-candidate"))]
        panic!("PNDR actual callback fixture requires pndr-local-network-candidate");
    }
    Ledger::initialize(crypto, raw, metadata, bundles).unwrap()
}

impl Fixture {
    pub(super) fn load(pndr: bool) -> Self {
        let root = PathBuf::from(
            std::env::var_os("CEC_EFFICIENCY_02_FIXTURE_ROOT").expect("exact public fixture root"),
        );
        Self::load_from_root(pndr, root)
    }
    fn load_from_root(pndr: bool, root: PathBuf) -> Self {
        assert!(root.is_absolute());
        let root = root.join(if pndr { "pndr-public" } else { "legacy" });
        let meta = fs::symlink_metadata(&root).unwrap();
        assert!(meta.is_dir() && !meta.file_type().is_symlink());
        let read = |name: &str| {
            let path = root.join(name);
            let m = fs::symlink_metadata(&path).unwrap();
            assert!(m.is_file() && !m.file_type().is_symlink() && m.len() <= 64 * 1024 * 1024);
            fs::read(path).unwrap()
        };
        let manifest: Value = serde_json::from_slice(&read("manifest.json")).unwrap();
        assert_eq!(manifest["schema"], "cec-efficiency-02-public-fixture-v1");
        assert_eq!(
            manifest["profile"],
            if pndr { "PndrPublic" } else { "Legacy" }
        );
        assert_eq!(manifest["distinct_valid_payments"], 2);
        let pinned = |name: &str| {
            let bytes = read(name);
            assert_eq!(
                hex::encode(Sha256::digest(&bytes)),
                manifest["files_sha256"][name].as_str().unwrap()
            );
            bytes
        };
        eprintln!(
            "EFFICIENCY02_FIXTURE_BINDING {}",
            json!({"profile":manifest["profile"],"manifest_sha256":hex::encode(Sha256::digest(read("manifest.json"))),"generator_sha256":manifest["generator_sha256"],"fixture_root":root})
        );
        Self {
            descriptor: pinned("descriptor.json"),
            metadata: pinned("genesis-metadata.json"),
            bundles: pinned("genesis-bundles.bin"),
            entries: vec![
                pinned("checkpoint-entry-0.bin"),
                pinned("checkpoint-entry-1.bin"),
            ],
            alternate: pinned("checkpoint-alternate.bin"),
            pndr,
        }
    }
    pub(super) fn ledger(&self, crypto: &NativeCrypto) -> Ledger {
        initialize(
            crypto,
            &self.descriptor,
            &self.metadata,
            &self.bundles,
            self.pndr,
        )
    }
}

pub(super) fn application(ledger: &Ledger, crypto: Arc<NativeCrypto>) -> CecApplication {
    CecApplication::from_public_snapshot_for_test(
        Arc::new(ApplicationGenesis::from_verified_ledger_for_test(
            ledger.clone(),
            crypto.clone(),
        )),
        ledger.clone(),
        crypto,
        (ledger.context(), ledger.genesis_hash()),
    )
    .unwrap()
}
pub(super) fn request(entries: &[Vec<u8>], bound: usize) -> RequestPrepareProposal {
    RequestPrepareProposal {
        height: 1,
        max_tx_bytes: bound as i64,
        txs: entries.iter().cloned().map(Into::into).collect(),
        ..Default::default()
    }
}
fn selected(
    app: &CecApplication,
    entries: &[Vec<u8>],
    bound: usize,
    reference: bool,
) -> Vec<Vec<u8>> {
    let response = if reference {
        app.efficiency_02_reference_prepare_proposal(request(entries, bound))
    } else {
        app.prepare_proposal(request(entries, bound))
    };
    response.txs.into_iter().map(|x| x.to_vec()).collect()
}
pub(super) fn cached(
    app: &CecApplication,
    ledger: &Ledger,
    entries: &[Vec<u8>],
) -> PreparedCheckpoint {
    app.candidates
        .lock()
        .unwrap()
        .get(ledger, 1, entries)
        .expect("fully prepared candidate")
}
pub(super) fn assert_ledger(a: &Ledger, b: &Ledger) {
    assert_eq!(a.block_context(), b.block_context());
    assert_eq!(a.context(), b.context());
    assert_eq!(a.genesis_hash(), b.genesis_hash());
    assert_eq!(a.height(), b.height());
    assert_eq!(a.state_hash(), b.state_hash());
    assert_eq!(a.history(), b.history());
    assert_eq!(a.root(), b.root());
    assert_eq!(a.tree_size(), b.tree_size());
    assert_eq!(a.commitments(), b.commitments());
    assert_eq!(a.spends(), b.spends());
    assert_eq!(a.applied(), b.applied());
    assert_eq!(a.accepted_roots(), b.accepted_roots());
    assert_eq!(a.issued(), b.issued());
    assert_eq!(a.collected_fees(), b.collected_fees());
    assert_eq!(a.reserved_swap_leaves(), b.reserved_swap_leaves());
    assert_eq!(a.committed_payments().len(), b.committed_payments().len());
    for (x, y) in a.committed_payments().iter().zip(b.committed_payments()) {
        assert_eq!(
            (x.height(), x.index(), x.first_position()),
            (y.height(), y.index(), y.first_position())
        );
        assert_eq!(x.payment().bytes(), y.payment().bytes());
    }
}
pub(super) fn assert_prepared(a: &PreparedCheckpoint, b: &PreparedCheckpoint, parent: &Ledger) {
    assert_eq!(a.block_context(), b.block_context());
    assert_eq!(a.context(), b.context());
    assert_eq!(a.height(), b.height());
    assert_eq!(a.previous_hash(), b.previous_hash());
    assert_eq!(a.input_hash(), b.input_hash());
    assert_eq!(a.state_hash(), b.state_hash());
    assert_eq!(a.entries(), b.entries());
    assert_eq!(a.commitments(), b.commitments());
    assert_eq!(a.history(), b.history());
    assert_eq!(a.root(), b.root());
    assert_eq!(a.tree_size(), b.tree_size());
    assert_eq!(a.collected_fees(), b.collected_fees());
    assert_eq!(a.spent_count(), b.spent_count());
    assert_eq!(a.payments().len(), b.payments().len());
    for (x, y) in a.payments().iter().zip(b.payments()) {
        assert_eq!(x.bytes(), y.bytes());
        assert_eq!(x.tx_id(), y.tx_id());
        assert_eq!(x.nullifiers(), y.nullifiers());
        assert_eq!(x.commitments(), y.commitments());
        assert_eq!(x.anchor(), y.anchor());
        assert_eq!(x.fee(), y.fee());
        assert_eq!(x.kind(), y.kind());
    }
    let (x, y) = (a.delta(), b.delta());
    assert_eq!(x.first_commitment_position(), y.first_commitment_position());
    assert_eq!(x.commitments(), y.commitments());
    assert_eq!(x.spends(), y.spends());
    assert_eq!(x.applied(), y.applied());
    assert_eq!(x.root_history_index(), y.root_history_index());
    assert_eq!(x.root(), y.root());
    assert_eq!(x.sealed_nullifiers(), y.sealed_nullifiers());
    assert_eq!(x.recovery_controls(), y.recovery_controls());
    assert_eq!(x.ordinary_outcome_count(), y.ordinary_outcome_count());
    assert_eq!(x.reserved_swap_leaves(), y.reserved_swap_leaves());
    // These are ordinary-only fixtures; touched recovery/swap scenarios have
    // separate genuine callback regressions. Do not silently omit delta fields.
    assert!(x.recovery_seals().is_empty() && y.recovery_seals().is_empty());
    assert!(x.swap_records().is_empty() && y.swap_records().is_empty());
    let (mut left, mut right) = (parent.clone(), parent.clone());
    left.activate(a).unwrap();
    right.activate(b).unwrap();
    assert_ledger(&left, &right);
}

fn process(app: &CecApplication, entries: &[Vec<u8>], accepted: bool) {
    let response = app.process_proposal(RequestProcessProposal {
        height: 1,
        txs: entries.iter().cloned().map(Into::into).collect(),
        ..Default::default()
    });
    let expected = if accepted {
        response_process_proposal::ProposalStatus::Accept
    } else {
        response_process_proposal::ProposalStatus::Reject
    };
    assert_eq!(response.status, expected as i32);
}

fn differential(fixture: &Fixture, crypto: &mut Arc<NativeCrypto>, workers: usize) {
    Arc::get_mut(crypto)
        .unwrap()
        .configure_verification(workers, 64)
        .unwrap();
    let ledger = fixture.ledger(crypto);
    let candidate = application(&ledger, crypto.clone());
    let baseline = application(&ledger, crypto.clone());
    let entry = &fixture.entries[0];
    let one = native_transaction_size(entry.len()).unwrap();
    let all = 1024 * 1024;
    let cap = ledger.descriptor().limits().max_checkpoint_transactions;
    let mut beyond = vec![vec![0]; cap * 4];
    beyond.push(entry.clone());
    let mut above_selected_count = vec![vec![0]; cap];
    above_selected_count.push(entry.clone());
    let cases = vec![
        (vec![], all, 0),
        (vec![entry.clone()], all, 1),
        (fixture.entries.clone(), all, 2),
        (fixture.entries.iter().rev().cloned().collect(), all, 2),
        (fixture.entries.clone(), one, 1),
        (vec![entry.clone()], one - 1, 0),
        (vec![entry.clone()], one, 1),
        (
            vec![entry.clone(), fixture.alternate.clone(), vec![0]],
            all,
            1,
        ),
        (
            vec![
                vec![0],
                fixture.entries[1].clone(),
                entry.clone(),
                entry.clone(),
            ],
            all,
            2,
        ),
        (beyond, all, 0),
        (above_selected_count, all, 1),
    ];
    for (offered, bound, count) in cases {
        let actual = selected(&candidate, &offered, bound, false);
        let reference = selected(&baseline, &offered, bound, true);
        assert_eq!(actual, reference);
        assert_eq!(actual.len(), count);
        let prepared = cached(&candidate, &ledger, &actual);
        assert_prepared(&prepared, &cached(&baseline, &ledger, &reference), &ledger);
        let strict = ledger.prepare(crypto, 1, &actual).unwrap();
        assert_prepared(&prepared, &strict, &ledger);
        process(&candidate, &actual, true);
    }
    // Same monetary ID with authentic alternate certificate bytes retains the
    // baseline lexicographic tie rule under either offered order.
    let expected = std::cmp::min(entry.clone(), fixture.alternate.clone());
    for offers in [
        vec![entry.clone(), fixture.alternate.clone()],
        vec![fixture.alternate.clone(), entry.clone()],
    ] {
        assert_eq!(
            selected(&candidate, &offers, all, false),
            vec![expected.clone()]
        );
    }
    let body = selected(&candidate, &fixture.entries, all, false);
    let before = crypto.verification_stats().requests;
    process(&candidate, &body, true);
    assert_eq!(
        crypto.verification_stats().requests,
        before,
        "prepared-candidate cache hit"
    );
    let mut tampered = body.clone();
    *tampered[0].last_mut().unwrap() ^= 1;
    process(&candidate, &tampered, false);
    // Changed parent invalidates existing candidates. A differently prepared
    // empty block is sufficient; the old body cannot acquire a matching cache key.
    let mut changed = ledger.clone();
    changed
        .activate(&ledger.prepare(crypto, 1, &[]).unwrap())
        .unwrap();
    assert!(
        candidate
            .candidates
            .lock()
            .unwrap()
            .get(&changed, 2, &body)
            .is_none()
    );
    drop(candidate);
    drop(baseline);
    drop(ledger);
    Arc::get_mut(crypto)
        .unwrap()
        .configure_verification(workers, 64)
        .unwrap();
    let remote_parent = fixture.ledger(crypto);
    let remote = application(&remote_parent, crypto.clone());
    let before = crypto.verification_stats();
    process(&remote, &body, true);
    let after = crypto.verification_stats();
    assert_eq!(after.requests - before.requests, body.len() as u64);
    assert_eq!(
        after.proof_checks - before.proof_checks,
        body.len() as u64,
        "independent remote native verification"
    );
    process(&remote, &tampered, false);
    let checked = remote.check_tx(RequestCheckTx {
        tx: body[0].clone().into(),
        ..Default::default()
    });
    assert_eq!(checked.code, 0);
    let checked = remote.check_tx(RequestCheckTx {
        tx: tampered[0].clone().into(),
        ..Default::default()
    });
    assert_ne!(checked.code, 0);
    eprintln!(
        "EFFICIENCY02_REMOTE {}",
        json!({"profile":if fixture.pndr {"PndrPublic"}else{"Legacy"},"workers":workers,"selected":body.len(),"requests":after.requests-before.requests,"proof_checks":after.proof_checks-before.proof_checks,"authorization_checks":after.authorization_checks-before.authorization_checks,"tampered":"REJECT"})
    );
}

fn metric_delta(before: &Value, after: &Value, name: &str) -> u64 {
    after[name].as_u64().unwrap() - before[name].as_u64().unwrap()
}
fn measure(
    fixture: &Fixture,
    crypto: &mut Arc<NativeCrypto>,
    workers: usize,
    warm: bool,
    reference: bool,
    subset: bool,
) -> Value {
    Arc::get_mut(crypto)
        .unwrap()
        .configure_verification(workers, 64)
        .unwrap();
    // Reinitialize to obtain a fresh roster certificate cache; clones share it.
    let parent = fixture.ledger(crypto);
    let app = application(&parent, crypto.clone());
    let bound = if subset {
        native_transaction_size(fixture.entries[0].len()).unwrap()
    } else {
        1024 * 1024
    };
    let expected_selected = if subset { 1 } else { 2 };
    if warm {
        assert_eq!(
            selected(&app, &fixture.entries, bound, reference).len(),
            expected_selected
        );
    }
    let before: VerificationStats = crypto.verification_stats();
    let cert_before = parent.descriptor().roster().verification_metrics();
    let started = Instant::now();
    let entries = selected(&app, &fixture.entries, bound, reference);
    let elapsed = started.elapsed().as_nanos();
    let after = crypto.verification_stats();
    let cert_after = parent.descriptor().roster().verification_metrics();
    let offered = fixture.entries.len() as u64;
    let selected_count = entries.len() as u64;
    assert_eq!(entries.len(), expected_selected);
    let requests = after.requests - before.requests;
    assert_eq!(
        requests,
        offered + if reference { selected_count } else { 0 }
    );
    if fixture.pndr {
        let native_jobs = if warm { 0 } else { offered };
        assert_eq!(after.proof_checks - before.proof_checks, native_jobs);
        assert_eq!(
            after.authorization_checks - before.authorization_checks,
            native_jobs * 3
        );
    } else {
        assert_eq!(
            after.proof_checks - before.proof_checks,
            if warm { 0 } else { offered }
        );
    }
    let prepared = cached(&app, &parent, &entries);
    let strict = parent.prepare(crypto, 1, &entries).unwrap();
    assert_prepared(&prepared, &strict, &parent);
    let row = json!({"profile":if fixture.pndr {"PndrPublic"}else{"Legacy"},
        "arm":if reference {"same_service_selection_reference"}else{"candidate"},"workers":workers,
        "cache_regime":if warm {"warm"}else{"cold"},"offered_distinct":offered,"selected":selected_count,
        "entry_verification_requests":requests,"second_pass_requests":requests-offered,
        "proof_checks":after.proof_checks-before.proof_checks,
        "authorization_checks":after.authorization_checks-before.authorization_checks,
        "proof_cache_hits":after.hits-before.hits,"proof_cache_misses":after.misses-before.misses,
        "certificate_signature_calls":metric_delta(&cert_before,&cert_after,"strict_signature_calls"),
        "certificate_cache_hits":metric_delta(&cert_before,&cert_after,"positive_hits"),
        "certificate_cache_misses":metric_delta(&cert_before,&cert_after,"misses"),
        "wall_ns":elapsed.to_string(),"selected_raw_bytes":entries.iter().map(Vec::len).sum::<usize>(),
        "offered_raw_bytes":fixture.entries.iter().map(Vec::len).sum::<usize>(),
        "selected_checked_payment_bytes":prepared.payments().iter().map(|p|p.bytes().len()).sum::<usize>(),
        "cache_retained_bytes_after":after.retained_bytes,
        "intermediate_memory":"raw offers retained through selection plus checked payments; no process RSS claim",
        "prepared_equivalence":"all public fields, every delta field, activated ordinary state"});
    eprintln!("EFFICIENCY02_SAMPLE {row}");
    std::hint::black_box(prepared);
    row
}
fn suite(pndr: bool) {
    let mut crypto = Arc::new(NativeCrypto::checked_new().unwrap());
    let fixture = Fixture::load(pndr);
    for workers in [1, 2] {
        differential(&fixture, &mut crypto, workers);
        for warm in [false, true] {
            for subset in [false, true] {
                let mut timings = [Vec::new(), Vec::new()];
                for sample in 0..3 {
                    // Alternate arm order, retaining matched cache reset and setup.
                    for reference in if sample % 2 == 0 {
                        [true, false]
                    } else {
                        [false, true]
                    } {
                        let row = measure(&fixture, &mut crypto, workers, warm, reference, subset);
                        timings[usize::from(!reference)]
                            .push(row["wall_ns"].as_str().unwrap().parse::<u128>().unwrap());
                    }
                }
                for (arm, values) in ["same_service_selection_reference", "candidate"]
                    .into_iter()
                    .zip(timings.iter_mut())
                {
                    values.sort_unstable();
                    eprintln!(
                        "EFFICIENCY02_SUMMARY {}",
                        json!({"profile":if pndr {"PndrPublic"}else{"Legacy"},"workers":workers,"cache_regime":if warm {"warm"}else{"cold"},"arm":arm,"samples":values.len(),"min_ns":values[0].to_string(),"median_ns":values[1].to_string(),"max_ns":values[2].to_string(),"offered_distinct":2,"selected":if subset {1}else{2}})
                    );
                }
            }
        }
    }
}

#[test]
#[ignore = "requires exact generated public Legacy fixture; bounded optimized genuine verification measurement"]
fn efficiency_02_genuine_legacy_callbacks_and_matched_measurement() {
    suite(false);
}

#[cfg(feature = "pndr-local-network-candidate")]
#[test]
#[ignore = "requires exact generated public PNDR fixture and checked component admission; no native network"]
fn efficiency_02_genuine_pndr_callbacks_and_matched_measurement() {
    suite(true);
}

#[cfg(feature = "pndr-local-network-candidate")]
#[test]
#[ignore = "requires six exact generated public selection-boundary fixtures; no native network"]
fn efficiency_02_genuine_selection_boundaries() {
    let root = PathBuf::from(
        std::env::var_os("CEC_EFFICIENCY_02_BOUNDARY_FIXTURE_ROOT")
            .expect("exact public boundary fixture root"),
    );
    assert!(root.is_absolute());
    let mut crypto = Arc::new(NativeCrypto::checked_new().unwrap());
    for name in ["count1", "bytes-exact2", "bytes-under2"] {
        for pndr in [false, true] {
            Arc::get_mut(&mut crypto)
                .unwrap()
                .configure_verification(2, 64)
                .unwrap();
            let fixture = Fixture::load_from_root(pndr, root.join(name));
            let parent = fixture.ledger(&crypto);
            let raw_bytes = fixture.entries.iter().map(Vec::len).sum::<usize>();
            let limits = parent.descriptor().limits();
            let expected_count = match name {
                "count1" => {
                    assert_eq!(limits.max_checkpoint_transactions, 1);
                    1
                }
                "bytes-exact2" => {
                    assert_eq!(limits.max_checkpoint_bytes, raw_bytes);
                    2
                }
                "bytes-under2" => {
                    assert_eq!(limits.max_checkpoint_bytes, raw_bytes - 1);
                    1
                }
                _ => unreachable!(),
            };
            let producer = application(&parent, crypto.clone());
            let baseline = application(&parent, crypto.clone());
            let before = crypto.verification_stats().requests;
            let actual = selected(&producer, &fixture.entries, 1024 * 1024, false);
            assert_eq!(
                crypto.verification_stats().requests - before,
                2,
                "both genuine offered entries reach first-pass verification despite selected limit"
            );
            let reference = selected(&baseline, &fixture.entries, 1024 * 1024, true);
            assert_eq!(actual, reference);
            assert_eq!(actual.len(), expected_count);
            let prepared = cached(&producer, &parent, &actual);
            assert_prepared(&prepared, &cached(&baseline, &parent, &reference), &parent);
            assert_prepared(
                &prepared,
                &parent.prepare(&crypto, 1, &actual).unwrap(),
                &parent,
            );
            let mut both = fixture.entries.clone();
            both.sort_by_key(|entry| parent.entry_id(entry).unwrap());
            if expected_count == 1 {
                assert!(matches!(
                    parent.prepare(&crypto, 1, &both),
                    Err(LedgerError::Core(cec_core::Error::LimitExceeded))
                ));
            } else {
                assert_prepared(
                    &prepared,
                    &parent.prepare(&crypto, 1, &both).unwrap(),
                    &parent,
                );
            }
            eprintln!(
                "EFFICIENCY02_BOUNDARY {}",
                json!({"profile":if pndr {"PndrPublic"}else{"Legacy"},"variant":name,"offered_distinct":2,"selected":actual.len(),"raw_offered_bytes":raw_bytes,"max_checkpoint_transactions":limits.max_checkpoint_transactions,"max_checkpoint_bytes":limits.max_checkpoint_bytes,"selected_bytes":actual.iter().map(Vec::len).sum::<usize>(),"strict_over_limit":"rejects when bound exceeded","reference_and_candidate":"equivalent"})
            );
        }
    }
}
