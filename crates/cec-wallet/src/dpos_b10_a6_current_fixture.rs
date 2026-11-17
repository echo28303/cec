//! Exact signed-successor cache and genuine current-financial authority for the
//! fresh A6 callers. No cached observation, prefix DATA or boolean grants votes.
use super::*;
use cec_abci::client_trust::{ClientClock, ClientTrustError, IndependentHeaderPin};
use cec_core::pndr_dpos_b10_a6_binding as a6;
use std::sync::Weak;

pub(super) fn selected(root: &Path) -> bool {
    target_fixture::current_spec(root).is_some()
        || wide_fixture::selected(root)
        || enrollment_fixture::selected(root)
}
pub(super) struct Clock(cec_core::block_context::ConsensusTime);
impl ClientClock for Clock {
    fn now(
        &mut self,
    ) -> std::result::Result<cec_core::block_context::ConsensusTime, ClientTrustError> {
        Ok(self.0)
    }
}
struct Bound {
    writer: Weak<DurableWriter>,
    clock: Arc<Mutex<Clock>>,
    selected: cec_node::TestCurrentFinancialSelection<Clock>,
    time: cec_core::block_context::ConsensusTime,
}
pub(super) struct SignedNext {
    canonical: Vec<u8>,
    pub(super) response: Value,
    height: u64,
    seconds: u64,
}
impl SignedNext {
    fn matches(&self, request: &Value) -> bool {
        self.canonical == serde_json::to_vec(request).unwrap()
    }
}
#[derive(Default)]
pub(super) struct State {
    pub(super) pending: Option<SignedNext>,
    bindings: Vec<Option<Bound>>,
}

pub(super) fn request(h: &A1History, entries: &[Vec<u8>], seconds: u64) -> Value {
    let before = h.inner.writers[0].snapshot().unwrap();
    let height = before.height() + 1;
    let previous = powers(&before, height.saturating_sub(1).max(1));
    let current = powers(&before, height);
    let next = powers(&before, height + 1);
    let mut request = signed::BlockRequest::new(height, before.state_hash(), entries);
    request.previous_validators = Some(&previous);
    request.current_validators = Some(&current);
    request.next_validators = Some(&next);
    request.time = Some((seconds, 123));
    request.encode()
}
fn pin(h: &History, height: u64, hash: [u8; 32]) -> Vec<u8> {
    let ledger = h.genesis.ledger();
    let raw=serde_json::to_vec(&json!({"schema":"cec-s07-independent-header-pin-v1","chain_id":ledger.chain_id(),"engine_genesis_sha256":hex::encode(h.genesis.engine_sha256()),"cec_genesis_hash":hex::encode(ledger.genesis_hash()),"descriptor":hex::encode(cec_ledger::descriptor_digest(ledger.descriptor().bytes())),"config_hash":hex::encode(ledger.context().config),"local_profile":hex::encode(a6::owner_frontier_profile()),"header_height":height,"header_hash":hex::encode(hash)})).unwrap();
    retain(&h.root.join(format!("independent-pin-{height}.json")), &raw);
    raw
}
fn configuration(h: &History, height: u64, pin: &[u8], index: usize) -> cec_node::runtime::Config {
    let root = &h.root;
    let ledger = h.genesis.ledger();
    let permit: Value =
        serde_json::from_slice(&fs::read(root.join("authorization.json")).unwrap()).unwrap();
    let routes=ledger.descriptor().members().iter().enumerate().map(|(i,m)|json!({"peer_id":m.transport_peer_id.to_string(),"address":format!("/ip4/127.0.0.1/tcp/{}",47000+i)})).collect::<Vec<_>>();
    serde_json::from_value(json!({"schema":"cec-node-config-v1","pndr_local_authorization":root.join("authorization.json"),
        "current_financial_history":{"schema":a6::OWNER_FRONTIER_FINANCIAL_HISTORY_SCHEMA,"acquisition_source":"native-selected-independent-header-pin","blocks":root.join("public/blocks"),"independent_pin":root.join(format!("independent-pin-{height}.json")),"independent_pin_sha256_hex":hex::encode(Sha256::digest(pin)),"expected_anchor_height":height,"verification_budget_ms":60000},
        "engine_genesis":&h.engine,"engine_genesis_sha256_hex":hex::encode(h.genesis.engine_sha256()),"config_hash_hex":hex::encode(ledger.context().config),"native_observer":&h.helper,"profile_dir":root.join("proof-profile"),"database":root.join(format!("db-v{index}")),"identity":root.join(format!("writer-v{index}")),"transport_key":root.join(format!("genesis-signing/transport-key-{index}.request")),"metrics_token":root.join(format!("metrics-v{index}.token")),"abci_address":"127.0.0.1:50101","api_address":permit["nodes"][0]["api_address"],"engine_rpc":"127.0.0.1:50103","engine_node_id":"22".repeat(20),"anchor_sync":{"run_id":"11".repeat(16),"guard_directory":root.join(format!("guard-v{index}")),"sources":[]},"routes":routes,"verification_workers":1,"proof_threads":2,"collector_workers":1,"max_pending":4,"max_per_peer":4,"request_timeout_ms":1000})).unwrap()
}
fn authorize(h: &History, bindings: &mut Vec<Option<Bound>>, next: &SignedNext) {
    if next.height < 2 {
        return;
    }
    let raw = pin(h, next.height, id(&next.response["block_hash_hex"]));
    let time = cec_core::block_context::ConsensusTime {
        seconds: i64::try_from(next.seconds).unwrap(),
        nanos: 124,
    };
    while bindings.len() < h.writers.len() {
        bindings.push(None);
    }
    for (index, writer) in h.writers.iter().enumerate() {
        assert_eq!(writer.snapshot().unwrap().height() + 1, next.height);
        let same = bindings[index]
            .as_ref()
            .and_then(|b| b.writer.upgrade())
            .is_some_and(|old| Arc::ptr_eq(&old, writer));
        if !same {
            let clock = Arc::new(Mutex::new(Clock(time)));
            let config = configuration(h, next.height, &raw, index);
            let selected = cec_node::test_bind_current_financial_selection(
                &config,
                &h.genesis,
                writer,
                lifetime_work_deadline(),
                clock.clone(),
            )
            .unwrap();
            bindings[index] = Some(Bound {
                writer: Arc::downgrade(writer),
                clock,
                selected,
                time,
            });
        } else {
            let bound = bindings[index].as_mut().unwrap();
            assert!(time >= bound.time);
            bound.clock.lock().unwrap().0 = time;
            if time.seconds - bound.time.seconds >= 5 * 86400 {
                let before = writer.status().unwrap();
                assert!(
                    bound
                        .selected
                        .renew_to_header(&h.genesis, next.height, lifetime_work_deadline())
                        .is_err(),
                    "expired trust cannot silently renew"
                );
                assert_eq!(writer.status().unwrap(), before);
                bound
                    .selected
                    .rebootstrap_to_pin(
                        &h.genesis,
                        IndependentHeaderPin::from_json(&raw).unwrap(),
                        lifetime_work_deadline(),
                    )
                    .unwrap();
                assert_eq!(writer.status().unwrap(), before);
                retain_json(
                    &h.root.join(format!(
                        "current-rebootstrap-H{}-v{index}.json",
                        next.height
                    )),
                    &json!({"new_independent_signed_header":next.height,"normal_expired_renewal_refused":true,"same_clock_floor_and_fork_facts":true,"scope":"scripted signed-offline maturity jump; no clock or original duty renewal"}),
                );
            } else {
                bound
                    .selected
                    .renew_to_header(&h.genesis, next.height, lifetime_work_deadline())
                    .unwrap();
            }
            bound.time = time;
        }
        if next.height == 7 {
            let bound = bindings[index].as_ref().unwrap();
            let before = writer.status().unwrap();
            let mut crossed: Value = serde_json::from_slice(&raw).unwrap();
            let mut other = id(&crossed["header_hash"]);
            other[0] ^= 1;
            crossed["header_hash"] = json!(hex::encode(other));
            assert!(bound
                .selected
                .rebootstrap_to_pin(
                    &h.genesis,
                    IndependentHeaderPin::from_json(&serde_json::to_vec(&crossed).unwrap())
                        .unwrap(),
                    lifetime_work_deadline()
                )
                .is_err());
            bound.clock.lock().unwrap().0.seconds -= 1;
            assert!(bound
                .selected
                .renew_to_header(&h.genesis, next.height, lifetime_work_deadline())
                .is_err());
            bound.clock.lock().unwrap().0 = time;
            bound
                .selected
                .renew_to_header(&h.genesis, next.height, lifetime_work_deadline())
                .unwrap();
            assert_eq!(writer.status().unwrap(), before);
            retain_json(
                &h.root.join(format!("current-negative-H7-v{index}.json")),
                &json!({"actual_bound_selection":true,"same_height_crossed_pin_refused":true,"clock_rollback_refused_without_advancing_floor":true,"guard_sequence_unchanged":true}),
            );
        }
    }
}
/// Restore the one already signed selector19 after complete private producer
/// authentication. Matching covers every actual BlockRequest input; neither
/// this join nor the real B06 binding calls the native producer again.
pub(super) fn restore_signed19(h: &mut A1History, saved: Value, response: Value) {
    restore_signed_successor(h, saved, response, 19, None);
}
pub(super) fn restore_signed20(h: &mut A1History, saved: Value, response: Value, target: &[u8]) {
    restore_signed_successor(h, saved, response, 20, Some(target));
}
/// The exact native66 already signed before the stopped Commission command.
/// Restore its full empty request and genuine B06F65; no producer call or
/// financial handover occurs in this no-signing audit path.
pub(super) fn restore_wide_signed66(h: &mut A1History, saved: Value, response: Value) {
    restore_wide_empty_successor(h, saved, response, 66);
}
pub(super) fn restore_wide_signed73(h: &mut A1History, saved: Value, response: Value) {
    restore_wide_empty_successor(h, saved, response, 73);
}
pub(super) fn restore_enrollment_signed22(h: &mut A1History, saved: Value, response: Value) {
    assert_eq!(h.inner.root, Path::new(a6::ENROLLMENT_RUN_ROOT));
    assert_eq!(h.height(), 21);
    assert!(h.current.pending.is_none() && h.current.bindings.is_empty());
    let mut offered = Vec::new();
    h.normalize_offered(22, &mut offered);
    assert!(offered.is_empty());
    let seconds = 100 + 12 * 21;
    assert_eq!(saved, request(h, &offered, seconds));
    assert_eq!(response["op"], "block");
    assert_eq!(response["height"], 22);
    assert_eq!(response["time_seconds"], seconds);
    assert_eq!(response["time_nanos"], 123);
    h.current.pending = Some(SignedNext {
        canonical: serde_json::to_vec(&saved).unwrap(),
        response,
        height: 22,
        seconds,
    });
    let before = h
        .inner
        .writers
        .iter()
        .map(|w| {
            (
                w.status().unwrap(),
                w.financial_handover_status().unwrap(),
                w.snapshot().unwrap().state_hash(),
            )
        })
        .collect::<Vec<_>>();
    let state = &mut h.current;
    authorize(
        &h.inner,
        &mut state.bindings,
        state.pending.as_ref().unwrap(),
    );
    for (writer, (status, financial, state)) in h.inner.writers.iter().zip(before) {
        assert_eq!(writer.status().unwrap(), status);
        assert_eq!(writer.financial_handover_status().unwrap(), financial);
        assert_eq!(writer.snapshot().unwrap().state_hash(), state);
    }
}
fn restore_wide_empty_successor(h: &mut A1History, saved: Value, response: Value, height: u64) {
    assert_eq!(h.inner.root, Path::new(a6::WIDE_RUN_ROOT));
    assert!(matches!((h.height(), height), (65, 66) | (72, 73)));
    assert!(h.current.pending.is_none() && h.current.bindings.is_empty());
    let seconds = 100 + 12 * (height - 1);
    let mut offered = Vec::new();
    h.normalize_offered(height, &mut offered);
    assert!(offered.is_empty());
    assert_eq!(
        saved,
        request(h, &offered, seconds),
        "retained wide empty successor full request differs"
    );
    assert_eq!(response["op"], "block");
    assert_eq!(response["height"], height);
    assert_eq!(response["time_seconds"], seconds);
    assert_eq!(response["time_nanos"], 123);
    h.current.pending = Some(SignedNext {
        canonical: serde_json::to_vec(&saved).unwrap(),
        response,
        height,
        seconds,
    });
    let before = h
        .inner
        .writers
        .iter()
        .map(|w| {
            (
                w.status().unwrap(),
                w.financial_handover_status().unwrap(),
                w.snapshot().unwrap().state_hash(),
            )
        })
        .collect::<Vec<_>>();
    let state = &mut h.current;
    authorize(
        &h.inner,
        &mut state.bindings,
        state.pending.as_ref().unwrap(),
    );
    for (writer, (status, financial, state)) in h.inner.writers.iter().zip(before) {
        assert_eq!(writer.status().unwrap(), status);
        assert_eq!(writer.financial_handover_status().unwrap(), financial);
        assert_eq!(writer.snapshot().unwrap().state_hash(), state);
    }
}
fn restore_signed_successor(
    h: &mut A1History,
    saved: Value,
    response: Value,
    height: u64,
    target: Option<&[u8]>,
) {
    assert_eq!(h.inner.root, Path::new(a6::OWNER_HISTORY_RUN_ROOT));
    assert_eq!(h.height() + 1, height);
    assert!(h.current.pending.is_none() && h.current.bindings.is_empty());
    let mut offered = Vec::new();
    if height == 19 {
        h.normalize_offered(19, &mut offered);
    } else {
        assert_eq!(height, 20);
        let original = fs::read(
            h.inner
                .root
                .join("controls/held-target-publication.receipt"),
        )
        .unwrap();
        let ledger = h.inner.writers[0].snapshot().unwrap();
        let roster = ledger.cec_roster_at(20).unwrap();
        let decoded = Receipt::decode_selected(
            &original,
            &ledger.context(),
            &roster,
            ledger.descriptor().limits().max_transaction_bytes,
            ledger.descriptor().receipt_profile(),
        )
        .unwrap();
        assert_eq!(
            decoded.payment,
            target.expect("exact retained Target candidate")
        );
        let mut entry = Vec::new();
        put_bytes(&mut entry, &original).unwrap();
        assert_eq!(
            entry,
            fs::read(h.inner.root.join("controls/held-target-publication.entry")).unwrap()
        );
        offered.push(entry);
        h.normalize_offered(20, &mut offered);
    }
    let seconds = 100 + 12 * (height - 1);
    let expected = request(h, &offered, seconds);
    assert_eq!(
        saved, expected,
        "retained signed19 request differs from actual full proposal"
    );
    assert_eq!(response["op"], "block");
    assert_eq!(response["height"], height);
    assert_eq!(response["time_seconds"], seconds);
    assert_eq!(response["time_nanos"], 123);
    h.current.pending = Some(SignedNext {
        canonical: serde_json::to_vec(&saved).unwrap(),
        response,
        height,
        seconds,
    });
    let before = h
        .inner
        .writers
        .iter()
        .map(|w| {
            (
                w.status().unwrap(),
                w.financial_handover_status().unwrap(),
                w.snapshot().unwrap().state_hash(),
            )
        })
        .collect::<Vec<_>>();
    // Audit binds genuine current trust and preserves a pending private handover.
    // Actual continuation alone may complete that same existing handover.
    let state = &mut h.current;
    authorize(
        &h.inner,
        &mut state.bindings,
        state.pending.as_ref().unwrap(),
    );
    for (writer, (status, financial, state)) in h.inner.writers.iter().zip(before) {
        assert_eq!(writer.status().unwrap(), status);
        assert_eq!(writer.financial_handover_status().unwrap(), financial);
        assert_eq!(writer.snapshot().unwrap().state_hash(), state);
    }
}

/// Called at most once for one exact complete native request. All subsequent
/// consumers compare every serialized BlockRequest field before using it.
pub(super) fn sign(h: &mut A1History, entries: &[Vec<u8>], seconds: u64) {
    let request = request(h, entries, seconds);
    let newly_signed = h.current.pending.is_none();
    if let Some(next) = &h.current.pending {
        assert!(
            next.matches(&request),
            "a signed successor cannot be replaced or re-signed"
        );
    } else {
        let height = h.height() + 1;
        let response = h.inner.driver.call(request.clone());
        h.current.pending = Some(SignedNext {
            canonical: serde_json::to_vec(&request).unwrap(),
            response,
            height,
            seconds,
        });
    }
    // Retain the exact signed response before any fallible current-trust work.
    let state = &mut h.current;
    let next = state.pending.as_ref().unwrap();
    authorize(&h.inner, &mut state.bindings, next);
    let height = next.height;
    if newly_signed && height == 13 && target_fixture::current_spec(&h.inner.root).is_some() {
        admission_fixture::normal_live_selection(
            h,
            height,
            id(&h.current.pending.as_ref().unwrap().response["block_hash_hex"]),
        );
    }
    // Current private effects belong to F, independently authenticated by this
    // actual F+1. Native Commit(F+1) happens only after those effects finish.
    if height >= 2 {
        if enrollment_fixture::selected(&h.inner.root) {
            enrollment_fixture::finish_existing(h);
        } else {
            finish_handover(&h.inner);
        }
    }
}
pub(super) fn response(h: &A1History, entries: &[Vec<u8>], seconds: u64) -> Value {
    let next = h.current.pending.as_ref().unwrap();
    assert!(next.matches(&request(h, entries, seconds)));
    next.response.clone()
}
pub(super) fn consumed(h: &mut A1History, height: u64) {
    assert_eq!(h.current.pending.take().unwrap().height, height);
}

pub(super) async fn certify_plan(
    owner: &mut CurrentWallet,
    h: &mut A1History,
    plan: &str,
) -> (cec_nam::dpos::Statement, Vec<u8>) {
    assert!(
        h.current.pending.is_some(),
        "financial effects require a known independently signed successor"
    );
    let raw = candidate(owner, plan);
    retain(
        &h.inner.root.join(format!("requests/{plan}.candidate")),
        &raw,
    );
    let parsed = Candidate::decode(&raw).unwrap();
    let Kind::DposClaim { statement } = &parsed.body.kind else {
        panic!("claim plan")
    };
    let statement = cec_nam::dpos::Statement::decode(statement).unwrap();
    if target_fixture::selected(&h.inner.root) {
        target_fixture::check_capacity(h, &raw, statement.action);
    }
    if wide_fixture::selected(&h.inner.root) {
        wide_fixture::check_capacity(h, &raw, statement.action);
    }
    let path = h.inner.root.join(format!("requests/{plan}.receipt"));
    if !path.exists() {
        let queue = SubmissionQueue::new();
        let connected = cluster(&h.inner, &queue).await;
        let ledger = h.inner.writers[0].snapshot().unwrap();
        let (receipt, _) = partial_fixture::certify_all(&connected.nodes, &ledger, &raw).await;
        retain(&path, &receipt);
        connected.shutdown().await.unwrap();
        drop(queue);
    }
    (statement, raw)
}
pub(super) async fn suppress_target_reply(
    owner: &mut CurrentWallet,
    h: &mut A1History,
    plan: &str,
) -> Vec<u8> {
    assert_eq!(h.height(), 18);
    assert!(h.current.pending.is_some());
    let raw = candidate(owner, plan);
    let queue = SubmissionQueue::new();
    let connected = cluster(&h.inner, &queue).await;
    let ledger = h.inner.writers[0].snapshot().unwrap();
    let (receipt, entry) = partial_fixture::certify_all(&connected.nodes, &ledger, &raw).await;
    connected.shutdown().await.unwrap();
    drop(queue);
    assert!(!h
        .inner
        .root
        .join(format!("requests/{plan}.receipt"))
        .exists());
    // The independent proposer keeps the completed publish result; the owner
    // reply is deliberately lost and is recovered through peer handlers later.
    retain(
        &h.inner
            .root
            .join("controls/held-target-publication.receipt"),
        &receipt,
    );
    retain(
        &h.inner.root.join("controls/held-target-publication.entry"),
        &entry,
    );
    retain_json(
        &h.inner.root.join("publication-reply-suppressed-F18.json"),
        &json!({"original_publication_completed_at":18,"owner_full_reply_received":false,"proposer_retains_exact_entry":true,"certificate_sha256":hex::encode(Sha256::digest(&receipt))}),
    );
    entry
}
pub(super) async fn recover_target_reply(owner: &mut CurrentWallet, h: &mut A1History, plan: &str) {
    assert_eq!(h.height(), 19);
    assert_eq!(h.current.pending.as_ref().unwrap().height, 20);
    let raw = candidate(owner, plan);
    if h.inner
        .root
        .join(format!("requests/{plan}.receipt"))
        .exists()
    {
        let receipt = resume::private_file(
            &h.inner.root.join(format!("requests/{plan}.receipt")),
            2 * 1024 * 1024,
        );
        assert_eq!(
            receipt,
            resume::private_file(
                &h.inner
                    .root
                    .join("controls/held-target-publication.receipt"),
                2 * 1024 * 1024
            )
        );
        assert_eq!(
            saved_entry(h, plan, &raw),
            resume::private_file(
                &h.inner.root.join("controls/held-target-publication.entry"),
                2 * 1024 * 1024
            )
        );
        let recovered: Value = serde_json::from_slice(&resume::private_file(
            &h.inner.root.join("publication-reply-recovered-F19.json"),
            8192,
        ))
        .unwrap();
        assert_eq!(recovered["same_certificate"], true);
        assert_eq!(recovered["new_certificate_creation"], false);
        assert_eq!(recovered["recovery_height"], 19);
        return;
    }
    let before = h
        .inner
        .writers
        .iter()
        .map(|w| w.status().unwrap())
        .collect::<Vec<_>>();
    let queue = SubmissionQueue::new();
    let connected = cluster(&h.inner, &queue).await;
    let ledger = h.inner.writers[0].snapshot().unwrap();
    let tx = Candidate::decode(&raw).unwrap().identity().unwrap();
    let fetch = |node: Arc<Node>, kind| async move {
        let response = api(
            node,
            cec_api::Request::GetArtifact {
                tx_id_hex: hex::encode(tx),
                kind,
            },
        )
        .await;
        assert!(
            response.ok,
            "original publication artifact unavailable: {:?}",
            response.code
        );
        cec_api::decode(
            response.data.as_ref().unwrap()["artifact_b64"]
                .as_str()
                .unwrap(),
            cec_nam::operation::MAX_CANDIDATE * 2,
        )
        .unwrap()
    };
    let reserve = fetch(
        connected.nodes[0].clone(),
        cec_api::ArtifactKind::ReservationCertificate,
    )
    .await;
    let roster = ledger.cec_roster_at(20).unwrap();
    let original_receipt = fs::read(
        h.inner
            .root
            .join("controls/held-target-publication.receipt"),
    )
    .unwrap();
    let original = Receipt::decode_selected(
        &original_receipt,
        &ledger.context(),
        &roster,
        ledger.descriptor().limits().max_transaction_bytes,
        ledger.descriptor().receipt_profile(),
    )
    .unwrap();
    assert_eq!(original.payment, raw);
    assert_eq!(reserve, original.reserve.certificate().encode().unwrap());
    let reserve = Certificate::decode(&reserve, &roster).unwrap();
    reserve.verify(&ledger.context(), &roster).unwrap();
    assert_eq!(reserve.phase(), Phase::Reserve);
    assert_eq!(reserve.tx_id(), tx);
    let mut votes = Vec::new();
    for node in &connected.nodes {
        let vote =
            Vote::decode(&fetch(node.clone(), cec_api::ArtifactKind::PublishVote).await).unwrap();
        assert_eq!(vote.tx, tx);
        assert_eq!(vote.phase, Phase::Publish);
        votes.push(vote);
    }
    let publish = certificate(&ledger, Phase::Publish, &votes);
    assert_eq!(
        publish.encode().unwrap(),
        original.publish.certificate().encode().unwrap(),
        "original publish subset or encoding changed"
    );
    let (receipt, entry) = receipt(&raw, &reserve, &publish);
    connected.shutdown().await.unwrap();
    drop(queue);
    assert_eq!(
        receipt,
        fs::read(
            h.inner
                .root
                .join("controls/held-target-publication.receipt")
        )
        .unwrap()
    );
    assert_eq!(
        entry,
        fs::read(h.inner.root.join("controls/held-target-publication.entry")).unwrap()
    );
    for (writer, status) in h.inner.writers.iter().zip(before) {
        assert_eq!(
            writer.status().unwrap().durable_sequence,
            status.durable_sequence
        );
        assert_eq!(writer.status().unwrap().reserve_count, status.reserve_count);
    }
    retain(
        &h.inner.root.join(format!("requests/{plan}.receipt")),
        &receipt,
    );
    retain_json(
        &h.inner.root.join("publication-reply-recovered-F19.json"),
        &json!({"original_publication_height":18,"recovery_height":19,"original_deadline":18,"same_certificate":true,"new_certificate_creation":false,"new_guard_sequence_or_reservation":false,"actual_current_signed_header":20}),
    );
}

fn saved_entry(h: &A1History, plan: &str, raw: &[u8]) -> Vec<u8> {
    let receipt = fs::read(h.inner.root.join(format!("requests/{plan}.receipt"))).unwrap();
    let ledger = h.inner.writers[0].snapshot().unwrap();
    let roster = ledger.cec_roster_at(ledger.height() + 1).unwrap();
    let decoded = Receipt::decode_selected_resolved(
        &receipt,
        &ledger.context(),
        &roster,
        ledger.descriptor().limits().max_transaction_bytes,
        ledger.descriptor().receipt_profile(),
        |tag| {
            if tag.effective_height > ledger.height() + 1 {
                return Err(cec_core::Error::InvalidCertificate);
            }
            let r = ledger
                .cec_roster_at(tag.effective_height)
                .map_err(|_| cec_core::Error::InvalidCertificate)?;
            if r.authority_tag() != Some(tag) {
                return Err(cec_core::Error::InvalidCertificate);
            }
            Ok(r)
        },
    )
    .unwrap();
    assert_eq!(decoded.payment, raw);
    let mut entry = Vec::new();
    put_bytes(&mut entry, &receipt).unwrap();
    entry
}
pub(super) async fn execute(
    owner: &mut CurrentWallet,
    h: &mut A1History,
    operation: Command,
    inclusion: u64,
    age: u64,
) -> (cec_nam::dpos::Statement, Value, Vec<u8>) {
    assert_eq!(
        h.height() + 2,
        inclusion,
        "a fresh claim uses its known empty/selector gap"
    );
    h.lookahead(vec![], Some(seconds(inclusion - 1, age)));
    if owner.view.height() < h.height() {
        owner
            .advance_to_until(
                &NativeCrypto::new(),
                h.height(),
                None,
                lifetime_work_deadline(),
            )
            .unwrap();
    }
    let prepared = command(owner, operation);
    let plan = prepared["plan"].as_str().unwrap().to_owned();
    command(owner, Command::Prove { plan: plan.clone() });
    certify_plan(owner, h, &plan).await;
    h.advance(vec![], false, Some(seconds(inclusion - 1, age)));
    execute_plan(owner, h, &plan, inclusion, age).await
}
pub(super) async fn execute_plan(
    owner: &mut CurrentWallet,
    h: &mut A1History,
    plan: &str,
    inclusion: u64,
    age: u64,
) -> (cec_nam::dpos::Statement, Value, Vec<u8>) {
    assert_eq!(h.height() + 1, inclusion);
    let raw = candidate(owner, plan);
    let parsed = Candidate::decode(&raw).unwrap();
    let Kind::DposClaim { statement } = &parsed.body.kind else {
        panic!("claim")
    };
    let statement = cec_nam::dpos::Statement::decode(statement).unwrap();
    let entry = saved_entry(h, plan, &raw);
    h.advance(vec![entry], false, Some(seconds(inclusion, age)));
    if target_fixture::selected(&h.inner.root) && matches!(inclusion, 20 | 40) {
        for writer in &h.inner.writers {
            writer.select_retained_segment().unwrap();
        }
        for index in 0..4 {
            h.inner.reopen(index);
        }
    }
    h.lookahead(vec![], Some(seconds(inclusion + 1, age)));
    owner
        .advance_to_until(
            &NativeCrypto::new(),
            inclusion,
            None,
            lifetime_work_deadline(),
        )
        .unwrap();
    let confirmed = command(
        owner,
        Command::Confirm {
            plan: plan.to_owned(),
        },
    );
    assert_eq!(confirmed["height"], inclusion);
    assert_eq!(candidate(owner, plan), raw);
    (statement, confirmed, raw)
}

#[test]
fn a6_current_native_cadence_requires_signed_successor_and_exact_cache() {
    // The old failing order lacks the independently signed F+1.
    let current = 6;
    let old_latest_signed = 6;
    assert_ne!(old_latest_signed, current + 1);
    assert_eq!(7, current + 1);
    let mut request = json!({"op":"block","height":7,"app_hash_hex":"state6","entries_hex":[],"time_seconds":172,"time_nanos":123,"previous_validators":[1,2,3,4],"current_validators":[1,2,3,4],"next_validators":[1,2,3,4],"evidence_case":"none"});
    let next = SignedNext {
        canonical: serde_json::to_vec(&request).unwrap(),
        response: json!({}),
        height: 7,
        seconds: 172,
    };
    assert!(next.matches(&request));
    for field in [
        "height",
        "app_hash_hex",
        "entries_hex",
        "time_seconds",
        "time_nanos",
        "previous_validators",
        "current_validators",
        "next_validators",
        "evidence_case",
    ] {
        let mut changed = request.clone();
        changed[field] = Value::Null;
        assert!(!next.matches(&changed));
    }
    request["unexpected"] = json!(true);
    assert!(!next.matches(&request));
    // Exact Request20 pipeline: first cert at authenticatedF18, selector19
    // consumed, held entry signs20, then the owner recovers the original cert.
    let stages = [
        ("sign19", 18),
        ("reserve_publish", 18),
        ("commit19", 19),
        ("sign20_held_entry", 19),
        ("recover_same_certificate", 19),
        ("commit20", 20),
    ];
    assert_eq!(stages[1].1 + 1, 19);
    assert!(stages[4].1 > 18);
    assert_eq!(stages[5].1, 20);
}

/// Diagnose current trust against the retained FAILED target03 public prefix.
/// No key, wallet, Guard, writer, signer, proof or producer is opened here.
pub(super) fn audit_retained_public_bootstrap() {
    use cec_abci::client_trust::ClientTrust;
    assert_eq!(
        std::env::var("CEC_B10_A6_V3_PUBLIC_BOOTSTRAP_AUDIT").unwrap(),
        "1"
    );
    let root = PathBuf::from(std::env::var_os("CEC_B10_A6_V3_AREA").unwrap());
    assert_eq!(root, Path::new(a6::CURRENT_AUTHORITY_RUN_ROOT));
    assert_eq!(root.canonicalize().unwrap(), root);
    let helper = PathBuf::from(std::env::var_os("CEC_B10_A6_V3_HELPER").unwrap());
    let authorization = fs::read(root.join("authorization.json")).unwrap();
    let permit: Value = serde_json::from_slice(&authorization).unwrap();
    let engine = root.join("engine/config/genesis.json");
    let blocks = root.join("public/blocks");
    let original_paths = [
        engine.clone(),
        blocks.join("block-1.json"),
        blocks.join("commit-1.json"),
        blocks.join("validators-1.json"),
        blocks.join("block-2.json"),
        blocks.join("commit-2.json"),
        blocks.join("validators-2.json"),
        blocks.join("validators-3.json"),
        root.join("independent-pin-2.json"),
    ];
    let identity = |path: &Path| {
        let m = fs::symlink_metadata(path).unwrap();
        assert!(m.is_file() && !m.file_type().is_symlink());
        (
            m.dev(),
            m.ino(),
            m.len(),
            m.mode(),
            m.uid(),
            m.nlink(),
            m.mtime(),
            m.mtime_nsec(),
            m.ctime(),
            m.ctime_nsec(),
        )
    };
    let before = original_paths
        .iter()
        .map(|p| identity(p))
        .collect::<Vec<_>>();
    let profile = cec_abci::cli::NamProfileFiles::load(&root.join("proof-profile")).unwrap();
    let deadline = Instant::now() + Duration::from_secs(300);
    let mut genesis = profile
        .load_application(
            &helper,
            &engine,
            id(&permit["engine_genesis_sha256"]),
            id(&permit["config_hash_hex"]),
            Some(&authorization),
            deadline,
        )
        .unwrap();
    assert!(genesis.ledger().evidence_history_matches(&blocks));
    assert!(
        genesis.ledger().replay_history_verifier(&blocks).is_err(),
        "an already offline source cannot appoint a live-to-history bridge"
    );
    let raw = fs::read(root.join("independent-pin-2.json")).unwrap();
    let mut negative_clock = Clock(cec_core::block_context::ConsensusTime {
        seconds: 112,
        nanos: 124,
    });
    assert!(
        ClientTrust::bootstrap_b10_retained_local(
            &genesis,
            &helper,
            &engine,
            &root.join("public"),
            IndependentHeaderPin::from_json(&raw).unwrap(),
            &mut negative_clock,
            deadline
        )
        .is_err(),
        "a crossed configured history source must refuse"
    );
    // Deliberately unreachable: an independent-history bootstrap must derive
    // its own pinned source, preserving rather than reading this live binding.
    let unreachable = "http://127.0.0.1:1";
    genesis
        .bind_b10_local_rpc(&engine, id(&permit["engine_genesis_sha256"]), unreachable)
        .unwrap();
    assert!(genesis.ledger().evidence_rpc_matches(unreachable));
    assert!(!genesis.ledger().evidence_history_matches(&blocks));
    let pin = IndependentHeaderPin::from_json(&raw).unwrap();
    assert_eq!(pin.header_height(), 2);
    let mut clock = Clock(cec_core::block_context::ConsensusTime {
        seconds: 112,
        nanos: 124,
    });
    let mut trust = ClientTrust::bootstrap_b10_retained_local(
        &genesis, &helper, &engine, &blocks, pin, &mut clock, deadline,
    )
    .unwrap();
    let observed: Value =
        serde_json::from_slice(&fs::read(root.join("observed-H1.json")).unwrap()).unwrap();
    trust
        .with_current(&mut clock, |ledger| {
            assert_eq!(ledger.height(), 1);
            assert_eq!(ledger.state_hash(), id(&observed["state"]));
            assert_eq!(ledger.resident_history_entries(), 0);
            assert!(ledger.native_history_directory().is_some());
            assert_eq!(ledger.root_count(), 2);
        })
        .unwrap();
    assert!(genesis.ledger().evidence_rpc_matches(unreachable));
    assert!(!genesis.ledger().evidence_history_matches(&blocks));
    for (path, expected) in original_paths.iter().zip(before) {
        assert_eq!(
            identity(path),
            expected,
            "original signed public file metadata changed"
        );
    }
    println!("A6_PUBLIC_CURRENT_BOOTSTRAP_PASS {}",serde_json::to_string(&json!({"root":root,"signed_header":2,"public_cut":1,"state":observed["state"],"rpc_bound_original_preserved":true,"unreachable_rpc_not_used":true,"independent_history_verified":true,"crossed_configured_history_refused":true,"offline_source_cannot_derive_rpc_bridge":true,"original_signed_file_metadata_unchanged":true,"derived_native_current_cache_write":true,"private_writer_key_or_guard_opens":0,"native_signatures":0,"new_proofs":0,"scope":"retained failed target03 public history with signed-offline 112s+124ns clock; no run restart or effect-clock renewal"})).unwrap());
}

/// Reuse retained target04 signed H1..H10 to verify ordinary replay and the
/// actual normal current-cut selector. Derived public caches may be written;
/// original signed files and every private wallet/Guard/key remain untouched.
pub(super) fn audit_retained_public_full_replay() {
    audit_retained_public_full_replay_selected(target_fixture::V4);
}
pub(super) fn audit_retained_public_owner_gate() {
    audit_retained_public_full_replay_selected(target_fixture::V5);
}
fn audit_retained_public_full_replay_selected(selected: target_fixture::CurrentSelection) {
    let prefix = selected.prefix;
    assert_eq!(
        std::env::var(format!("{prefix}_PUBLIC_FULL_REPLAY_AUDIT")).unwrap(),
        "1"
    );
    let root = PathBuf::from(std::env::var_os(format!("{prefix}_AREA")).unwrap());
    assert_eq!(root, Path::new(selected.root));
    assert_eq!(root.canonicalize().unwrap(), root);
    let helper = PathBuf::from(std::env::var_os(format!("{prefix}_HELPER")).unwrap());
    let engine = root.join("engine/config/genesis.json");
    let blocks = root.join("public/blocks");
    let mut originals = vec![
        engine.clone(),
        root.join("independent-pin-10.json"),
        root.join("normal-node-configuration.json"),
    ];
    for height in 1..=10 {
        originals.push(blocks.join(format!("block-{height}.json")));
        originals.push(blocks.join(format!("commit-{height}.json")));
        originals.push(blocks.join(format!("validators-{height}.json")));
    }
    originals.push(blocks.join("validators-11.json"));
    let identity = |path: &Path| {
        let m = fs::symlink_metadata(path).unwrap();
        assert!(m.is_file() && !m.file_type().is_symlink());
        (
            m.dev(),
            m.ino(),
            m.len(),
            m.mode(),
            m.uid(),
            m.nlink(),
            m.mtime(),
            m.mtime_nsec(),
            m.ctime(),
            m.ctime_nsec(),
        )
    };
    let before = originals.iter().map(|p| identity(p)).collect::<Vec<_>>();
    let authorization = fs::read(root.join("authorization.json")).unwrap();
    let permit: Value = serde_json::from_slice(&authorization).unwrap();
    let profile = cec_abci::cli::NamProfileFiles::load(&root.join("proof-profile")).unwrap();
    let deadline = Instant::now() + Duration::from_secs(300);
    let mut genesis = profile
        .load_application(
            &helper,
            &engine,
            id(&permit["engine_genesis_sha256"]),
            id(&permit["config_hash_hex"]),
            Some(&authorization),
            deadline,
        )
        .unwrap();
    let unreachable = "http://127.0.0.1:1";
    genesis
        .bind_b10_local_rpc(&engine, id(&permit["engine_genesis_sha256"]), unreachable)
        .unwrap();
    assert!(genesis.ledger().evidence_rpc_matches(unreachable));
    assert!(!genesis.ledger().evidence_history_matches(&blocks));
    let full =
        VerifiedReplay::replay_until(&genesis, &helper, &engine, &blocks, 9, deadline).unwrap();
    crate::dpos_owner::test_retained_frontier_admitted_history(
        &genesis,
        full.ledger().descriptor(),
    );
    let follow = full
        .verify_follow_on_until(&genesis, &helper, &engine, &blocks, deadline)
        .unwrap();
    assert_eq!(follow.height, 10);
    let pin_raw = fs::read(root.join("independent-pin-10.json")).unwrap();
    let pin: Value = serde_json::from_slice(&pin_raw).unwrap();
    assert_eq!(follow.block_hash, id(&pin["header_hash"]));
    let config: cec_node::runtime::Config =
        serde_json::from_slice(&fs::read(root.join("normal-node-configuration.json")).unwrap())
            .unwrap();
    assert_eq!(config.engine_genesis, engine);
    assert_eq!(config.native_observer, helper);
    let mut clock = Clock(cec_core::block_context::ConsensusTime {
        seconds: 208,
        nanos: 124,
    });
    cec_node::test_current_financial_cut(&config, &genesis, full.ledger(), deadline, &mut clock)
        .unwrap();
    let mut negative_clock = Clock(cec_core::block_context::ConsensusTime {
        seconds: 208,
        nanos: 124,
    });
    assert!(
        cec_node::test_current_financial_cut(
            &config,
            &genesis,
            genesis.ledger(),
            deadline,
            &mut negative_clock
        )
        .is_err(),
        "authenticated cut9 cannot authorize genesis/floor0"
    );
    let extended = full
        .qualification_extend_until(&genesis, &helper, &engine, &blocks, 10, deadline)
        .unwrap();
    let observed: Value =
        serde_json::from_slice(&fs::read(root.join("observed-H10.json")).unwrap()).unwrap();
    assert_eq!(extended.ledger().height(), 10);
    assert_eq!(extended.ledger().state_hash(), id(&observed["state"]));
    assert!(genesis.ledger().evidence_rpc_matches(unreachable));
    for (path, expected) in originals.iter().zip(before) {
        assert_eq!(
            identity(path),
            expected,
            "original public signed metadata changed"
        );
    }
    println!("A6_PUBLIC_FULL_REPLAY_CURRENT_CUT_PASS {}",serde_json::to_string(&json!({"root":root,"full_replay_cut":9,"signed_follow_on":10,"qualified_full_extend":10,"current_normal_cut":9,"wrong_genesis_floor_refused":true,"owning_protected_command_history_gate":true,"owner_gate_crossed_context_genesis_descriptor_refused":true,"state_at10":observed["state"],"original_signed_file_metadata_unchanged":true,"original_rpc_binding_preserved":true,"derived_public_cache_writes_permitted":true,"native_signatures":0,"new_proofs":0,"private_writer_wallet_key_or_guard_opens":0,"scope":"retained failed selected Target public prefix, signed-offline clock; no chain restart, financial effects or original invocation renewal"})).unwrap());
}
