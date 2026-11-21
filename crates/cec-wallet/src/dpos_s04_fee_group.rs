//! Disposable native S04 fee-group approvals and signed-cut verification.
use super::*;
use cec_core::{conditional::MAX_CONTRIBUTIONS, wire::Reader};
use cec_nam::operation::Kind;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

const FUNDING_SCHEMA: &str = "cec-dpos-s04-workload-funding-v1";
const MAX_BLOCK_JSON: usize = 8 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GroupRequest {
    load_note_count: Option<usize>,
    approvals: Option<[Approval; MAX_CONTRIBUTIONS]>,
    #[serde(default)]
    expected_transfers: Vec<ExpectedTransfer>,
    #[serde(default)]
    expected_absent_transfers: Vec<ExpectedAbsentTransfer>,
    expected_deposit: Option<ExpectedDeposit>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Approval {
    target_id_hex: String,
    slot: usize,
    fee: u64,
    admit_through: Option<u64>,
}

impl Approval {
    fn policy(&self) -> AdmissionPolicy {
        self.admit_through.map_or(
            AdmissionPolicy::NoExpiration,
            AdmissionPolicy::ThroughHeight,
        )
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExpectedTransfer {
    transaction: String,
    height: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExpectedAbsentTransfer {
    index: usize,
    transaction: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExpectedDeposit {
    transaction: String,
    height: u64,
    pool: String,
    source: String,
    candidate_sha256: String,
}

fn create_owner(path: &Path) -> String {
    let mut seed = Zeroizing::new([0; 32]);
    OsRng.try_fill_bytes(seed.as_mut()).unwrap();
    retain(path, seed.as_ref());
    hex::encode(proof_owner(&seed).bytes())
}

fn keys(custody: &Path, load_note_count: usize) -> Value {
    assert!((17..=256).contains(&load_note_count));
    fs::DirBuilder::new().mode(0o700).create(custody).unwrap();
    let load_owner = create_owner(&custody.parent().unwrap().join("load.seed"));
    let target_owner = create_owner(&custody.join("target.seed"));
    let contributors = (0..MAX_CONTRIBUTIONS)
        .map(|slot| create_owner(&custody.join(format!("contribution-{slot}.seed"))))
        .collect::<Vec<_>>();
    json!({"funding":{
        "schema":FUNDING_SCHEMA,
        "load_note_count":load_note_count,
        "load_owner_key_hex":load_owner,
        "target_owner_key_hex":target_owner,
        "contributor_owner_key_hex":contributors,
    }})
}

fn exact_approval_inputs(
    approvals: &[Approval; MAX_CONTRIBUTIONS],
    target_id: Id,
    history_height: u64,
) {
    let mut has_finite = false;
    for (slot, approval) in approvals.iter().enumerate() {
        assert_eq!(approval.slot, slot);
        assert_eq!(id(&approval.target_id_hex), target_id);
        assert!(approval.fee > 0 && approval.fee < 300);
        if let Some(cutoff) = approval.admit_through {
            assert!(cutoff > history_height || history_height == 0);
            has_finite = true;
        }
    }
    assert!(has_finite);
}

fn prepare(native: &Request, request: &GroupRequest, custody: &Path, deadline: Instant) -> Value {
    let genesis_begin = Instant::now();
    let (genesis, profile) = native.load_genesis(deadline);
    let genesis_ms = genesis_begin.elapsed().as_millis();
    let proving_setup_begin = Instant::now();
    let tree = NoteTree::new(genesis.ledger().descriptor().nam_genesis().commitments()).unwrap();
    let prover = Prover::new(profile.artifacts()).unwrap();
    let setup_ms = proving_setup_begin.elapsed().as_millis();
    let write_candidate = |label: &str, source: &str, kind: TransferKind, fee, policy| {
        let begin = Instant::now();
        let path = fee_file(custody, label, "candidate");
        let (raw, reused) = match fs::symlink_metadata(&path) {
            Ok(_) => (candidate(custody, label), true),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                assert!(Instant::now() < deadline);
                let seed_raw = Zeroizing::new(read(&custody.join(format!("{label}.seed")), 32));
                let seed = Zeroizing::new(<[u8; 32]>::try_from(seed_raw.as_slice()).unwrap());
                let raw = prove(
                    &genesis,
                    &tree,
                    &prover,
                    &seed,
                    &native.root.join(format!("{source}.opening")),
                    kind.clone(),
                    fee,
                    policy,
                );
                retain(&path, &raw);
                (raw, false)
            }
            Err(error) => panic!("Opening S04 candidate custody: {error}"),
        };
        let exact = Candidate::decode(&raw).unwrap();
        assert_eq!((exact.body.fee, exact.body.admission), (fee, policy));
        assert!(exact.body.context == *genesis.ledger().descriptor().nam_context());
        let expected_kind = match kind {
            TransferKind::Payment => Kind::Transfer,
            TransferKind::Contribution { target, exclusion } => {
                Kind::FeeContribution { target, exclusion }
            }
        };
        assert!(exact.body.kind == expected_kind);
        let usage = cec_nam::fees::candidate_resources(&exact).unwrap();
        let work = genesis
            .ledger()
            .descriptor()
            .resource_policy()
            .work(usage)
            .unwrap();
        json!({"transaction":candidate_id(&raw),"bytes":raw.len(),"sha256":hash(&raw),
            "usage":usage.terms(),"work":work.to_string(),"proof_bytes":exact.proof.len(),
            "candidate_ms":begin.elapsed().as_millis(),"reused":reused,"fee":fee})
    };
    if native.phase == "w3-prepare" {
        let result = write_candidate(
            TARGET,
            "fee-s04-target",
            TransferKind::Payment,
            TARGET_FEE,
            AdmissionPolicy::NoExpiration,
        );
        return json!({"target_id":result["transaction"],"target":result,
            "genesis_ms":genesis_ms,"prover_setup_ms":setup_ms});
    }
    let target = Candidate::decode(&candidate(custody, TARGET)).unwrap();
    let target_id = target.identity().unwrap();
    let exclusion = cec_nam::fees::exclusion_evidence_id(
        target.body.context.identity(),
        target_id,
        &reserve_bytes(custody),
    )
    .unwrap();
    let approvals = request.approvals.as_ref().unwrap();
    let approval_path = custody.join("approved-contributions.json");
    let history_height = if approval_path.is_file() {
        0
    } else {
        native.history_height.unwrap()
    };
    exact_approval_inputs(approvals, target_id, history_height);
    retain(&approval_path, &serde_json::to_vec(approvals).unwrap());
    let rows = approvals
        .iter()
        .map(|approved| {
            let slot = approved.slot;
            let mut row = write_candidate(
                &format!("contribution-{slot}"),
                &format!("fee-s04-payer-{slot}"),
                TransferKind::Contribution {
                    target: target_id,
                    exclusion,
                },
                approved.fee,
                approved.policy(),
            );
            row["slot"] = json!(slot);
            row["admit_through"] = json!(approved.admit_through);
            row
        })
        .collect::<Vec<_>>();
    json!({"target_id":hex::encode(target_id),"rows":rows,
        "genesis_ms":genesis_ms,"prover_setup_ms":setup_ms})
}

fn all_certificates(request: &Request, custody: &Path, deadline: Instant) -> Value {
    let mut rows = Vec::new();
    for slot in 0..MAX_CONTRIBUTIONS {
        let label = format!("contribution-{slot}");
        let path = fee_file(custody, &label, "group");
        let mut row = if path.is_file() {
            let group = checked_group(custody, &read(&path, RESPONSE_LIMIT), &label, slot as u8);
            json!({"ok":true,"status":"CERTIFIED_NOT_SUBMITTED","observation":"RETAINED_CERTIFICATE",
                "tx_id_hex":candidate_id(&group.additions[0].payment)})
        } else {
            certify(request, custody, &label, slot as u8, deadline)
        };
        row["slot"] = json!(slot);
        rows.push(row);
    }
    json!({"ok":rows.iter().all(|row| row["ok"] == true),"rows":rows})
}

fn exact_group(custody: &Path) -> (FeeGroup, Vec<u8>) {
    let mut additions = (0..MAX_CONTRIBUTIONS)
        .map(|slot| {
            let label = format!("contribution-{slot}");
            let raw = read(&fee_file(custody, &label, "group"), RESPONSE_LIMIT);
            checked_group(custody, &raw, &label, slot as u8)
                .additions
                .pop()
                .unwrap()
        })
        .collect::<Vec<_>>();
    additions.sort_unstable_by_key(|addition| addition.binding.contribution);
    let group = FeeGroup {
        target: candidate(custody, TARGET),
        reserve: reserve_bytes(custody),
        publish: None,
        additions,
    };
    let raw = group.encode().unwrap();
    retain(&custody.join("canonical.group"), &raw);
    (group, raw)
}

fn submit_full_group(request: &Request, custody: &Path, deadline: Instant) -> Value {
    let begin = Instant::now();
    let (group, raw) = exact_group(custody);
    let target = candidate_id(&group.target);
    let (status, observation) = request.node(
        NodeRequest::GetPaymentStatus {
            tx_id_hex: target.clone(),
        },
        deadline,
    );
    let (result, observation) = match status {
        Ok(status)
            if matches!(
                status["status"].as_str(),
                Some("CHECKPOINTED" | "FINAL_NOT_YET_SPENDABLE")
            ) =>
        {
            (Ok(status), "RETAINED_QUERY")
        }
        Ok(_) => request.node(
            NodeRequest::SubmitFeeGroup {
                group_b64: cec_api::encode(&raw),
            },
            deadline,
        ),
        Err(code) => (Err(code), observation),
    };
    if let Ok(reply) = &result {
        assert_eq!(reply["tx_id_hex"], target);
        if reply["status"] == "ACCEPTED" {
            assert!(group_from(reply) == raw);
        }
    }
    let mut result = api_result(result, observation, begin);
    let frame = submit_bytes(&raw);
    result["group_sha256"] = json!(hash(&raw));
    result["group_bytes"] = json!(raw.len());
    result["frame_sha256"] = json!(hash(&frame));
    result["frame_bytes"] = json!(frame.len());
    result
}

fn check_effects(ledger: &cec_ledger::Ledger, candidate: &Candidate, height: u64) -> u32 {
    let tx = candidate.identity().unwrap();
    let (included, index) = ledger.applied_checked(&tx).unwrap().unwrap();
    assert_eq!(included, height);
    for input in &candidate.body.nullifiers {
        assert_eq!(ledger.spend_checked(&input.bytes()).unwrap(), Some(tx));
    }
    for output in &candidate.body.outputs {
        assert!(ledger.commitment_exists_checked(&output.bytes()).unwrap());
    }
    index
}

fn check_absent_transfer(
    ledger: &cec_ledger::Ledger,
    custody: &Path,
    expected: &ExpectedAbsentTransfer,
) -> Value {
    let raw = candidate(custody, &format!("fee-load-{}", expected.index));
    let payment = Candidate::decode(&raw).unwrap();
    let tx = id(&expected.transaction);
    assert_eq!(payment.identity().unwrap(), tx);
    assert!(payment.encode().unwrap() == raw);
    assert!(&payment.body.context == ledger.descriptor().nam_context());
    assert!(payment.body.kind == Kind::Transfer);
    assert_eq!(payment.body.fee, 0);
    assert_eq!(ledger.applied_checked(&tx).unwrap(), None);
    for input in &payment.body.nullifiers {
        assert_eq!(ledger.spend_checked(&input.bytes()).unwrap(), None);
    }
    for output in &payment.body.outputs {
        assert!(!ledger.commitment_exists_checked(&output.bytes()).unwrap());
    }
    json!({"index":expected.index,"transaction":expected.transaction,
        "candidate_sha256":hash(&raw),"applied":false,
        "inputs_unspent":payment.body.nullifiers.len(),"outputs_absent":payment.body.outputs.len()})
}

fn block_entries(root: &Path, height: u64) -> Vec<Vec<u8>> {
    let raw = read(
        &root.join(format!("history/block-{height}.json")),
        MAX_BLOCK_JSON,
    );
    let block: Value = serde_json::from_slice(&raw).unwrap();
    block["result"]["block"]["data"]["txs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| {
            cec_api::decode(
                entry.as_str().unwrap(),
                cec_core::conditional::MAX_GROUP_BYTES,
            )
            .unwrap()
        })
        .collect()
}

/// The checked native replay owns all receipt and candidate verification. This
/// bounded projection recovers the already authenticated exact candidate from
/// its committed receipt without reevaluating proofs or historical signatures.
fn receipt_candidate(raw: &[u8]) -> Option<&[u8]> {
    let max = cec_core::conditional::MAX_GROUP_BYTES;
    let mut outer = Reader::new(raw, max).ok()?;
    let mut receipt = Reader::new(outer.bytes(max).ok()?, max).ok()?;
    outer.finish().ok()?;
    let candidate = receipt.bytes(MAX_CANDIDATE).ok()?;
    for _ in 0..2 {
        if receipt
            .bytes(cec_core::conditional::MAX_CERTIFICATE_BYTES)
            .ok()?
            .is_empty()
        {
            return None;
        }
    }
    receipt.finish().ok()?;
    Some(candidate)
}

fn audit(native: &Request, request: &GroupRequest, custody: &Path, deadline: Instant) -> Value {
    let genesis_begin = Instant::now();
    let (genesis, _) = native.load_genesis(deadline);
    let genesis_ms = genesis_begin.elapsed().as_millis();
    let height = native.history_height.unwrap();
    let pin = IndependentHeaderPin::from_json(&pinned(
        native.history_pin.as_ref().unwrap(),
        &native.root,
        4096,
    ))
    .unwrap();
    assert_eq!(pin.header_height(), height + 1);
    let replay_begin = Instant::now();
    let mut clock = SystemClock;
    let mut trust = ClientTrust::bootstrap_dpos_s02_candidate(
        &genesis,
        native.history_helper.as_deref().unwrap(),
        native.engine_genesis.as_deref().unwrap(),
        &native.root.join("history"),
        pin,
        &mut clock,
        deadline,
    )
    .unwrap();
    let replay_ms = replay_begin.elapsed().as_millis();
    let (group, raw) = exact_group(custody);
    let frame = submit_bytes(&raw);
    let target = Candidate::decode(&group.target).unwrap();
    let target_id = target.identity().unwrap();
    let approval_bytes = read(&custody.join("approved-contributions.json"), 4096);
    let approvals: [Approval; MAX_CONTRIBUTIONS] = serde_json::from_slice(&approval_bytes).unwrap();
    exact_approval_inputs(&approvals, target_id, 0);
    let mut result = trust.with_current(&mut clock, |ledger| {
        assert_eq!(ledger.height(), height);
        let (inclusion, _) = ledger.applied_checked(&target_id).unwrap().unwrap();
        let target_index = check_effects(ledger, &target, inclusion);
        let staking = ledger.staking().unwrap();
        let mut blocks = BTreeMap::new();
        blocks.insert(inclusion, block_entries(&native.root, inclusion));
        let exact_group_count = blocks[&inclusion].iter().filter(|raw| *raw == &frame).count();
        assert_eq!(exact_group_count, 1);
        let mut used = BTreeSet::new();
        let mut claimed_fee = u128::from(target.body.fee);
        let mut previous_index = target_index;
        let mut rows = Vec::new();
        for addition in &group.additions {
            let candidate = Candidate::decode(&addition.payment).unwrap();
            let tx = candidate.identity().unwrap();
            assert_eq!(tx, addition.binding.contribution);
            assert_eq!(target_id, addition.binding.target);
            let slot = usize::from(addition.binding.slot);
            assert!(used.insert(slot));
            let approved = &approvals[slot];
            assert_eq!((candidate.body.fee, candidate.body.admission),
                (approved.fee, approved.policy()));
            let index = check_effects(ledger, &candidate, inclusion);
            assert!(index > previous_index);
            previous_index = index;
            let permission = staking.admission_permission(&tx).unwrap();
            if let AdmissionPolicy::ThroughHeight(cutoff) = candidate.body.admission {
                assert!(permission.is_some_and(|at| at <= cutoff && at < inclusion));
                assert!(ledger.reservation_admitted(&addition.payment).unwrap());
            }
            claimed_fee += u128::from(candidate.body.fee);
            rows.push(json!({"transaction":hex::encode(tx),"slot":slot,"index":index,
                "fee":candidate.body.fee,"permission_height":permission,
                "admit_through":approved.admit_through}));
        }
        assert_eq!(used.len(), MAX_CONTRIBUTIONS);
        let mut extra_by_height = BTreeMap::<u64, BTreeSet<Id>>::new();
        for transfer in &request.expected_transfers {
            assert!(extra_by_height.entry(transfer.height).or_default().insert(id(&transfer.transaction)));
        }
        if let Some(deposit) = &request.expected_deposit {
            assert!(extra_by_height.entry(deposit.height).or_default().insert(id(&deposit.transaction)));
        }
        let deposit_id = request.expected_deposit.as_ref().map(|expected| id(&expected.transaction));
        let mut transfers = Vec::new();
        let mut deposit = Value::Null;
        for (height, mut expected) in extra_by_height {
            let entries = blocks.entry(height).or_insert_with(|| block_entries(&native.root, height));
            for entry in entries {
                let Some(raw) = receipt_candidate(entry) else { continue; };
                let Ok(candidate) = Candidate::decode(raw) else { continue; };
                let tx = candidate.identity().unwrap();
                if !expected.remove(&tx) { continue; }
                let index = check_effects(ledger, &candidate, height);
                assert_eq!(candidate.body.fee, 0);
                if Some(tx) == deposit_id {
                    deposit = check_deposit(ledger, request.expected_deposit.as_ref().unwrap(),
                        &candidate, hash(raw), index);
                } else {
                    assert!(matches!(candidate.body.kind, Kind::Transfer));
                    transfers.push(json!({"transaction":hex::encode(tx),"height":height,
                        "index":index,"fee":0,"inputs":candidate.body.nullifiers.len(),
                        "outputs":candidate.body.outputs.len()}));
                }
            }
            assert!(expected.is_empty());
        }
        let distributed = staking.funded_fee_atoms();
        let holding = ledger.collected_fees();
        assert_eq!(distributed + holding, claimed_fee);
        assert_eq!(holding, 0);
        let selected = staking.retained_selection().expect("signed retained segment transition");
        let transition = &selected.transition;
        let selection_height = transition.selection_height().unwrap();
        let selected_end = staking.retained_selected_end().unwrap();
        let segment_blocks = cec_core::pndr_dpos_b10_a1_binding::SEGMENT_BLOCKS;
        assert!(transition.generation >= 1 && selection_height <= height);
        assert_eq!(selected_end, transition.successor_end().unwrap());
        assert_eq!(selected_end - transition.predecessor_end, segment_blocks);
        assert_eq!(
            staking.committed_native_context(selection_height).unwrap().engine_hash,
            Some(selected.selecting_block)
        );
        let retained_segment = json!({"width_blocks":segment_blocks,
            "generation":transition.generation,"identity":hex::encode(transition.identity().unwrap()),
            "predecessor":hex::encode(transition.predecessor),"predecessor_end":transition.predecessor_end,
            "selected_end":selected_end,"selection_height":selection_height,
            "selecting_block":hex::encode(selected.selecting_block),"cut_height":transition.cut_height,
            "cut_state":hex::encode(transition.cut_state),"cut_block":hex::encode(transition.cut_block),
            "cut_history_root":hex::encode(transition.history_root),
            "current_history_generation":staking.retained_history_generation()});
        let load_custody = custody.parent().unwrap();
        let unspent = super::s04_capacity::assert_probe_unspent(load_custody, ledger);
        let mut absent_indices = BTreeSet::new();
        let mut absent_transactions = BTreeSet::new();
        let absent_transfers = request.expected_absent_transfers.iter().map(|expected| {
            assert!(absent_indices.insert(expected.index));
            assert!(absent_transactions.insert(&expected.transaction));
            check_absent_transfer(ledger, load_custody, expected)
        }).collect::<Vec<_>>();
        json!({"ok":true,"height":height,"signed_height":height+1,
            "group_inclusion_height":inclusion,"target_id":hex::encode(target_id),"target_index":target_index,
            "exact_group_count":exact_group_count,"additions":rows,
            "group_bytes":raw.len(),"group_sha256":hash(&raw),"frame_bytes":frame.len(),"frame_sha256":hash(&frame),
            "paid_fee_atoms":claimed_fee.to_string(),"distributed_fee_atoms":distributed.to_string(),
            "holding_fee_atoms":holding.to_string(),"transfers":transfers,
            "absent_transfers":absent_transfers,"deposit":deposit,
            "refused_probe_unspent":unspent,"retained_segment":retained_segment,
            "genesis_ms":genesis_ms,"replay_ms":replay_ms})
    }).unwrap();
    result["current"] = json!(trust.observe(&mut clock).unwrap());
    result
}

fn check_deposit(
    ledger: &cec_ledger::Ledger,
    expected: &ExpectedDeposit,
    candidate: &Candidate,
    candidate_sha256: String,
    index: u32,
) -> Value {
    assert_eq!(candidate_sha256, expected.candidate_sha256);
    let Kind::DposClaim { statement } = &candidate.body.kind else {
        panic!("expected an included Deposit claim");
    };
    let claim = cec_nam::dpos::Statement::decode(statement).unwrap();
    assert_eq!(claim.action, cec_nam::dpos::Action::Deposit);
    assert_eq!(claim.principal_atoms().unwrap(), 25);
    assert_eq!(claim.outputs.len(), 1);
    let pending = &claim.outputs[0].1;
    assert_eq!(hex::encode(pending.pool), expected.pool);
    let source = ledger
        .descriptor()
        .nam_genesis()
        .opening(0)
        .unwrap()
        .commitment()
        .unwrap();
    assert_eq!(hex::encode(source.bytes()), expected.source);
    let staking = ledger.staking().unwrap();
    let entry = staking
        .entry_record_checked(claim.entitlement)
        .unwrap()
        .unwrap();
    assert_eq!(entry.accepted_height, expected.height);
    assert_eq!(pending.reservation, claim.entitlement);
    assert!(pending.role == cec_nam::genesis_partition::Role::Delegation);
    assert!(entry.pending == *pending);
    assert!(staking.source_consumed_checked(claim.entitlement).unwrap());
    assert_eq!(
        entry.statement,
        cec_nam::digest(b"CEC/DPoS/owner-request/v1", &[statement])
    );
    json!({"transaction":expected.transaction,"height":expected.height,"index":index,
        "pool":expected.pool,"source":expected.source,"entry_source":hex::encode(claim.entitlement),
        "entry_operation_index":entry.accepted_operation,
        "principal_atoms":25,"fee":0,"candidate_sha256":candidate_sha256})
}

#[test]
#[ignore = "requires a selected S04 loopback fixture, genuine funding and signed replay"]
fn phase() {
    let path = PathBuf::from(std::env::var_os("CEC_DPOS_S02_FEE_REQUEST").unwrap());
    let bytes = read(&path, 64 * 1024);
    // Decode the shared request separately, preserving its strict field handling
    // for historical callers and retaining one canonical native context here.
    let mut native_fields: Value = serde_json::from_slice(&bytes).unwrap();
    let mut group_fields = serde_json::Map::new();
    for field in [
        "load_note_count",
        "approvals",
        "expected_transfers",
        "expected_absent_transfers",
        "expected_deposit",
    ] {
        if let Some(value) = native_fields.as_object_mut().unwrap().remove(field) {
            group_fields.insert(field.into(), value);
        }
    }
    let native: Request = serde_json::from_value(native_fields).unwrap();
    let request: GroupRequest = serde_json::from_value(Value::Object(group_fields)).unwrap();
    let root_path = &native.root;
    assert!(s02::checked_run_root(root_path));
    assert!(path.starts_with(root_path) && path.canonicalize().unwrap() == path);
    let root = fs::symlink_metadata(root_path).unwrap();
    assert!(
        root.is_dir() && root.uid() == unsafe { libc::geteuid() } && root.mode() & 0o7777 == 0o700
    );
    let custody = root_path.join("fee-custody/s04-group");
    let timeout = native.timeout_seconds.unwrap_or(240);
    assert!((1..=600).contains(&timeout));
    let deadline = Instant::now() + Duration::from_secs(timeout);
    let name = &native.phase;
    let mut result = match name.as_str() {
        "w3-keys" => keys(&custody, request.load_note_count.unwrap_or(32)),
        "w3-prepare" | "w3-additions" => prepare(&native, &request, &custody, deadline),
        "w3-reserve" => reserve(&native, &custody, deadline),
        "w3-certify" => all_certificates(&native, &custody, deadline),
        "w3-submit" => submit_full_group(&native, &custody, deadline),
        "w3-audit" => audit(&native, &request, &custody, deadline),
        _ => panic!("unknown S04 fee-group fixture phase"),
    };
    result["phase"] = json!(name);
    println!("S04_GROUP_RESULT {result}");
}
