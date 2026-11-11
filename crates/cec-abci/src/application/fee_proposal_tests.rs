//! Genuine current proof/certificate callback evidence from the single public
//! component fixture. No native signer, engine or private owner state is opened.
use super::*;
use cec_core::wire::{Reader, put_bytes};
use cec_nam::{genesis::Trust, proof::Artifacts};
use serde_json::Value;
use std::{fs, path::PathBuf};
fn id(v: &Value) -> Id {
    hex::decode(v.as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap()
}
fn group(raw: &[u8]) -> cec_core::conditional::FeeGroup {
    let mut r = Reader::new(raw, 2 * 1024 * 1024).unwrap();
    let body = r.bytes(2 * 1024 * 1024).unwrap();
    r.finish().unwrap();
    cec_core::conditional::FeeGroup::decode(body).unwrap()
}
fn frame(group: &cec_core::conditional::FeeGroup) -> Vec<u8> {
    let mut out = Vec::new();
    put_bytes(&mut out, &group.encode().unwrap()).unwrap();
    out
}
fn request(entries: &[Vec<u8>]) -> RequestPrepareProposal {
    RequestPrepareProposal {
        height: 1,
        max_tx_bytes: 131072,
        time: Some(tendermint_proto::google::protobuf::Timestamp {
            seconds: 1,
            nanos: 0,
        }),
        txs: entries.iter().cloned().map(Into::into).collect(),
        ..Default::default()
    }
}
fn app(ledger: &Ledger, crypto: Arc<cec_crypto::NativeCrypto>, budget: u128) -> CecApplication {
    CecApplication {
        writer: TestApplicationWriter::PublicSnapshot(ledger.clone(), 1),
        genesis: Arc::new(ApplicationGenesis::from_verified_ledger_for_test(
            ledger.clone(),
            crypto.clone(),
        )),
        selected_commit: Arc::new(Mutex::new(None)),
        candidates: Arc::new(Mutex::new(crate::candidate_cache::CandidateCache::default())),
        crypto,
        handshake_observed: Arc::new(AtomicBool::new(false)),
        native_source: None,
        operational_projection: None,
        optional_selection: Some((131072, budget)),
    }
}
#[test]
#[ignore = "requires explicitly generated current genuine public S10 selector fixture"]
fn genuine_shared_fee_selector_and_lower_ranked_consensus_validity() {
    let root = PathBuf::from(
        std::env::var_os("CEC_NAM_S10_PUBLIC_FIXTURE_ROOT").expect("exact public fixture root"),
    );
    assert!(root.is_absolute());
    let trust: Value = serde_json::from_slice(&fs::read(root.join("trust.json")).unwrap()).unwrap();
    let artifacts = Arc::new(Artifacts::derive().unwrap());
    assert_eq!(artifacts.identity(), id(&trust["proof"]));
    let crypto = Arc::new(cec_crypto::NativeCrypto::new());
    let ledger = Ledger::initialize_nam(
        &crypto,
        artifacts,
        &fs::read(root.join("descriptor.json")).unwrap(),
        &fs::read(root.join("genesis.bin")).unwrap(),
        &cec_ledger::InitializationTrust {
            genesis: Trust {
                artifact: id(&trust["artifact"]),
                proof: id(&trust["proof"]),
                policy: id(&trust["policy"]),
            },
            descriptor: id(&trust["descriptor"]),
        },
    )
    .unwrap();
    // Advice class counts use the canonical current operation mapper. These
    // are syntactic bounds only; issuer and spending authority remain separate.
    let issuer = ledger.registry().admission_key();
    let register = cec_nam::operation::Kind::Register {
        asset: [9; 32],
        precision: 0,
        policy: cec_nam::supply::SupplyPolicy::LifetimeCap(100),
        issuer,
        nonce: 0,
    };
    let rotate = cec_nam::operation::Kind::Rotate {
        asset: [9; 32],
        new_issuer: issuer,
        nonce: 1,
    };
    let mint = cec_nam::operation::Kind::Mint {
        asset: [9; 32],
        amount: 80,
        nonce: 1,
    };
    let burn = cec_nam::operation::Kind::Burn {
        asset: [9; 32],
        amount: 80,
        nonce: 1,
    };
    for (kind, fee, proofs, inputs, outputs, signatures) in [
        (cec_nam::operation::Kind::Transfer, 0, 1, 3, 7, 0),
        (
            cec_nam::operation::Kind::FeeContribution {
                target: [2; 32],
                exclusion: [3; 32],
            },
            9,
            1,
            3,
            7,
            0,
        ),
        (register.clone(), 0, 0, 0, 0, 1),
        (register, 1, 1, 3, 7, 1),
        (rotate.clone(), 0, 0, 0, 0, 1),
        (rotate, 1, 1, 3, 7, 1),
        (mint.clone(), 0, 1, 0, 7, 1),
        (mint, 2, 1, 3, 7, 1),
        (burn.clone(), 0, 1, 3, 7, 1),
        (burn, 2, 1, 3, 7, 1),
    ] {
        let local = cec_ledger::fee_market::conservative_candidate_resources(
            ledger.descriptor(),
            &kind,
            fee,
        )
        .unwrap();
        assert_eq!(
            (
                local.monetary_proofs,
                local.nullifier_writes,
                local.output_appends,
                local.auth_signatures
            ),
            (proofs, inputs, outputs, signatures)
        );
        let enclosed = cec_ledger::fee_market::conservative_operation_resources(
            ledger.descriptor(),
            &kind,
            fee,
        )
        .unwrap();
        assert_eq!(enclosed.monetary_proofs, proofs);
        assert_eq!(enclosed.auth_signatures, signatures + 8);
        assert!(enclosed.public_bytes > local.public_bytes);
    }
    assert!(
        cec_ledger::fee_market::conservative_operation_resources(
            ledger.descriptor(),
            &cec_nam::operation::Kind::NativeReward {
                eligible_index: 0,
                amount: 4_000_000
            },
            0
        )
        .is_err()
    );
    let t = fs::read(root.join("target-only-entry.bin")).unwrap();
    let tc = fs::read(root.join("group-entry.bin")).unwrap();
    let u = fs::read(root.join("u-only-entry.bin")).unwrap();
    let actual_group = group(&tc);
    let actual_target = cec_nam::operation::Candidate::decode(&actual_group.target).unwrap();
    let contribution_bound = cec_ledger::fee_market::conservative_contribution_resources(
        ledger.descriptor(),
        &actual_target,
        &actual_group.reserve,
        9,
    )
    .unwrap();
    assert_eq!(contribution_bound.monetary_proofs, 2);
    assert_eq!(contribution_bound.auth_signatures, 8);
    assert!(contribution_bound.public_bytes > tc.len() as u64);
    let context = BlockContext {
        height: 1,
        time: Some(ConsensusTime {
            seconds: 1,
            nanos: 0,
        }),
        engine_hash: None,
    };
    let batch = ledger.proposal_candidates_with_context(
        &crypto,
        context,
        vec![t.clone(), tc.clone(), u.clone()],
    );
    let works = batch
        .iter()
        .map(|(_, raw, checked)| {
            let checked = checked.unwrap();
            let usage = ledger.checkpoint_entry_resources(raw, checked).unwrap();
            (
                ledger.descriptor().resource_policy().work(usage).unwrap(),
                checked.offered_fee().unwrap(),
                usage,
            )
        })
        .collect::<Vec<_>>();
    let budget = works[1].0;
    assert!(
        works[0].0 + works[2].0 > budget,
        "fixture must expose real work contention"
    );
    assert!(
        cec_nam::fee_selection::compare_rates(works[0].1, works[0].0, works[2].1, works[2].0)
            .unwrap()
            .is_lt()
    );
    assert!(
        cec_nam::fee_selection::compare_rates(works[1].1, works[1].0, works[2].1, works[2].0)
            .unwrap()
            .is_gt()
    );
    let mut closed = app(&ledger, crypto.clone(), budget);
    closed.writer = TestApplicationWriter::PublicSnapshot(ledger.clone(), 0);
    assert!(
        closed
            .prepare_proposal(request(&[t.clone(), u.clone(), tc.clone()]))
            .txs
            .is_empty()
    );
    let application = app(&ledger, crypto.clone(), budget);
    let before = application.prepare_proposal(request(&[t.clone(), u.clone()]));
    assert_eq!(before.txs, vec![u.clone()]);
    let after = application.prepare_proposal(request(&[t.clone(), u.clone(), tc.clone()]));
    assert_eq!(after.txs, vec![tc.clone()]);
    let reverse = application.prepare_proposal(request(&[tc.clone(), u.clone(), t.clone()]));
    assert_eq!(after.txs, reverse.txs);
    // A node with a different mempool still accepts a valid lower-rate block;
    // local ranking preferences are not part of consensus validity.
    let lower = closed.process_proposal(RequestProcessProposal {
        height: 1,
        time: request(&[]).time,
        hash: vec![7; 32].into(),
        txs: vec![u.clone().into()],
        ..Default::default()
    });
    assert_eq!(
        lower.status,
        response_process_proposal::ProposalStatus::Accept as i32
    );
    let mut malformed = group(&tc);
    malformed.target = malformed.additions[0].payment.clone();
    assert_ne!(
        application
            .check_tx(RequestCheckTx {
                tx: frame(&malformed).into(),
                ..Default::default()
            })
            .code,
        0
    );
    // One oversized or low-rate attachment cannot remove target-alone. The
    // original genuine group is unmodified; lower optional budget forces its
    // verified target-alone option rather than an orphan contribution.
    let small = app(&ledger, crypto, works[0].0);
    let alone = small.prepare_proposal(request(&[tc.clone()]));
    assert_eq!(alone.txs, vec![t.clone()]);
    // The fourth genuine proof/certificate is an independently funded offer1
    // against U. Its full group fits ample capacity but has a lower rate than
    // U alone; attachment cannot worsen the original target's selection.
    let low =
        fs::read(root.join("low-group-entry.bin")).expect("current four-proof low-rate fixture");
    let low_batch =
        ledger.proposal_candidates_with_context(&application.crypto, context, vec![low.clone()]);
    let (_, low_raw, low_checked) = low_batch.iter().next().unwrap();
    let low_checked = low_checked.unwrap();
    let low_usage = ledger
        .checkpoint_entry_resources(low_raw, low_checked)
        .unwrap();
    let low_work = ledger
        .descriptor()
        .resource_policy()
        .work(low_usage)
        .unwrap();
    assert!(
        cec_nam::fee_selection::compare_rates(
            low_checked.offered_fee().unwrap(),
            low_work,
            works[2].1,
            works[2].0
        )
        .unwrap()
        .is_lt()
    );
    let roomy = app(
        &ledger,
        application.crypto.clone(),
        ledger.descriptor().resource_policy().max_work,
    );
    assert_eq!(
        roomy.prepare_proposal(request(&[low.clone()])).txs,
        vec![u.clone()]
    );
    assert_eq!(
        roomy
            .process_proposal(RequestProcessProposal {
                height: 1,
                time: request(&[]).time,
                hash: vec![8; 32].into(),
                txs: vec![low.into()],
                ..Default::default()
            })
            .status,
        response_process_proposal::ProposalStatus::Accept as i32
    );
    // SYNTHETIC CAPACITY DATA: reuse the genuinely verified fixed proof CLASS
    // length, not its proof authority. Eight maximum-shaped additions here do
    // not claim eight valid spends/certificates; this checks the complete codec
    // and deterministic capacity boundary reserved before real signatures.
    let observed = group(&tc);
    let mut target = cec_nam::operation::Candidate::decode(&observed.target).unwrap();
    let mut contribution =
        cec_nam::operation::Candidate::decode(&observed.additions[0].payment).unwrap();
    let field = |n: u8| {
        let mut bytes = [0u8; 32];
        bytes[0] = n;
        cec_nam::note::FieldBytes::new(bytes).unwrap()
    };
    target.body.nullifiers = (1..=3).map(field).collect();
    target.body.outputs = (4..=10).map(field).collect();
    let target_id = target.identity().unwrap();
    let mut additions = Vec::new();
    let mut local = vec![(cec_nam::fees::candidate_resources(&target).unwrap(), 7u64)];
    for i in 0u8..8 {
        contribution.body.nullifiers = (20 + i * 3..23 + i * 3).map(field).collect();
        contribution.body.outputs = (80 + i * 7..87 + i * 7).map(field).collect();
        contribution.body.kind = cec_nam::operation::Kind::FeeContribution {
            target: target_id,
            exclusion: [1; 32],
        };
        let binding = cec_core::conditional::ConditionalBinding {
            context: target.body.context.identity(),
            target: target_id,
            contribution: contribution.identity().unwrap(),
            exclusion: [1; 32],
            slot: i,
        };
        local.push((
            cec_nam::fees::candidate_resources(&contribution).unwrap(),
            7,
        ));
        additions.push(cec_core::conditional::ConditionalEntry {
            payment: contribution.encode().unwrap(),
            binding,
            certificate: observed.additions[0].certificate.clone(),
        });
    }
    additions.sort_by_key(|a| a.binding.contribution);
    let full = cec_core::conditional::FeeGroup {
        target: target.encode().unwrap(),
        reserve: observed.reserve.clone(),
        publish: Some(observed.reserve.clone()),
        additions,
    };
    let full_frame = frame(&full);
    let mut full_usage =
        cec_ledger::fee_market::enclose_resources(&local, full_frame.len(), 40, 30).unwrap();
    full_usage.state_queries += 32; // bounded terminal/slot retirement reserve
    full_usage = cec_ledger::fee_market::checkpoint_resources(ledger.staking())
        .unwrap()
        .checked_add(full_usage)
        .unwrap();
    let policy = ledger.descriptor().resource_policy();
    policy.check_capacity(full_usage).unwrap();
    let full_work = policy.work(full_usage).unwrap();
    let mut exact = policy;
    exact.max_public_bytes = full_usage.public_bytes;
    exact.max_work = full_work;
    exact.check_capacity(full_usage).unwrap();
    let mut one_over = exact;
    one_over.max_public_bytes -= 1;
    assert!(one_over.check_capacity(full_usage).is_err());
    one_over = exact;
    one_over.max_work -= 1;
    assert!(one_over.check_capacity(full_usage).is_err());
    eprintln!(
        "CEC_NAM_S10_EIGHT_SLOT_CAPACITY {}",
        serde_json::json!({"scope":"synthetic full3/7 shapes; genuine current fixed proof-class byte length, not nine valid proofs","usage":full_usage.terms(),"work":full_work.to_string(),"native_frame_bytes":full_frame.len(),"inputs":27,"outputs":63,"certificates":10,"signatures":40,"exact_and_one_over":"PASS"})
    );
    eprintln!(
        "CEC_NAM_S10_GENUINE_SELECTOR {}",
        serde_json::json!({"scope":"genuine component callbacks; no native finality","budget":budget.to_string(),"t":{"work":works[0].0.to_string(),"usage":works[0].2.terms()},"tc":{"work":works[1].0.to_string(),"usage":works[1].2.terms()},"u":{"work":works[2].0.to_string(),"usage":works[2].2.terms()},"low_rate_addition_work":low_work.to_string(),"low_rate_addition":"IGNORED_WITH_TARGET_ALONE","lower_ranked_process_proposal":"ACCEPT"})
    );
}
