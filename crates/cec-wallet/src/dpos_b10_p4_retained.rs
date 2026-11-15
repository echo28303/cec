//! Exact stopped P4 reopening. Construction authenticates retained ownership;
//! it does not start a producer, select a key or issue any financial response.
use super::{common, selected, signed};
use cec_abci::genesis::ApplicationGenesis;
use cec_core::{
    certificate::Vote,
    conditional::{ConditionalBinding, FeeGroup},
    wire::Phase,
};
use cec_crypto::NativeCrypto;
use cec_ledger::{InitializationTrust, Ledger};
use cec_nam::{
    genesis::Trust,
    operation::{AdmissionPolicy, Candidate, Kind},
    proof::Artifacts,
};
use cec_store::{DurableWriter, HistoricalPaymentDuties};
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    fs,
    net::TcpListener,
    path::{Path, PathBuf},
    sync::Arc,
};

// Use the owning ledger's native-backed MemoryView through its public checker;
// no test projection may drop or invent the committed native context identity.
fn validate_group(ledger: &Ledger, raw: &[u8]) {
    let mut entry = vec![];
    cec_core::wire::put_bytes(&mut entry, raw).unwrap();
    ledger
        .validate_checkpoint_entry(&NativeCrypto::new(), &entry)
        .unwrap();
}

pub(super) struct RetainedParts {
    pub(super) root: PathBuf,
    pub(super) engine: PathBuf,
    pub(super) helper: PathBuf,
    pub(super) genesis: Arc<ApplicationGenesis>,
    pub(super) rpc: signed::PublicRpc,
    pub(super) writers: Vec<Arc<DurableWriter>>,
    pub(super) initial: Ledger,
    pub(super) artifacts: Arc<Artifacts>,
    pub(super) trust: InitializationTrust,
    pub(super) init: Value,
    pub(super) authorization: Vec<u8>,
    pub(super) api_listener: TcpListener,
    pub(super) proxy_listener: TcpListener,
}
fn load_json(path: &Path) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}
/// Only the guarded writer itself opens its original identity and complete
/// signing history. This helper never reads custody seeds or producer decisions.
/// The temporary public RPC is owned by RetainedParts and stops on drop.
pub(super) fn open(root: &Path, helper: &Path) -> RetainedParts {
    assert_eq!(root, Path::new(selected::RUN_ROOT));
    assert_eq!(root.canonicalize().unwrap(), root);
    let descriptor = fs::read(root.join("descriptor.json")).unwrap();
    let descriptor_data: Value = serde_json::from_slice(&descriptor).unwrap();
    assert_eq!(
        descriptor_data["schema_version"],
        selected::DESCRIPTOR_SCHEMA
    );
    let pins = load_json(&root.join("initialization-trust.json"));
    let trust = InitializationTrust {
        genesis: Trust {
            artifact: common::id(&pins["genesis_artifact"]),
            proof: common::id(&pins["proof"]),
            policy: common::id(&pins["policy"]),
        },
        descriptor: common::id(&pins["descriptor"]),
    };
    assert_eq!(trust.descriptor, cec_ledger::descriptor_digest(&descriptor));
    // Artifacts::derive constructs only compiled public parameters and VK.
    // In particular there is no Prover::new/keygen_pk or Fixture::complete.
    let artifacts = Arc::new(Artifacts::derive().unwrap());
    let initial = Ledger::initialize_nam(
        &NativeCrypto::new(),
        artifacts.clone(),
        &descriptor,
        &fs::read(root.join("nam-genesis.bin")).unwrap(),
        &trust,
    )
    .unwrap();
    assert_eq!(
        initial.staking().unwrap().config().epoch_blocks(),
        selected::EPOCH_BLOCKS
    );
    let init = load_json(&root.join("native-init-result.json"));
    let authorization = fs::read(root.join("authorization.json")).unwrap();
    let permit: Value = serde_json::from_slice(&authorization).unwrap();
    let address = |i: usize| {
        permit["nodes"][i]["api_address"]
            .as_str()
            .unwrap()
            .parse::<std::net::SocketAddr>()
            .unwrap()
    };
    let api_address = address(0);
    let proxy_address = address(1);
    assert!(api_address.ip().is_loopback() && proxy_address.ip().is_loopback());
    let api_listener = TcpListener::bind(api_address).unwrap();
    let proxy_listener = TcpListener::bind(proxy_address).unwrap();
    let engine = root.join("engine/config/genesis.json");
    let rpc = signed::PublicRpc::new(root.join("public/blocks"));
    let mut operational = ApplicationGenesis::load_b10_conditional_local(
        helper,
        &engine,
        &root.join("public/blocks"),
        common::id(&init["genesis_sha256"]),
        initial.context().config,
        artifacts.clone(),
        &trust,
        &authorization,
    )
    .unwrap();
    operational
        .bind_b10_local_rpc(&engine, common::id(&init["genesis_sha256"]), &rpc.url())
        .unwrap();
    let genesis = Arc::new(operational);
    assert_eq!(genesis.ledger().state_hash(), initial.state_hash());
    let verifier = genesis
        .ledger()
        .replay_history_verifier(&root.join("public/blocks"))
        .unwrap();
    let writers = (0..4)
        .map(|i| {
            Arc::new(
                DurableWriter::open_nam_with_limits_and_replay_history(
                    common::config(root, i),
                    genesis.ledger().clone(),
                    common::limits(),
                    &verifier,
                )
                .unwrap(),
            )
        })
        .collect::<Vec<_>>();
    RetainedParts {
        root: root.into(),
        engine,
        helper: helper.into(),
        genesis,
        rpc,
        writers,
        initial,
        artifacts,
        trust,
        init,
        authorization,
        api_listener,
        proxy_listener,
    }
}
fn duties(d: HistoricalPaymentDuties) -> Value {
    json!({"ordinary_intents":d.ordinary_intents,"ordinary_unsigned_intents":d.ordinary_unsigned_intents,
        "ordinary_votes":d.ordinary_votes,"financial_continuations":d.financial_continuations,
        "financial_unsigned_continuations":d.financial_unsigned_continuations,"financial_votes":d.financial_votes,
        "outbox_rows":d.outbox_rows,"pending_outbox_rows":d.pending_outbox_rows,
        "reservation_history_rows":d.reservation_history_rows,
        "authority_reservation_history_rows":d.authority_reservation_history_rows,
        "active_reservation_rows":d.active_reservation_rows,"local_reservation":d.local_reservation,
        "financial_dependency":d.financial_dependency})
}
fn binding(candidate: &Candidate, slot: u8) -> ConditionalBinding {
    let Kind::FeeContribution { target, exclusion } = candidate.body.kind else {
        panic!("contribution original");
    };
    ConditionalBinding {
        context: candidate.body.context.identity(),
        target,
        contribution: candidate.identity().unwrap(),
        exclusion,
        slot,
    }
}
/// Query-first H17 inventory through the already authenticated writer objects.
/// Returned DATA contains public IDs/counts only. No producer, owner wallet,
/// signing method, manifest installation or other mutation is invoked.
pub(super) fn audit(parts: &RetainedParts) -> Value {
    assert_eq!(parts.writers.len(), 4);
    let snapshots = parts
        .writers
        .iter()
        .map(|w| w.snapshot().unwrap())
        .collect::<Vec<_>>();
    let ledger = &snapshots[0];
    for state in &snapshots {
        assert_eq!(state.height(), 17);
        assert_eq!(state.state_hash(), ledger.state_hash());
        assert_eq!(state.applied().len(), 0);
        assert_eq!(state.staking().unwrap().admission_permission_count(), 2);
    }
    let target = fs::read(parts.root.join("requests/target.candidate")).unwrap();
    let reserve = fs::read(parts.root.join("requests/target.reserve")).unwrap();
    let target_candidate = Candidate::decode(&target).unwrap();
    let target_id = target_candidate.identity().unwrap();
    assert!(matches!(target_candidate.body.kind, Kind::Transfer));
    assert_eq!(
        target_candidate.body.admission,
        AdmissionPolicy::ThroughHeight(11)
    );
    let target_group = FeeGroup {
        target: target.clone(),
        reserve: reserve.clone(),
        publish: None,
        additions: vec![],
    };
    validate_group(ledger, &target_group.encode().unwrap());
    let target_permission = ledger
        .staking()
        .unwrap()
        .admission_permission(&target_id)
        .unwrap();
    assert_eq!(target_permission, Some(11));
    let exclusion = cec_nam::fees::exclusion_evidence_id(
        target_candidate.body.context.identity(),
        target_id,
        &reserve,
    )
    .unwrap();
    let originals = (0..3).map(|slot| {
        let raw = fs::read(parts.root.join(format!("requests/slot{slot}.candidate"))).unwrap();
        let candidate = Candidate::decode(&raw).unwrap();
        assert!(candidate.body.context == target_candidate.body.context);
        assert!(matches!(candidate.body.kind, Kind::FeeContribution{target,exclusion:bound} if target == target_id && bound == exclusion));
        ledger.verify_conditional_payment(&NativeCrypto::new(), &raw).unwrap();
        let selected = binding(&candidate, slot);
        let permission = ledger.staking().unwrap().admission_permission(&selected.contribution).unwrap();
        match slot {
            0 => { assert_eq!(candidate.body.admission, AdmissionPolicy::ThroughHeight(14)); assert_eq!(permission, Some(14)); }
            1 => { assert_eq!(candidate.body.admission, AdmissionPolicy::NoExpiration); assert_eq!(permission, None); }
            2 => { assert_eq!(candidate.body.admission, AdmissionPolicy::ThroughHeight(13)); assert_eq!(permission, None); }
            _ => unreachable!(),
        }
        for w in &parts.writers { assert_eq!(w.reservation_admitted(&raw).unwrap(), slot != 2); }
        (raw, candidate, selected, permission)
    }).collect::<Vec<_>>();
    let partial =
        Vote::decode(&fs::read(parts.root.join("requests/finite-partial.vote")).unwrap()).unwrap();
    assert_eq!(partial.phase, Phase::ConditionalPublish);
    assert_eq!(partial.tx, originals[0].2.statement_id().unwrap());
    ledger
        .cec_roster_at(15)
        .unwrap()
        .verify_vote(&ledger.context(), &partial)
        .unwrap();
    let noexp = fs::read(parts.root.join("requests/noexp.group")).unwrap();
    let noexp_group = FeeGroup::decode(&noexp).unwrap();
    assert_eq!(noexp_group.target, target);
    assert_eq!(noexp_group.reserve, reserve);
    assert_eq!(noexp_group.additions.len(), 1);
    assert_eq!(noexp_group.additions[0].payment, originals[1].0);
    assert_eq!(noexp_group.additions[0].binding, originals[1].2);
    validate_group(ledger, &noexp);
    let mut checked_groups = BTreeSet::from([noexp.clone()]);
    let writer_rows = parts.writers.iter().enumerate().map(|(index, writer)| {
        let status = writer.status().unwrap();
        let handover = writer.financial_handover_status().unwrap();
        assert!(handover.ready && !status.signing_halted);
        let additions = originals.iter().map(|(_, candidate, bound, permission)| {
            let tx = candidate.identity().unwrap();
            let known = writer.financial_candidate_status(tx).unwrap();
            let retained = writer.artifact("fee_contribution", &tx).unwrap();
            if let Some(raw) = &retained {
                let group = FeeGroup::decode(raw).unwrap();
                assert_eq!(group.target, target);
                assert_eq!(group.reserve, reserve);
                assert!(group.additions.iter().any(|entry| entry.binding == *bound));
                if checked_groups.insert(raw.clone()) {
                    validate_group(ledger,raw);
                }
            }
            json!({"candidate":hex::encode(tx),"statement":hex::encode(bound.statement_id().unwrap()),
                "slot":bound.slot,"permission_height":permission,
                "payment_known":known.payment_known,"fact_known":known.fact_known,"restrictions":known.restriction_count,
                "candidate_duties":duties(writer.historical_payment_duties(tx).unwrap()),
                "statement_duties":duties(writer.historical_payment_duties(bound.statement_id().unwrap()).unwrap()),
                "retained_group":retained.is_some()})
        }).collect::<Vec<_>>();
        json!({"writer":index,"height":17,"state_hash":hex::encode(ledger.state_hash()),
            "durable_sequence":status.durable_sequence,"reserve_count":status.reserve_count,
            "handover_ready":handover.ready,"completed_handovers":handover.completed_handovers,
            "pending_outbox_rows":writer.pending_votes().unwrap().len(),
            "target_duties":duties(writer.historical_payment_duties(target_id).unwrap()),"additions":additions})
    }).collect::<Vec<_>>();
    json!({"schema":"cec-b10-p4-stopped-h17-owning-audit-v1","height":17,
        "state_hash":hex::encode(ledger.state_hash()),"target":hex::encode(target_id),
        "target_permission_height":target_permission,"target_pending":true,"settled_payments":ledger.applied().len(),
        "admission_permission_count":2,"tree_size":ledger.tree_size(),"spent_inputs":ledger.spends().len(),
        "compiled_artifacts":hex::encode(parts.artifacts.identity()),"finite_partial_authenticated":true,
        "noexp_certificate_authenticated":true,"writers":writer_rows,
        "scope":"query-only original stopped state; no signatures, release, settlement or global-absence claim"})
}
