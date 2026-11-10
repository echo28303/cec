//! P11: one genuine H+1 source proof reaches moved collateral after original E.
use super::*;
use cec_abci::{genesis::ApplicationGenesis, observer::VerifiedReplay};
use cec_ledger::{InitializationTrust, staking::EvidenceDisposition};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// Independent integer expectation: floor each quota, then largest remainder;
/// raw origin/branch/pool IDs break ties. This computes no accepted authority.
pub(super) fn hamilton(total: u64, weights: &BTreeMap<[u8; 32], u64>) -> BTreeMap<[u8; 32], u64> {
    let denominator: u128 = weights.values().map(|v| u128::from(*v)).sum();
    assert!(denominator > 0);
    let mut result = BTreeMap::new();
    let mut remainders = Vec::new();
    for (id, weight) in weights {
        let product = u128::from(total) * u128::from(*weight);
        result.insert(*id, u64::try_from(product / denominator).unwrap());
        remainders.push((product % denominator, *id));
    }
    remainders.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    let rest = total - result.values().sum::<u64>();
    assert!(usize::try_from(rest).unwrap() <= remainders.len());
    for (_, id) in remainders.into_iter().take(usize::try_from(rest).unwrap()) {
        result.entry(id).and_modify(|v| *v += 1);
    }
    assert_eq!(result.values().sum::<u64>(), total);
    result
}

pub(super) fn assert_funding(state: &cec_ledger::staking::State, height: u64) {
    let funding = state.funding_record(height).unwrap();
    let weights = state
        .authority_at(height)
        .unwrap()
        .into_iter()
        .map(|p| (p.pool, p.power))
        .collect();
    let expected = hamilton(funding.reward_atoms + funding.fee_atoms, &weights);
    assert_eq!(
        funding.allocations.keys().collect::<Vec<_>>(),
        expected.keys().collect::<Vec<_>>()
    );
    for (pool, atoms) in expected {
        assert_eq!(funding.allocations[&pool].allocation_atoms, atoms);
    }
}

#[test]
#[ignore = "P11 fresh PR01-H source H+1 evidence/owner/writer integration; primary owns execution"]
fn genuine_source_h1_exposure_after_e() {
    let started = Instant::now();
    let parent = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.local/s07-p11");
    assert!(parent.is_dir(), "explicit P11 execution directory required");
    let mut nonce = [0; 16];
    rand_core::OsRng.fill_bytes(&mut nonce);
    let root = parent
        .canonicalize()
        .unwrap()
        .join(format!("joined-{}", hex::encode(nonce)));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    eprintln!("S07_P11 fresh root={} budget_seconds=600", root.display());
    let Pr01HMove {
        mut core,
        mut store,
        secret,
        pending,
        result,
        operator_metadata,
        source_operator,
        source_backing_at_h,
        source_basis_at_h1,
        moved_at_h,
        moved_at_h1,
        operator_at_h,
        operator_at_h1,
    } = prepare_pr01_h_move(&root, false, false);
    let initial = core.initial.clone();
    let state = core.ledger.staking().unwrap();
    let config = state.config();
    let quote = result.quote.as_ref().unwrap();
    let source = result.source.pool;
    let destination = result.destination;
    let origin = result.source.exposures[0].history;
    let body = result.body_identity().unwrap();
    let key = result.identity().unwrap();
    let h = result.settled_height;
    let reference = h + 1;
    let e = result.effective_height;
    assert_eq!((h, reference, e), (5, 6, 7));
    assert_eq!(core.ledger.height(), e);
    assert!(state.serious_events().is_empty() && state.evidence_verdicts().is_empty());
    assert_eq!(source_basis_at_h1, quote.source_backing);
    assert_eq!(
        source_backing_at_h.checked_add(quote.assets).unwrap(),
        source_basis_at_h1
    );
    assert_eq!(state.commission_rate(source).unwrap(), 0);
    assert!(moved_at_h1 > moved_at_h && operator_at_h1 > operator_at_h);
    assert_funding(state, reference);
    let source_duty = state
        .authority_at(reference)
        .unwrap()
        .into_iter()
        .find(|p| p.pool == source)
        .unwrap();
    let e_authority = state.authority_at(e).unwrap();
    let reference_time = state
        .committed_native_context(reference)
        .unwrap()
        .time
        .unwrap();
    let predecessor_time = core.ledger.block_context().time.unwrap();
    let activation = state.move_activation(result.request).unwrap().unwrap();
    assert_eq!(
        (
            activation.effective_height,
            activation.effective_seconds,
            activation.effective_nanos
        ),
        (e, 106, 123)
    );
    assert_eq!(activation.liability_deadline, 106 + config.evidence_seconds);
    assert_eq!(
        activation.maturity_seconds,
        u128::from(106 + config.unbonding_seconds + 1)
    );
    let immutable_outputs = state.realized_move_metadata(&pending.metadata).unwrap();
    let moved = immutable_outputs[0].clone();
    assert_eq!(moved.units, quote.destination_units);
    let residual = immutable_outputs.get(1).cloned();
    assert_eq!(residual.is_some(), quote.residual != Units::ZERO);
    if let Some(metadata) = &residual {
        assert_eq!(metadata.units, quote.residual);
        assert_eq!(metadata.maturity_seconds, activation.maturity_seconds);
    }
    let moved_before = state.owned_assets(&moved).unwrap();
    let residual_before = residual
        .as_ref()
        .map(|m| state.owned_assets(m).unwrap())
        .unwrap_or(Units::ZERO);
    assert_eq!(residual_before, quote.residual);
    let operator_before = state.owned_assets(&operator_metadata).unwrap();
    let unrelated_entitlement = initial
        .descriptor()
        .nam_genesis()
        .partition()
        .entitlements()
        .iter()
        .find(|item| item.pool == destination && item.role == Role::SelfBond)
        .unwrap()
        .identity;
    let unrelated = state.initial_metadata(unrelated_entitlement).unwrap();
    let unrelated_before = state.owned_assets(&unrelated).unwrap();
    let basis = source_basis_at_h1.get();
    let nominal = basis / 20;
    let origin_basis = quote.assets.get();
    let assessed = hamilton(
        nominal,
        &BTreeMap::from([
            (origin, origin_basis),
            (source_operator, source_backing_at_h.get()),
        ]),
    );
    let origin_obligation = assessed[&origin];
    let operator_obligation = assessed[&source_operator];
    assert_eq!(origin_obligation + operator_obligation, nominal);
    assert!(moved_before.get() + residual_before.get() >= origin_obligation);
    assert!(operator_before.get() >= operator_obligation);
    let binding = state.binding();
    let moved_branch = if residual.is_none() {
        origin
    } else {
        cec_nam::digest(b"CEC/DPoS/economic-moved/v1", &[&binding, &key, &origin])
    };
    let mut covered = BTreeMap::from([(moved_branch, moved_before.get())]);
    if residual.is_some() {
        covered.insert(
            cec_nam::digest(
                b"CEC/DPoS/economic-move-residual/v1",
                &[&binding, &key, &origin],
            ),
            residual_before.get(),
        );
    }
    let collected = hamilton(origin_obligation, &covered);
    let destination_debit = collected[&moved_branch];
    let residual_debit = origin_obligation - destination_debit;
    assert!(destination_debit > 0);
    let source_before = state.diagnostics_for(source).unwrap();
    let destination_before = state.diagnostics_for(destination).unwrap();
    assert!(state.penalty_outflows().is_empty() && state.held_penalty_outflows().is_empty());
    let stock_before = current_assets(&core);
    let issued_before = core.ledger.issued();
    // R is after the actual retained E. No early availability claim is made.
    let r = core.ledger.height() + 1;
    assert!(r > e);
    core.apply_signed_at(
        None,
        107,
        123,
        Some(SignedEvidence {
            case: "duplicate_vote",
            reference_height: reference,
            conflicting_height: reference,
            duplicate_consensus: Some(source_duty.consensus),
        }),
        true,
    );
    let state = core.ledger.staking().unwrap();
    assert_eq!(state.evidence_verdicts().len(), 1);
    let record = state.evidence_verdicts()[0].clone();
    assert_eq!(record.finalized_height, r);
    assert_eq!(
        record.verdict.category,
        Some(EvidenceCategory::DuplicateVote)
    );
    assert_eq!(
        record.verdict.disposition,
        EvidenceDisposition::VerifiedTimely
    );
    assert!(!record.verdict.engine_expired);
    assert_eq!(
        (
            record.verdict.reference_height,
            record.verdict.reference_seconds,
            record.verdict.reference_nanos
        ),
        (reference, 105, 123)
    );
    assert_eq!(record.verdict.offenders.len(), 1);
    assert_eq!(record.verdict.offenders[0].consensus, source_duty.consensus);
    assert_eq!(record.verdict.offenders[0].power, source_duty.power);
    assert_eq!(record.verdict.offenders[0].attribution_height, reference);
    assert_eq!(state.serious_events().len(), 1);
    let event = state.serious_event(source).unwrap().clone();
    assert_eq!(
        (event.attribution_height, event.finalized_height),
        (reference, r)
    );
    assert!(state.is_tombstoned(source) && state.consensus_key_tombstoned(source_duty.consensus));
    assert!(state.serious_event(destination).is_none());
    let assessment = state.monetary_assessment(source).unwrap();
    assert_eq!(assessment.basis.get(), basis);
    assert_eq!(assessment.nominal.get(), nominal);
    assert_eq!(assessment.collected.get(), nominal);
    assert_eq!(assessment.debt, Units::ZERO);
    assert_eq!(
        state.serious_assessment(source),
        Some(SeriousAssessment::FullyCollected)
    );
    let outflows = state.penalty_outflows();
    assert_eq!(outflows.get(&destination).unwrap().get(), destination_debit);
    assert_eq!(
        outflows.get(&source).unwrap().get(),
        nominal - destination_debit
    );
    assert_eq!(outflows.len(), 2);
    let held = state.held_penalty_outflows();
    assert_eq!(held.get(&source).map_or(0, |v| v.get()), residual_debit);
    assert!(held.keys().all(|pool| *pool == source));
    assert_eq!(state.locked_treasury().get(), nominal);
    let funding = state.funding_record(r).unwrap();
    assert_funding(state, r);
    let dst = &funding.allocations[&destination];
    let src = &funding.allocations[&source];
    assert_eq!(
        dst.quote_backing.get(),
        destination_before.backing.get() - destination_debit
    );
    assert_eq!(dst.quote_supply, dst.quote_backing);
    assert_eq!(dst.reserve_before, destination_before.commission_reserve);
    let after = state.diagnostics_for(destination).unwrap();
    assert_eq!(
        after.backing,
        dst.quote_backing
            .checked_add(Units::from_atoms(dst.allocation_atoms).unwrap())
            .unwrap()
            .checked_sub(dst.commission)
            .unwrap()
            .checked_add(dst.cost)
            .unwrap()
    );
    assert_eq!(
        after.commission_reserve,
        dst.reserve_before
            .checked_add(dst.commission)
            .unwrap()
            .checked_sub(dst.cost)
            .unwrap()
    );
    let after_source = state.diagnostics_for(source).unwrap();
    assert_eq!(
        after_source.backing.get(),
        source_before.backing.get() - operator_obligation + src.allocation_atoms * dpos::Q
    );
    assert_eq!(
        after_source.held_reserve.get(),
        source_before.held_reserve.get() - residual_debit
    );
    let moved_after = state.owned_assets(&moved).unwrap();
    let residual_after = residual
        .as_ref()
        .map(|m| state.owned_assets(m).unwrap())
        .unwrap_or(Units::ZERO);
    assert_eq!(residual_after.get(), residual_before.get() - residual_debit);
    assert_eq!(
        state.owned_assets(&operator_metadata).unwrap(),
        after_source.backing
    );
    assert!(state.owned_assets(&unrelated).unwrap() > unrelated_before);
    let moved_reward = moved_after.get() + destination_debit - moved_before.get();
    assert!(moved_reward <= dst.allocation_atoms * dpos::Q);
    assert_eq!(
        core.ledger.issued() - issued_before,
        u128::from(funding.reward_atoms)
    );
    assert_eq!(
        current_assets(&core) + u128::from(nominal),
        stock_before + u128::from(funding.reward_atoms) * u128::from(dpos::Q)
    );
    assert_eq!(core.ledger.fees(), 0);
    assert!(state.move_result(result.request).unwrap() == &result);
    assert_eq!(
        state
            .move_result(result.request)
            .unwrap()
            .body_identity()
            .unwrap(),
        body
    );
    assert_eq!(
        state.move_activation(result.request).unwrap(),
        Some(activation)
    );
    for at in [r, r + 1] {
        assert!(state.authority_at(at).unwrap() == e_authority);
    }
    assert!(
        state.authority_at(r + 2).unwrap()
            == e_authority
                .iter()
                .filter(|p| p.pool != source)
                .cloned()
                .collect::<Vec<_>>()
    );
    let treasury = state.locked_treasury();
    let current_outputs = state.realized_move_metadata(&pending.metadata).unwrap();
    assert!(current_outputs == immutable_outputs);
    let realization = crate::dpos_move::prepare_dpos_move_realization(
        state,
        secret,
        pending,
        initial.descriptor().nam_context().identity(),
        core.ledger.root(),
    )
    .unwrap();
    let realized = commit(&mut core, &mut store, &realization); // H9, same reserved owner lineage.
    for (index, metadata) in immutable_outputs.iter().enumerate() {
        assert!(claim(&mut store, &realized, index).metadata == *metadata);
    }
    let source_at_h9 = core
        .ledger
        .staking()
        .unwrap()
        .diagnostics_for(source)
        .unwrap();
    core.apply(None); // F10 source is excluded; its old H9 LastCommit is still observed.
    let f = core.ledger.height();
    assert_eq!(f, r + 2);
    let state = core.ledger.staking().unwrap();
    assert_eq!(state.authority_at(f).unwrap().len(), 3);
    assert_funding(state, f);
    assert!(
        !state
            .funding_record(f)
            .unwrap()
            .allocations
            .contains_key(&source)
    );
    assert_eq!(
        state.diagnostics_for(source).unwrap().funded_rewards,
        source_at_h9.funded_rewards
    );
    assert_eq!(state.locked_treasury(), treasury);
    assert_eq!(state.evidence_verdicts().len(), 1);
    assert_eq!(state.serious_event(source), Some(&event));
    assert_eq!(
        state.monetary_assessment(source).unwrap().collected,
        treasury
    );
    assert_eq!(state.monetary_assessment(source).unwrap().debt, Units::ZERO);
    assert!(state.move_result(result.request).unwrap() == &result);
    assert_eq!(
        state.move_activation(result.request).unwrap(),
        Some(activation)
    );
    core.conservation();
    let f_ledger = core.ledger.clone();
    let f_staking = state.encode().unwrap();
    let f_accounting = core.public_accounting();
    let mut facts = json!({"scope":"genuine offline PR01-H source H+1 exposure after E","profile":hex::encode(config.local_profile),
        "H":h,"reference_height":reference,"E":e,"R":r,"F":f,"source":hex::encode(source),"destination":hex::encode(destination),
        "source_consensus":hex::encode(source_duty.consensus),"source_reference_power":source_duty.power,"origin":hex::encode(origin),
        "request":hex::encode(result.request),"result_key":hex::encode(key),"result_body":hex::encode(body),"vector":hex::encode(result.vector),
        "X":quote.assets.get(),"C":quote.cost.get(),"residual_quantity":quote.residual.get(),"v":quote.destination_units.get(),
    });
    facts.as_object_mut().unwrap().extend(json!({
        "whole_source_basis":basis,"operator_basis":source_backing_at_h.get(),"moved_origin_basis":origin_basis,"nominal":nominal,
        "origin_obligation":origin_obligation,"operator_obligation":operator_obligation,"destination_debit":destination_debit,"residual_debit":residual_debit,
        "moved_before_R":moved_before.get(),"moved_after_R":moved_after.get(),"moved_R_reward":moved_reward,
        "residual_before_R":residual_before.get(),"residual_after_R":residual_after.get(),"unrelated_before_R":unrelated_before.get(),
        "treasury":treasury.get(),"debt":0,"fees":0,"evidence":record.verdict,"event_identity":hex::encode(event.identity),
        "native_predecessor_height":r-1,"native_predecessor_seconds":predecessor_time.seconds,"native_predecessor_nanos":predecessor_time.nanos,
        "native_reference_seconds":reference_time.seconds,"native_reference_nanos":reference_time.nanos,
        "native_age_blocks":r-1-reference,"native_age_seconds":predecessor_time.seconds-reference_time.seconds,
    }).as_object().unwrap().clone());
    facts.as_object_mut().unwrap().extend(json!({
        "E_seconds":activation.effective_seconds,"E_nanos":activation.effective_nanos,"liability_deadline":activation.liability_deadline,
        "maturity_seconds":activation.maturity_seconds.to_string(),"owner_action_proofs":core.proof_count,
        "stage_height":r,"same_writer_exact_retry":true,"F_state_hash":hex::encode(f_ledger.state_hash()),"F_tree_root":hex::encode(f_ledger.root()),
        "F_accounting":f_accounting,"elapsed_ms":started.elapsed().as_millis()}).as_object().unwrap().clone());
    fs::write(root.join("F10-staking.bin"), &f_staking).unwrap();
    fs::write(
        root.join("financial-result.json"),
        serde_json::to_vec_pretty(&facts).unwrap(),
    )
    .unwrap();
    core.apply(None); // H11 carries the changed three-member LastCommit10.
    core.finish_signed();
    assert_eq!(core.ledger.height(), f + 1);
    assert_eq!(core.proof_count, 3);
    assert_eq!(core.ledger.applied().len(), 3);
    assert_eq!(core.ledger.staking().unwrap().locked_treasury(), treasury);
    assert_eq!(core.ledger.staking().unwrap().evidence_verdicts().len(), 1);
    let public = root.join("signed-public");
    let mut block_signatures = 0;
    let address = hex::encode(&Sha256::digest(source_duty.consensus)[..20]);
    for height in 1..=f + 1 {
        let block: Value = serde_json::from_slice(
            &fs::read(public.join(format!("blocks/block-{height}.json"))).unwrap(),
        )
        .unwrap();
        let evidence = &block["block"]["evidence"]["evidence"];
        let count = if evidence.is_null() {
            0
        } else {
            evidence.as_array().unwrap().len()
        };
        assert_eq!(count, usize::from(height == r));
        if height == f || height == f + 1 {
            let signatures = block["block"]["last_commit"]["signatures"]
                .as_array()
                .unwrap();
            assert_eq!(signatures.len(), if height == f { 4 } else { 3 });
            let source_present = signatures.iter().any(|row| {
                row["validator_address"]
                    .as_str()
                    .is_some_and(|value| value.eq_ignore_ascii_case(&address))
            });
            assert_eq!(source_present, height == f);
        }
        let commit: Value = serde_json::from_slice(
            &fs::read(public.join(format!("blocks/commit-{height}.json"))).unwrap(),
        )
        .unwrap();
        block_signatures += commit["signed_header"]["commit"]["signatures"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|row| row["block_id_flag"] == 2)
            .count();
    }
    assert_eq!(block_signatures, 42);
    let independent = root.join("independent-public");
    super::p10::copy_public(&public, &independent, f + 1);
    let helper = std::path::PathBuf::from(std::env::var("CEC_S07_OBSERVER").unwrap());
    let g = initial.descriptor().nam_genesis();
    let trust = InitializationTrust {
        genesis: cec_nam::genesis::Trust {
            artifact: g.artifact_identity(),
            proof: g.context().proof,
            policy: g.context().policy,
        },
        descriptor: cec_ledger::descriptor_digest(initial.descriptor().bytes()),
    };
    let load = |path: &Path| {
        ApplicationGenesis::load_s07_component(
            &helper,
            &path.join("engine-genesis.json"),
            &path.join("blocks"),
            core.signed_genesis().engine_sha256(),
            initial.context().config,
            initial.descriptor().nam_artifacts(),
            &trust,
        )
        .unwrap()
    };
    let imported = load(&independent);
    let replay = VerifiedReplay::replay_until(
        &imported,
        &helper,
        &independent.join("engine-genesis.json"),
        &independent.join("blocks"),
        f,
        Instant::now() + Duration::from_secs(120),
    )
    .unwrap();
    let replayed = replay.ledger();
    assert_eq!(replayed.state_hash(), f_ledger.state_hash());
    assert_eq!(replayed.root(), f_ledger.root());
    assert_eq!(replayed.applied(), f_ledger.applied());
    assert_eq!(replayed.spends(), f_ledger.spends());
    assert_eq!(replayed.issued(), f_ledger.issued());
    assert_eq!(replayed.fees(), f_ledger.fees());
    assert_eq!(replayed.staking().unwrap().encode().unwrap(), f_staking);
    assert!(
        replayed
            .staking()
            .unwrap()
            .move_result(result.request)
            .unwrap()
            == &result
    );
    assert_eq!(
        replayed
            .staking()
            .unwrap()
            .move_activation(result.request)
            .unwrap(),
        Some(activation)
    );
    assert_eq!(
        replayed.staking().unwrap().authority_at(f).unwrap().len(),
        3
    );
    let mut pages = cec_ledger::paged_state::PagedLedger::import_genesis(
        &root.join("independent-pages"),
        imported.ledger(),
    )
    .unwrap();
    for block in replay.blocks() {
        let raw: Value = serde_json::from_slice(
            &fs::read(independent.join(format!("blocks/block-{}.json", block.height))).unwrap(),
        )
        .unwrap();
        let txs = &raw["block"]["data"]["txs"];
        let entries = if txs.is_null() {
            Vec::new()
        } else {
            txs.as_array()
                .unwrap()
                .iter()
                .map(|tx| cec_api::decode(tx.as_str().unwrap(), 1_048_576).unwrap())
                .collect::<Vec<_>>()
        };
        let native = replayed
            .staking()
            .unwrap()
            .finalized_native_input(block.height)
            .unwrap();
        let prepared = pages
            .prepare_with_native_context(
                &cec_crypto::NativeCrypto::new(),
                cec_ledger::BlockContext {
                    height: block.height,
                    time: block.consensus_time,
                    engine_hash: Some(block.block_hash),
                },
                &entries,
                &native,
            )
            .unwrap();
        assert_eq!(prepared.state_hash(), block.state_hash);
        pages.activate(&prepared).unwrap();
    }
    assert_eq!(pages.state_hash(), f_ledger.state_hash());
    assert_eq!(pages.staking().unwrap().encode().unwrap(), f_staking);
    let follow = replay
        .verify_follow_on_until(
            &imported,
            &helper,
            &independent.join("engine-genesis.json"),
            &independent.join("blocks"),
            Instant::now() + Duration::from_secs(120),
        )
        .unwrap();
    assert_eq!(follow.height, f + 1);
    assert_eq!(follow.state_hash, core.ledger.state_hash());
    let broken = root.join("missing-h1-reference");
    super::p10::copy_public(&independent, &broken, f + 1);
    fs::remove_file(broken.join(format!("blocks/block-{reference}.json"))).unwrap();
    let broken_genesis = load(&broken);
    let refusal = VerifiedReplay::replay_until(
        &broken_genesis,
        &helper,
        &broken.join("engine-genesis.json"),
        &broken.join("blocks"),
        f,
        Instant::now() + Duration::from_secs(120),
    )
    .err()
    .expect("required H+1 canonical reference must refuse genuine replay");
    let genesis: Value =
        serde_json::from_slice(&fs::read(public.join("engine-genesis.json")).unwrap()).unwrap();
    assert_eq!(
        genesis["consensus_params"]["evidence"]["max_age_num_blocks"],
        "100000"
    );
    assert_eq!(
        genesis["consensus_params"]["evidence"]["max_age_duration"],
        "172800000000000"
    );
    assert_eq!(
        genesis["consensus_params"]["evidence"]["max_bytes"],
        "1048576"
    );
    facts["native_evidence_params"] = genesis["consensus_params"]["evidence"].clone();
    facts["native_precommit_signatures"] = json!(block_signatures);
    facts["misconduct_signatures"] = json!(2);
    facts["authenticated_follow_on"] = json!(follow.height);
    facts["follow_on_post_state_hash"] = json!(hex::encode(follow.state_hash));
    facts["missing_reference_refusal"] = json!(format!("{refusal:?}"));
    facts["elapsed_ms"] = json!(started.elapsed().as_millis());
    assert_eq!(fs::read(root.join("F10-staking.bin")).unwrap(), f_staking);
    fs::write(
        root.join("result.json"),
        serde_json::to_vec_pretty(&facts).unwrap(),
    )
    .unwrap();
    eprintln!("S07_P11_RESULT {}", serde_json::to_string(&facts).unwrap());
    assert!(started.elapsed() < Duration::from_secs(600));
}
