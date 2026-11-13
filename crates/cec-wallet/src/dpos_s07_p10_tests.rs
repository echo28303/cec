//! P10 joins genuine late proof verification with a lawful mature ordinary exit.
//! Elapsed time and deliberate withholding are scripted COMPONENT assumptions.
use super::*;
use cec_abci::{genesis::ApplicationGenesis, observer::VerifiedReplay};
use cec_ledger::{InitializationTrust, staking::EvidenceDisposition};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Copy public native history only: no owner, key, writer or private journal.
pub(super) fn copy_public(source: &Path, destination: &Path, tip: u64) {
    fs::DirBuilder::new()
        .mode(0o700)
        .create(destination)
        .unwrap();
    fs::DirBuilder::new()
        .mode(0o700)
        .create(destination.join("blocks"))
        .unwrap();
    fs::copy(
        source.join("engine-genesis.json"),
        destination.join("engine-genesis.json"),
    )
    .unwrap();
    for height in 1..=tip {
        for kind in ["block", "commit"] {
            let name = format!("blocks/{kind}-{height}.json");
            fs::copy(source.join(&name), destination.join(name)).unwrap();
        }
    }
    for height in 1..=tip + 1 {
        let name = format!("blocks/validators-{height}.json");
        fs::copy(source.join(&name), destination.join(name)).unwrap();
    }
}

/// A collector-only failure after confirmed finance must not create replacement
/// actions. This reads this slice's new public history and creates fresh pages;
/// it never opens the source owner, identity, guard, journal or writer database.
#[test]
#[ignore = "P10 exact fresh-history observation continuation; zero new owner proofs/signatures/writers"]
fn retained_p10_public_completion() {
    run_retained_public_completion(false);
}

/// Reconcile a completed fresh B05/P10 financial path after a public collector
/// failure. This path never opens the source owner, writers, keys or signer.
pub(super) fn run_retained_public_completion(current: bool) {
    use cec_core::{
        certificate::{Receipt, ReceiptProfile},
        wire::Reader,
    };
    let started = Instant::now();
    let parent = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(if current {
            "../../.local/dpos-b05/offline-timing"
        } else {
            "../../.local/s07-p10"
        })
        .canonicalize()
        .unwrap();
    let source = std::path::PathBuf::from(
        std::env::var(if current {
            "CEC_B05_OBSERVE_SOURCE"
        } else {
            "CEC_S07_P10_OBSERVE_SOURCE"
        })
        .expect("exact fresh financial source required"),
    )
    .canonicalize()
    .unwrap();
    assert_eq!(source.parent().unwrap(), parent);
    assert!(
        source
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("joined-")
    );
    if current {
        let selection: Value = serde_json::from_slice(
            &fs::read(
                Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("../../.local/dpos-b05-f1/timing-selection.json"),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(selection["purpose"], "timing");
        assert_eq!(Path::new(selection["root"].as_str().unwrap()), source);
        assert_eq!(selection["saved_seeds_are_not_restart_authority"], true);
    }
    let mut nonce = [0; 16];
    rand_core::OsRng.fill_bytes(&mut nonce);
    let root = parent.join(format!("observation-{}", hex::encode(nonce)));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    eprintln!(
        "S07_P10 public-only source={} root={}",
        source.display(),
        root.display()
    );
    let core = Core::observe_s07_p10(&source, &root);
    assert!(core.writers.is_empty());
    assert_eq!(core.proof_count, 0);
    let r = core.ledger.height();
    assert_eq!(r, 11);
    let state = core.ledger.staking().unwrap();
    let block: Value = serde_json::from_slice(
        &fs::read(source.join(format!("signed-public/blocks/block-{r}.json"))).unwrap(),
    )
    .unwrap();
    let txs = block["block"]["data"]["txs"].as_array().unwrap();
    assert_eq!(txs.len(), 1);
    let encoded = cec_api::decode(txs[0].as_str().unwrap(), 1_048_576).unwrap();
    let mut framed = Reader::new(&encoded, 1_048_576).unwrap();
    let raw = framed.bytes(1_048_576).unwrap();
    framed.finish().unwrap();
    let receipt = Receipt::decode_selected(
        raw,
        &core.ledger.context(),
        &core.ledger.cec_roster_at(r).unwrap(),
        1_048_576,
        ReceiptProfile::Nam,
    )
    .unwrap();
    let receipt_signatures = receipt.reserve.certificate().signature_count()
        + receipt.publish.certificate().signature_count();
    let candidate = Candidate::decode(receipt.payment).unwrap();
    let cec_nam::operation::Kind::DposClaim { statement } = &candidate.body.kind else {
        panic!("genuine Redeem required");
    };
    let statement = cec_nam::dpos::Statement::decode(statement).unwrap();
    assert!(statement.action == Action::Redeem);
    assert!(statement.inputs[0].class == Class::Resolved);
    assert!(statement.outputs[0].1.class == Class::Mature);
    let result = state.result(statement.inputs[0].target_lineage).unwrap();
    assert_eq!(result.effective_height, 7);
    assert_eq!(
        result.metadata.maturity_seconds,
        statement.inputs[0].maturity_seconds
    );
    let net = statement.inputs[0].units.units().unwrap();
    let carry = statement.outputs[0].1.units.units().unwrap();
    assert_eq!(net.get(), statement.payout_atoms * dpos::Q + carry.get());
    assert_eq!(core.ledger.applied()[&candidate.identity().unwrap()].0, r);
    for nf in &statement.nullifiers {
        assert!(state.claim_spent(nf.bytes()));
    }
    assert_eq!(state.evidence_verdicts().len(), 1);
    let row = &state.evidence_verdicts()[0];
    assert_eq!(row.finalized_height, r);
    assert_eq!(row.verdict.disposition, EvidenceDisposition::VerifiedLate);
    assert!(!row.verdict.engine_expired);
    assert!(state.serious_events().is_empty() && state.penalty_outflows().is_empty());
    assert_eq!(state.locked_treasury(), Units::ZERO);
    assert!(state.monetary_assessment(result.metadata.pool).is_none());
    let records = fs::read_dir(source.join("signed-public"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| {
            p.file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with("retained-evidence-")
        })
        .collect::<Vec<_>>();
    assert_eq!(records.len(), 1);
    let materialized: Value = serde_json::from_slice(&fs::read(&records[0]).unwrap()).unwrap();
    assert_eq!(
        materialized["identity_hex"],
        hex::encode(row.verdict.identity)
    );
    assert_eq!(materialized["materialized_height"], 4);
    assert_eq!(materialized["proof_signature_count"], 2);
    assert_eq!(
        materialized["identity_hex"],
        digest(&hex::decode(materialized["raw_evidence_hex"].as_str().unwrap()).unwrap())
    );
    let reference = row.verdict.reference_height;
    assert_eq!(reference, 3);
    let config = state.config();
    assert_eq!(config.authority_continuity(), current);
    assert_eq!(state.funded_fee_atoms(), 0);
    assert_eq!(core.ledger.fees(), 0);
    let funded: u128 = (1..=r)
        .map(|h| u128::from(state.funding_record(h).unwrap().reward_atoms))
        .sum();
    assert_eq!(funded, state.funded_subsidy_atoms());
    assert_eq!(core.ledger.issued() - core.initial.issued(), funded);
    core.conservation();
    let report = json!({"scope":"genuine offline financial/evidence integration; public-only completion after collector failure",
        "reused_financial_prefix":if current {
            "selected fresh B05 source completed R/retry/payout/confirmation and H12; original failed invocation remains FAIL"
        } else {
            "joined-01.log completed R/retry/payout/confirmation and H12; whole initial test remains FAIL"
        },
        "new_owner_proofs":0,"new_signatures":0,"new_writers":0,"profile":hex::encode(config.local_profile),
        "reference_height":reference,"reference_seconds":row.verdict.reference_seconds,"reference_nanos":row.verdict.reference_nanos,
        "cec_deadline_seconds":row.verdict.reference_seconds+config.evidence_seconds,"materialized":materialized,
        "E":result.effective_height,"E_seconds":result.effective_seconds,"E_nanos":result.effective_nanos,
        "exit_result_identity":hex::encode(result.identity().unwrap()),"lineage":hex::encode(result.metadata.target_lineage),
        "stored_liability_deadline":result.liability_deadline,"stored_maturity":result.metadata.maturity_seconds.to_string(),
        "R":r,"R_seconds":state.seconds(),"R_nanos":state.nanos(),"native_signed_blocks":12,
        "evidence":serde_json::to_value(&row.verdict).unwrap(),"payout_atoms":statement.payout_atoms,
        "carry_quanta":carry.get().to_string(),"net_quanta":net.get().to_string(),"treasury_quanta":0,
        "fees_atoms":0,"funded_subsidy_atoms_at_R":funded.to_string(),"reused_owner_action_proofs":5,
        "reused_stage_interruption_height":r,"additional_evidence_signatures_in_original":2,
        "redeem_receipt_signatures":receipt_signatures,"accounting_at_R":core.public_accounting(),
        "redeem_transaction":hex::encode(candidate.identity().unwrap())});
    finish_public_history(
        &root,
        &source.join("signed-public"),
        &core,
        &core.ledger,
        None,
        report,
        started,
    );
}

#[test]
#[ignore = "P10 fresh genuine signed evidence/owner/writer integration; primary owns execution"]
fn genuine_first_late_evidence_and_mature_redeem() {
    run_first_late_evidence_and_mature_redeem(false);
}

/// Reuse the owner/proof/accounting construction, not a retained instance.
/// B05 selects current authority continuity and the real ABCI writer callback.
pub(super) fn run_first_late_evidence_and_mature_redeem(current: bool) {
    run_first_late_selected(current, 0);
}

pub(super) fn resume_f1_timing_h2() {
    run_first_late_selected(true, 2);
}

pub(super) fn resume_f1_timing_h6() {
    run_first_late_selected(true, 6);
}

fn run_first_late_selected(current: bool, resume_height: u64) {
    assert!(matches!(resume_height, 0 | 2 | 6));
    let resume = resume_height > 0;
    let started = Instant::now();
    let parent = Path::new(env!("CARGO_MANIFEST_DIR")).join(if current {
        "../../.local/dpos-b05/offline-timing"
    } else {
        "../../.local/s07-p10"
    });
    assert!(parent.is_dir(), "explicit P10 execution directory required");
    let root = if resume {
        let selection: Value = serde_json::from_slice(
            &fs::read(
                Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("../../.local/dpos-b05-f1/timing-selection.json"),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(selection["purpose"], "timing");
        let root = std::path::PathBuf::from(selection["root"].as_str().unwrap());
        assert_eq!(root.parent().unwrap(), parent.canonicalize().unwrap());
        root
    } else if current {
        fixture::select_b05_f1_root("timing")
    } else {
        let mut nonce = [0; 16];
        rand_core::OsRng.fill_bytes(&mut nonce);
        let root = parent
            .canonicalize()
            .unwrap()
            .join(format!("joined-{}", hex::encode(nonce)));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        root
    };
    eprintln!(
        "S07_P10 retained {} root={} budget_seconds=600",
        if resume {
            "same-instance continuation"
        } else {
            "fresh"
        },
        root.display()
    );
    let mut seeds = [[0; 32]; 3];
    if resume {
        for (index, seed) in seeds.iter_mut().enumerate() {
            *seed = fs::read(root.join(format!("financial-owner-{index}.seed")))
                .unwrap()
                .as_slice()
                .try_into()
                .unwrap();
        }
    } else {
        for seed in &mut seeds {
            rand_core::OsRng.fill_bytes(seed);
        }
    }
    if current && !resume {
        for (index, seed) in seeds.iter().enumerate() {
            fixture::retain_b05_private(&root.join(format!("financial-owner-{index}.seed")), seed);
        }
    }
    let [owner_secret, unused_liquid_owner, operator] =
        seeds.map(|s| crate::nam_spending_secret(&s).unwrap());
    if current {
        for (index, secret) in [owner_secret, unused_liquid_owner, operator]
            .iter()
            .enumerate()
        {
            let seed: [u8; 32] = fs::read(root.join(format!("financial-owner-{index}.seed")))
                .unwrap()
                .as_slice()
                .try_into()
                .unwrap();
            assert!(crate::nam_spending_secret(&seed).unwrap() == *secret);
        }
    }
    let mut core = if resume_height == 6 {
        Core::resume_b05_f1_timing_h6(&root)
    } else if resume {
        Core::resume_b05_f1_timing_h2(&root)
    } else if current {
        Core::new_b05(&root, owner_secret, unused_liquid_owner, operator)
    } else {
        Core::new_s07_p3(&root, owner_secret, unused_liquid_owner, operator)
    };
    let initial = core.initial.clone();
    let source = core.own_pool;
    let mut store = if resume {
        from_engine(
            IndexedStore::component_reopen(&root.join("owner"), context(&initial), [51; 32])
                .unwrap(),
        )
    } else {
        fresh(&root.join("owner"), &initial, seeds[0])
    };
    let config = initial.staking().unwrap().config();
    assert_eq!(
        config.local_profile,
        if current {
            cec_ledger::staking::authority_continuity_profile()
        } else {
            cec_ledger::staking::s07_profile()
        }
    );
    assert_eq!(
        (
            config.epoch_blocks(),
            config.evidence_seconds,
            config.unbonding_seconds
        ),
        (5, 6 * 86400, 7 * 86400)
    );
    assert!(!initial.descriptor().network_admission_allowed());
    if !resume {
        core.apply(None);
    } // H1
    let entitlement = initial
        .descriptor()
        .nam_genesis()
        .partition()
        .entitlements()
        .iter()
        .find(|e| e.pool == source && e.owner == owner(owner_secret) && e.role == Role::Delegation)
        .unwrap()
        .identity;
    let adopted = if resume {
        let plans = store.dpos_plans().unwrap();
        assert_eq!(
            plans.len(),
            2,
            "exact Adopt and original RequestExit plans required"
        );
        let selected = plans
            .into_iter()
            .find(|p| p.public().unwrap().action == Action::Adopt)
            .unwrap();
        let candidate = store.dpos_candidate(&selected.id).unwrap().unwrap();
        let raw = cec_api::decode(&candidate.bytes, 1_048_576).unwrap();
        let candidate = Candidate::decode(&raw).unwrap();
        assert_eq!(core.ledger.applied()[&candidate.identity().unwrap()].0, 2);
        assert_eq!(selected.public().unwrap().entitlement, entitlement);
        selected
    } else {
        let state = core.ledger.staking().unwrap();
        let adoption = Witness::adoption(
            state.binding(),
            state.checkpoint(),
            entitlement,
            owner_secret.field(),
            state.initial_metadata(entitlement).unwrap(),
            initial.descriptor().nam_context().identity(),
            FieldBytes::new(core.ledger.root()).unwrap(),
        )
        .unwrap();
        commit(&mut core, &mut store, &adoption)
    }; // Original H2 adoption is never repeated.
    let active = claim(&mut store, &adopted, 0);
    // Historical H3 duty begins with the adopted, funded origin still bonded.
    let reference = 3;
    if resume_height < 6 {
        assert_eq!(core.ledger.height() + 1, reference);
    }
    assert!(active.metadata.class == Class::Active);
    assert_eq!(active.metadata.exposures[0].history, entitlement);
    if resume_height < 6 {
        assert!(assets(&core, &active.metadata) > Units::ZERO);
    }
    let source_power = core
        .ledger
        .staking()
        .unwrap()
        .authority_at(reference)
        .unwrap()
        .into_iter()
        .find(|p| p.pool == source)
        .unwrap();
    assert!(source_power.power > 0);
    let requested = if resume {
        let selected = store
            .dpos_plans()
            .unwrap()
            .into_iter()
            .find(|p| p.public().unwrap().action == Action::RequestExit)
            .unwrap();
        let statement = selected.public().unwrap();
        assert_eq!(statement.inputs.len(), 1);
        assert!(statement.inputs[0] == active.metadata);
        if resume_height == 2 {
            assert_eq!(
                statement.checkpoint,
                core.ledger.staking().unwrap().checkpoint()
            );
        }
        let retained = store.dpos_candidate(&selected.id).unwrap().unwrap();
        let bytes = cec_api::decode(&retained.bytes, 1_048_576).unwrap();
        let candidate = Candidate::decode(&bytes).unwrap();
        assert_eq!(retained.id, candidate.identity().unwrap());
        assert!(
            fs::read(root.join(format!("owner-candidate-{}.bin", hex::encode(retained.id))))
                .unwrap()
                == bytes
        );
        let cec_nam::operation::Kind::DposClaim { statement: encoded } = &candidate.body.kind
        else {
            panic!("original owner request required")
        };
        assert!(*encoded == statement.encode().unwrap());
        if resume_height == 6 {
            assert_eq!(
                core.ledger.applied()[&retained.id].0,
                3,
                "the original RequestExit already owns signed H3; never resubmit it"
            );
            assert_eq!(
                store
                    .dpos_status(&selected.id)
                    .unwrap()
                    .confirmed
                    .unwrap()
                    .0,
                3
            );
        } else {
            core.ledger
                .verify_payment(&cec_crypto::NativeCrypto::new(), &bytes)
                .unwrap();
            assert!(!core.ledger.applied().contains_key(&retained.id));
            let mut statuses = Vec::new();
            for (index, writer) in core.writers.iter().enumerate() {
                let status = writer.financial_candidate_status(retained.id).unwrap();
                statuses.push(
                    json!({"writer":index,"sequence":writer.status().unwrap().durable_sequence,
                "original_candidate":hex::encode(retained.id),"payment_known":status.payment_known,
                "fact_known":status.fact_known,"restriction_count":status.restriction_count}),
                );
            }
            fixture::retain_b05_private(
                &root.join("continuation-original-request-status.json"),
                &serde_json::to_vec(&statuses).unwrap(),
            );
            // Exact original candidate only: reserve/publish reuse any original
            // durable intent/vote rather than creating a competing payment.
            core.apply(Some(&candidate));
            confirm(&mut core, &mut store, &selected, &candidate);
        }
        selected
    } else {
        let request_exit = continuation(
            &core,
            owner_secret,
            active.clone(),
            Action::RequestExit,
            Some(active.metadata.units.units().unwrap().get()),
        );
        commit(&mut core, &mut store, &request_exit)
    }; // H3
    let reserved = claim(&mut store, &requested, 0);
    let request = reserved.metadata.reservation;
    assert!(core.ledger.staking().unwrap().result(request).is_none());
    if resume_height < 6 {
        core.apply(None);
    } // H4 already retained for H6.
    let materialized = if resume_height == 6 {
        // The original proof was signed once at H4 and retained before H5.
        // Reload its exact response; the resumed worker verifies the same raw
        // native proof and anchor without invoking its materializer again.
        serde_json::from_slice(&fs::read(root.join("driver-decisions/0006-response.json")).unwrap())
            .unwrap()
    } else {
        core.materialize_signed_evidence(SignedEvidence {
            case: "duplicate_vote",
            reference_height: reference,
            conflicting_height: reference,
            duplicate_consensus: Some(source_power.consensus),
        })
    };
    assert_eq!(materialized["op"], "materialize_evidence");
    assert_eq!(materialized["materialized_height"], 4);
    assert_eq!(materialized["reference_height"], reference);
    assert_eq!(materialized["proof_signature_count"], 2);
    let proof_bytes = hex::decode(materialized["raw_evidence_hex"].as_str().unwrap()).unwrap();
    let evidence_identity = digest(&proof_bytes);
    assert_eq!(materialized["identity_hex"], evidence_identity);
    let native_hash: [u8; 32] =
        hex::decode(materialized["native_evidence_hash_hex"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
    let retained_path = root.join(format!(
        "signed-public/retained-evidence-{}.json",
        hex::encode(native_hash)
    ));
    let retained_before = fs::read(&retained_path).unwrap();
    if resume_height == 6 {
        let saved: Value = serde_json::from_slice(&retained_before).unwrap();
        assert!(
            saved == materialized,
            "original materialized proof bytes and metadata must be unchanged"
        );
    }

    let ref_seconds = materialized["reference_seconds"].as_u64().unwrap();
    let ref_nanos = materialized["reference_nanos"].as_u64().unwrap();
    let cec_deadline = ref_seconds + config.evidence_seconds;
    assert!(
        (
            materialized["materialized_seconds"].as_u64().unwrap(),
            materialized["materialized_nanos"].as_u64().unwrap()
        ) < (cec_deadline, ref_nanos)
    );
    let engine_genesis: Value =
        serde_json::from_slice(&fs::read(root.join("signed-public/engine-genesis.json")).unwrap())
            .unwrap();
    let generated = &engine_genesis["consensus_params"]["evidence"];
    let generated_number = |name: &str| generated[name].as_str().unwrap().parse::<u64>().unwrap();
    let params = &materialized["native_evidence_params"];
    assert_eq!(
        params["max_age_num_blocks"],
        generated_number("max_age_num_blocks")
    );
    assert_eq!(
        params["max_age_duration_nanos"],
        generated_number("max_age_duration")
    );
    assert_eq!(params["max_bytes"], generated_number("max_bytes"));
    assert_eq!(params["max_age_num_blocks"], 100_000);
    assert_eq!(
        params["max_age_duration_nanos"],
        48 * 3600 * 1_000_000_000u64
    );
    // Consume the actual result, without substituting PR01-H move settlement.
    while core.ledger.staking().unwrap().result(request).is_none() {
        assert!(
            core.ledger.height() < 12,
            "ordinary exit must settle in the existing schedule"
        );
        core.apply(None);
    }
    let result = core
        .ledger
        .staking()
        .unwrap()
        .result(request)
        .unwrap()
        .clone();
    let effective = result.effective_height;
    assert_eq!(effective, 7);
    assert_eq!(result.request, request);
    assert_eq!(result.metadata.target_lineage, request);
    assert_eq!(result.metadata.exposures, active.metadata.exposures);
    assert_eq!(
        result.metadata.maturity_seconds,
        u128::from(
            result.effective_seconds
                + config.unbonding_seconds
                + u64::from(result.effective_nanos > 0)
        )
    );
    assert_eq!(
        result.liability_deadline,
        result.effective_seconds + config.evidence_seconds
    );
    assert!(reference < effective);
    let original_result_id = result.identity().unwrap();
    let exited = realize_exit(&mut core, &mut store, owner_secret, reserved); // H8
    assert!(exited.metadata == result.metadata);
    assert!(
        core.ledger
            .staking()
            .unwrap()
            .closure_metadata(&exited.metadata)
            .is_err()
    );
    let maturity = u64::try_from(exited.metadata.maturity_seconds).unwrap();
    let issued_before_jump = core.ledger.issued();
    core.apply_signed_at(None, maturity, 123, None, false); // H9: real mature predecessor, one reward only.
    let jump_height = core.ledger.height();
    assert_eq!(
        core.ledger.issued() - issued_before_jump,
        u128::from(
            core.ledger
                .staking()
                .unwrap()
                .funding_record(jump_height)
                .unwrap()
                .reward_atoms
        )
    );
    let net = assets(&core, &exited.metadata);
    let mut joined = Value::Null;
    let mut r = 0;
    let mut redeem_tx = [0; 32];
    let (payout_atoms, carry) = finish_exit_with_redeem(
        &mut core,
        &mut store,
        owner_secret,
        exited,
        |core, candidate| {
            // Settle was genuinely prepared from H9, accepted at H10. Redeem
            // retains that Resolved lineage; the next block ingests evidence first.
            r = core.ledger.height() + 1;
            redeem_tx = candidate.identity().unwrap();
            let before = core.ledger.clone();
            let stock_before = current_assets(core);
            let time = before.block_context().time.unwrap();
            assert!(
                (u64::try_from(time.seconds).unwrap(), u64::from(time.nanos))
                    > (cec_deadline, ref_nanos)
            );
            assert!(before.staking().unwrap().evidence_verdicts().is_empty());
            assert!(before.staking().unwrap().serious_events().is_empty());
            joined = core.apply_signed_retained_at(
                candidate,
                u64::try_from(time.seconds).unwrap() + if current { 12 } else { 1 },
                time.nanos,
                native_hash,
                true,
            );
            let state = core.ledger.staking().unwrap();
            let reward = state.funding_record(r).unwrap().reward_atoms;
            let expected_atoms = net.atoms_and_carry().0;
            assert_eq!(core.ledger.issued() - before.issued(), u128::from(reward));
            assert_eq!(
                current_assets(core) + u128::from(expected_atoms) * u128::from(dpos::Q),
                stock_before + u128::from(reward) * u128::from(dpos::Q)
            );
            assert_eq!(core.ledger.fees(), before.fees());
            assert_eq!(core.ledger.applied().len(), before.applied().len() + 1);
            assert_eq!(
                state.locked_treasury(),
                before.staking().unwrap().locked_treasury()
            );
            for writer in &core.writers {
                assert_eq!(
                    writer.snapshot().unwrap().state_hash(),
                    core.ledger.state_hash()
                );
                assert!(writer.checkpoint_record(r).unwrap().unwrap().committed);
            }
        },
    );
    assert_eq!(r, 11);
    let state = core.ledger.staking().unwrap();
    assert!(state.result(request).unwrap() == &result);
    assert_eq!(
        state.result(request).unwrap().identity().unwrap(),
        original_result_id
    );
    assert_eq!(
        payout_atoms * dpos::Q + carry.metadata.units.units().unwrap().get(),
        net.get()
    );
    assert!(payout_atoms > 0);
    assert_eq!(state.evidence_verdicts().len(), 1);
    let row = state.evidence_verdicts()[0].clone();
    assert_eq!(row.finalized_height, r);
    assert_eq!(hex::encode(row.verdict.identity), evidence_identity);
    assert_eq!(row.verdict.category, Some(EvidenceCategory::DuplicateVote));
    assert_eq!(row.verdict.disposition, EvidenceDisposition::VerifiedLate);
    assert!(!row.verdict.engine_expired);
    assert_eq!(row.verdict.reference_height, reference);
    assert_eq!(
        (
            row.verdict.reference_seconds,
            u64::from(row.verdict.reference_nanos)
        ),
        (ref_seconds, ref_nanos)
    );
    assert_eq!(row.verdict.offenders.len(), 1);
    assert_eq!(row.verdict.offenders[0].consensus, source_power.consensus);
    assert_eq!(row.verdict.offenders[0].power, source_power.power);
    assert_eq!(row.verdict.offenders[0].attribution_height, reference);
    assert!(state.serious_events().is_empty());
    assert!(
        !state.is_tombstoned(source) && !state.consensus_key_tombstoned(source_power.consensus)
    );
    assert!(state.monetary_assessment(source).is_none());
    assert!(state.penalty_outflows().is_empty());
    assert_eq!(state.locked_treasury(), Units::ZERO);
    assert_eq!(
        state.evidence_status(),
        cec_ledger::staking::EvidenceStatus::Complete
    );
    assert_eq!(state.authority_at(r + 1).unwrap().len(), 4);
    assert!(state.terminal_halt().is_none());
    let age = &joined["native_age_context"][0];
    assert_eq!(age["predecessor_height"], r - 1);
    assert_eq!(age["reference_height"], reference);
    assert_eq!(age["age_blocks"], r - 1 - reference);
    assert!(age["age_blocks"].as_u64().unwrap() <= params["max_age_num_blocks"].as_u64().unwrap());
    assert!(
        age["age_duration_nanos"].as_u64().unwrap()
            > params["max_age_duration_nanos"].as_u64().unwrap()
    );
    assert_eq!(age["engine_expired"], false);
    assert_eq!(
        joined["native_evidence"][0]["verification"]["raw_evidence_hex"],
        materialized["raw_evidence_hex"]
    );
    assert_eq!(fs::read(&retained_path).unwrap(), retained_before);
    let r_ledger = core.ledger.clone();
    let r_accounting = core.public_accounting();
    core.apply(None); // signed R+1 authenticates R's application result.
    core.finish_signed();
    assert_eq!(core.proof_count, 5);
    assert_eq!(core.ledger.applied().len(), 5);
    assert_eq!(core.ledger.fees(), 0);
    let tip = core.ledger.height();
    let funded: u128 = (1..=tip)
        .map(|h| {
            u128::from(
                core.ledger
                    .staking()
                    .unwrap()
                    .funding_record(h)
                    .unwrap()
                    .reward_atoms,
            )
        })
        .sum();
    assert_eq!(core.ledger.issued() - initial.issued(), funded);
    assert_eq!(
        core.ledger.staking().unwrap().funded_subsidy_atoms(),
        funded
    );
    assert_eq!(core.ledger.staking().unwrap().funded_fee_atoms(), 0);
    core.conservation();

    let report = json!({"scope":"genuine offline first late evidence + ordinary mature Redeem", "profile":hex::encode(config.local_profile),
        "reference_height":reference,"reference_seconds":ref_seconds,"reference_nanos":ref_nanos,"cec_deadline_seconds":cec_deadline,
        "materialized":materialized,"E":effective,"E_seconds":result.effective_seconds,"E_nanos":result.effective_nanos,
        "exit_result_identity":hex::encode(original_result_id),"lineage":hex::encode(result.metadata.target_lineage),
        "stored_liability_deadline":result.liability_deadline,"stored_maturity":maturity,"mature_jump_height":jump_height,
        "R":r,"R_seconds":r_ledger.staking().unwrap().seconds(),"R_nanos":r_ledger.staking().unwrap().nanos(),
        "evidence":serde_json::to_value(&row.verdict).unwrap(),"payout_atoms":payout_atoms,"carry_quanta":carry.metadata.units.get().to_string(),
        "net_quanta":net.get().to_string(),"treasury_quanta":0,"fees_atoms":0,"funded_subsidy_atoms":funded.to_string(),
        "owner_action_proofs":core.proof_count,"native_signed_blocks":tip,"additional_evidence_signatures":2,
        "stage_interruption_height":r,"exact_same_writer_retry":true,"independent_replay_height":r,
        "accounting_at_R":r_accounting,"redeem_transaction":hex::encode(redeem_tx),
        "elapsed_ms":started.elapsed().as_millis()});
    let mut report = report;
    report["authority_continuity"] = json!(current);
    report["same_instance_continuation_from_height"] = json!(resume_height);
    report["reused_owner_proofs"] = json!(if resume { 2 } else { 0 });
    report["real_finalize_commit"] = json!(current);
    report["scripted_component_time_jump"] = json!(true);
    report["ordinary_block_interval_ms"] = json!(if current { 12000 } else { 1000 });
    fs::write(
        root.join("financial-result.json"),
        serde_json::to_vec_pretty(&report).unwrap(),
    )
    .unwrap();
    finish_public_history(
        &root,
        &root.join("signed-public"),
        &core,
        &r_ledger,
        Some(core.ledger.state_hash()),
        report,
        started,
    );
}

/// Public-only completion shared by the fresh journey and its affected collector
/// retry. Expected R is itself reconstructed from genuine signed history; the
/// copied history must independently reproduce every byte of that application cut.
fn finish_public_history(
    root: &Path,
    public: &Path,
    core: &Core,
    r_ledger: &cec_ledger::Ledger,
    expected_follow: Option<[u8; 32]>,
    mut report: Value,
    started: Instant,
) {
    let r = report["R"].as_u64().unwrap();
    let tip = report["native_signed_blocks"].as_u64().unwrap();
    let reference = report["reference_height"].as_u64().unwrap();
    let initial = core.initial.clone();
    let retained_path = public.join(format!(
        "retained-evidence-{}.json",
        report["materialized"]["native_evidence_hash_hex"]
            .as_str()
            .unwrap()
    ));
    let retained_before = fs::read(&retained_path).unwrap();
    let independent = root.join("independent-public");
    copy_public(public, &independent, tip);
    let mut block_signatures = 0;
    for h in 1..=tip {
        let block: Value = serde_json::from_slice(
            &fs::read(public.join(format!("blocks/block-{h}.json"))).unwrap(),
        )
        .unwrap();
        let evidence = &block["block"]["evidence"]["evidence"];
        let count = if evidence.is_null() {
            0
        } else {
            evidence.as_array().expect("array or null evidence").len()
        };
        assert_eq!(count, usize::from(h == r));
        let commit: Value = serde_json::from_slice(
            &fs::read(public.join(format!("blocks/commit-{h}.json"))).unwrap(),
        )
        .unwrap();
        block_signatures += commit["signed_header"]["commit"]["signatures"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|sig| {
                sig["block_id_flag"] == 2
                    && sig["signature"].as_str().is_some_and(|s| !s.is_empty())
            })
            .count();
    }
    assert_eq!(block_signatures, usize::try_from(tip).unwrap() * 4);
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
    let load = if initial.descriptor().dpos_authority_continuity() {
        ApplicationGenesis::load_authority_continuity_component
    } else {
        ApplicationGenesis::load_s07_component
    };
    let independent_genesis = load(
        &helper,
        &independent.join("engine-genesis.json"),
        &independent.join("blocks"),
        core.signed_genesis().engine_sha256(),
        initial.context().config,
        initial.descriptor().nam_artifacts(),
        &trust,
    )
    .unwrap();
    let replay = VerifiedReplay::replay_until(
        &independent_genesis,
        &helper,
        &independent.join("engine-genesis.json"),
        &independent.join("blocks"),
        r,
        Instant::now() + Duration::from_secs(120),
    )
    .unwrap();
    let reproduced = replay.ledger();
    assert_eq!(reproduced.state_hash(), r_ledger.state_hash());
    assert_eq!(reproduced.root(), r_ledger.root());
    assert_eq!(reproduced.tree_size(), r_ledger.tree_size());
    assert_eq!(reproduced.spends(), r_ledger.spends());
    assert_eq!(reproduced.applied(), r_ledger.applied());
    assert_eq!(reproduced.issued(), r_ledger.issued());
    assert_eq!(reproduced.fees(), r_ledger.fees());
    assert_eq!(
        reproduced.staking().unwrap().encode().unwrap(),
        r_ledger.staking().unwrap().encode().unwrap()
    );
    let follow = replay
        .verify_follow_on_until(
            &independent_genesis,
            &helper,
            &independent.join("engine-genesis.json"),
            &independent.join("blocks"),
            Instant::now() + Duration::from_secs(120),
        )
        .unwrap();
    assert_eq!(follow.height, r + 1);
    if let Some(expected) = expected_follow {
        assert_eq!(follow.state_hash, expected);
    }
    let prior = replay
        .blocks()
        .iter()
        .find(|b| b.height == r - 1)
        .unwrap()
        .consensus_time
        .unwrap();
    let verdict = &reproduced.staking().unwrap().evidence_verdicts()[0].verdict;
    let duration_nanos = (i128::from(prior.seconds) - i128::from(verdict.reference_seconds))
        * 1_000_000_000
        + i128::from(prior.nanos)
        - i128::from(verdict.reference_nanos);
    let params = &report["materialized"]["native_evidence_params"];
    assert!(duration_nanos > i128::from(params["max_age_duration_nanos"].as_u64().unwrap()));
    assert!(r - 1 - reference <= params["max_age_num_blocks"].as_u64().unwrap());
    assert!(!verdict.engine_expired);
    report["native_age"] = json!({"predecessor_height":r-1,"predecessor_seconds":prior.seconds,
        "predecessor_nanos":prior.nanos,"reference_height":reference,"reference_seconds":verdict.reference_seconds,
        "reference_nanos":verdict.reference_nanos,"age_blocks":r-1-reference,
        "age_duration_nanos":duration_nanos.to_string(),"engine_expired":verdict.engine_expired,"native_evidence_params":params});
    report["native_precommit_signatures"] = json!(block_signatures);
    report["authenticated_follow_on"] = json!(follow.height);
    report["follow_on_state_hash"] = json!(hex::encode(follow.state_hash));
    report["R_state_hash"] = json!(hex::encode(reproduced.state_hash()));
    report["R_tree_root"] = json!(hex::encode(reproduced.root()));
    report["R_tree_size"] = json!(reproduced.tree_size());
    let broken = root.join("missing-evidence-history");
    copy_public(&independent, &broken, tip);
    // Exported rosters are reconstructed from signed updates and can be absent;
    // the canonical offense/reference block is an actual required dependency.
    fs::remove_file(broken.join(format!("blocks/block-{reference}.json"))).unwrap();
    let broken_genesis = load(
        &helper,
        &broken.join("engine-genesis.json"),
        &broken.join("blocks"),
        core.signed_genesis().engine_sha256(),
        initial.context().config,
        initial.descriptor().nam_artifacts(),
        &trust,
    )
    .unwrap();
    let refusal = VerifiedReplay::replay_until(
        &broken_genesis,
        &helper,
        &broken.join("engine-genesis.json"),
        &broken.join("blocks"),
        r,
        Instant::now() + Duration::from_secs(120),
    )
    .err()
    .expect("missing historical duty cannot establish evidence or payout authority");
    assert_eq!(fs::read(&retained_path).unwrap(), retained_before);
    report["missing_history_refusal"] = json!(format!("{refusal:?}"));
    report["elapsed_ms"] = json!(started.elapsed().as_millis());
    fs::write(
        root.join("result.json"),
        serde_json::to_vec_pretty(&report).unwrap(),
    )
    .unwrap();
    eprintln!("S07_P10_RESULT {}", serde_json::to_string(&report).unwrap());
    assert!(started.elapsed() < Duration::from_secs(600));
}
