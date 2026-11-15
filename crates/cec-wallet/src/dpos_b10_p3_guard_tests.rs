//! Genuine, stopped P3 evaluator regressions. These disposable component keys
//! sign only one NoExpiration financial original; markers never obtain votes.
#![allow(dead_code, unused_imports)]
use cec_core::{
    certificate::{Certificate, Receipt, ReceiptProfile, Vote},
    pndr_dpos_b10_p3_binding as selected,
    wire::{Phase, put_bytes},
};
use cec_crypto::NativeCrypto;
use cec_ledger::{BlockContext, ConsensusTime, LedgerError};
use cec_nam::{
    note::{FieldBytes, NATIVE},
    operation::{AdmissionPolicy, Candidate, Kind},
    proof::TransferKind,
};
use ed25519_dalek::{Signer, SigningKey};
use rand_core::RngCore;
use serde_json::json;
use std::{
    fs,
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    time::{Instant, SystemTime, UNIX_EPOCH},
};
#[path = "../../cec-store/tests/nam/fixture.rs"]
mod base;
mod financial {
    use super::base::*;
    use cec_core::{certificate::Roster, handover::Capacity};
    use cec_store::VoteOutcome;
    include!("../../cec-store/tests/nam/financial_fixture.rs");
}
struct Disposable(PathBuf);
impl Drop for Disposable {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!("retained P3 focused guard fixture: {}", self.0.display());
        } else {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }
}
fn save(root: &Path, name: &str, bytes: &[u8]) {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(root.join(name))
        .unwrap();
    file.write_all(bytes).unwrap();
    file.sync_all().unwrap();
    fs::File::open(root).unwrap().sync_all().unwrap();
}
fn issuer_sign(root: &Path, name: &str, candidate: &mut Candidate, issuer: &SigningKey) -> Vec<u8> {
    let message = candidate.authorization_message().unwrap();
    save(root, &format!("{name}.authorization"), &message);
    candidate.signature = Some(issuer.sign(&message).to_bytes());
    let bytes = candidate.encode().unwrap();
    save(root, &format!("{name}.candidate"), &bytes);
    bytes
}

#[test]
fn p3_markers_recheck_ordered_spends_and_committed_outputs() {
    let started = Instant::now();
    let root = Disposable(std::env::temp_dir().join(format!(
        "cec-b10-p3-focused-guards-{}-{}", std::process::id(),
        SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()
    )));
    fs::DirBuilder::new().mode(0o700).create(&root.0).unwrap();
    assert!(!root.0.starts_with(selected::RUN_ROOT));
    let signing: [SigningKey; 4] = std::array::from_fn(|i| {
        let mut seed = [0; 32];
        rand_core::OsRng.fill_bytes(&mut seed);
        save(&root.0, &format!("financial-{i}.seed"), &seed);
        SigningKey::from_bytes(&seed)
    });
    let public = signing.each_ref().map(|key| key.verifying_key().to_bytes());
    // Reuse the maintained genuine partition and its independently registered
    // synthetic A token; no runtime registry rows or notes are inserted.
    let mut fixture = financial::fixture(&public);
    let mut descriptor: serde_json::Value = serde_json::from_slice(&fixture.descriptor).unwrap();
    descriptor["schema_version"] = json!(selected::DESCRIPTOR_SCHEMA);
    descriptor["staking"]["local_profile_hex"] = json!(hex::encode(selected::profile()));
    descriptor["staking"]["trust_seconds"] = json!(5 * 86400);
    descriptor["staking"]["evidence_seconds"] = json!(6 * 86400);
    descriptor["staking"]["unbonding_seconds"] = json!(7 * 86400);
    fixture.descriptor = cec_core::cj::encode(&descriptor).unwrap();
    fixture.trust.descriptor = cec_ledger::descriptor_digest(&fixture.descriptor);
    save(&root.0, "descriptor.json", &fixture.descriptor);
    save(&root.0, "genesis.bin", &fixture.genesis_bytes);
    let crypto = NativeCrypto::new();
    let ledger = fixture.ledger(&crypto);
    assert!(ledger.descriptor().dpos_b10_supply_vesting_local());
    assert_eq!(ledger.staking().unwrap().config().epoch_blocks(), 5);
    let original_state = ledger.state_hash();
    let original_registry = ledger.registry().encode().unwrap();
    let original_staking = ledger.staking().unwrap().encode().unwrap();
    let block = BlockContext {
        height: 1,
        engine_hash: Some([93; 32]),
        time: Some(ConsensusTime {
            seconds: 12,
            nanos: 0,
        }),
    };
    let context = ledger.descriptor().nam_context();
    let root_field = FieldBytes::new(ledger.root()).unwrap();
    assert_eq!(fixture.genesis.opening(0).unwrap().amount, 1000);
    let noexp_output = base::output(NATIVE, 999, 44);
    save(
        &root.0,
        "noexp-output.opening",
        &noexp_output.encode().unwrap(),
    );
    let noexp = fixture
        .prover
        .build_with_admission(
            context,
            TransferKind::Payment,
            base::installed_spends(&ledger, &fixture.genesis, &[0]),
            &[noexp_output],
            1,
            AdmissionPolicy::NoExpiration,
        )
        .unwrap();
    save(&root.0, "noexp.candidate", &noexp);
    let tx = Candidate::decode(&noexp).unwrap().identity().unwrap();
    let roster = ledger.cec_roster_at(1).unwrap();
    let certificates: [_; 2] =
        [("reserve", Phase::Reserve), ("publish", Phase::Publish)].map(|(label, phase)| {
            let message = roster.statement(&ledger.context(), phase, tx);
            let votes = roster
                .keys()
                .enumerate()
                .map(|(i, public)| {
                    let key = signing
                        .iter()
                        .find(|key| key.verifying_key().to_bytes() == public)
                        .unwrap();
                    save(&root.0, &format!("{label}-{i}.intent"), &message);
                    let signature = key.sign(&message).to_bytes();
                    save(&root.0, &format!("{label}-{i}.signature"), &signature);
                    Vote {
                        phase,
                        tx,
                        signer: i as u32,
                        signature,
                    }
                })
                .collect::<Vec<_>>();
            Certificate::collect(&ledger.context(), &roster, phase, tx, &votes).unwrap()
        });
    let receipt = Receipt::encode_selected(
        &noexp,
        &certificates[0],
        &certificates[1],
        ReceiptProfile::Nam,
    )
    .unwrap();
    let mut financial_entry = Vec::new();
    put_bytes(&mut financial_entry, &receipt).unwrap();
    save(&root.0, "noexp.receipt", &financial_entry);
    // The only financial original is individually lawful through the full raw
    // receipt decoder, genuine certificates and common financial evaluator.
    ledger
        .validate_operational_native_controls(&crypto, block, &[financial_entry.clone()])
        .unwrap();

    let issuer = SigningKey::from_bytes(&[41; 32]);
    save(&root.0, "fixture-issuer.seed", &[41; 32]);
    assert_eq!(
        ledger.registry().tokens()[&base::A].issuer,
        issuer.verifying_key().to_bytes()
    );
    let mut finite = fixture
        .prover
        .funded_with_admission(
            context,
            Kind::Mint {
                asset: base::A,
                amount: 100,
                nonce: 1,
            },
            base::installed_spends(&ledger, &fixture.genesis, &[0]),
            &[
                base::output(base::A, 100, 11),
                base::output(NATIVE, 999, 77),
            ],
            1,
            root_field,
            AdmissionPolicy::ThroughHeight(5),
        )
        .unwrap();
    let finite = issuer_sign(&root.0, "finite", &mut finite, &issuer);
    let marker = cec_ledger::admission::encode(&finite).unwrap();
    // This exact fresh marker is otherwise eligible: real monetary proof,
    // independent CEC fee, issuer, nonce, cap and all outputs validate first.
    ledger
        .validate_operational_native_controls(&crypto, block, &[marker.clone()])
        .unwrap();
    let financial_payment = ledger.verify_payment_admission(&crypto, &noexp).unwrap();
    let marker_payment = ledger.verify_payment_admission(&crypto, &finite).unwrap();
    assert_eq!(financial_payment.nullifiers(), marker_payment.nullifiers());
    assert!(
        financial_payment
            .commitments()
            .iter()
            .all(|cm| !marker_payment.commitments().contains(cm))
    );
    // Establish the real spend before the marker. The checked immutable marker
    // is valid alone; only the preceding in-loop nullifier makes it ineligible.
    // The economic guard must run before any later aggregate/order rejection.
    assert!(matches!(
        ledger.validate_operational_native_controls(&crypto, block, &[financial_entry, marker],),
        Err(LedgerError::Spent)
    ));

    let duplicate_output = (0..fixture.genesis.commitments().len())
        .map(|i| fixture.genesis.opening(i).unwrap())
        .find(|opening| opening.asset == base::A && opening.amount == 300)
        .unwrap();
    assert!(
        ledger
            .commitments()
            .contains(&duplicate_output.commitment().unwrap().bytes())
    );
    let mut collision = fixture
        .prover
        .mint_with_admission(
            context,
            root_field,
            base::A,
            300,
            1,
            &[duplicate_output],
            AdmissionPolicy::ThroughHeight(5),
        )
        .unwrap();
    let collision = issuer_sign(&root.0, "collision", &mut collision, &issuer);
    let payment = ledger
        .verify_payment_admission(&crypto, &collision)
        .unwrap();
    assert!(payment.nullifiers().is_empty());
    // Current authority, supply headroom and the genuine mint proof all pass.
    // There is no spent input or earlier receipt to mask the committed output.
    ledger
        .registry()
        .check(&Candidate::decode(&collision).unwrap())
        .unwrap();
    assert!(matches!(
        ledger.validate_operational_native_controls(
            &crypto,
            block,
            &[cec_ledger::admission::encode(&collision).unwrap()],
        ),
        Err(LedgerError::Spent)
    ));
    assert_eq!(ledger.state_hash(), original_state);
    assert_eq!(ledger.registry().encode().unwrap(), original_registry);
    assert_eq!(
        ledger.staking().unwrap().encode().unwrap(),
        original_staking
    );
    assert_eq!(ledger.staking().unwrap().admission_permission_count(), 0);
    assert!(started.elapsed().as_secs() < 300);
}
