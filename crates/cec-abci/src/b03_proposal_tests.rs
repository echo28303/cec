//! Genuine proof/certificate regression for the advisory common fold. These
//! isolated malicious test signers have no native or retained writer custody.
use crate::nam_fixtures::{self as f, *};
use cec_ledger::{ConsensusTime, LedgerError};

#[test]
fn b03_proposal_fold_refuses_distinct_certified_conflicting_payments() {
    let keys: [SigningKey; 4] =
        std::array::from_fn(|i| SigningKey::from_bytes(&[191 + i as u8; 32]));
    let public = keys.each_ref().map(|k| k.verifying_key().to_bytes());
    let mut fixture =
        financial_handover::fixture_with_shared(&public, Arc::new(Artifacts::derive().unwrap()));
    let mut descriptor: serde_json::Value = serde_json::from_slice(&fixture.descriptor).unwrap();
    descriptor["schema_version"] = json!("cec-network-dpos-b03-authority-continuity-local-v1");
    descriptor["staking"]["local_profile_hex"] = json!(hex::encode(
        cec_ledger::staking::authority_continuity_profile()
    ));
    descriptor["staking"]["trust_seconds"] = json!(5 * 86400);
    descriptor["staking"]["evidence_seconds"] = json!(6 * 86400);
    descriptor["staking"]["unbonding_seconds"] = json!(7 * 86400);
    fixture.descriptor = cj::encode(&descriptor).unwrap();
    fixture.trust.descriptor = cec_ledger::descriptor_digest(&fixture.descriptor);
    let crypto = NativeCrypto::new();
    let ledger = fixture.ledger(&crypto);
    let roster = ledger.cec_roster_at(1).unwrap();
    let mut entries = Vec::new();
    for recipient in [23, 24] {
        let payment = fixture
            .prover
            .build(
                ledger.descriptor().nam_context(),
                TransferKind::Payment,
                f::installed_spends(&ledger, &fixture.genesis, &[0]),
                &[f::output(NATIVE, 993, recipient)],
                7,
            )
            .unwrap();
        let tx = Candidate::decode(&payment).unwrap().identity().unwrap();
        let certificate = |phase| {
            let votes = keys
                .iter()
                .enumerate()
                .map(|(i, key)| Vote {
                    phase,
                    tx,
                    signer: i as u32,
                    signature: key
                        .sign(&roster.statement(&ledger.context(), phase, tx))
                        .to_bytes(),
                })
                .collect::<Vec<_>>();
            Certificate::collect(&ledger.context(), &roster, phase, tx, &votes).unwrap()
        };
        let receipt = Receipt::encode_selected(
            &payment,
            &certificate(Phase::Reserve),
            &certificate(Phase::Publish),
            ReceiptProfile::Nam,
        )
        .unwrap();
        let mut framed = Vec::new();
        put_bytes(&mut framed, &receipt).unwrap();
        entries.push((tx, framed));
    }
    entries.sort_by_key(|(id, _)| *id);
    assert_ne!(entries[0].0, entries[1].0);
    let context = BlockContext {
        height: 1,
        time: Some(ConsensusTime {
            seconds: 12,
            nanos: 0,
        }),
        engine_hash: None,
    };
    for (_, entry) in &entries {
        ledger
            .validate_operational_native_controls(&crypto, context, std::slice::from_ref(entry))
            .unwrap();
    }
    let hash = ledger.state_hash();
    assert!(matches!(
        ledger.validate_operational_native_controls(
            &crypto,
            context,
            &entries.into_iter().map(|(_, raw)| raw).collect::<Vec<_>>()
        ),
        Err(LedgerError::Spent)
    ));
    assert_eq!(ledger.state_hash(), hash);
    assert_eq!(ledger.height(), 0);
}
