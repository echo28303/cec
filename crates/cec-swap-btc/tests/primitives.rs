use bitcoin::{
    Amount, OutPoint, ScriptBuf, Transaction, TxIn, TxOut, Witness, absolute, secp256k1::SecretKey,
    transaction,
};
use cec_swap_btc::*;
use sha2::{Digest, Sha256};
fn parent(script: ScriptBuf, value: u64, tag: u32) -> FundingCoin {
    FundingCoin {
        parent: Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::from_consensus(tag),
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: ScriptBuf::new(),
                sequence: bitcoin::Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(value),
                script_pubkey: script,
            }],
        },
        vout: 0,
    }
}
fn fixture(expiry: u32, path: Path) -> (SpendIntent, SoftwareSigner, SoftwareSigner) {
    let claim = SoftwareSigner::new(SecretKey::from_slice(&[1; 32]).unwrap());
    let refund = SoftwareSigner::new(SecretKey::from_slice(&[2; 32]).unwrap());
    let escrow = Escrow {
        hash: Sha256::digest([3; 32]).into(),
        claim_key: claim.public_key(),
        refund_key: refund.public_key(),
        expiry,
    };
    let actor = if path == Path::Claim {
        claim.public_key()
    } else {
        refund.public_key()
    };
    let destination = ScriptBuf::new_p2wpkh(&actor.wpubkey_hash().unwrap());
    let i = SpendIntent {
        principal: parent(escrow.script_pubkey().unwrap(), 1_000_000, 1),
        fee_coin: parent(destination.clone(), 100_000, 2),
        escrow,
        destination,
        fee_sats: 1000,
        policy: FeePolicy {
            maximum_sats: 10_000,
            minimum_sat_vbyte: 1,
            dust_sats: 294,
        },
        path,
    };
    (i, claim, refund)
}
#[test]
fn exact_principal_both_signatures_and_unsigned_timestamp() {
    for expiry in [500_000_000, 2147483647, 2147483648, u32::MAX] {
        for path in [Path::Claim, Path::Refund] {
            let (i, a, b) = fixture(expiry, path);
            let actor = if path == Path::Claim { &a } else { &b };
            let mut p = i.psbt().unwrap();
            actor.sign(&i, &mut p).unwrap();
            let p = bitcoin::psbt::Psbt::deserialize(&p.serialize()).unwrap();
            let secret = if path == Path::Claim {
                Some([3; 32])
            } else {
                None
            };
            let tx = i
                .finalize(&p, secret.as_ref().map(|v| v.as_slice()))
                .unwrap();
            assert_eq!(tx.input.len(), 2);
            assert_eq!(tx.output[0].value.to_sat(), 1_000_000);
            assert_eq!(tx.output[1].value.to_sat(), 99_000);
            assert_eq!(tx.output[0].script_pubkey, tx.output[1].script_pubkey);
            assert_eq!(tx.input[1].witness.len(), 2);
            assert_eq!(tx.input[0].sequence.0, 0xfffffffd);
            assert_eq!(tx.input[1].sequence.0, 0xfffffffd);
            i.validate_finalized(&tx).unwrap();
            assert_eq!(
                tx.lock_time.to_consensus_u32(),
                if path == Path::Refund { expiry } else { 0 }
            );
            let mut bad = tx.clone();
            bad.output[0].value = Amount::from_sat(999_999);
            assert!(i.validate_finalized(&bad).is_err());
            let mut bad = tx.clone();
            bad.input[1].witness = tx.input[0].witness.clone();
            assert!(i.validate_finalized(&bad).is_err());
            if path == Path::Claim {
                assert!(i.finalize(&p, Some(&[3; 31])).is_err());
                assert!(i.finalize(&p, Some(&[4; 32])).is_err());
            }
        }
    }
}
#[test]
fn canonical_psbt_rejects_every_unapproved_map_and_parent_mutation() {
    let (i, a, b) = fixture(2147483648, Path::Claim);
    let mut p = i.psbt().unwrap();
    assert!(b.sign(&i, &mut p).is_err());
    a.sign(&i, &mut p).unwrap();
    let mut mutations = vec![];
    let mut q = p.clone();
    q.unsigned_tx.output[0].value = Amount::from_sat(1);
    mutations.push(q);
    let mut q = p.clone();
    q.inputs[1].sighash_type = Some(bitcoin::sighash::EcdsaSighashType::AllPlusAnyoneCanPay.into());
    mutations.push(q);
    let mut q = p.clone();
    q.inputs[1].witness_utxo.as_mut().unwrap().value = Amount::from_sat(100001);
    mutations.push(q);
    let mut q = p.clone();
    q.inputs[1].witness_script = Some(i.escrow.witness_script().unwrap());
    mutations.push(q);
    let mut q = p.clone();
    q.inputs[0].non_witness_utxo = Some(i.principal.parent.clone());
    mutations.push(q);
    let mut q = p.clone();
    q.inputs[0].sha256_preimages.insert(
        bitcoin::hashes::sha256::Hash::from_byte_array(i.escrow.hash),
        vec![3; 32],
    );
    mutations.push(q);
    let mut q = p.clone();
    q.outputs[1].redeem_script = Some(ScriptBuf::new());
    mutations.push(q);
    let mut q = p.clone();
    q.unsigned_tx.input.swap(0, 1);
    mutations.push(q);
    let mut q = p.clone();
    q.unsigned_tx.output.swap(0, 1);
    mutations.push(q);
    let mut q = p.clone();
    q.inputs[1].final_script_witness = Some(Witness::new());
    mutations.push(q);
    for q in mutations {
        assert!(i.validate_psbt(&q).is_err());
    }
    let mut wrong = i.clone();
    wrong.fee_coin.parent.output[0].value = Amount::from_sat(100001);
    assert!(wrong.finalize(&p, Some(&[3; 32])).is_err());
    let mut wrong = i.clone();
    wrong.fee_coin.vout = 1;
    assert!(wrong.psbt().is_err());
    let mut wrong = i.clone();
    wrong.fee_coin = i.principal.clone();
    assert!(wrong.psbt().is_err());
    let mut wrong = i.clone();
    wrong.fee_coin.parent.output[0].script_pubkey =
        ScriptBuf::new_p2wpkh(&b.public_key().wpubkey_hash().unwrap());
    assert!(wrong.psbt().is_err());
}
#[test]
fn equal_outputs_separate_reserve_dust_exact_fee_and_max_money() {
    let (mut i, a, _) = fixture(2147483648, Path::Claim);
    i.fee_coin.parent.output[0].value = Amount::from_sat(1_001_000);
    let mut p = i.psbt().unwrap();
    a.sign(&i, &mut p).unwrap();
    let tx = i.finalize(&p, Some(&[3; 32])).unwrap();
    assert_eq!(tx.output[0], tx.output[1]);
    assert_eq!(tx.output.len(), 2);
    i.validate_finalized(&tx).unwrap();
    i.fee_coin.parent.output[0].value = Amount::from_sat(1000);
    assert_eq!(i.transaction().unwrap().output.len(), 1);
    i.fee_coin.parent.output[0].value = Amount::from_sat(1001);
    assert!(i.transaction().is_err());
    i.fee_coin.parent.output[0].value = Amount::from_sat(1293);
    assert!(i.transaction().is_err());
    i.fee_coin.parent.output[0].value = Amount::from_sat(1294);
    assert!(i.transaction().is_ok());
    i.principal.parent.output[0].value = Amount::from_sat(MAX_MONEY);
    assert!(i.transaction().is_err());
    i.principal.parent.output[0].value = Amount::from_sat(MAX_MONEY + 1);
    assert!(i.principal.output().is_err());
}
#[test]
fn same_input_rbf_retains_exact_principal_and_destinations() {
    let (i, a, _) = fixture(2147483648, Path::Claim);
    let next = i.replace(2000).unwrap();
    let old = i.transaction().unwrap();
    let new = next.transaction().unwrap();
    assert_eq!(old.input, new.input);
    assert_eq!(old.output[0], new.output[0]);
    assert_eq!(old.output[1].script_pubkey, new.output[1].script_pubkey);
    assert_eq!(new.output[1].value.to_sat(), 98_000);
    let mut p = next.psbt().unwrap();
    a.sign(&next, &mut p).unwrap();
    next.validate_finalized(&next.finalize(&p, Some(&[3; 32])).unwrap())
        .unwrap();
    assert!(i.replace(1000).is_err());
    assert!(i.replace(10_001).is_err());
    let mut quoted = i.clone();
    quoted.fee_sats = i.estimate_fee_sats(5).unwrap();
    let mut p = quoted.psbt().unwrap();
    a.sign(&quoted, &mut p).unwrap();
    let raw = quoted.finalize(&p, Some(&[3; 32])).unwrap();
    assert!(quoted.fee_sats >= 5 * raw.vsize() as u64);
}
#[test]
fn strict_mtp_and_lossless_bitcoin_limits() {
    assert!(!refund_eligible(u32::MAX, u32::MAX as u64));
    assert!(refund_eligible(u32::MAX, u32::MAX as u64 + 1));
    assert!(!refund_eligible(499999999, 500000000));
    assert_eq!(parse_btc_sats("1.00000001").unwrap(), 100000001);
    assert_eq!(parse_btc_sats("21000000.00000000").unwrap(), MAX_MONEY);
    for bad in ["1e-8", "-1", "0.000000001", "NaN", "21000000.00000001"] {
        assert!(parse_btc_sats(bad).is_err());
    }
}
#[test]
fn public_knowledge_survives_outcome_rewind_and_invalid_signature() {
    let (i, a, _) = fixture(2147483648, Path::Claim);
    let mut p = i.psbt().unwrap();
    a.sign(&i, &mut p).unwrap();
    let mut raw = i.finalize(&p, Some(&[3; 32])).unwrap();
    let mut w: Vec<Vec<u8>> = raw.input[0].witness.iter().map(|x| x.to_vec()).collect();
    w[0][3] ^= 1;
    raw.input[0].witness = Witness::from_slice(&w);
    let mut state = ObservationState::new(i.principal.outpoint());
    assert!(state.learn_public_claim(&raw, &i.escrow).unwrap());
    state.rewind(Cursor {
        height: 1,
        hash: bitcoin::BlockHash::all_zeros(),
    });
    assert_eq!(state.learned_secret, Some([3; 32]));
    assert!(state.secret_exposed);
    assert!(i.validate_finalized(&raw).is_err());
    raw.input[0].previous_output = i.fee_coin.outpoint();
    let mut state = ObservationState::new(i.principal.outpoint());
    assert!(!state.learn_public_claim(&raw, &i.escrow).unwrap());
}
use bitcoin::hashes::Hash;
