use bitcoin::{Amount, OutPoint, ScriptBuf, Txid, hashes::Hash, secp256k1::SecretKey};
use cec_swap_btc::*;
use sha2::{Digest, Sha256};
fn fixture(expiry: u32, path: Path) -> (SpendIntent, SoftwareSigner, SoftwareSigner) {
    let a = SoftwareSigner::new(SecretKey::from_slice(&[1; 32]).unwrap());
    let b = SoftwareSigner::new(SecretKey::from_slice(&[2; 32]).unwrap());
    let e = Escrow {
        hash: Sha256::digest([3; 32]).into(),
        claim_key: a.public_key(),
        refund_key: b.public_key(),
        expiry,
    };
    let dest = ScriptBuf::new_p2wpkh(&a.public_key().wpubkey_hash().unwrap());
    (
        SpendIntent {
            escrow: e,
            outpoint: OutPoint {
                txid: Txid::all_zeros(),
                vout: 1,
            },
            gross_sats: 100000,
            destination: dest,
            fee_sats: 1000,
            policy: FeePolicy {
                maximum_sats: 10000,
                minimum_net_sats: 50000,
                minimum_sat_vbyte: 1,
            },
            path,
        },
        a,
        b,
    )
}
#[test]
fn canonical_scriptnum_unsigned_and_witness() {
    for t in [500000000, 2147483647, 2147483648, u32::MAX] {
        let (i, a, _) = fixture(t, Path::Claim);
        let script = i.escrow.witness_script().unwrap();
        let expiry = bitcoin::script::Builder::new()
            .push_int(i64::from(t))
            .into_script();
        assert!(
            script
                .as_bytes()
                .windows(expiry.len())
                .any(|v| v == expiry.as_bytes())
        );
        assert_eq!(&i.escrow.script_pubkey().unwrap().as_bytes()[..2], &[0, 32]);
        let mut p = i.psbt().unwrap();
        a.sign(&i, &mut p).unwrap();
        let q = bitcoin::psbt::Psbt::deserialize(&p.serialize()).unwrap();
        let tx = i.finalize(&q, Some(&[3; 32])).unwrap();
        assert_eq!(tx.input[0].witness.len(), 4);
        assert!(i.finalize(&q, Some(&[3; 31])).is_err());
        assert!(i.finalize(&q, Some(&[4; 32])).is_err());
    }
}
#[test]
fn psbt_tampering_and_fee_caps() {
    let (i, a, b) = fixture(2147483648, Path::Claim);
    let mut p = i.psbt().unwrap();
    assert!(b.sign(&i, &mut p).is_err());
    a.sign(&i, &mut p).unwrap();
    let mut q = p.clone();
    q.unsigned_tx.output[0].value = Amount::from_sat(1);
    assert!(i.validate_psbt(&q).is_err());
    let mut q = p.clone();
    q.inputs[0].sighash_type = Some(bitcoin::sighash::EcdsaSighashType::None.into());
    assert!(i.validate_psbt(&q).is_err());
    let mut q = p.clone();
    q.inputs[0].witness_script = Some(ScriptBuf::from_bytes(vec![0x51]));
    assert!(i.validate_psbt(&q).is_err());
    let mut q = p.clone();
    q.unsigned_tx.output[0].script_pubkey = ScriptBuf::new();
    assert!(i.validate_psbt(&q).is_err());
    let mut q = p.clone();
    q.inputs[0]
        .sha256_preimages
        .insert(bitcoin::hashes::sha256::Hash::hash(&[3; 32]), vec![3; 32]);
    assert!(i.validate_psbt(&q).is_err());
    assert!(i.replace(10001).is_err());
    assert!(i.replace(999).is_err());
}
#[test]
fn refund_mtp_and_decimal() {
    let (i, _, b) = fixture(u32::MAX, Path::Refund);
    let mut p = i.psbt().unwrap();
    b.sign(&i, &mut p).unwrap();
    let t = i.finalize(&p, None).unwrap();
    assert_eq!(t.lock_time.to_consensus_u32(), u32::MAX);
    assert_eq!(t.input[0].sequence.0, 0xfffffffd);
    assert!(!refund_eligible(u32::MAX, u32::MAX as u64));
    assert!(refund_eligible(u32::MAX, u32::MAX as u64 + 1));
    assert_eq!(parse_btc_sats("1.00000001").unwrap(), 100000001);
    assert_eq!(parse_btc_sats("0.01").unwrap(), 1000000);
    for bad in ["1e-8", "-1", "0.000000001", "NaN"] {
        assert!(parse_btc_sats(bad).is_err())
    }
}
#[test]
fn verified_funding_binds_every_outpoint_field() {
    let (i, _, _) = fixture(2147483648, Path::Claim);
    let mut tx = i.transaction().unwrap();
    tx.output[0] = bitcoin::TxOut {
        value: Amount::from_sat(i.gross_sats),
        script_pubkey: i.escrow.script_pubkey().unwrap(),
    };
    let point = OutPoint {
        txid: tx.compute_txid(),
        vout: 0,
    };
    let genesis =
        bitcoin::blockdata::constants::genesis_block(bitcoin::Network::Regtest).block_hash();
    let good = FundingEvidence {
        network: bitcoin::Network::Regtest,
        genesis,
        tx,
        vout: 0,
        block_hash: genesis,
        block_height: 100,
        tip_height: 102,
        canonical_block_hash: genesis,
        unspent: true,
        view_fresh: true,
    };
    verify_funding(&good, point, &i.escrow, i.gross_sats, 3).unwrap();
    assert!(verify_funding(&good, point, &i.escrow, i.gross_sats, 4).is_err());
    assert!(verify_funding(&good, point, &i.escrow, i.gross_sats + 1, 3).is_err());
    let mut bad = good.clone();
    bad.network = bitcoin::Network::Bitcoin;
    assert!(verify_funding(&bad, point, &i.escrow, i.gross_sats, 3).is_err());
    let mut bad = good.clone();
    bad.genesis = bitcoin::BlockHash::all_zeros();
    assert!(verify_funding(&bad, point, &i.escrow, i.gross_sats, 3).is_err());
    let mut bad = good.clone();
    bad.canonical_block_hash = bitcoin::BlockHash::all_zeros();
    assert!(verify_funding(&bad, point, &i.escrow, i.gross_sats, 3).is_err());
    let mut bad = good.clone();
    bad.unspent = false;
    assert!(verify_funding(&bad, point, &i.escrow, i.gross_sats, 3).is_err());
    let mut bad = good.clone();
    bad.view_fresh = false;
    assert!(verify_funding(&bad, point, &i.escrow, i.gross_sats, 3).is_err());
    let mut bad = point;
    bad.vout = 1;
    assert!(verify_funding(&good, bad, &i.escrow, i.gross_sats, 3).is_err());
}

#[test]
fn fee_estimate_and_net_guard() {
    let (mut i, a, _) = fixture(2147483648, Path::Claim);
    let quote = i.estimate_fee_sats(5).unwrap();
    i.fee_sats = quote;
    let mut p = i.psbt().unwrap();
    a.sign(&i, &mut p).unwrap();
    let tx = i.finalize(&p, Some(&[3; 32])).unwrap();
    assert!(quote >= 5 * tx.vsize() as u64);
    assert!(i.estimate_fee_sats(1000).is_err());
    i.policy.maximum_sats = 90000;
    i.fee_sats = 60000;
    assert!(i.psbt().is_err());
}
