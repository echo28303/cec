//! Normal public receiving-package consumer; genuine contact signatures.

use cec_crypto::pndr_contacts::BUNDLE_BODY_LEN;
use cec_crypto::pndr_nd1::{Context, Purpose};
use cec_wallet::{
    Result,
    receiving_package::{MAX_RECORDS, ReceivingPackage, encode_history},
};
type Id = [u8; 32];
const RECORD_LEN: usize = BUNDLE_BODY_LEN + 64;
const MAGIC: &[u8; 9] = b"CECRECVP\x01";
use cec_crypto::pndr_contacts::ContactIssuer;

fn context(generation: u64, role: u8) -> Context {
    Context::new(
        [1; 32],
        [2; 32],
        [3; 32],
        [4; 32],
        Purpose::Delivery,
        role,
        generation,
    )
    .expect("PACKAGE_CONTEXT")
}
fn destination() -> Id {
    cec_wallet::nam_owner_from_seed(&[7; 32]).expect("PACKAGE_OWNER")
}
fn body(issuer: &ContactIssuer) -> Vec<u8> {
    let mut b = b"PNDRS08B\x02".to_vec();
    b.extend(1u16.to_be_bytes());
    b.extend(issuer.public_key().contact_exchange_bytes());
    for id in [[1; 32], [2; 32], [3; 32], [4; 32]] {
        b.extend(id);
    }
    b.extend(1u64.to_be_bytes());
    b.extend([0; 32]);
    b.extend(100u64.to_be_bytes());
    b.extend(200u64.to_be_bytes());
    b.push(4);
    b.extend(destination());
    b.extend(1u64.to_be_bytes());
    // Public codec DATA only; these constants do not qualify protected KEM
    // custody, original protection or receiving readiness.
    b.extend([5; 1216]);
    b.extend(1u64.to_be_bytes());
    b.extend([6; 1216]);
    b.push(0);
    for n in [0x647au16, 1, 3] {
        b.extend(n.to_be_bytes());
    }
    for id in [[7; 32], [8; 32], [9; 32], [10; 32]] {
        b.extend(id);
    }
    b.push(1);
    assert_eq!(b.len(), BUNDLE_BODY_LEN);
    b
}
fn sign(issuer: &ContactIssuer, body: &[u8]) -> Vec<u8> {
    let mut bytes = body.to_vec();
    bytes.extend(issuer.sign_bundle(body).expect("PACKAGE_SIGNATURE"));
    bytes
}
fn import(
    bytes: &[u8],
    issuer: &ContactIssuer,
    generation: u64,
    now: u64,
) -> Result<ReceivingPackage> {
    ReceivingPackage::verify(
        bytes,
        issuer.public_key(),
        &context(generation, 1),
        destination(),
        now,
    )
}
fn next(issuer: &ContactIssuer, original: &ReceivingPackage) -> Vec<u8> {
    let mut b = body(issuer);
    b[171..179].copy_from_slice(&2u64.to_be_bytes());
    b[179..211].copy_from_slice(&original.bundle_id());
    b[211..219].copy_from_slice(&250u64.to_be_bytes());
    b[219..227].copy_from_slice(&500u64.to_be_bytes());
    b[260..268].copy_from_slice(&2u64.to_be_bytes());
    b[268..1484].fill(11);
    b
}

#[test]
fn genuine_initial_package_unchanged_and_independent_expectations_required() {
    let issuer = ContactIssuer::generate().expect("PACKAGE_ISSUER");
    let bytes = sign(&issuer, &body(&issuer));
    let package = import(&bytes, &issuer, 1, 150).expect("PACKAGE_INITIAL");
    assert_eq!(package.export(), bytes);
    assert_eq!(
        encode_history(package.records()).expect("PACKAGE_ENCODE"),
        bytes
    );
    assert_eq!(package.root(), issuer.public_key().contact_exchange_bytes());
    assert_eq!(package.destination(), destination());
    assert_eq!(package.generation(), 1);
    assert_eq!(package.parent(), [0; 32]);
    assert_eq!(
        format!("{package:?}"),
        "ReceivingPackage(<public proposal; no authority>)"
    );
    let other = ContactIssuer::generate().expect("PACKAGE_OTHER");
    assert!(import(&bytes, &other, 1, 150).is_err());
    let foreign =
        Context::new([12; 32], [2; 32], [3; 32], [4; 32], Purpose::Delivery, 1, 1).unwrap();
    assert!(
        ReceivingPackage::verify(&bytes, issuer.public_key(), &foreign, destination(), 150)
            .is_err()
    );
    assert!(
        ReceivingPackage::verify(
            &bytes,
            issuer.public_key(),
            &context(1, 2),
            destination(),
            150
        )
        .is_err()
    );
    assert!(
        ReceivingPackage::verify(&bytes, issuer.public_key(), &context(1, 1), [0; 32], 150)
            .is_err()
    );
    let mut forged = body(&issuer);
    forged[228..260].copy_from_slice(&cec_wallet::nam_owner_from_seed(&[8; 32]).unwrap());
    assert!(import(&sign(&issuer, &forged), &issuer, 1, 150).is_err());
    assert!(import(&sign(&other, &body(&issuer)), &issuer, 1, 150).is_err());
    assert!(import(&bytes, &issuer, 1, 200).is_err());
}

#[test]
fn genuine_complete_rotated_history_and_lineage_key_time_refusals() {
    let issuer = ContactIssuer::generate().unwrap();
    let first = sign(&issuer, &body(&issuer));
    let original = import(&first, &issuer, 1, 150).unwrap();
    let b2 = next(&issuer, &original);
    let second = sign(&issuer, &b2);
    let bytes = encode_history(&[first.clone(), second.clone()]).unwrap();
    let checked = import(&bytes, &issuer, 2, 300).expect("PACKAGE_ROTATED");
    assert_eq!(checked.export(), bytes);
    assert_eq!(checked.generation(), 2);
    assert_eq!(checked.parent(), original.bundle_id());
    assert_eq!(checked.delivery_generation(), 2);
    assert_eq!(checked.records(), [first.clone(), second.clone()]);
    assert!(import(&second, &issuer, 2, 300).is_err());
    assert!(import(&bytes, &issuer, 1, 300).is_err());
    assert!(import(&bytes, &issuer, 2, 500).is_err());
    for fault in 0..7 {
        let mut b = b2.clone();
        match fault {
            0 => b[179] ^= 1,
            1 => b[260..268].copy_from_slice(&1u64.to_be_bytes()),
            2 => b[1484..1492].copy_from_slice(&0u64.to_be_bytes()),
            3 => b[1492] ^= 1,
            4 => b[211..219].copy_from_slice(&90u64.to_be_bytes()),
            5 => b[211..219].copy_from_slice(&350u64.to_be_bytes()),
            _ => b[171..179].copy_from_slice(&3u64.to_be_bytes()),
        }
        let altered = encode_history(&[first.clone(), sign(&issuer, &b)]).unwrap();
        assert!(
            import(&altered, &issuer, 2, 300).is_err(),
            "PACKAGE_LINEAGE_REFUSAL"
        );
    }
    let duplicate = encode_history(&[first.clone(), first]).unwrap();
    assert!(import(&duplicate, &issuer, 1, 150).is_err());
}

#[test]
fn canonical_bounded_complete_decode_and_signature_refusals() {
    let issuer = ContactIssuer::generate().unwrap();
    let first = sign(&issuer, &body(&issuer));
    let original = import(&first, &issuer, 1, 150).unwrap();
    let bytes = encode_history(&[first.clone(), sign(&issuer, &next(&issuer, &original))]).unwrap();
    for cut in [0, 8, 9, 10, RECORD_LEN, bytes.len() - 1] {
        assert!(import(&bytes[..cut], &issuer, 2, 300).is_err());
    }
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(import(&trailing, &issuer, 2, 300).is_err());
    let mut bad = bytes.clone();
    *bad.last_mut().unwrap() ^= 1;
    assert!(import(&bad, &issuer, 2, 300).is_err());
    let mut wrong_count = bytes.clone();
    wrong_count[9] = 255;
    assert!(import(&wrong_count, &issuer, 2, 300).is_err());
    assert!(encode_history(&vec![first.clone(); MAX_RECORDS + 1]).is_err());
    let mut noncanonical = MAGIC.to_vec();
    noncanonical.push(1);
    noncanonical.extend(first);
    assert!(import(&noncanonical, &issuer, 1, 150).is_err());
}
