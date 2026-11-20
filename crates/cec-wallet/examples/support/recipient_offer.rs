//! Signed disposable recipient offers for native, non-spending callers.

use cec_crypto::pndr_contacts::ContactIssuer;
use cec_wallet::{
    wallet_accounts::AccountContext, wallet_recovery_package::portable::random_package_id,
};
use std::{
    io::Write,
    path::Path,
    process::{Command, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};

fn random() -> [u8; 32] {
    random_package_id().unwrap()
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn kem_public(fixture: &Path) -> Vec<u8> {
    let mut child = Command::new(fixture)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"PNDRNAMF\x01\x01")
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success() && output.stderr.is_empty());
    let output = zeroize::Zeroizing::new(output.stdout);
    assert_eq!(output.len(), 32 + 1216);
    output[32..].to_vec()
}
pub(super) fn receiving_proposal(
    context: AccountContext,
    kem_fixture: &Path,
) -> (ContactIssuer, Vec<u8>) {
    // An independently generated signer and valid public KEM keys propose this
    // test destination. Acceptance is the genuine native explicit owner action.
    // This is no claim of receiver availability, delivery or ReadyToReceive.
    let issuer = ContactIssuer::generate().unwrap();
    let mut body = b"PNDRS08B\x02".to_vec();
    body.extend(1u16.to_be_bytes());
    body.extend(issuer.public_key().contact_exchange_bytes());
    for id in [
        context.network,
        context.configuration,
        context.profile,
        context.genesis,
    ] {
        body.extend(id);
    }
    body.extend(1u64.to_be_bytes());
    body.extend([0; 32]);
    body.extend((now() - 1).to_be_bytes());
    body.extend((now() + 3600).to_be_bytes());
    body.push(4);
    body.extend(cec_wallet::nam_owner_from_seed(&random()).unwrap());
    body.extend(1u64.to_be_bytes());
    body.extend(kem_public(kem_fixture));
    body.extend(1u64.to_be_bytes());
    body.extend(kem_public(kem_fixture));
    body.push(0);
    for n in [0x647au16, 1, 3] {
        body.extend(n.to_be_bytes());
    }
    for id in [random(), random(), random(), random()] {
        body.extend(id);
    }
    body.push(1);
    assert_eq!(body.len(), cec_crypto::pndr_contacts::BUNDLE_BODY_LEN);
    let signature = issuer.sign_bundle(&body).unwrap();
    body.extend(signature);
    (issuer, body)
}
