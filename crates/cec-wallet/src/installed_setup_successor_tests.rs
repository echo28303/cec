use super::*;
use cec_core::pndr_s28_grant::AuthoritySummary;
use ed25519_dalek::{Signer, SigningKey};
use rand_core::{OsRng, RngCore};
use serde_json::json;

const INSTALLATION: Id = [1; 32];
const PREDECESSOR: Id = [2; 32];
const OWNER_Q: Id = [3; 32];
const ORIGINAL_Q: Id = [4; 32];
const OWNER_P: Id = [5; 32];
const DISCOVERY: &[u8] = b"selected receiver sidecar";

struct Admission(PathBuf);

impl Admission {
    fn new() -> Self {
        let mut nonce = [0; 16];
        OsRng.try_fill_bytes(&mut nonce).unwrap();
        let path = std::env::temp_dir().join(format!("cec-successor-{}", hex::encode(nonce)));
        crate::secret_store::create_private_dir(&path).unwrap();
        Self(path)
    }

    fn write(&self, name: &str, bytes: &[u8]) {
        let path = self.0.join(name);
        if path.exists() {
            fs::write(path, bytes).unwrap();
        } else {
            setup::write_new(&path, bytes).unwrap();
        }
    }

    fn sign(&self, proposal: &Value, signer: &SigningKey) -> Id {
        let bytes = serde_json::to_vec(proposal).unwrap();
        let sha256 = digest(&bytes);
        let mut message = TERM_TAG.to_vec();
        message.extend(sha256);
        self.write(PROPOSAL_FILE, &bytes);
        self.write(SIGNATURE_FILE, &signer.sign(&message).to_bytes());
        sha256
    }
}

impl Drop for Admission {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn proposal(not_before: u64, valid_until: u64) -> Value {
    json!({
        "schema": TERM_SCHEMA,
        "version": 1,
        "installation_sha256": hex::encode(INSTALLATION),
        "predecessor_admission_sha256": hex::encode(PREDECESSOR),
        "owner_q": hex::encode(OWNER_Q),
        "original_q_sha256": hex::encode(ORIGINAL_Q),
        "owner_p": hex::encode(OWNER_P),
        "original_p_sha256": hex::encode([6; 32]),
        "funding_original_id": hex::encode([7; 16]),
        "funding_request_sha256": hex::encode([8; 32]),
        "funding_recipient_package_sha256": hex::encode([9; 32]),
        "funding_observation_sha256": hex::encode([10; 32]),
        "funding_audit_sha256": hex::encode([11; 32]),
        "receiver_discovery_sha256": hex::encode(digest(DISCOVERY)),
        "settled_candidate": hex::encode([12; 32]),
        "settled_height": HISTORY_HEIGHT + 3,
        "settled_index": 0,
        "settled_fee": 1,
        "successor_hash": hex::encode([13; 32]),
        "not_before": not_before,
        "valid_until": valid_until,
    })
}

fn now_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[test]
fn signed_successor_requires_current_half_open_term_and_an_ended_predecessor() {
    let admission = Admission::new();
    let issuer = SigningKey::from_bytes(&[31; 32]);
    let now = now_seconds();
    let initial_ends = now - 120;
    let origin = initial_ends - 3600;
    let ceiling = now + 900;
    // Production obtains this summary from the authenticated provider files.
    let funding = AuthoritySummary {
        origin,
        max_funded_until: ceiling,
        prepaid: [1, 1],
    };
    for (not_before, valid_until, expected) in [
        (initial_ends, ceiling - 1, Ok(())),
        (now + 600, ceiling - 1, Err(WalletError::History)),
        (initial_ends, now - 1, Err(WalletError::RecoveryGuarded)),
        (initial_ends, ceiling, Err(WalletError::RecoveryGuarded)),
        (initial_ends, ceiling + 1, Err(WalletError::RecoveryGuarded)),
    ] {
        admission.sign(&proposal(not_before, valid_until), &issuer);
        let (selected, _, _) = Proposal::read(&admission.0, &issuer.verifying_key()).unwrap();
        selected
            .check_installation(INSTALLATION, OWNER_P, initial_ends)
            .unwrap();
        let actual = selected.check_term(origin, funding);
        assert!(
            matches!(
                (&actual, &expected),
                (Ok(()), Ok(()))
                    | (Err(WalletError::History), Err(WalletError::History))
                    | (
                        Err(WalletError::RecoveryGuarded),
                        Err(WalletError::RecoveryGuarded)
                    )
            ),
            "expected {expected:?}, got {actual:?} for {not_before}..{valid_until}"
        );
    }
    admission.sign(&proposal(initial_ends - 1, ceiling - 1), &issuer);
    let (selected, _, _) = Proposal::read(&admission.0, &issuer.verifying_key()).unwrap();
    assert!(matches!(
        selected.check_installation(INSTALLATION, OWNER_P, initial_ends),
        Err(WalletError::RecoveryGuarded)
    ));
    assert!(managed_deadline(ceiling - 1, origin).is_ok());
}

#[test]
fn signed_successor_cannot_cross_issuer_installation_owners_or_predecessor() {
    let admission = Admission::new();
    let issuer = SigningKey::from_bytes(&[32; 32]);
    let other_issuer = SigningKey::from_bytes(&[33; 32]);
    let now = now_seconds();
    let initial_ends = now - 60;
    let original = proposal(initial_ends, now + 600);
    admission.sign(&original, &other_issuer);
    assert!(matches!(
        Proposal::read(&admission.0, &issuer.verifying_key()),
        Err(WalletError::Network)
    ));
    admission.sign(&original, &issuer);
    let (selected, fingerprint, signature) =
        Proposal::read(&admission.0, &issuer.verifying_key()).unwrap();
    selected
        .check_installation(INSTALLATION, OWNER_P, initial_ends)
        .unwrap();
    for (selection, owner_p) in [([99; 32], OWNER_P), (INSTALLATION, [99; 32])] {
        assert!(matches!(
            selected.check_installation(selection, owner_p, initial_ends),
            Err(WalletError::RecoveryGuarded)
        ));
    }
    let term = TermSuccessor::from_proposal(selected, fingerprint, signature).unwrap();
    term.check_bound_owner(PREDECESSOR, || Ok(OWNER_Q), || Ok(ORIGINAL_Q))
        .unwrap();
    for (predecessor, owner, original) in [
        ([99; 32], OWNER_Q, ORIGINAL_Q),
        (PREDECESSOR, [99; 32], ORIGINAL_Q),
        (PREDECESSOR, OWNER_Q, [99; 32]),
    ] {
        assert!(matches!(
            term.check_bound_owner(predecessor, || Ok(owner), || Ok(original)),
            Err(WalletError::RecoveryGuarded)
        ));
    }
}

#[test]
fn signed_successor_review_refuses_replaced_proposal_signature_and_receiver_selection() {
    let admission = Admission::new();
    let issuer = SigningKey::from_bytes(&[34; 32]);
    let now = now_seconds();
    let original = proposal(now - 60, now + 600);
    let fingerprint = admission.sign(&original, &issuer);
    let (selected, sha256, signature) =
        Proposal::read(&admission.0, &issuer.verifying_key()).unwrap();
    let term = TermSuccessor::from_proposal(selected, sha256, signature).unwrap();
    assert_eq!(term.view.proposal_sha256, fingerprint);
    admission.write(RECEIVER_DISCOVERY_FILE, DISCOVERY);
    term.check_current_record(&admission.0).unwrap();
    term.check_discovery_record(&admission.0).unwrap();

    let mut replacement = original.clone();
    replacement["settled_fee"] = json!(2);
    admission.sign(&replacement, &issuer);
    assert!(Proposal::read(&admission.0, &issuer.verifying_key()).is_ok());
    assert!(matches!(
        term.check_current_record(&admission.0),
        Err(WalletError::RecoveryGuarded)
    ));
    admission.sign(&original, &SigningKey::from_bytes(&[35; 32]));
    assert!(matches!(
        term.check_current_record(&admission.0),
        Err(WalletError::RecoveryGuarded)
    ));
    admission.sign(&original, &issuer);
    term.check_current_record(&admission.0).unwrap();

    admission.write(RECEIVER_DISCOVERY_FILE, b"replacement receiver sidecar");
    assert!(matches!(
        term.check_discovery_record(&admission.0),
        Err(WalletError::RecoveryGuarded)
    ));
}
