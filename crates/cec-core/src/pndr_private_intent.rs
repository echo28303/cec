//! Owner-local intent authentication, separate from protocol signing keys.
//! The established owner secret derives a domain-separated local signing seed;
//! neither the seed nor a writer/replay capability is serialized. This reuses
//! the already pinned strict Ed25519 implementation without a dependency change.
use ed25519_dalek::{Signature, Signer, SigningKey};
use sha2::{Digest, Sha256};

fn key(owner: &[u8]) -> Option<SigningKey> {
    if owner.is_empty() || owner.len() > 256 {
        return None;
    }
    let mut hash = Sha256::new();
    hash.update(b"CEC-PNDR-OWNER-LOCAL-INTENT-KEY-v1\0");
    hash.update((owner.len() as u64).to_be_bytes());
    hash.update(owner);
    let mut seed: [u8; 32] = hash.finalize().into();
    let key = SigningKey::from_bytes(&seed);
    for byte in &mut seed {
        unsafe { std::ptr::write_volatile(byte, 0) };
    }
    Some(key)
}
fn message(bytes: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"CEC-PNDR-OWNER-LOCAL-INTENT-DATA-v1\0");
    hash.update((bytes.len() as u64).to_be_bytes());
    hash.update(bytes);
    hash.finalize().into()
}
pub fn sign(owner: &[u8], bytes: &[u8]) -> Option<[u8; 64]> {
    Some(key(owner)?.sign(&message(bytes)).to_bytes())
}
pub fn verify(owner: &[u8], bytes: &[u8], tag: &[u8]) -> bool {
    let Some(key) = key(owner) else { return false };
    let Ok(tag) = Signature::from_slice(tag) else {
        return false;
    };
    key.verifying_key()
        .verify_strict(&message(bytes), &tag)
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_owner_and_intent_are_required() {
        let tag = sign(b"disposable-owner", b"bound-intent").unwrap();
        assert!(verify(b"disposable-owner", b"bound-intent", &tag));
        assert!(!verify(b"other-owner", b"bound-intent", &tag));
        assert!(!verify(b"disposable-owner", b"changed-intent", &tag));
        assert!(!verify(b"disposable-owner", b"bound-intent", &tag[..63]));
        assert!(sign(b"", b"bound-intent").is_none());
    }
}
