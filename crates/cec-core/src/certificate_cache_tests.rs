use super::*;
use ed25519_dalek::{Signer, SigningKey};

fn fixture(count: usize) -> (Roster, Context, Vec<SigningKey>) {
    let keys = (0..count)
        .map(|i| SigningKey::from_bytes(&[i as u8 + 1; 32]))
        .collect::<Vec<_>>();
    let roster = Roster::from_keys(
        &keys
            .iter()
            .map(|key| key.verifying_key().to_bytes())
            .collect::<Vec<_>>(),
    )
    .unwrap();
    (
        roster,
        Context {
            network: [1; 32],
            config: [2; 32],
            profile: [3; 32],
        },
        keys,
    )
}
fn certificate(context: &Context, roster: &Roster, keys: &[SigningKey], tx: Id) -> Certificate {
    let votes = keys
        .iter()
        .enumerate()
        .map(|(i, key)| Vote {
            phase: Phase::Reserve,
            tx,
            signer: i as u32,
            signature: key.sign(&context.statement(Phase::Reserve, tx)).to_bytes(),
        })
        .collect::<Vec<_>>();
    Certificate::collect(context, roster, Phase::Reserve, tx, &votes).unwrap()
}
fn reference(cert: &Certificate, context: &Context, roster: &Roster) -> Result<()> {
    cert.shape(roster)?;
    let statement = context.statement(cert.phase, cert.tx);
    let mut signatures = cert.signatures.iter();
    for (i, key) in roster.keys.iter().enumerate() {
        if cert.bitmap[i / 8] & (1 << (i % 8)) != 0 {
            key.verify_strict(
                &statement,
                &Signature::from_bytes(signatures.next().ok_or(Error::InvalidCertificate)?),
            )
            .map_err(|_| Error::InvalidCertificate)?;
        }
    }
    Ok(())
}
#[test]
fn repeated_exact_certificate_saves_all_strict_calls_but_variants_do_not_share_authority() {
    let (roster, context, keys) = fixture(9);
    let cert = certificate(&context, &roster, &keys, [4; 32]);
    let before = roster.cache.signatures.load(Ordering::Relaxed);
    cert.verify(&context, &roster).unwrap();
    assert_eq!(roster.cache.signatures.load(Ordering::Relaxed) - before, 9);
    cert.verify(&context, &roster).unwrap();
    assert_eq!(roster.cache.signatures.load(Ordering::Relaxed) - before, 9);
    let mut extra_invalid = cert.clone();
    extra_invalid.signatures[8][0] ^= 1;
    assert_eq!(
        reference(&extra_invalid, &context, &roster),
        Err(Error::InvalidCertificate)
    );
    assert_eq!(
        extra_invalid.verify(&context, &roster).err(),
        Some(Error::InvalidCertificate)
    );
    let mut variant = cert.clone();
    variant.signatures.truncate(7);
    variant.bitmap = vec![127, 0];
    let before = roster.cache.signatures.load(Ordering::Relaxed);
    variant.verify(&context, &roster).unwrap();
    assert_eq!(roster.cache.signatures.load(Ordering::Relaxed) - before, 7);
    assert_eq!(roster.cache.hits.load(Ordering::Relaxed), 1);
}
#[test]
fn warm_mutations_context_and_roster_changes_match_strict_reference() {
    let (roster, context, keys) = fixture(9);
    let cert = certificate(&context, &roster, &keys, [4; 32]);
    cert.verify(&context, &roster).unwrap();
    let mut mutations = Vec::new();
    let mut changed = cert.clone();
    changed.phase = Phase::Publish;
    mutations.push(changed);
    let mut changed = cert.clone();
    changed.tx[0] ^= 1;
    mutations.push(changed);
    let mut changed = cert.clone();
    changed.bitmap[1] |= 128;
    mutations.push(changed);
    for index in 0..9 {
        let mut changed = cert.clone();
        changed.signatures[index][63] ^= 1;
        mutations.push(changed);
    }
    for changed in mutations {
        assert_eq!(
            changed.verify(&context, &roster).map(|_| ()),
            reference(&changed, &context, &roster)
        );
    }
    for changed in [
        Context {
            network: [9; 32],
            ..context
        },
        Context {
            config: [9; 32],
            ..context
        },
        Context {
            profile: [9; 32],
            ..context
        },
    ] {
        assert_eq!(
            cert.verify(&changed, &roster).map(|_| ()),
            reference(&cert, &changed, &roster)
        );
    }
    let reversed = Roster::from_keys(
        &keys
            .iter()
            .rev()
            .map(|key| key.verifying_key().to_bytes())
            .collect::<Vec<_>>(),
    )
    .unwrap();
    assert_eq!(
        cert.verify(&context, &reversed).map(|_| ()),
        reference(&cert, &context, &reversed)
    );
    assert_eq!(reversed.cache.hits.load(Ordering::Relaxed), 0);
    let raw = cert.encode().unwrap();
    for length in 0..raw.len() {
        assert!(Certificate::decode(&raw[..length], &roster).is_err());
    }
    let mut trailing = raw;
    trailing.push(0);
    assert!(Certificate::decode(&trailing, &roster).is_err());
}
#[test]
fn cache_eviction_preserves_shared_handles_and_has_complete_cold_strict_fallback() {
    let (roster, context, keys) = fixture(1);
    let first = certificate(&context, &roster, &keys, [0; 32]);
    let raw = first.encode().unwrap();
    let roster_keys = roster.keys().collect::<Vec<_>>();
    let verified = first.verify(&context, &roster).unwrap();
    let cloned = verified.clone();
    let warm = first.verify(&context, &roster).unwrap();
    assert!(Arc::ptr_eq(&verified.data, &cloned.data));
    assert!(Arc::ptr_eq(&verified.data, &warm.data));
    assert!(std::ptr::eq(verified.certificate(), warm.certificate()));
    assert!(std::ptr::eq(verified.roster_keys(), warm.roster_keys()));
    assert_eq!(warm.phase(), Phase::Reserve);
    assert_eq!(warm.tx_id(), [0; 32]);
    assert_eq!(warm.context(), context);
    assert_eq!(warm.roster_keys(), roster_keys);
    assert_eq!(warm.certificate().encode().unwrap(), raw);
    let retained = Arc::downgrade(&verified.data);
    for index in 1u64..258 {
        let mut tx = [0; 32];
        tx[..8].copy_from_slice(&index.to_le_bytes());
        certificate(&context, &roster, &keys, tx)
            .verify(&context, &roster)
            .unwrap();
    }
    let snapshot = roster.verification_metrics();
    assert!(snapshot["items"].as_u64().unwrap() <= 256);
    assert!(snapshot["bytes"].as_u64().unwrap() <= 2 * 1024 * 1024);
    assert!(snapshot["evictions"].as_u64().unwrap() > 0);
    let before = roster.cache.signatures.load(Ordering::Relaxed);
    let cold = first.verify(&context, &roster).unwrap();
    assert_eq!(roster.cache.signatures.load(Ordering::Relaxed) - before, 1);
    assert!(!Arc::ptr_eq(&verified.data, &cold.data));
    assert_eq!(cold.certificate(), verified.certificate());
    drop(cold);
    drop(warm);
    drop(verified);
    drop(first);
    drop(roster);
    assert_eq!(cloned.context(), context);
    assert_eq!(cloned.roster_keys(), roster_keys);
    assert_eq!(cloned.certificate().encode().unwrap(), raw);
    assert!(retained.upgrade().is_some());
    drop(cloned);
    assert!(retained.upgrade().is_none());
}
