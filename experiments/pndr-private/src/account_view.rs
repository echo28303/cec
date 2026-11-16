//! Pure native validation for the independently pinned account-view helper.
//! No paths, wallet runtime, provider or financial store are accepted.
#[path = "../../../crates/cec-disclosure/src/account_view_wire.rs"]
pub mod wire;
use crate::{contacts, nd1};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use zeroize::Zeroizing;

pub const RECEIPT: &[u8; 8] = b"AVCRYP01";
const CAP: usize = 64 * 1024;
type Result<T> = std::result::Result<T, ()>;

fn check(content: &wire::Content) -> Result<()> {
    let mut delivery_keys = Vec::new();
    let mut recovery_keys = Vec::new();
    for d in &content.deliveries {
        let signed = contacts::SignedBundle::parse(&d.bundle).map_err(|_| ())?;
        let b = signed.body();
        let context = contacts::TrustedContext {
            network: content.context.network,
            config: content.context.configuration,
            profile: content.context.profile,
            genesis: content.context.genesis,
        };
        // Reuse the native policy, signature and original-generation verifier.
        // Issued time authenticates archival authority without implying current
        // send validity or consulting/altering a clock.
        let floor = contacts::OwnerTrustEvent::independently_verified_exchange(
            [0; 16],
            b"account-view",
            d.contact_root,
            context,
        )
        .map_err(|_| ())?;
        match floor
            .plan_history_update(&d.bundle, b.issued_at)
            .map_err(|_| ())?
        {
            contacts::PlannedUpdate::Accepted(_) => (),
            contacts::PlannedUpdate::Conflict(_) => return Err(()),
        }
        let key = nd1::DeliveryKey::from_seed(*d.seed).map_err(|_| ())?;
        if b.generation != 1
            || b.parent != [0; 32]
            || b.delivery_generation != 1
            || b.recovery_generation != 1
            || d.generation != 1
            || b.destination != content.owner
            || key.public_key() != b.delivery_key
            || [
                b.directory_root,
                b.arrangement_root,
                b.policy_commitment,
                b.locator,
            ]
            .contains(&[0; 32])
        {
            return Err(());
        }
        delivery_keys.push(b.delivery_key);
        recovery_keys.push(b.recovery_key);
    }
    // Delivery identities differ across roles and from all recovery identities.
    // The original owner arrangement deliberately shares its recovery key.
    if delivery_keys[0] == delivery_keys[1]
        || delivery_keys
            .iter()
            .any(|d| recovery_keys.iter().any(|r| d == r))
    {
        return Err(());
    }
    Ok(())
}

/// Real ND1 utility checks, using a finite synthetic note sealed to the imported
/// key. Success is cryptographic utility, never inclusion or spendability.
fn utility(content: &wire::Content) -> Result<()> {
    use cec_nam::note::{FieldBytes, Opening};
    use nd1::{Association, KeyPurpose, Payload, Purpose};
    for d in &content.deliveries {
        let bundle = contacts::SignedBundle::parse(&d.bundle).map_err(|_| ())?;
        let b = bundle.body();
        let key = nd1::DeliveryKey::from_seed(*d.seed).map_err(|_| ())?;
        let context = |network| {
            nd1::Context::new(
                network,
                content.context.configuration,
                content.context.profile,
                content.context.genesis,
                Purpose::Delivery,
                d.role,
                d.generation,
            )
            .map_err(|_| ())
        };
        let original = context(content.context.network)?;
        let mut other_network = content.context.network;
        other_network[0] ^= 1;
        let alternate = context(other_network)?;
        let opening = Opening::new([0; 32], 1, FieldBytes::new(content.owner).map_err(|_| ())?)
            .map_err(|_| ())?;
        // Attempt the wallet's actual seed-to-NAM-secret interpretation. This
        // matches the maintained rejection-sampling relation without importing
        // the owner wallet dependency graph into this independent helper.
        let mut candidate = None;
        for counter in 0u32..1024 {
            let mut h = Sha256::new();
            h.update(b"CEC-NAM-wallet-spending-secret-v1\0");
            h.update(d.seed.as_ref());
            h.update(counter.to_le_bytes());
            let bytes: Zeroizing<[u8; 32]> = Zeroizing::new(h.finalize().into());
            if let Ok(value) = FieldBytes::new(*bytes) {
                if !value.is_zero() {
                    candidate = Some(value);
                    break;
                }
            }
        }
        let candidate = Zeroizing::new(candidate.ok_or(())?);
        if opening.nullifier(candidate.field()).is_ok() {
            return Err(());
        }
        let mut payload = Payload {
            request: None,
            context: [4; 32],
            transaction: [5; 32],
            output_index: 0,
            opening,
            association: Association {
                recipient: content.owner,
                delivery_key: Sha256::digest(&b.delivery_key).into(),
                recovery_key: Sha256::digest(&b.recovery_key).into(),
                generation: 1,
                purpose: KeyPurpose::Delivery,
            },
        };
        let plain = payload.encode().map_err(|_| ())?;
        let frame = nd1::seal(key.public_key(), &plain, &original).map_err(|_| ())?;
        let canonical = wire::encode(content).map_err(|_| ())?;
        let mut request = Zeroizing::new(b"AVOPEN01".to_vec());
        request.extend((canonical.len() as u32).to_be_bytes());
        request.extend_from_slice(&canonical);
        request.push(d.role);
        request.extend((frame.len() as u32).to_be_bytes());
        request.extend_from_slice(&frame);
        let opened = open_request(&request)?;
        if opened.get(44..) != Some(plain.as_slice()) {
            return Err(());
        }
        // A frame can authenticate to this key/context while its embedded
        // association names different authority. The reusable opener must
        // reject that mismatch after successful native decryption.
        payload.association.recovery_key[0] ^= 1;
        let wrong_plain = payload.encode().map_err(|_| ())?;
        let wrong_frame = nd1::seal(key.public_key(), &wrong_plain, &original).map_err(|_| ())?;
        let mut wrong_request = Zeroizing::new(request[..13 + canonical.len()].to_vec());
        wrong_request.extend((wrong_frame.len() as u32).to_be_bytes());
        wrong_request.extend_from_slice(&wrong_frame);
        if open_request(&wrong_request).is_ok() {
            return Err(());
        }
        request.push(0);
        if open_request(&request).is_ok() {
            return Err(());
        }
        if nd1::open(&key, &frame, &original)
            .map_err(|_| ())?
            .as_slice()
            != plain.as_slice()
            || nd1::open(&key, &frame, &alternate).is_ok()
        {
            return Err(());
        }
        let mut wrong_seed = Zeroizing::new(*d.seed);
        wrong_seed[0] ^= 1;
        let wrong = nd1::DeliveryKey::from_seed(*wrong_seed).map_err(|_| ())?;
        if nd1::open(&wrong, &frame, &original).is_ok() {
            return Err(());
        }
        // Honest key-wide scope: a separately sealed alternate-context frame
        // does open with the same seed when its correct context is supplied.
        let alternate_frame = nd1::seal(key.public_key(), &plain, &alternate).map_err(|_| ())?;
        if nd1::open(&key, &alternate_frame, &alternate)
            .map_err(|_| ())?
            .as_slice()
            != plain.as_slice()
        {
            return Err(());
        }
    }
    Ok(())
}

/// Exact request binding for reusable delivery opening; no path or observer state.
fn open_request(raw: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if raw.len() < 17 || &raw[..8] != b"AVOPEN01" {
        return Err(());
    }
    let n = u32::from_be_bytes(raw[8..12].try_into().map_err(|_| ())?) as usize;
    if n > wire::MAX_PLAINTEXT_BYTES {
        return Err(());
    }
    let end = 12usize.checked_add(n).ok_or(())?;
    let content = wire::decode(raw.get(12..end).ok_or(())?).map_err(|_| ())?;
    check(&content)?;
    let role = *raw.get(end).ok_or(())?;
    let frame_at = end.checked_add(5).ok_or(())?;
    let len = u32::from_be_bytes(
        raw.get(end + 1..frame_at)
            .ok_or(())?
            .try_into()
            .map_err(|_| ())?,
    ) as usize;
    if len > cec_crypto::pndr_nd1::FRAME_CAP || frame_at.checked_add(len) != Some(raw.len()) {
        return Err(());
    }
    let d = content
        .deliveries
        .iter()
        .find(|d| d.role == role)
        .ok_or(())?;
    let bundle = contacts::SignedBundle::parse(&d.bundle).map_err(|_| ())?;
    let b = bundle.body();
    let key = nd1::DeliveryKey::from_seed(*d.seed).map_err(|_| ())?;
    let context = nd1::Context::new(
        content.context.network,
        content.context.configuration,
        content.context.profile,
        content.context.genesis,
        nd1::Purpose::Delivery,
        role,
        d.generation,
    )
    .map_err(|_| ())?;
    let plain = nd1::open(&key, &raw[frame_at..], &context).map_err(|_| ())?;
    let payload = nd1::Payload::decode(&plain).map_err(|_| ())?;
    let expected = nd1::Association {
        recipient: content.owner,
        delivery_key: Sha256::digest(&b.delivery_key).into(),
        recovery_key: Sha256::digest(&b.recovery_key).into(),
        generation: d.generation,
        purpose: nd1::KeyPurpose::Delivery,
    };
    if payload.association != expected || payload.opening.owner.bytes() != content.owner {
        return Err(());
    }
    let mut hash = Sha256::new();
    hash.update(b"CEC-W03-ACCOUNT-VIEW-OPEN-v1\0");
    hash.update((raw.len() as u64).to_be_bytes());
    hash.update(raw);
    let digest: [u8; 32] = hash.finalize().into();
    let mut response = Zeroizing::new(b"AVOPENOK".to_vec());
    response.extend(digest);
    response.extend((plain.len() as u32).to_be_bytes());
    response.extend_from_slice(&plain);
    Ok(response)
}

pub fn run() -> Result<()> {
    let mode = std::env::args().nth(1).unwrap_or_else(|| "validate".into());
    if std::env::args().count() > 2 || !matches!(mode.as_str(), "validate" | "utility" | "open") {
        return Err(());
    }
    let mut raw = Zeroizing::new(Vec::new());
    std::io::stdin()
        .take((CAP + 1) as u64)
        .read_to_end(&mut raw)
        .map_err(|_| ())?;
    if raw.len() > CAP {
        return Err(());
    }
    if mode == "open" {
        let response = open_request(&raw)?;
        return std::io::stdout().write_all(&response).map_err(|_| ());
    }
    let content = wire::decode(&raw).map_err(|_| ())?;
    check(&content)?;
    if mode == "utility" {
        utility(&content)?;
    }
    let digest = wire::content_digest(&raw);
    let mut out = std::io::stdout().lock();
    out.write_all(RECEIPT)
        .and_then(|_| out.write_all(&digest))
        .map_err(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> wire::Content {
        let context = wire::NativeContext {
            network: [1; 32],
            configuration: [2; 32],
            profile: [3; 32],
            genesis: [4; 32],
        };
        let mut owner = [0; 32];
        owner[0] = 9;
        let deliveries = (1..=2)
            .map(|role| {
                let seed = Zeroizing::new([role; 32]);
                let key = nd1::DeliveryKey::from_seed(*seed).unwrap();
                let recovery = nd1::DeliveryKey::from_seed([role + 4; 32]).unwrap();
                let issuer = contacts::ContactIssuer::generate().unwrap();
                let body = contacts::BundleBody {
                    authentication_suite: 1,
                    root: issuer.public_key(),
                    context: contacts::TrustedContext {
                        network: context.network,
                        config: context.configuration,
                        profile: context.profile,
                        genesis: context.genesis,
                    },
                    generation: 1,
                    parent: [0; 32],
                    issued_at: 10,
                    new_send_until: 20,
                    destination: owner,
                    delivery_generation: 1,
                    delivery_key: key.public_key().try_into().unwrap(),
                    recovery_generation: 1,
                    recovery_key: recovery.public_key().try_into().unwrap(),
                    mode: 0,
                    kem: 0x647a,
                    kdf: 1,
                    aead: 3,
                    directory_root: [5; 32],
                    arrangement_root: [6; 32],
                    policy_commitment: [7; 32],
                    locator: [8; 32],
                    authority: 1,
                };
                wire::Delivery {
                    role,
                    generation: 1,
                    seed,
                    contact_root: issuer.public_key().contact_exchange_bytes(),
                    bundle: body.issue_for_contact_sharing(&issuer).unwrap(),
                }
            })
            .collect();
        wire::Content {
            owner,
            context,
            deliveries,
            // Synthetic bounded placeholders are intentionally not scope-helper
            // valid; this test exercises the independent native crypto boundary.
            scopes: (0..4)
                .map(|i| wire::ReadScope {
                    role: 1 + (i / 2) as u8,
                    domain: (i % 2) as u8,
                    network: context.network,
                    service: [1; 32],
                    public_key: [2; 32],
                    failure_domain: [3; 32],
                    namespace: [4; 32],
                    account: [5; 32],
                    policy: [6; 32],
                    catalog: [7; 32],
                    configuration: [8; 32],
                    max_events: 1,
                    generation: 1,
                    discover: vec![0; 243],
                    read: vec![0; 226],
                })
                .collect(),
        }
    }
    #[test]
    fn native_original_bundle_keys_and_nd1_utility() {
        let mut content = fixture();
        check(&content).unwrap();
        utility(&content).unwrap();
        content.deliveries[0].seed[0] ^= 1;
        assert!(check(&content).is_err());
        content.deliveries[0].seed[0] ^= 1;
        content.deliveries[0].bundle[2907] ^= 1;
        assert!(check(&content).is_err());
    }
}
