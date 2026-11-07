//! Isolated credential/storage component; no wallet proof, validator or funds.
use super::*;
use std::os::unix::fs::DirBuilderExt;

#[test]
fn swaps_s04_partial_publication_routes_only_exact_original_senders() {
    for root in [
        l::PRIVATE_SWAPS_S04,
        l::PRIVATE_SWAPS_S04_PREFLIGHT,
        l::PRIVATE_SWAPS_S04_R2,
    ] {
        let root = Path::new(root);
        for owner in ["p", "q", "r"] {
            let sender = root.join(owner).join("send");
            assert!(current_nam_sender(&sender));
            assert!(!current_nam_sender(&sender.join("nested")));
            assert!(!current_nam_sender(&sender.join("../send")));
        }
        assert!(!current_nam_sender(root));
        assert!(!current_nam_sender(&root.join("x/send")));
        assert!(!current_nam_sender(&root.join("restored/bob/send")));
        assert!(!current_nam_sender(
            &root.with_file_name("r3").join("q/send")
        ));
    }
}

fn signed_control_receipt(association: &a::Association, sequence: u64) -> Result<p::Receipt> {
    use ed25519_dalek::{Signer, SigningKey};
    let key = SigningKey::from_bytes(&[73; 32]);
    let metrics = Metrics::default();
    let pin = p::Pin::new([74; 32], key.verifying_key().to_bytes(), &metrics)?;
    let namespace = [75; 32];
    let mut raw = b"PNDRS09A\x01\x01".to_vec();
    raw.extend(pin.network());
    raw.extend(pin.service());
    raw.extend(namespace);
    raw.extend(association.grant);
    raw.extend(association.request);
    raw.extend(association.object);
    raw.extend(association.length.to_be_bytes());
    raw.extend(association.digest);
    raw.extend(sequence.to_be_bytes());
    raw.extend(association.generation.to_be_bytes());
    let mut message = b"CEC-PNDR-S09-AUTH\x01".to_vec();
    message.push(2);
    message.extend((raw.len() as u32).to_be_bytes());
    message.extend(&raw);
    raw.extend(key.sign(&message).to_bytes());
    p::Receipt::verify(&raw, &pin, &namespace, &association.object, &metrics)
}

#[test]
fn uncommitted_control_keeps_exact_partial_receipts_and_refuses_changed_or_lost_evidence()
-> Result<()> {
    // Genuine receipt signatures; synthetic public ciphertext DATA only. This
    // grants no publication or history authority and starts no service/Store.
    let control = b"original-sealed-control".to_vec();
    let expected = a::Association {
        object: [1; 32],
        length: control.len() as u32,
        digest: p::hash(&control, &Metrics::default()),
        grant: [3; 32],
        generation: 1,
        request: [1; 32],
    };
    let receipt = signed_control_receipt(&expected, 1)?;
    let check = |receipts: &[p::Receipt], fetched: &[Vec<u8>], retained: Option<&[u8]>| {
        check_uncommitted_control(&expected, &control, receipts, fetched, retained)
    };
    assert!(!check(&[], &[], None)?);
    assert!(check(
        std::slice::from_ref(&receipt),
        std::slice::from_ref(&control),
        Some(receipt.bytes())
    )?);
    // A materialized receipt whose original reply was not retained is still
    // present in the authenticated catalog; the DATA check does not recreate it.
    assert!(check(
        std::slice::from_ref(&receipt),
        std::slice::from_ref(&control),
        None
    )?);
    assert!(check(&[], &[], Some(receipt.bytes())).is_err());
    let mut changed = receipt.bytes().to_vec();
    *changed.last_mut().ok_or(Error::Invalid)? ^= 1;
    assert!(
        check(
            std::slice::from_ref(&receipt),
            std::slice::from_ref(&control),
            Some(&changed)
        )
        .is_err()
    );
    let other_receipt = signed_control_receipt(&expected, 2)?;
    assert!(
        check(
            std::slice::from_ref(&receipt),
            std::slice::from_ref(&control),
            Some(other_receipt.bytes())
        )
        .is_err()
    );
    for field in 0..6 {
        let mut observed = expected.clone();
        match field {
            0 => observed.object = [4; 32],
            1 => observed.request = [5; 32],
            2 => observed.grant = [6; 32],
            3 => observed.digest = [7; 32],
            4 => observed.length += 1,
            _ => observed.generation += 1,
        }
        let foreign = signed_control_receipt(&observed, 1)?;
        assert!(check(&[foreign], std::slice::from_ref(&control), None).is_err());
    }
    assert!(
        check(
            std::slice::from_ref(&receipt),
            &[b"changed-ciphertext".to_vec()],
            None
        )
        .is_err()
    );
    assert!(
        check(
            &[receipt.clone(), receipt],
            &[control.clone(), control.clone()],
            None
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn discovery_v3_uses_selected_capacity_and_u16_history_count() -> Result<()> {
    let capacity = w::Capacity::S28LocalV1;
    let maximum = capacity.max_transactions();
    assert!(maximum > usize::from(u8::MAX));
    for count in [1, 65, 256, maximum] {
        assert!(discovery_controls_allowed(capacity, count));
        let raw = discovery_response_prefix(capacity, b"signed-current", count)?;
        let mut reader = l::Cursor::new(&raw);
        reader.tag(b"PNDRS19RD\x03")?;
        assert_eq!(reader.array::<32>()?, capacity.identity());
        assert_eq!(reader.blob(64)?, b"signed-current");
        assert_eq!(usize::from(u16::from_be_bytes(reader.array()?)), count);
        reader.end()?;
    }
    for count in [0, maximum + 1, usize::from(u16::MAX) + 1] {
        assert!(!discovery_controls_allowed(capacity, count));
        assert!(discovery_response_prefix(capacity, b"signed-current", count).is_err());
    }
    Ok(())
}
