//! Synthetic component metadata proves no history claim. The signed-history
//! target separately composes this relation with production authenticated replay.
use cec_disclosure::{
    SelectedOutputDisclosureV1,
    control::{self, Attachment, ControlBinding, Mode},
};
use cec_nam::{
    note::{self, FieldBytes, Opening},
    operation::Context,
};
use ff::Field;
use pasta_curves::Fp;
use zeroize::Zeroizing;

fn record() -> SelectedOutputDisclosureV1 {
    SelectedOutputDisclosureV1 {
        context: Context {
            bootstrap: [1; 32],
            genesis: [2; 32],
            proof: [3; 32],
            policy: [4; 32],
        },
        transaction: [5; 32],
        output_index: 1,
        opening: Opening {
            asset: note::NATIVE,
            amount: 17,
            owner: FieldBytes::from_field(note::owner(Fp::from(7)).unwrap()),
            rho: FieldBytes::from_field(Fp::from(9)),
        },
    }
}
fn binding() -> ControlBinding {
    ControlBinding {
        context: cec_core::wire::Context {
            network: [10; 32],
            config: [11; 32],
            profile: [12; 32],
        },
        engine_genesis_sha256: [13; 32],
        committed_height: 1,
        transaction_index: 2,
        position: 3,
        cut_height: 5,
        cut_state_hash: [14; 32],
        anchor_height: 6,
        anchor_block_hash: [15; 32],
    }
}
fn secret() -> Zeroizing<FieldBytes> {
    Zeroizing::new(FieldBytes::from_field(Fp::from(7)))
}
fn rebound(
    bytes: &[u8],
    record: &SelectedOutputDisclosureV1,
    binding: &ControlBinding,
    mode: Mode,
    challenge: [u8; 32],
) -> Attachment {
    let mut bytes = bytes.to_vec();
    bytes[40..72]
        .copy_from_slice(&control::statement_digest(record, binding, mode, challenge).unwrap());
    Attachment::decode(&bytes).unwrap()
}

#[test]
fn genuine_control_proofs_bind_record_context_challenge_mode_and_strict_bytes() {
    let record = record();
    let binding = binding();
    let challenge = [0x91; 32];
    let control =
        control::prove(&record, &binding, Mode::ControlOnly, challenge, secret()).unwrap();
    let checked =
        control::verify(&record, &binding, Mode::ControlOnly, challenge, &control).unwrap();
    assert!(checked.mode() == Mode::ControlOnly && checked.bound_nullifier().is_none());
    assert!(control.nullifier().is_none());
    let bytes = control.encode().unwrap();
    let control_again =
        control::prove(&record, &binding, Mode::ControlOnly, challenge, secret()).unwrap();
    assert!(
        *bytes != *control_again.encode().unwrap(),
        "production proof randomness must vary repeated proofs"
    );
    let nf = record.opening.nullifier(Fp::from(7)).unwrap();
    assert!(
        !bytes.windows(32).any(|window| window == nf.bytes()),
        "control-only attachment must not carry actual N"
    );
    let nullifier =
        control::prove(&record, &binding, Mode::Nullifier, challenge, secret()).unwrap();
    let checked =
        control::verify(&record, &binding, Mode::Nullifier, challenge, &nullifier).unwrap();
    assert!(checked.bound_nullifier().unwrap().nullifier() == nf);
    assert!(checked.bound_nullifier().unwrap().binding() == &binding);
    let nf_bytes = nullifier.encode().unwrap();
    assert!(nf_bytes.len() == bytes.len() + 32);
    eprintln!(
        "S04 component K={} control_proof_bytes={} nf_proof_bytes={} attachment_control={} attachment_nf={} profile={}",
        control::K,
        control.proof_len(),
        nullifier.proof_len(),
        bytes.len(),
        nf_bytes.len(),
        hex::encode(control::profile_identity().unwrap())
    );
    assert!(
        control::prove(
            &record,
            &binding,
            Mode::ControlOnly,
            challenge,
            Zeroizing::new(FieldBytes::from_field(Fp::from(8)))
        )
        .is_err()
    );
    assert!(
        control::prove(
            &record,
            &binding,
            Mode::ControlOnly,
            challenge,
            Zeroizing::new(FieldBytes::from_field(Fp::ZERO))
        )
        .is_err()
    );
    assert!(control::verify(&record, &binding, Mode::Nullifier, challenge, &control).is_err());
    assert!(control::verify(&record, &binding, Mode::ControlOnly, challenge, &nullifier).is_err());

    // Change actual records and rewrite the untrusted adjacent digest as an
    // attacker could; only transcript/instance binding can reject these cases.
    for change in 0..11 {
        let mut altered = record.clone();
        match change {
            0 => altered.context.bootstrap[31] ^= 0x80,
            1 => altered.context.genesis[31] ^= 0x80,
            2 => altered.context.proof[31] ^= 0x80,
            3 => altered.context.policy[31] ^= 0x80,
            4 => altered.transaction[31] ^= 0x80,
            5 => altered.output_index += 1,
            6 => altered.opening.asset = [0xff; 32], // admitted-style ID incl high bits
            7 => altered.opening.amount += 1,
            8 => altered.opening.owner = FieldBytes::from_field(note::owner(Fp::from(8)).unwrap()),
            9 => altered.opening.rho = FieldBytes::from_field(Fp::from(10)),
            _ => {
                altered.opening.asset = [0xff; 32];
                altered.opening.asset[31] = 0x7f
            }
        }
        let changed = rebound(&bytes, &altered, &binding, Mode::ControlOnly, challenge);
        assert!(
            control::verify(&altered, &binding, Mode::ControlOnly, challenge, &changed).is_err()
        );
    }
    for change in 0..12 {
        let mut altered = binding;
        let mut challenge = challenge;
        match change {
            0 => altered.context.network[31] ^= 0x80,
            1 => altered.context.config[31] ^= 0x80,
            2 => altered.context.profile[31] ^= 0x80,
            3 => altered.engine_genesis_sha256[31] ^= 0x80,
            4 => altered.committed_height += 1,
            5 => altered.transaction_index += 1,
            6 => altered.position += 1,
            7 => {
                altered.cut_height += 1;
                altered.anchor_height += 1
            }
            8 => altered.cut_state_hash[31] ^= 0x80,
            9 => altered.anchor_block_hash[31] ^= 0x80,
            10 => challenge[31] ^= 0x80,
            _ => challenge[0] ^= 1,
        }
        let changed = rebound(&bytes, &record, &altered, Mode::ControlOnly, challenge);
        assert!(
            control::verify(&record, &altered, Mode::ControlOnly, challenge, &changed).is_err()
        );
    }
    // Relabeling a control proof into NF mode fails after the attacker updates
    // the statement and supplies the actual expected N too.
    let mut upgraded = nf_bytes.to_vec();
    upgraded[109..].copy_from_slice(&bytes[77..]);
    let upgraded = Attachment::decode(&upgraded).unwrap();
    assert!(control::verify(&record, &binding, Mode::Nullifier, challenge, &upgraded).is_err());
    let mut unrelated = nf_bytes.to_vec();
    unrelated[73..105].copy_from_slice(&FieldBytes::from_field(Fp::from(19)).bytes());
    let unrelated = Attachment::decode(&unrelated).unwrap();
    assert!(control::verify(&record, &binding, Mode::Nullifier, challenge, &unrelated).is_err());
    for cut in 0..bytes.len() {
        assert!(Attachment::decode(&bytes[..cut]).is_err());
    }
    for changed in [0usize, 8, 72] {
        let mut malformed = bytes.to_vec();
        malformed[changed] ^= 0x80;
        assert!(Attachment::decode(&malformed).is_err());
    }
    for fill in [0u8, 0xff] {
        let mut malformed = nf_bytes.to_vec();
        malformed[73..105].fill(fill);
        assert!(Attachment::decode(&malformed).is_err());
    }
    let mut oversized = bytes.to_vec();
    oversized[73..77].copy_from_slice(&((control::MAX_PROOF_BYTES + 1) as u32).to_le_bytes());
    assert!(Attachment::decode(&oversized).is_err());
    let mut trailing = bytes.to_vec();
    trailing.push(0);
    assert!(Attachment::decode(&trailing).is_err());
    trailing[73..77].copy_from_slice(&((control.proof_len() + 1) as u32).to_le_bytes());
    let trailing = Attachment::decode(&trailing).unwrap();
    assert!(control::verify(&record, &binding, Mode::ControlOnly, challenge, &trailing).is_err());
    let mut no_nf = nf_bytes.to_vec();
    no_nf.drain(73..105);
    assert!(Attachment::decode(&no_nf).is_err());
    let mut hidden_nf = bytes.to_vec();
    hidden_nf.splice(73..73, nf.bytes());
    assert!(Attachment::decode(&hidden_nf).is_err());
    let mut invalid_cut = binding;
    invalid_cut.anchor_height += 1;
    assert!(
        control::statement_digest(&record, &invalid_cut, Mode::ControlOnly, challenge).is_err()
    );
}
