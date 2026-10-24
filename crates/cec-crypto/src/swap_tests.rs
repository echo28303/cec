use super::*;
use rand_core::RngCore;
use std::time::Instant;

fn terms() -> SwapPublicTerms {
    SwapPublicTerms {
        context: PaymentContext {
            network_id: [1; 32],
            config_hash: [2; 32],
            profile_id: [3; 32],
            fee: 1,
        },
        genesis_hash: [4; 32],
        capability_version: 1,
        nonce: [5; 32],
        secret_hash: secret_hash(&[6; 32]),
        expiry_unix_seconds: 2_000_000_000,
        activation_cutoff_unix_seconds: 1_999_999_900,
        minimum_remaining_seconds: 50,
        fee_policy_id: [7; 32],
        private_terms_commitment: [8; 32],
    }
}

// This focused assertion performs no proving. It starts with ciphertext that
// was genuinely produced and decrypted, then substitutes another canonical
// note commitment. Only this test module can construct the altered authority;
// production verification would reject its unchanged native signatures.
fn rejects_ciphertext_commitment_mismatch(
    verified: &VerifiedSwapLock,
    branch: SwapBranch,
    key: &IncomingViewingKey,
    address: &Address,
    value: u64,
) {
    let received = verified
        .check_private_output(branch, key, address, value)
        .unwrap();
    let index = received.action_index;
    let mut native = verified.branch_bytes(branch).to_vec();
    let other = 1 - index;
    let cmx = verified.commitments(branch)[other];
    let offset = 42 + index * ACTION_BYTES + 96;
    assert_ne!(&native[offset..offset + 32], &cmx);
    native[offset..offset + 32].copy_from_slice(&cmx);
    let bundle = parse_bundle(&native, PAYMENT_FLAGS).unwrap();
    assert!(bundle.decrypt_output_with_key(index, key).is_none());
    let mut altered = verified.clone();
    altered.bundles[branch.index()] = Arc::new(bundle);
    assert!(
        altered
            .trial_decrypt(branch, key)
            .iter()
            .all(|n| n.action_index != index)
    );
    assert!(
        altered
            .check_private_output(branch, key, address, value)
            .is_err()
    );
}
#[test]
fn canonical_terms_domains_and_bounds() {
    let t = terms();
    let bytes = t.encode().unwrap();
    assert_eq!(bytes.len(), SWAP_TERMS_BYTES);
    assert_eq!(SwapPublicTerms::decode(&bytes).unwrap(), t);
    for len in [0, SWAP_TERMS_BYTES - 1, SWAP_TERMS_BYTES + 1] {
        assert!(SwapPublicTerms::decode(&vec![0; len]).is_err());
    }
    let mut bad = t.clone();
    bad.capability_version = 2;
    assert!(bad.encode().is_err());
    bad = t.clone();
    bad.expiry_unix_seconds = bad.activation_cutoff_unix_seconds;
    assert!(bad.encode().is_err());
    bad = t.clone();
    bad.minimum_remaining_seconds = 0;
    assert!(bad.encode().is_err());
    bad = t.clone();
    bad.context.fee = u64::MAX;
    assert!(bad.encode().is_err());
    let mut boundary = t.clone();
    boundary.expiry_unix_seconds = MAX_SWAP_DEADLINE_UNIX_SECONDS;
    boundary.activation_cutoff_unix_seconds = MAX_SWAP_DEADLINE_UNIX_SECONDS - 50;
    boundary.minimum_remaining_seconds = 50;
    let at_max = boundary.encode().unwrap();
    assert_eq!(SwapPublicTerms::decode(&at_max).unwrap(), boundary);
    for expiry in [MAX_SWAP_DEADLINE_UNIX_SECONDS + 1, u64::MAX] {
        boundary.expiry_unix_seconds = expiry;
        boundary.activation_cutoff_unix_seconds = expiry - 50;
        assert_eq!(boundary.encode(), Err(CryptoError::WrongContext));
        // Supply otherwise structurally valid bytes to the strict decoder;
        // it must apply the same bound independently of the honest encoder.
        let mut wire = at_max.clone();
        wire[266..274].copy_from_slice(&expiry.to_le_bytes());
        wire[274..282].copy_from_slice(&(expiry - 50).to_le_bytes());
        assert_eq!(
            SwapPublicTerms::decode(&wire),
            Err(CryptoError::WrongContext)
        );
    }
    let j = joint_commitment(&bytes, b"claim", b"refund");
    let id = lock_id(&bytes, &j);
    assert_ne!(j, joint_commitment(&bytes, b"refund", b"claim"));
    assert_ne!(
        authorization_digest(&bytes, &j, &id, SwapBranch::Claim, b"claim"),
        authorization_digest(&bytes, &j, &id, SwapBranch::Refund, b"claim")
    );
    assert_ne!(
        private_agreement_commitment(b"amount=5", &[1; 32]),
        private_agreement_commitment(b"amount=5", &[2; 32])
    );
    assert_ne!(
        wallet_digest(b"claim"),
        authorization_digest(&bytes, &j, &id, SwapBranch::Claim, b"claim")
    );
}

#[test]
#[ignore = "six genuine proofs: two real input genesis, both frozen branches, dummy substitution, ordinary claim/refund re-spends"]
fn genuine_frozen_branches_mutations_and_respend() {
    let total = Instant::now();
    let mut t = terms();
    // New network/genesis and fresh private keys for this construction.
    OsRng.fill_bytes(&mut t.context.network_id);
    OsRng.fill_bytes(&mut t.genesis_hash);
    OsRng.fill_bytes(&mut t.nonce);
    let c = NativeCrypto::new();
    let key = generate_spending_key();
    let fvk = FullViewingKey::from(&key);
    let recipient_key = generate_spending_key();
    let recipient = FullViewingKey::from(&recipient_key);
    let own0 = fvk.address_at(0u32, Scope::External);
    let own1 = fvk.address_at(1u32, Scope::External);
    let genesis = c
        .build_genesis(
            &t.genesis_hash,
            0,
            &[PaymentOutput::new(own0, 100), PaymentOutput::new(own1, 100)],
        )
        .unwrap();
    let g = c.verify_genesis(&genesis, &t.genesis_hash, 0, 200).unwrap();
    let mut tree = CommitmentTree::from_commitments(g.commitments()).unwrap();
    let inputs: Vec<_> = g
        .trial_decrypt(&fvk.to_ivk(Scope::External))
        .into_iter()
        .map(|n| SpendInput {
            spending_key: key.clone(),
            note: n.note,
            path: tree.witness(n.action_index as u64).unwrap(),
        })
        .collect();
    assert_eq!(inputs.len(), 2);
    let claim_address = recipient.address_at(0u32, Scope::External);
    let refund_address = fvk.address_at(2u32, Scope::External);
    let change_address = fvk.address_at(3u32, Scope::External);
    let claim = [
        PaymentOutput::new(claim_address, 120),
        PaymentOutput::new(change_address, 79),
    ];
    let refund = [
        PaymentOutput::new(refund_address, 100),
        PaymentOutput::new(change_address, 99),
    ];
    assert_eq!(
        c.build_swap_lock(&t, &inputs[..1], &claim, &refund, tree.root())
            .err(),
        Some(CryptoError::Build)
    );
    let start = Instant::now();
    let bytes = c
        .build_swap_lock(&t, &inputs, &claim, &refund, tree.root())
        .unwrap();
    println!(
        "both_branch_build_seconds={:.3} lock_bytes={}",
        start.elapsed().as_secs_f64(),
        bytes.len()
    );
    let roots = [tree.root().to_bytes()];
    let start = Instant::now();
    let verified = c
        .verify_swap_lock(&bytes, &t.context, &t.genesis_hash, &roots)
        .unwrap();
    assert_eq!(
        unverified_swap_anchor_hints(&bytes, &t.context, &t.genesis_hash).unwrap(),
        [roots[0], roots[0]]
    );
    println!("joint_verify_seconds={:.3}", start.elapsed().as_secs_f64());
    assert_eq!(bytes.len(), SWAP_LOCK_BYTES);
    assert_eq!(verified.terms(), &t);
    assert_eq!(
        verified.anchor(SwapBranch::Claim),
        verified.anchor(SwapBranch::Refund)
    );
    assert_ne!(
        verified.commitments(SwapBranch::Claim),
        verified.commitments(SwapBranch::Refund)
    );
    let payout = verified
        .check_private_output(
            SwapBranch::Claim,
            &recipient.to_ivk(Scope::External),
            &claim_address,
            120,
        )
        .unwrap();
    assert!(
        verified
            .check_private_output(
                SwapBranch::Claim,
                &recipient.to_ivk(Scope::External),
                &claim_address,
                121
            )
            .is_err()
    );
    assert!(
        verified
            .check_private_output(
                SwapBranch::Claim,
                &recipient.to_ivk(Scope::External),
                &refund_address,
                120
            )
            .is_err()
    );
    verified
        .check_private_output(
            SwapBranch::Refund,
            &fvk.to_ivk(Scope::External),
            &refund_address,
            100,
        )
        .unwrap();
    rejects_ciphertext_commitment_mismatch(
        &verified,
        SwapBranch::Claim,
        &recipient.to_ivk(Scope::External),
        &claim_address,
        120,
    );
    rejects_ciphertext_commitment_mismatch(
        &verified,
        SwapBranch::Refund,
        &fvk.to_ivk(Scope::External),
        &refund_address,
        100,
    );
    assert!(
        c.verify_swap_lock(&bytes, &t.context, &[9; 32], &roots)
            .is_err()
    );
    assert_eq!(
        c.verify_swap_lock(&bytes, &t.context, &t.genesis_hash, &[])
            .err(),
        Some(CryptoError::UnknownAnchor)
    );
    // All public contexts/terms are independently signed. Mutate fields while
    // retaining their canonical encodings; local expected context matches the attack.
    for field in [2usize, 34, 66, 98, 130, 162, 194, 226, 258, 266, 274, 282] {
        let mut attacked = bytes.clone();
        attacked[MAGIC.len() + field] ^= 1;
        let changed =
            SwapPublicTerms::decode(&attacked[MAGIC.len()..MAGIC.len() + SWAP_TERMS_BYTES])
                .unwrap();
        assert!(
            c.verify_swap_lock(&attacked, &changed.context, &changed.genesis_hash, &roots)
                .is_err(),
            "term offset {field}"
        );
    }
    let base = MAGIC.len() + SWAP_TERMS_BYTES;
    // Both proof bodies, ciphertexts and all six signatures are authenticated.
    for offset in [
        base + 202,
        base + BODY_BYTES - PROOF_BYTES,
        base + BODY_BYTES,
        base + BODY_BYTES + 64,
        base + BODY_BYTES + 128,
        base + GENESIS_BYTES + 202,
        base + GENESIS_BYTES + BODY_BYTES - PROOF_BYTES,
        base + GENESIS_BYTES + BODY_BYTES,
        base + GENESIS_BYTES + BODY_BYTES + 64,
        base + GENESIS_BYTES + BODY_BYTES + 128,
    ] {
        let mut attacked = bytes.clone();
        attacked[offset] ^= 1;
        assert_eq!(
            c.verify_swap_lock(&attacked, &t.context, &t.genesis_hash, &roots)
                .err(),
            Some(CryptoError::InvalidAuthorization)
        );
    }
    let mut reversed = bytes.clone();
    reversed[base..base + GENESIS_BYTES].copy_from_slice(&bytes[base + GENESIS_BYTES..]);
    reversed[base + GENESIS_BYTES..].copy_from_slice(&bytes[base..base + GENESIS_BYTES]);
    assert_eq!(
        c.verify_swap_lock(&reversed, &t.context, &t.genesis_hash, &roots)
            .err(),
        Some(CryptoError::InvalidAuthorization)
    );
    // Permuting action records preserves the set but cannot preserve the
    // proof-bearing signed body. Set equality does not bypass authentication.
    let mut reordered = bytes.clone();
    reordered[base + 42..base + 42 + ACTION_BYTES]
        .copy_from_slice(&bytes[base + 42 + ACTION_BYTES..base + 42 + 2 * ACTION_BYTES]);
    reordered[base + 42 + ACTION_BYTES..base + 42 + 2 * ACTION_BYTES]
        .copy_from_slice(&bytes[base + 42..base + 42 + ACTION_BYTES]);
    reordered[base + BODY_BYTES..base + BODY_BYTES + 64]
        .copy_from_slice(&bytes[base + BODY_BYTES + 64..base + BODY_BYTES + 128]);
    reordered[base + BODY_BYTES + 64..base + BODY_BYTES + 128]
        .copy_from_slice(&bytes[base + BODY_BYTES..base + BODY_BYTES + 64]);
    assert_eq!(
        c.verify_swap_lock(&reordered, &t.context, &t.genesis_hash, &roots)
            .err(),
        Some(CryptoError::InvalidAuthorization)
    );
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(
        c.verify_swap_lock(&trailing, &t.context, &t.genesis_hash, &roots)
            .is_err()
    );
    for branch in [SwapBranch::Claim, SwapBranch::Refund] {
        assert!(
            c.verify_payment(verified.branch_bytes(branch), &t.context, &roots)
                .is_err()
        );
        for kind in [PaymentKind::Ordinary, PaymentKind::Recovery] {
            let mut disguised = t.context.header_bytes_for(kind).unwrap().to_vec();
            disguised.extend_from_slice(verified.branch_bytes(branch));
            assert_eq!(
                c.verify_payment(&disguised, &t.context, &roots).err(),
                Some(CryptoError::InvalidAuthorization)
            );
        }
        assert!(
            c.verify_genesis(verified.branch_bytes(branch), &t.genesis_hash, 0, 199)
                .is_err()
        );
    }
    // Independent proof failure: authorization rejects first in production,
    // but the exact pinned native verifier also rejects the corrupted proof.
    let mut corrupted = verified.branch_bytes(SwapBranch::Claim).to_vec();
    corrupted[BODY_BYTES - PROOF_BYTES] ^= 1;
    assert!(
        parse_bundle(&corrupted, PAYMENT_FLAGS)
            .unwrap()
            .verify_proof(&c.verifying_key)
            .is_err()
    );
    // A genuine one-real-plus-dummy transition is valid as an ordinary payment,
    // yet cannot substitute for either independently proof-checked escrow branch.
    let dummy = c
        .build_payment(
            &t.context,
            &inputs[..1],
            &[PaymentOutput::new(own0, 50), PaymentOutput::new(own1, 49)],
            tree.root(),
        )
        .unwrap();
    c.verify_payment(&dummy, &t.context, &roots).unwrap();
    let mut substitution = bytes.clone();
    substitution[base + GENESIS_BYTES..].copy_from_slice(&dummy[HEADER_BYTES..]);
    assert_eq!(
        c.verify_swap_lock(&substitution, &t.context, &t.genesis_hash, &roots)
            .err(),
        Some(CryptoError::Malformed("swap input set"))
    );
    // Replacing a real old note by value zero, while retaining its address/rho/
    // randomness, changes its commitment AND nullifier before proving.
    let old = inputs[0].note;
    let zero = Option::<Note>::from(Note::from_parts(
        old.recipient(),
        NoteValue::ZERO,
        old.rho(),
        *old.rseed(),
        VERSION.note_version(),
    ))
    .unwrap();
    assert_ne!(
        ExtractedNoteCommitment::from(old.commitment()).to_bytes(),
        ExtractedNoteCommitment::from(zero.commitment()).to_bytes()
    );
    assert_ne!(old.nullifier(&fvk), zero.nullifier(&fvk));
    // Component deferred-output experiment: no outputs until a chosen release.
    // Full exact-once/durable consensus ownership is tested by the ledger layer.
    let mut refund_tree = CommitmentTree::from_commitments(g.commitments()).unwrap();
    assert_eq!(tree.len(), 2);
    tree.append(&verified.commitments(SwapBranch::Claim))
        .unwrap();
    assert_eq!(tree.len(), 4);
    let position = 2 + payout.action_index as u64;
    let next = c
        .build_payment(
            &t.context,
            &[SpendInput {
                spending_key: recipient_key,
                note: payout.note,
                path: tree.witness(position).unwrap(),
            }],
            &[PaymentOutput::new(
                recipient.address_at(1u32, Scope::External),
                119,
            )],
            tree.root(),
        )
        .unwrap();
    c.verify_payment(&next, &t.context, &[tree.root().to_bytes()])
        .unwrap();
    // A separate selected-refund component snapshot proves the other payout
    // can also be consumed by genuine ordinary native authorization.
    refund_tree
        .append(&verified.commitments(SwapBranch::Refund))
        .unwrap();
    let refund_inputs: Vec<_> = verified
        .trial_decrypt(SwapBranch::Refund, &fvk.to_ivk(Scope::External))
        .into_iter()
        .map(|n| SpendInput {
            spending_key: key.clone(),
            note: n.note,
            path: refund_tree.witness(2 + n.action_index as u64).unwrap(),
        })
        .collect();
    assert_eq!(refund_inputs.len(), 2);
    let next = c
        .build_payment(
            &t.context,
            &refund_inputs,
            &[PaymentOutput::new(
                fvk.address_at(4u32, Scope::External),
                198,
            )],
            refund_tree.root(),
        )
        .unwrap();
    c.verify_payment(&next, &t.context, &[refund_tree.root().to_bytes()])
        .unwrap();
    println!(
        "total_component_seconds={:.3}",
        total.elapsed().as_secs_f64()
    );
}
