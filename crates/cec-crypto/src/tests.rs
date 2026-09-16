use super::*;
use std::{fs, time::Instant};

#[test]
fn fixed_sizes_header_and_empty_tree() {
    assert_eq!(PROOF_BYTES, 7264);
    assert_eq!(PAYMENT_BYTES, 9257);
    assert_eq!(GENESIS_BYTES, 9142);
    let c = PaymentContext {
        network_id: [1; 32],
        config_hash: [2; 32],
        profile_id: [3; 32],
        fee: 7,
    };
    let h = c.header_bytes().unwrap();
    assert_eq!(&h[..2], &[0, 0]);
    assert_eq!(&h[98..106], &[0; 8]);
    assert_eq!(&h[106..114], &7_u64.to_le_bytes());
    assert_eq!(h[114], 1);
    let t = CommitmentTree::default();
    assert_eq!(t.root(), Anchor::empty_tree());
    assert!(t.witness(0).is_err());
    let mut bad = c;
    bad.fee = u64::MAX;
    assert_eq!(bad.header_bytes(), Err(CryptoError::InvalidFee));
}

#[test]
fn malformed_native_fields_are_bounded() {
    for n in [0, 1, 100, GENESIS_BYTES - 1, GENESIS_BYTES + 1] {
        assert!(parse_bundle(&vec![0; n], 3).is_err());
    }
    let mut bytes = vec![0; GENESIS_BYTES];
    bytes[0] = 3;
    bytes[41] = 2;
    assert!(parse_bundle(&bytes, 3).is_err()); // Identity rk/epk are invalid.
    bytes[0] = 7;
    assert!(parse_bundle(&bytes, 3).is_err());
    bytes[0] = 3;
    bytes[41] = 3;
    assert!(parse_bundle(&bytes, 3).is_err());
}

/// Expensive real native proofs. Explicitly run with --ignored --test-threads=1.
/// The optional vector directory contains public data only, never wallet keys/witnesses.
#[test]
#[ignore = "real native genesis/payment/respend proofs; run explicitly in release mode"]
fn native_genesis_payment_respend_and_negative_matrix() {
    let start = Instant::now();
    let crypto = NativeCrypto::new();
    eprintln!("native fixed keys built in {:?}", start.elapsed());
    let sender = generate_spending_key();
    let receiver = generate_spending_key();
    let third = generate_spending_key();
    let sender_fvk = FullViewingKey::from(&sender);
    let receiver_fvk = FullViewingKey::from(&receiver);
    let third_fvk = FullViewingKey::from(&third);
    let context = PaymentContext {
        network_id: [1; 32],
        config_hash: [2; 32],
        profile_id: [3; 32],
        fee: 1,
    };
    let boot = [4; 32];
    let genesis = crypto
        .build_genesis(
            &boot,
            0,
            &[PaymentOutput::new(
                sender_fvk.address_at(0_u32, Scope::External),
                100,
            )],
        )
        .unwrap();
    let genesis_verified = crypto.verify_genesis(&genesis, &boot, 0, 100).unwrap();
    assert!(crypto.verify_genesis(&genesis, &boot, 0, 99).is_err());
    assert!(crypto.verify_genesis(&genesis, &boot, 1, 100).is_err());
    let mut injected = context.header_bytes().unwrap().to_vec();
    injected.extend_from_slice(&genesis);
    assert!(
        crypto
            .verify_payment(&injected, &context, &[Anchor::empty_tree().to_bytes()])
            .is_err()
    );
    let mut tree = CommitmentTree::default();
    tree.append(&genesis_verified.commitments).unwrap();
    let genesis_root = tree.root();
    let received = genesis_verified.trial_decrypt(&sender_fvk.to_ivk(Scope::External));
    assert_eq!(received.len(), 1);
    assert_eq!(received[0].note.value().inner(), 100);
    assert!(
        genesis_verified
            .trial_decrypt(&receiver_fvk.to_ivk(Scope::External))
            .is_empty()
    );
    let input = SpendInput {
        spending_key: sender,
        note: received[0].note,
        path: tree.witness(received[0].action_index as u64).unwrap(),
    };
    assert_eq!(
        input.path.root(input.note.commitment().into()),
        genesis_root
    );
    // Orchard's action relation alone permits spending the same note twice.
    // Produce a genuine proof and all native authorizations before testing the CEC guard.
    let duplicate = crypto
        .build_payment(
            &context,
            &[
                SpendInput {
                    spending_key: sender,
                    note: received[0].note,
                    path: input.path.clone(),
                },
                SpendInput {
                    spending_key: sender,
                    note: received[0].note,
                    path: input.path.clone(),
                },
            ],
            &[PaymentOutput::new(
                receiver_fvk.address_at(0_u32, Scope::External),
                199,
            )],
            genesis_root,
        )
        .unwrap();
    let native_duplicate = parse_bundle(&duplicate[HEADER_BYTES..], 3).unwrap();
    native_duplicate
        .verify_proof(&crypto.verifying_key)
        .unwrap();
    let duplicate_digest = wallet_digest(&duplicate[..HEADER_BYTES + BODY_BYTES]);
    for a in native_duplicate.actions() {
        a.rk().verify(&duplicate_digest, a.authorization()).unwrap();
    }
    native_duplicate
        .binding_validating_key()
        .verify(
            &duplicate_digest,
            native_duplicate.authorization().binding_signature(),
        )
        .unwrap();
    assert_eq!(
        crypto
            .verify_payment(&duplicate, &context, &[genesis_root.to_bytes()])
            .err(),
        Some(CryptoError::DuplicateNullifier)
    );
    eprintln!(
        "duplicate-input case: genuine native proof and all native signatures valid; CEC rejects DuplicateNullifier"
    );
    let outputs = [
        PaymentOutput::new(receiver_fvk.address_at(0_u32, Scope::External), 60),
        PaymentOutput::new(sender_fvk.address_at(1_u32, Scope::External), 39),
    ];
    let payment = crypto
        .build_payment(&context, &[input], &outputs, genesis_root)
        .unwrap();
    let verified = crypto
        .verify_payment(&payment, &context, &[genesis_root.to_bytes()])
        .unwrap();
    let note = verified
        .trial_decrypt(&receiver_fvk.to_ivk(Scope::External))
        .remove(0);
    assert_eq!(note.note.value().inner(), 60);
    let change = verified.trial_decrypt(&sender_fvk.to_ivk(Scope::External));
    assert_eq!(change.len(), 1);
    assert_eq!(change[0].note.value().inner(), 39);
    assert!(tree.witness(tree.len() + note.action_index as u64).is_err()); // uncheckpointed output unavailable
    let first_payment_position = tree.len();
    tree.append(&verified.commitments).unwrap();
    let payment_root = tree.root();
    // A committed historical root remains valid after the next checkpoint.
    crypto
        .verify_payment(
            &payment,
            &context,
            &[genesis_root.to_bytes(), payment_root.to_bytes()],
        )
        .unwrap();
    let respend = crypto
        .build_payment(
            &context,
            &[SpendInput {
                spending_key: receiver,
                note: note.note,
                path: tree
                    .witness(first_payment_position + note.action_index as u64)
                    .unwrap(),
            }],
            &[PaymentOutput::new(
                third_fvk.address_at(0_u32, Scope::External),
                59,
            )],
            payment_root,
        )
        .unwrap();
    let respend_verified = crypto
        .verify_payment(&respend, &context, &[payment_root.to_bytes()])
        .unwrap();
    assert_eq!(
        respend_verified.trial_decrypt(&third_fvk.to_ivk(Scope::External))[0]
            .note
            .value()
            .inner(),
        59
    );
    let respend_position = tree.len();
    tree.append(&respend_verified.commitments).unwrap();
    let respend_root = tree.root();
    let third_note = respend_verified
        .trial_decrypt(&third_fvk.to_ivk(Scope::External))
        .remove(0);
    let merge = crypto
        .build_payment(
            &context,
            &[
                SpendInput {
                    spending_key: third,
                    note: third_note.note,
                    path: tree
                        .witness(respend_position + third_note.action_index as u64)
                        .unwrap(),
                },
                SpendInput {
                    spending_key: sender,
                    note: change[0].note,
                    path: tree
                        .witness(first_payment_position + change[0].action_index as u64)
                        .unwrap(),
                },
            ],
            &[PaymentOutput::new(
                receiver_fvk.address_at(1_u32, Scope::External),
                97,
            )],
            respend_root,
        )
        .unwrap();
    let merge_verified = crypto
        .verify_payment(&merge, &context, &[respend_root.to_bytes()])
        .unwrap();
    assert_eq!(
        merge_verified.trial_decrypt(&receiver_fvk.to_ivk(Scope::External))[0]
            .note
            .value()
            .inner(),
        97
    );
    tree.append(&merge_verified.commitments).unwrap();
    let mut negative_checks = 1;
    // Every outer identity and public native field, proof and authorization field.
    for offset in [
        0, 2, 34, 66, 98, 106, 114, 115, 116, 124, 156, 157, 189, 221, 253, 285, 317, 897, 977,
        1009, 1041, 1073, 1105, 1137, 1717, 1797, 1801, 9065, 9129, 9193,
    ] {
        let mut bad = payment.clone();
        bad[offset] ^= 1;
        assert!(
            crypto
                .verify_payment(&bad, &context, &[genesis_root.to_bytes()])
                .is_err(),
            "accepted changed offset {offset}"
        );
        negative_checks += 1;
    }
    for len in [0, HEADER_BYTES, PAYMENT_BYTES - 1, PAYMENT_BYTES + 1] {
        let mut bad = payment.clone();
        bad.resize(len, 0);
        assert!(
            crypto
                .verify_payment(&bad, &context, &[genesis_root.to_bytes()])
                .is_err()
        );
        negative_checks += 1;
    }
    let mut bad = payment.clone();
    let second = HEADER_BYTES + 42 + ACTION_BYTES + 32;
    let first = HEADER_BYTES + 42 + 32;
    bad.copy_within(first..first + 32, second);
    assert!(
        crypto
            .verify_payment(&bad, &context, &[genesis_root.to_bytes()])
            .is_err()
    );
    negative_checks += 1;
    let mut bad = payment.clone();
    bad[HEADER_BYTES + 1..HEADER_BYTES + 9].copy_from_slice(&(-1_i64).to_le_bytes());
    assert_eq!(
        crypto
            .verify_payment(&bad, &context, &[genesis_root.to_bytes()])
            .err(),
        Some(CryptoError::InvalidFee)
    );
    negative_checks += 1;
    assert_eq!(
        crypto.verify_payment(&payment, &context, &[]).err(),
        Some(CryptoError::UnknownAnchor)
    );
    negative_checks += 1;
    for offset in [124, 157, 189, 221, 253, 285, 977, 1009, 1041, 1073, 1105] {
        let mut bad = payment.clone();
        bad[offset..offset + 32].fill(0xff);
        assert!(
            crypto
                .verify_payment(&bad, &context, &[genesis_root.to_bytes()])
                .is_err()
        );
        negative_checks += 1;
    }
    for offset in [221, 285, 1041, 1105] {
        let mut bad = payment.clone();
        bad[offset..offset + 32].fill(0);
        assert!(
            crypto
                .verify_payment(&bad, &context, &[genesis_root.to_bytes()])
                .is_err()
        );
        negative_checks += 1;
    }
    // Independent proof failure: directly invoke native proof verification with tampered proof
    // so rejection cannot be merely an earlier invalid CEC signature.
    let mut bad = payment.clone();
    bad[HEADER_BYTES + 1682 + 4] ^= 1;
    let parsed = parse_bundle(&bad[HEADER_BYTES..], 3).unwrap();
    assert!(parsed.verify_proof(&crypto.verifying_key).is_err());
    negative_checks += 1;
    let wrong_vk = VerifyingKey::build(OrchardCircuitVersion::PostNu6_3);
    let good = parse_bundle(&payment[HEADER_BYTES..], 3).unwrap();
    assert!(good.verify_proof(&wrong_vk).is_err());
    negative_checks += 1;
    // Genesis proof also has to fail independently when changed.
    let mut bad = genesis.clone();
    bad[1682 + 4] ^= 1;
    assert!(
        parse_bundle(&bad, 2)
            .unwrap()
            .verify_proof(&crypto.verifying_key)
            .is_err()
    );
    negative_checks += 1;
    if let Ok(dir) = std::env::var("CEC_PUBLIC_VECTOR_DIR") {
        let dir = std::path::Path::new(&dir);
        fs::create_dir_all(dir).unwrap();
        fs::write(dir.join("genesis.bin"), &genesis).unwrap();
        fs::write(dir.join("payment.bin"), &payment).unwrap();
        fs::write(dir.join("respend.bin"), &respend).unwrap();
        fs::write(dir.join("merge.bin"), &merge).unwrap();
        fs::write(dir.join("duplicate-nullifier.bin"), &duplicate).unwrap();
        let j = serde_json::json!({"classification":"public verification vectors; fresh private wallet keys not exported","context":"synthetic context for adapter tests, not a network descriptor","network_id":hex::encode(context.network_id),"config_hash":hex::encode(context.config_hash),"profile_id":hex::encode(context.profile_id),"boot_id":hex::encode(boot),"fee":1,"issued":100,"proof_bytes":PROOF_BYTES,"payment_bytes":PAYMENT_BYTES,"genesis_root":hex::encode(genesis_root.to_bytes()),"payment_root":hex::encode(payment_root.to_bytes()),"respend_root":hex::encode(respend_root.to_bytes()),"merge_root":hex::encode(tree.root().to_bytes()),"payment_tx_id":hex::encode(verified.tx_id),"respend_tx_id":hex::encode(respend_verified.tx_id),"wallet_digest":hex::encode(wallet_digest(&payment[..HEADER_BYTES+BODY_BYTES])),"native_duplicate_proof_and_auth_valid":true,"negative_checks":negative_checks,"elapsed_seconds":start.elapsed().as_secs_f64()});
        fs::write(
            dir.join("roundtrip.json"),
            serde_json::to_vec_pretty(&j).unwrap(),
        )
        .unwrap();
    }
    eprintln!(
        "native genesis/payment/respend complete: {negative_checks} negative checks, {:?}",
        start.elapsed()
    );
}

#[test]
#[ignore = "build native fixed keys and verify embedded startup known answers"]
fn native_startup_known_answers() {
    NativeCrypto::checked_new().unwrap();
}

/// Document 04 section 9 and document 11 section 3 require ciphertext replacement.
/// Both donors are independently valid payments of distinct committed notes. Only
/// public ciphertext material is exchanged; no secret or transaction bytes are logged.
#[test]
#[ignore = "real native proofs for two independently funded ciphertext-swap donors"]
fn native_ciphertext_swaps_are_bound_by_every_authorization() {
    let crypto = NativeCrypto::new();
    let context = PaymentContext {
        network_id: [1; 32],
        config_hash: [2; 32],
        profile_id: [3; 32],
        fee: 1,
    };
    let owners = [generate_spending_key(), generate_spending_key()];
    let owner_fvks = owners.map(|key| FullViewingKey::from(&key));
    let recipients = [generate_spending_key(), generate_spending_key()];
    let recipient_fvks = recipients.map(|key| FullViewingKey::from(&key));
    let values = [100, 80];
    let boot = [4; 32];
    let genesis = crypto
        .build_genesis(
            &boot,
            0,
            &std::array::from_fn::<_, 2, _>(|i| {
                PaymentOutput::new(owner_fvks[i].address_at(0_u32, Scope::External), values[i])
            }),
        )
        .unwrap();
    let genesis = crypto.verify_genesis(&genesis, &boot, 0, 180).unwrap();
    let mut tree = CommitmentTree::default();
    tree.append(genesis.commitments()).unwrap();
    let root = tree.root();
    let payments: [(Vec<u8>, usize); 2] = std::array::from_fn(|i| {
        let funding = genesis.trial_decrypt(&owner_fvks[i].to_ivk(Scope::External));
        assert_eq!(funding.len(), 1);
        assert_eq!(funding[0].note.value().inner(), values[i]);
        let bytes = crypto
            .build_payment(
                &context,
                &[SpendInput {
                    spending_key: owners[i],
                    note: funding[0].note,
                    path: tree.witness(funding[0].action_index as u64).unwrap(),
                }],
                &[PaymentOutput::new(
                    recipient_fvks[i].address_at(0_u32, Scope::External),
                    values[i] - context.fee,
                )],
                root,
            )
            .unwrap();
        let verified = crypto
            .verify_payment(&bytes, &context, &[root.to_bytes()])
            .unwrap();
        let received = verified.trial_decrypt(&recipient_fvks[i].to_ivk(Scope::External));
        assert_eq!(received.len(), 1);
        assert_eq!(received[0].note.value().inner(), values[i] - context.fee);
        // Native action shuffling means the useful output need not be action zero.
        (bytes, received[0].action_index)
    });
    let originals = payments.each_ref().map(|(bytes, _)| {
        let bundle = parse_bundle(&bytes[HEADER_BYTES..], 3).unwrap();
        let digest = wallet_digest(&bytes[..HEADER_BYTES + BODY_BYTES]);
        bundle.verify_proof(&crypto.verifying_key).unwrap();
        for action in bundle.actions() {
            action.rk().verify(&digest, action.authorization()).unwrap();
        }
        bundle
            .binding_validating_key()
            .verify(&digest, bundle.authorization().binding_signature())
            .unwrap();
        bundle
    });
    for action in originals[0].actions() {
        assert!(
            originals[1]
                .actions()
                .iter()
                .all(|other| action.nullifier() != other.nullifier())
        );
    }
    eprintln!(
        "ciphertext-swap donors: two distinct funded inputs; both complete native payments and recipient decryptions PASS"
    );

    // Offsets within document 05's 820-byte action. The 42-byte body prefix is
    // flags(1) + balance(8) + anchor(32) + action_count(1). Each exchange operates
    // on the real recipient action identified by successful native decryption.
    for (name, field) in [
        ("ephemeral-key", 128..160),
        ("encrypted-note", 160..740),
        ("outgoing-ciphertext", 740..820),
        ("complete-ciphertext", 128..820),
    ] {
        for target in 0..2 {
            let donor = 1 - target;
            let target_action = HEADER_BYTES + 42 + payments[target].1 * ACTION_BYTES;
            let donor_action = HEADER_BYTES + 42 + payments[donor].1 * ACTION_BYTES;
            let replaced = target_action + field.start..target_action + field.end;
            let replacement = donor_action + field.start..donor_action + field.end;
            let original = &payments[target].0;
            let donor_bytes = &payments[donor].0[replacement];
            assert!(original[replaced.clone()] != *donor_bytes);
            let mut swapped = original.clone();
            swapped[replaced.clone()].copy_from_slice(donor_bytes);
            assert!(swapped[..replaced.start] == original[..replaced.start]);
            assert!(swapped[replaced.end..] == original[replaced.end..]);
            assert!(swapped[replaced] == *donor_bytes);

            // Canonical native decoding and the unchanged genuine proof must
            // still succeed: rejection is specifically authorization binding,
            // not invalid field encodings, an anchor mismatch, or a bad proof.
            let parsed = parse_bundle(&swapped[HEADER_BYTES..], 3).unwrap();
            assert!(effects(&parsed) == effects(&originals[target]));
            assert!(
                parsed.authorization().proof().as_ref()
                    == originals[target].authorization().proof().as_ref()
            );
            parsed.verify_proof(&crypto.verifying_key).unwrap();
            let old_digest = wallet_digest(&original[..HEADER_BYTES + BODY_BYTES]);
            let new_digest = wallet_digest(&swapped[..HEADER_BYTES + BODY_BYTES]);
            assert!(old_digest != new_digest);
            for action in parsed.actions() {
                action
                    .rk()
                    .verify(&old_digest, action.authorization())
                    .unwrap();
                assert!(
                    action
                        .rk()
                        .verify(&new_digest, action.authorization())
                        .is_err()
                );
            }
            parsed
                .binding_validating_key()
                .verify(&old_digest, parsed.authorization().binding_signature())
                .unwrap();
            assert!(
                parsed
                    .binding_validating_key()
                    .verify(&new_digest, parsed.authorization().binding_signature())
                    .is_err()
            );
            assert_eq!(
                crypto
                    .verify_payment(&swapped, &context, &[root.to_bytes()])
                    .err(),
                Some(CryptoError::InvalidAuthorization)
            );
            eprintln!(
                "ciphertext-swap {name} donor={donor} target={target} bytes={}: canonical parse PASS; native proof PASS; action signatures rejected=2; binding rejected; adapter=InvalidAuthorization",
                field.len()
            );
        }
    }
}

#[test]
fn profile_startup_rejects_absent_mismatched_key_and_lock() {
    let artifacts = ProfileArtifacts::embedded();
    let id = reference_profile_id();
    assert_eq!(verify_profile_artifacts(artifacts, &id).unwrap(), id);
    for field in 0..4 {
        let mut bad = artifacts;
        match field {
            0 => bad.profile = None,
            1 => bad.lock = None,
            2 => bad.verification_key = None,
            _ => bad.cargo_lock = None,
        }
        assert_eq!(
            verify_profile_artifacts(bad, &id),
            Err(CryptoError::MissingProfile)
        );
    }
    let mut wrong = id;
    wrong[0] ^= 1;
    assert_eq!(
        verify_profile_artifacts(artifacts, &wrong),
        Err(CryptoError::ProfileMismatch)
    );
    let mut key = artifacts.verification_key.unwrap().to_vec();
    key[0] ^= 1;
    assert_eq!(
        verify_profile_artifacts(
            ProfileArtifacts {
                verification_key: Some(&key),
                ..artifacts
            },
            &id
        ),
        Err(CryptoError::ProfileMismatch)
    );
    let mut lock = artifacts.lock.unwrap().to_vec();
    let pos = lock
        .windows(64)
        .position(|w| w == b"879fa0731e286769d1a42efe22888139fd46b8025178254f968100efd13ddf8d")
        .unwrap();
    lock[pos] = b'0';
    assert_eq!(
        verify_profile_artifacts(
            ProfileArtifacts {
                lock: Some(&lock),
                ..artifacts
            },
            &id
        ),
        Err(CryptoError::ProfileMismatch)
    );
    let mut cargo = artifacts.cargo_lock.unwrap().to_vec();
    cargo.push(b'\n');
    assert_eq!(
        verify_profile_artifacts(
            ProfileArtifacts {
                cargo_lock: Some(&cargo),
                ..artifacts
            },
            &id
        ),
        Err(CryptoError::ProfileMismatch)
    );
    let mut profile = artifacts.profile.unwrap().to_vec();
    profile.push(b' ');
    assert_eq!(
        verify_profile_artifacts(
            ProfileArtifacts {
                profile: Some(&profile),
                ..artifacts
            },
            &id
        ),
        Err(CryptoError::ProfileMismatch)
    );
}
