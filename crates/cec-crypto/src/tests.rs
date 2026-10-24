use super::*;
use orchard::{NoteVersion, ProtocolVersion, ValuePool, circuit::OrchardCircuitVersion};
use std::{fs, time::Instant};

// Public historical profile identity from baseline 52bc8608, not a selectable
// runtime profile or a second verification path.
const OLD_ORCHARD_PROFILE_ID: &str =
    "461f8d73b95d53ed83f90c8136307423f0788d2f88d48925d40acf85e1266a48";

#[test]
fn fixed_ironwood_profile_and_exact_flags() {
    assert_eq!(VERSION, BundleVersion::ironwood_v3());
    assert_eq!(VERSION.value_pool(), ValuePool::Ironwood);
    assert_eq!(VERSION.protocol_version(), ProtocolVersion::V3);
    assert_eq!(VERSION.note_version(), NoteVersion::V3);
    assert_eq!(VERSION.circuit_version(), OrchardCircuitVersion::PostNu6_3);
    assert_eq!(PAYMENT_FLAGS, Flags::ENABLED);
    assert_eq!(GENESIS_FLAGS, Flags::SPENDS_DISABLED);
    assert_eq!(PAYMENT_FLAGS.to_byte(VERSION), Some(0x07));
    assert_eq!(GENESIS_FLAGS.to_byte(VERSION), Some(0x06));
    assert_eq!(PROFILE_NAME, "CEC-IRONWOOD-V3");
    assert_eq!(PROFILE_SCHEMA_VERSION, "cec-crypto-profile-v1");
    assert_eq!(LOCK_SCHEMA_VERSION, "cec-crypto-lock-v1");

    for (policy, canonical, restricted) in
        [(PAYMENT_FLAGS, 0x07, 0x03), (GENESIS_FLAGS, 0x06, 0x02)]
    {
        // Native Ironwood permits these restricted flags. CEC's one active
        // policy rejects them before field/proof/authorization processing.
        assert!(Flags::from_byte(restricted, VERSION).is_some());
        let mut bytes = vec![0; GENESIS_BYTES];
        bytes[0] = restricted;
        assert_eq!(
            parse_bundle(&bytes, policy).err(),
            Some(CryptoError::Malformed("flags"))
        );
        bytes[0] = canonical | 0x08;
        assert!(Flags::from_byte(bytes[0], VERSION).is_none());
        assert_eq!(
            parse_bundle(&bytes, policy).err(),
            Some(CryptoError::Malformed("flags"))
        );
    }
}

#[test]
fn profile_selection_rejects_historical_or_mixed_metadata() {
    // Selection-field validation only; this synthetic object is never treated
    // as a verified profile, dependency lock, key export or native result.
    let active = serde_json::json!({
        "profile_name": "CEC-IRONWOOD-V3",
        "bundle_selector": "BundleVersion::ironwood_v3",
        "value_pool": "Ironwood", "protocol_version": "V3", "note_version": "V3",
        "circuit_version": "PostNu6_3", "payment_flags": 7, "genesis_flags": 6,
        "proof_length_bytes": 7264,
        "verification_key_fingerprint": {"method": "sha256-cec-ironwood-vk-canonical-v1"},
    });
    assert!(profile_selection_matches(&active));
    for (field, old_value) in [
        ("profile_name", serde_json::json!("CEC-ORCHARD-FIXED-V2")),
        (
            "bundle_selector",
            serde_json::json!("BundleVersion::orchard_v2"),
        ),
        (
            "bundle_selector",
            serde_json::json!("BundleVersion::orchard_v3"),
        ),
        ("value_pool", serde_json::json!("Orchard")),
        ("protocol_version", serde_json::json!("V2")),
        ("note_version", serde_json::json!("V2")),
        ("circuit_version", serde_json::json!("FixedPostNu6_2")),
        ("payment_flags", serde_json::json!(3)),
        ("genesis_flags", serde_json::json!(2)),
        ("payment_flags", serde_json::json!("7")),
        ("genesis_flags", serde_json::Value::Null),
        ("proof_length_bytes", serde_json::json!(7265)),
        (
            "verification_key_fingerprint",
            serde_json::json!({"method": "sha256-cec-orchard-vk-canonical-v1"}),
        ),
    ] {
        let mut changed = active.clone();
        changed[field] = old_value;
        assert!(
            !profile_selection_matches(&changed),
            "accepted mixed field {field}"
        );
    }
}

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
fn recovery_kind_uses_the_existing_fixed_header_and_native_authorization_domain() {
    let context = PaymentContext {
        network_id: [1; 32],
        config_hash: [2; 32],
        profile_id: [3; 32],
        fee: 1,
    };
    let ordinary = context.header_bytes().unwrap();
    let recovery = context.header_bytes_for(PaymentKind::Recovery).unwrap();
    assert_eq!(ordinary.len(), HEADER_BYTES);
    assert_eq!(&ordinary[..114], &recovery[..114]);
    assert_eq!(ordinary[114], PaymentKind::Ordinary as u8);
    assert_eq!(recovery[114], PaymentKind::Recovery as u8);
    for kind in [0, 3, 255] {
        assert_eq!(PaymentKind::try_from(kind), Err(CryptoError::WrongContext));
    }

    // Strict native spend/binding signatures over an existing public genuine
    // vector demonstrate that a relayer cannot change the authorization kind.
    // No proof generation, private fixture, or alternate verifier is involved.
    let payment = include_bytes!("../../../artifacts/native-vectors/payment.bin");
    let bundle = anchor_hint::parse_payment(payment, &context).unwrap();
    let digest = wallet_digest(&payment[..HEADER_BYTES + BODY_BYTES]);
    for action in bundle.actions() {
        action.rk().verify(&digest, action.authorization()).unwrap();
    }
    bundle
        .binding_validating_key()
        .verify(&digest, bundle.authorization().binding_signature())
        .unwrap();
    let mut changed = payment.to_vec();
    changed[114] = PaymentKind::Recovery as u8;
    assert!(anchor_hint::parse_payment(&changed, &context).is_ok());
    let changed_digest = wallet_digest(&changed[..HEADER_BYTES + BODY_BYTES]);
    assert_ne!(transaction_id(payment), transaction_id(&changed));
    for action in bundle.actions() {
        assert!(
            action
                .rk()
                .verify(&changed_digest, action.authorization())
                .is_err()
        );
    }
    assert!(
        bundle
            .binding_validating_key()
            .verify(&changed_digest, bundle.authorization().binding_signature())
            .is_err()
    );
}

#[test]
#[ignore = "genuine native genesis, recovery successor and subsequent spend proofs"]
fn native_recovery_payment_kind_binding_and_successor_respend() {
    let crypto = NativeCrypto::new();
    let sender = generate_spending_key();
    let recipient = generate_spending_key();
    let sender_fvk = FullViewingKey::from(&sender);
    let recipient_fvk = FullViewingKey::from(&recipient);
    let context = PaymentContext {
        network_id: [1; 32],
        config_hash: [2; 32],
        profile_id: [3; 32],
        fee: 1,
    };
    let genesis = crypto
        .build_genesis(
            &[4; 32],
            0,
            &[PaymentOutput::new(
                sender_fvk.address_at(0_u32, Scope::External),
                50,
            )],
        )
        .unwrap();
    let genesis = crypto.verify_genesis(&genesis, &[4; 32], 0, 50).unwrap();
    let mut tree = CommitmentTree::default();
    tree.append(genesis.commitments()).unwrap();
    let received = genesis.trial_decrypt(&sender_fvk.to_ivk(Scope::External));
    assert_eq!(received.len(), 1);
    let input = SpendInput {
        spending_key: sender.clone(),
        note: received[0].note,
        path: tree.witness(received[0].action_index as u64).unwrap(),
    };
    let recovery = crypto
        .build_recovery_payment(
            &context,
            &[input],
            &[PaymentOutput::new(
                sender_fvk.address_at(0_u32, Scope::Internal),
                49,
            )],
            tree.root(),
        )
        .unwrap();
    assert_eq!(recovery.len(), PAYMENT_BYTES);
    let verified = crypto
        .verify_payment(&recovery, &context, &[tree.root().to_bytes()])
        .unwrap();
    assert_eq!(verified.kind(), PaymentKind::Recovery);
    assert_eq!(verified.fee(), 1);
    let recovered = verified.trial_decrypt(&sender_fvk.to_ivk(Scope::Internal));
    assert_eq!(recovered.len(), 1);
    assert_eq!(recovered[0].note.value().inner(), 49);
    let mut ordinary_substitution = recovery.clone();
    ordinary_substitution[114] = PaymentKind::Ordinary as u8;
    assert_eq!(
        crypto
            .verify_payment(&ordinary_substitution, &context, &[tree.root().to_bytes()])
            .err(),
        Some(CryptoError::InvalidAuthorization)
    );
    assert!(crypto.verify_payment(&recovery, &context, &[]).is_err());
    let mut wrong = context.clone();
    wrong.config_hash[0] ^= 1;
    assert_eq!(
        crypto
            .verify_payment(&recovery, &wrong, &[tree.root().to_bytes()])
            .err(),
        Some(CryptoError::WrongContext)
    );
    let mut wrong_epoch = recovery.clone();
    wrong_epoch[98] = 1;
    assert_eq!(
        crypto
            .verify_payment(&wrong_epoch, &context, &[tree.root().to_bytes()])
            .err(),
        Some(CryptoError::WrongContext)
    );

    // This models the native commitment/witness boundary only. Ledger and
    // native multi-validator tests separately authenticate checkpoint authority.
    let first_position = tree.len();
    tree.append(verified.commitments()).unwrap();
    let successor = SpendInput {
        spending_key: sender,
        note: recovered[0].note,
        path: tree
            .witness(first_position + recovered[0].action_index as u64)
            .unwrap(),
    };
    let payment = crypto
        .build_payment(
            &context,
            &[successor],
            &[PaymentOutput::new(
                recipient_fvk.address_at(0_u32, Scope::External),
                48,
            )],
            tree.root(),
        )
        .unwrap();
    let payment = crypto
        .verify_payment(&payment, &context, &[tree.root().to_bytes()])
        .unwrap();
    assert_eq!(payment.kind(), PaymentKind::Ordinary);
    let received = payment.trial_decrypt(&recipient_fvk.to_ivk(Scope::External));
    assert_eq!(received.len(), 1);
    assert_eq!(received[0].note.value().inner(), 48);
}

#[test]
fn malformed_native_fields_are_bounded() {
    for n in [0, 1, 100, GENESIS_BYTES - 1, GENESIS_BYTES + 1] {
        assert!(parse_bundle(&vec![0; n], PAYMENT_FLAGS).is_err());
    }
    let mut bytes = vec![0; GENESIS_BYTES];
    bytes[0] = 7;
    bytes[41] = 2;
    assert!(parse_bundle(&bytes, PAYMENT_FLAGS).is_err()); // Identity rk/epk are invalid.
    bytes[0] = 3;
    assert!(parse_bundle(&bytes, PAYMENT_FLAGS).is_err());
    bytes[0] = 7;
    bytes[41] = 3;
    assert!(parse_bundle(&bytes, PAYMENT_FLAGS).is_err());
}

// Called only with a bundle already fully verified by the genuine native test.
// Reinterpreting its ciphertext under the historical note domain tests decryption
// policy only; no V2 proof is constructed or claimed to be rejected by this check.
fn assert_v3_decryption_domain(bundle: &Bundle<Authorized, i64>, ivk: &IncomingViewingKey) {
    assert_eq!(bundle.bundle_version(), VERSION);
    let keys = std::slice::from_ref(ivk);
    let received = bundle.decrypt_outputs_with_keys(keys);
    assert!(!received.is_empty(), "V3_DECRYPT_EMPTY");
    assert!(
        received
            .iter()
            .all(|(_, _, note, _address, _memo)| note.version() == NoteVersion::V3),
        "V3_DECRYPT_VERSION"
    );
    let old_domain = Bundle::try_from_parts(
        bundle.actions().clone(),
        *bundle.flags(),
        *bundle.value_balance(),
        *bundle.anchor(),
        bundle.authorization().clone(),
        BundleVersion::orchard_v2(),
    )
    .unwrap();
    assert!(
        old_domain.decrypt_outputs_with_keys(keys).is_empty(),
        "V2_DOMAIN_ACCEPTED_V3"
    );
}

/// One native unsigned two-output bundle, two viewing scopes, no proof generation.
/// The received notes/memos remain private in memory; failure labels reveal none.
#[test]
#[ignore = "native V3 construction and IVK/OVK decryption; run in an allocated RAM-only slot"]
fn native_ironwood_output_versions_and_viewing_scopes() {
    let fvk = FullViewingKey::from(&generate_spending_key());
    let scopes = [Scope::External, Scope::Internal];
    let mut builder = Builder::new(
        BundleType::Transactional {
            bundle_required: true,
            pad_to_minimum: Some(ACTIONS as u8),
        },
        VERSION,
        GENESIS_FLAGS,
        Anchor::empty_tree(),
    )
    .unwrap();
    for (index, scope) in scopes.into_iter().enumerate() {
        builder
            .add_output(
                Some(fvk.to_ovk(scope)),
                fvk.address_at(0_u32, scope),
                NoteValue::from_raw(11 + index as u64),
                [0x51 + index as u8; 512],
            )
            .unwrap();
    }
    let (bundle, metadata) = builder.build::<i64>(&mut native_rng()).unwrap().unwrap();
    assert_eq!(bundle.bundle_version(), VERSION);
    assert_eq!(bundle.circuit_version(), VERSION.circuit_version());
    assert_eq!(bundle.flag_byte(), 0x06);
    assert_eq!(bundle.actions().len(), ACTIONS);
    for (index, scope) in scopes.into_iter().enumerate() {
        let action = metadata.output_action_index(index).unwrap();
        let (note, address, memo) = bundle
            .decrypt_output_with_key(action, &fvk.to_ivk(scope))
            .expect("V3_IVK_DECRYPT");
        assert!(note.version() == NoteVersion::V3, "V3_IVK_VERSION");
        assert!(note.value().inner() == 11 + index as u64, "V3_IVK_VALUE");
        assert!(address == fvk.address_at(0_u32, scope), "V3_IVK_ADDRESS");
        assert!(memo == [0x51 + index as u8; 512], "V3_IVK_MEMO");
        let recovered = bundle
            .recover_output_with_ovk(action, &fvk.to_ovk(scope))
            .expect("V3_OVK_DECRYPT");
        assert!(recovered.0.version() == NoteVersion::V3, "V3_OVK_VERSION");
        assert!(
            ExtractedNoteCommitment::from(recovered.0.commitment())
                == ExtractedNoteCommitment::from(note.commitment()),
            "V3_OVK_NOTE"
        );
        assert!(
            recovered.1 == address && recovered.2 == memo,
            "V3_OVK_PLAINTEXT"
        );
        assert!(
            bundle
                .decrypt_output_with_key(action, &fvk.to_ivk(scopes[1 - index]))
                .is_none(),
            "V3_WRONG_IVK_SCOPE"
        );
        assert!(
            bundle
                .recover_output_with_ovk(action, &fvk.to_ovk(scopes[1 - index]))
                .is_none(),
            "V3_WRONG_OVK_SCOPE"
        );
        // Same native plaintext fields, different rcm derivation. This tests
        // note construction, not a circuit assertion about plaintext version.
        let old_note = Note::from_parts(
            note.recipient(),
            note.value(),
            note.rho(),
            *note.rseed(),
            NoteVersion::V2,
        )
        .unwrap();
        assert!(
            ExtractedNoteCommitment::from(old_note.commitment())
                != ExtractedNoteCommitment::from(note.commitment()),
            "V3_NOTE_DERIVATION"
        );
    }
}

/// Expensive real native proofs. Explicitly run with --ignored --test-threads=1.
/// The optional vector directory contains public data only, never wallet keys/witnesses.
#[test]
#[ignore = "real native genesis/payment/respend proofs; run explicitly in release mode"]
fn native_genesis_payment_respend_and_negative_matrix() {
    let start = Instant::now();
    let crypto = NativeCrypto::new();
    assert!(crypto.proving_key.get().is_none());
    eprintln!("native verifying key built in {:?}", start.elapsed());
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
    let first_proving_key = crypto.proving_key.get().unwrap();
    let genesis_verified = crypto.verify_genesis(&genesis, &boot, 0, 100).unwrap();
    assert_eq!(genesis[0], 0x06);
    assert_v3_decryption_domain(
        &genesis_verified.bundle,
        &sender_fvk.to_ivk(Scope::External),
    );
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
    // Observed per-action trials preserve the ordinary mapping and bounds.
    let action = genesis_verified
        .trial_decrypt_action(
            received[0].action_index,
            &sender_fvk.to_ivk(Scope::External),
        )
        .unwrap();
    assert_eq!(action.action_index, received[0].action_index);
    assert_eq!(action.note, received[0].note);
    assert_eq!(action.address, received[0].address);
    assert_eq!(action.memo, received[0].memo);
    assert!(
        genesis_verified
            .trial_decrypt_action(ACTIONS, &sender_fvk.to_ivk(Scope::External))
            .is_none()
    );
    assert!(
        genesis_verified
            .trial_decrypt_action(usize::MAX, &sender_fvk.to_ivk(Scope::External))
            .is_none()
    );

    assert!(
        genesis_verified
            .trial_decrypt(&receiver_fvk.to_ivk(Scope::External))
            .is_empty()
    );
    let input = SpendInput {
        spending_key: sender.clone(),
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
                    spending_key: sender.clone(),
                    note: received[0].note,
                    path: input.path.clone(),
                },
                SpendInput {
                    spending_key: sender.clone(),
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
    let native_duplicate = parse_bundle(&duplicate[HEADER_BYTES..], PAYMENT_FLAGS).unwrap();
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
    assert_eq!(payment[HEADER_BYTES], 0x07);
    assert_v3_decryption_domain(&verified.bundle, &receiver_fvk.to_ivk(Scope::External));
    assert_v3_decryption_domain(&verified.bundle, &sender_fvk.to_ivk(Scope::External));
    let note = verified
        .trial_decrypt(&receiver_fvk.to_ivk(Scope::External))
        .remove(0);
    assert_eq!(note.note.value().inner(), 60);
    let action = verified
        .trial_decrypt_action(note.action_index, &receiver_fvk.to_ivk(Scope::External))
        .unwrap();
    assert_eq!(action.note, note.note);
    assert_eq!(action.action_index, note.action_index);
    assert_eq!(action.address, note.address);
    assert_eq!(action.memo, note.memo);
    assert!(
        verified
            .trial_decrypt_action(ACTIONS, &receiver_fvk.to_ivk(Scope::External))
            .is_none()
    );
    assert!(
        verified
            .trial_decrypt_action(usize::MAX, &receiver_fvk.to_ivk(Scope::External))
            .is_none()
    );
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
                spending_key: receiver.clone(),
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
    assert_v3_decryption_domain(&respend_verified.bundle, &third_fvk.to_ivk(Scope::External));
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
                    spending_key: third.clone(),
                    note: third_note.note,
                    path: tree
                        .witness(respend_position + third_note.action_index as u64)
                        .unwrap(),
                },
                SpendInput {
                    spending_key: sender.clone(),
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
    assert_v3_decryption_domain(
        &merge_verified.bundle,
        &receiver_fvk.to_ivk(Scope::External),
    );
    assert_eq!(
        merge_verified.trial_decrypt(&receiver_fvk.to_ivk(Scope::External))[0]
            .note
            .value()
            .inner(),
        97
    );
    tree.append(&merge_verified.commitments).unwrap();
    let mut negative_checks = 1;
    // The old profile identity is rejected at the actual CEC header/context
    // boundary, before native proof or authorization verification.
    let mut old_profile_payment = payment.clone();
    old_profile_payment[66..98].copy_from_slice(&hex::decode(OLD_ORCHARD_PROFILE_ID).unwrap());
    assert_eq!(
        crypto
            .verify_payment(&old_profile_payment, &context, &[genesis_root.to_bytes()])
            .err(),
        Some(CryptoError::WrongContext)
    );
    negative_checks += 1;
    for (original, policy, restricted) in [
        (&payment[HEADER_BYTES..], PAYMENT_FLAGS, 0x03),
        (genesis.as_slice(), GENESIS_FLAGS, 0x02),
    ] {
        assert!(parse_bundle(original, policy).is_ok());
        let mut changed = original.to_vec();
        changed[0] = restricted;
        assert_eq!(
            parse_bundle(&changed, policy).err(),
            Some(CryptoError::Malformed("flags"))
        );
        negative_checks += 1;
    }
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
    let parsed = parse_bundle(&bad[HEADER_BYTES..], PAYMENT_FLAGS).unwrap();
    assert!(parsed.verify_proof(&crypto.verifying_key).is_err());
    negative_checks += 1;
    let wrong_vk = VerifyingKey::build(OrchardCircuitVersion::FixedPostNu6_2);
    let good = parse_bundle(&payment[HEADER_BYTES..], PAYMENT_FLAGS).unwrap();
    assert!(good.verify_proof(&wrong_vk).is_err());
    negative_checks += 1;
    // Genesis proof also has to fail independently when changed.
    let mut bad = genesis.clone();
    bad[1682 + 4] ^= 1;
    assert!(
        parse_bundle(&bad, GENESIS_FLAGS)
            .unwrap()
            .verify_proof(&crypto.verifying_key)
            .is_err()
    );
    negative_checks += 1;
    assert!(std::ptr::eq(first_proving_key, crypto.proving_key()));
    if let Ok(dir) = std::env::var("CEC_PUBLIC_VECTOR_DIR") {
        let dir = std::path::Path::new(&dir);
        fs::create_dir_all(dir).unwrap();
        fs::write(dir.join("genesis.bin"), &genesis).unwrap();
        fs::write(dir.join("payment.bin"), &payment).unwrap();
        fs::write(dir.join("respend.bin"), &respend).unwrap();
        fs::write(dir.join("merge.bin"), &merge).unwrap();
        fs::write(dir.join("duplicate-nullifier.bin"), &duplicate).unwrap();
        let j = serde_json::json!({
            "classification": "public verification vectors; fresh private wallet keys not exported",
            "context": "synthetic context for adapter tests, not a network descriptor",
            "profile_name": PROFILE_NAME,
            "bundle_selector": BUNDLE_SELECTOR,
            "value_pool": format!("{:?}", VERSION.value_pool()),
            "protocol_version": format!("{:?}", VERSION.protocol_version()),
            "note_version": format!("{:?}", VERSION.note_version()),
            "circuit_version": format!("{:?}", VERSION.circuit_version()),
            "payment_flags": payment[HEADER_BYTES], "genesis_flags": genesis[0],
            "native_v3_note_decryption": true,
            "network_id": hex::encode(context.network_id),
            "config_hash": hex::encode(context.config_hash),
            "profile_id": hex::encode(context.profile_id),
            "boot_id": hex::encode(boot), "fee": 1, "issued": 100,
            "proof_bytes": PROOF_BYTES, "payment_bytes": PAYMENT_BYTES,
            "genesis_root": hex::encode(genesis_root.to_bytes()),
            "payment_root": hex::encode(payment_root.to_bytes()),
            "respend_root": hex::encode(respend_root.to_bytes()),
            "merge_root": hex::encode(tree.root().to_bytes()),
            "payment_tx_id": hex::encode(verified.tx_id),
            "respend_tx_id": hex::encode(respend_verified.tx_id),
            "wallet_digest": hex::encode(wallet_digest(&payment[..HEADER_BYTES + BODY_BYTES])),
            "native_duplicate_proof_and_auth_valid": true,
            "negative_checks": negative_checks,
            "elapsed_seconds": start.elapsed().as_secs_f64(),
        });
        fs::write(
            dir.join("roundtrip.json"),
            serde_json::to_vec_pretty(&j).unwrap(),
        )
        .unwrap();
        // Bind this actual proving/negative run to the public bytes and compiled
        // sources. Offline qualification must not accept an unrelated old PASS.
        let vector_sha256: std::collections::BTreeMap<_, _> = [
            "genesis.bin",
            "payment.bin",
            "respend.bin",
            "merge.bin",
            "duplicate-nullifier.bin",
            "roundtrip.json",
        ]
        .into_iter()
        .map(|name| {
            (
                name,
                hex::encode(Sha256::digest(fs::read(dir.join(name)).unwrap())),
            )
        })
        .collect();
        let crypto_source_sha256: std::collections::BTreeMap<_, _> = [
            (
                "crates/cec-crypto/src/lib.rs",
                include_bytes!("lib.rs").as_slice(),
            ),
            (
                "crates/cec-crypto/src/anchor_hint.rs",
                include_bytes!("anchor_hint.rs").as_slice(),
            ),
            (
                "crates/cec-crypto/src/tests.rs",
                include_bytes!("tests.rs").as_slice(),
            ),
            (
                "crates/cec-crypto/src/tree.rs",
                include_bytes!("tree.rs").as_slice(),
            ),
            (
                "crates/cec-crypto/src/tree_tests.rs",
                include_bytes!("tree_tests.rs").as_slice(),
            ),
            (
                "crates/cec-crypto/src/tree_pages.rs",
                include_bytes!("tree_pages.rs").as_slice(),
            ),
            (
                "crates/cec-crypto/src/swap.rs",
                include_bytes!("swap.rs").as_slice(),
            ),
            (
                "crates/cec-crypto/src/swap_tests.rs",
                include_bytes!("swap_tests.rs").as_slice(),
            ),
            (
                "crates/cec-crypto/src/verification.rs",
                include_bytes!("verification.rs").as_slice(),
            ),
            (
                "crates/cec-crypto/src/verification_tests.rs",
                include_bytes!("verification_tests.rs").as_slice(),
            ),
            (
                "crates/cec-crypto/src/timings.rs",
                include_bytes!("timings.rs").as_slice(),
            ),
            (
                "crates/cec-crypto/Cargo.toml",
                include_bytes!("../Cargo.toml").as_slice(),
            ),
        ]
        .into_iter()
        .map(|(name, bytes)| (name, hex::encode(Sha256::digest(bytes))))
        .collect();
        eprintln!(
            "{}",
            serde_json::json!({
                "schema":"cec-native-vector-generation-v1", "profile_name":PROFILE_NAME,
                "vector_sha256":vector_sha256, "crypto_source_sha256":crypto_source_sha256,
                "cargo_lock_sha256":hex::encode(Sha256::digest(include_bytes!("../../../Cargo.lock"))),
                "executable_sha256":hex::encode(Sha256::digest(fs::read(std::env::current_exe().unwrap()).unwrap())),
                "negative_checks":negative_checks,
            })
        );
    }
    eprintln!(
        "native genesis/payment/respend complete: {negative_checks} negative checks, {:?}",
        start.elapsed()
    );
}

#[test]
#[ignore = "build fixed verifier and verify embedded startup known answers"]
fn native_startup_known_answers() {
    let crypto = NativeCrypto::checked_new().unwrap();
    assert!(crypto.proving_key.get().is_none());
}

#[test]
#[ignore = "real native key construction, concurrent first use without redundant proofs"]
fn native_proving_key_initializes_once_per_shared_instance() {
    let crypto = Arc::new(NativeCrypto::new());
    let independent = NativeCrypto::new();
    assert!(crypto.proving_key.get().is_none());
    let barrier = std::sync::Barrier::new(4);
    std::thread::scope(|scope| {
        let handles: Vec<_> = (0..4)
            .map(|_| {
                let crypto = Arc::clone(&crypto);
                let barrier = &barrier;
                scope.spawn(move || {
                    barrier.wait();
                    crypto.proving_key() as *const ProvingKey as usize
                })
            })
            .collect();
        for handle in handles {
            let address = handle.join().unwrap();
            assert_eq!(address, crypto.proving_key() as *const ProvingKey as usize);
        }
    });
    assert!(independent.proving_key.get().is_none());
    assert!(!std::ptr::eq(
        crypto.proving_key(),
        independent.proving_key()
    ));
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
    let owner_fvks: [_; 2] = std::array::from_fn(|i| FullViewingKey::from(&owners[i]));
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
                    spending_key: owners[i].clone(),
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
        let bundle = parse_bundle(&bytes[HEADER_BYTES..], PAYMENT_FLAGS).unwrap();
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
            let parsed = parse_bundle(&swapped[HEADER_BYTES..], PAYMENT_FLAGS).unwrap();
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
    assert_ne!(hex::encode(id), OLD_ORCHARD_PROFILE_ID);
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
    let fingerprint = hex::encode(Sha256::digest(artifacts.verification_key.unwrap()));
    let pos = lock
        .windows(fingerprint.len())
        .position(|w| w == fingerprint.as_bytes())
        .unwrap();
    lock[pos] = if lock[pos] == b'0' { b'1' } else { b'0' };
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
