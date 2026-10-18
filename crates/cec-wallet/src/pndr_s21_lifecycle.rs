//! Scoped S21 native rotation and delayed-import adapter. No financial network.
//! Original contact history and both delivery generations live in the ordinary
//! protected native archive; only the old-device rotation phase reads issuer bytes.
use crate::{
    Id, PaymentRequest, WalletError,
    pndr_envelope::{self, DeliveryGrant},
    pndr_s17_fixture::{self as fixture, Check, EnrollmentRefs, Fixture, Receiver, need},
    pndr_seal::{PinnedSealWorker, exchange_bounded},
    pndr_send_contact::{CheckedReceivingPolicy, PinnedContactWorker},
    wallet_store::{pndr_import::ImportDisposition, pndr_recovery},
    wallet_v2::{WalletV2, pndr_send::PndrBegin},
};
use cec_abci::{genesis::ApplicationGenesis, incremental::VerifiedIncremental};
use cec_crypto::{
    FullViewingKey, Scope,
    pndr_contacts::{BUNDLE_BODY_LEN, ContactIssuer, ContactPublicKey, OwnerRecoveryMaterial},
    pndr_nd1::{Context, Purpose},
};
use rand_core::{OsRng, RngCore};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{path::PathBuf, time::Duration};
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WorkerPin {
    pub(crate) path: PathBuf,
    pub(crate) sha256: Id,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Config {
    pub(crate) contact_worker: WorkerPin,
    pub(crate) seal_worker: Option<WorkerPin>,
    pub(crate) fixture_worker: Option<WorkerPin>,
    pub(crate) issuer_file: Option<PathBuf>,
    pub(crate) rotation_until: Option<u64>,
}
fn context(g: &ApplicationGenesis, generation: u64, purpose: Purpose, role: u8) -> Check<Context> {
    let d = g.ledger().context();
    Context::new(
        d.network,
        d.config,
        d.profile,
        g.ledger().genesis_hash(),
        purpose,
        role,
        generation,
    )
    .map_err(|_| "S21_CONTEXT")
}
fn env_contact_worker() -> Check<PinnedContactWorker> {
    let path = std::env::var_os("CEC_PNDR_S21_CONTACT_WORKER")
        .map(PathBuf::from)
        .ok_or("S21_CONTACT_ENVIRONMENT")?;
    let hash = hex::decode(
        std::env::var("CEC_PNDR_S21_CONTACT_WORKER_SHA256")
            .map_err(|_| "S21_CONTACT_ENVIRONMENT")?,
    )
    .map_err(|_| "S21_CONTACT_BINDING")?
    .try_into()
    .map_err(|_| "S21_CONTACT_BINDING")?;
    PinnedContactWorker::pin(&path, hash).map_err(|_| "S21_CONTACT_PIN")
}
fn signed_bundle(
    issuer: &ContactIssuer,
    context: &Context,
    address: [u8; 43],
    delivery: &[u8],
    refs: &EnrollmentRefs,
    sequence: u64,
    parent: Id,
    now: u64,
    until: u64,
) -> Check<Vec<u8>> {
    need(delivery.len() == 1216, "S21_DELIVERY_PUBLIC")?;
    let mut body = Vec::with_capacity(BUNDLE_BODY_LEN + 64);
    body.extend(b"PNDRS08B\x01");
    body.extend(1u16.to_be_bytes());
    body.extend(issuer.public_key().contact_exchange_bytes());
    for value in [
        context.network(),
        context.config(),
        context.profile(),
        context.genesis(),
    ] {
        body.extend(value);
    }
    body.extend(sequence.to_be_bytes());
    body.extend(parent);
    body.extend(now.to_be_bytes());
    body.extend(until.to_be_bytes());
    body.push(3);
    body.extend(address);
    body.extend(context.generation().to_be_bytes());
    body.extend(delivery);
    body.extend(1u64.to_be_bytes());
    body.extend(refs.recovery_key);
    body.push(0);
    for suite in [0x647au16, 1, 3] {
        body.extend(suite.to_be_bytes());
    }
    for value in [refs.directory, refs.arrangement, refs.policy, refs.locator] {
        body.extend(value);
    }
    body.push(1);
    need(body.len() == BUNDLE_BODY_LEN, "S21_CONTACT_BODY")?;
    body.extend(issuer.sign_bundle(&body).map_err(|_| "S21_CONTACT_SIGN")?);
    Ok(body)
}
fn install_original_contact(f: &Fixture, receiver: &mut Receiver) -> Check {
    let issuer = ContactIssuer::generate().map_err(|_| "S21_CONTACT_ISSUER")?;
    let root = issuer.public_key().contact_exchange_bytes();
    let seed = f.raw("owner-1-seed.bin")?;
    let sk = cec_crypto::SpendingKey::from_zip32_seed(&seed, 1, zip32::AccountId::ZERO)
        .map_err(|_| "S21_OWNER_KEY")?;
    let address = FullViewingKey::from(&sk)
        .address_at(0u32, Scope::External)
        .to_raw_address_bytes();
    let delivery = f.raw("delivery-generation-1-public.bin")?;
    let recovery = f.raw("sender-delivery-public.bin")?;
    let mut opaque = [[0; 32]; 4];
    for value in &mut opaque {
        OsRng
            .try_fill_bytes(value)
            .map_err(|_| "S21_CONTACT_ENTROPY")?;
    }
    let refs = EnrollmentRefs {
        recovery_key: recovery
            .as_slice()
            .try_into()
            .map_err(|_| "S21_RECOVERY_KEY")?,
        directory: opaque[0],
        arrangement: opaque[1],
        policy: opaque[2],
        locator: opaque[3],
    };
    let bundle = signed_bundle(
        &issuer,
        &context(&f.genesis, 1, Purpose::Note, 1)?,
        address,
        &delivery,
        &refs,
        1,
        [0; 32],
        100,
        900,
    )?;
    receiver
        .wallet
        .pndr_check_contact_history(
            &env_contact_worker()?,
            root,
            &context(&f.genesis, 1, Purpose::Note, 1)?,
            &[bundle.clone()],
            100,
        )
        .map_err(|_| "S21_INITIAL_CONTACT_PROTECTION")?;
    receiver
        .wallet
        .refresh_view(&mut receiver.view)
        .map_err(|_| "S21_INITIAL_CONTACT_VIEW")?;
    fixture::write_private_new(&f.cases.join("contact-root.bin"), &root)?;
    fixture::write_private_new(&f.cases.join("contact-generation-1.bin"), &bundle)?;
    fixture::write_private_new(
        &f.cases.join("contact-issuer.bin"),
        issuer.export_owner_recovery().owner_recovery_bytes(),
    )?;
    Ok(())
}

fn export_native(f: &Fixture, receiver: &mut Receiver, allocation: &str) -> Check {
    let root = f.cases.join(allocation);
    fixture::new_dir(&root)?;
    let original = pndr_recovery::joint_enrollment(&mut receiver.wallet.store)
        .map_err(|_| "S21_ORIGINAL_ENROLLMENT")?;
    let archive = root.join("native.archive");
    let descriptor = pndr_recovery::export_joint(&mut receiver.wallet.store, &original, &archive)
        .map_err(|_| "S21_NATIVE_EXPORT")?;
    let bytes = fixture::read_private(&archive, 1_300_000)?;
    let head = receiver
        .wallet
        .store
        .joint_head()
        .map_err(|_| "S21_NATIVE_HEAD")?;
    let selected = head.selection_hash().map_err(|_| "S21_NATIVE_HEAD")?;
    let private = head.private_selection().map_err(|_| "S21_NATIVE_HEAD")?;
    let public = head.public_record_hash().map_err(|_| "S21_NATIVE_HEAD")?;
    let mut command = b"CEC-PNDR-NATIVE-SELECT-v1\0".to_vec();
    command.extend([0; 32]);
    command.extend(private.manifest_cipher_sha);
    command.extend(public);
    command.push(3);
    let binding = cec_core::pndr_publication::NativeBinding {
        parent: [0; 32],
        head: selected,
        private_manifest: private.manifest_cipher_sha,
        public_record: public,
        command: Sha256::digest(&command).into(),
        command_kind: 3,
        archive_digest: Sha256::digest(&*bytes).into(),
        archive_length: bytes.len() as u64,
    };
    fixture::write_private_new(&root.join("original.bin"), &original.0)?;
    fixture::write_private_new(
        &root.join("joint-descriptor.bin"),
        &descriptor.encode().map_err(|_| "S21_DESCRIPTOR_ENCODE")?,
    )?;
    fixture::write_private_new(&root.join("native-binding.bin"), &binding.encode())?;
    fixture::write_private_new(
        &root.join("native-seed.bin"),
        &receiver
            .wallet
            .store
            .seed_copy()
            .map_err(|_| "S21_NATIVE_SEED")?[..],
    )?;
    Ok(())
}

fn enrollment_export() -> Check {
    use cec_crypto::pndr_nd1::Purpose;
    let f = Fixture::load_s21_enrollment()?;
    let mut receiver = f.fresh("original-receiver", 1, 3)?;
    fixture::enroll(&f, &mut receiver, 1, 1)?;
    install_original_contact(&f, &mut receiver)?;
    let original = pndr_recovery::joint_enrollment(&mut receiver.wallet.store)
        .map_err(|_| "S21_ORIGINAL_BEFORE_INTAKE")?;
    fixture::write_private_new(&f.cases.join("original-before-intake.bin"), &original.0)?;
    fixture::write_private_new(
        &f.cases.join("original-generation-before-intake.bin"),
        &receiver.wallet.store.generation().to_be_bytes(),
    )?;
    let frame = f.raw("package-0-0-frame.bin")?;
    let reference = f.raw("package-0-0-reference-frame.bin")?;
    let sequence = receiver
        .wallet
        .pndr_intake(
            &mut receiver.view,
            b"s21-original-complete-delivery",
            &frame,
            Some(&reference),
            &f.worker,
        )
        .map_err(|_| "S21_ENROLLMENT_COMPLETE_INTAKE")?;
    let plan = receiver
        .wallet
        .pndr_prepare(&mut receiver.view, sequence, &f.worker, &f.genesis.crypto())
        .map_err(|_| "S21_ENROLLMENT_AUTHENTIC_FINALITY")?;
    need(
        plan.disposition() == ImportDisposition::Imported,
        "S21_ENROLLMENT_AUTHENTIC_IMPORT_PLAN",
    )?;
    drop(plan);
    let delivery = receiver
        .wallet
        .store
        .pndr_delivery(sequence)
        .map_err(|_| "S21_ENROLLMENT_DELIVERY")?;
    let state = receiver
        .wallet
        .store
        .pndr_delivery_state(sequence)
        .map_err(|_| "S21_ENROLLMENT_DELIVERY")?;
    need(
        delivery.frame == frame.as_slice()
            && delivery.reference.as_deref() == Some(reference.as_slice())
            && state.disposition == ImportDisposition::Pending
            && fixture::note_count(&mut receiver)? == 0,
        "S21_ENROLLMENT_COMPLETE_UNIMPORTED_RECORD",
    )?;
    let ring = receiver
        .wallet
        .store
        .pndr_ring()
        .map_err(|_| "S21_ENROLLMENT_KEY_RING")?;
    let seed = f.raw("delivery-generation-1-seed.bin")?;
    need(ring.len() == 2, "S21_ENROLLMENT_EXACT_KEY_RING")?;
    for purpose in [Purpose::Note, Purpose::LaterReference] {
        let context = f.grant(1, 1, purpose)?.context().encode();
        need(
            ring.iter()
                .filter(|grant| {
                    grant.context.as_slice() == context.as_slice()
                        && grant.seed.as_ref().map(|v| v.as_slice()) == Some(seed.as_slice())
                })
                .count()
                == 1,
            "S21_ENROLLMENT_MATCHING_REQUIRED_KEY_GENERATION",
        )?;
    }
    need(
        pndr_recovery::joint_enrollment(&mut receiver.wallet.store)
            .map_err(|_| "S21_ORIGINAL_AFTER_INTAKE")?
            .0
            == original.0,
        "S21_ENROLLMENT_ORIGINAL_IDENTITY_PRESERVED",
    )?;
    export_native(&f, &mut receiver, "provider-native")?;
    missing_required_key(&f)?;
    println!(
        "S21_NATIVE_CHECK ORIGINAL_ENROLLMENT_COMPLETE_NOTE_REFERENCE_KEY_ARCHIVE_EXPORT PASS"
    );
    Ok(())
}

/// Fault only a separate negative receiver. The admitted positive baseline
/// keeps both old-generation keys and its complete unimported delivery intact.
fn missing_required_key(f: &Fixture) -> Check {
    let mut receiver = f.fresh("missing-required-key", 1, 3)?;
    fixture::enroll(f, &mut receiver, 1, 1)?;
    receiver
        .wallet
        .pndr_test_remove_delivery_key(&mut receiver.view, 1, 1)
        .map_err(|_| "S21_MISSING_KEY_FAULT")?;
    let frame = f.raw("package-0-0-frame.bin")?;
    let reference = f.raw("package-0-0-reference-frame.bin")?;
    let sequence = receiver
        .wallet
        .pndr_intake(
            &mut receiver.view,
            b"s21-missing-required-key",
            &frame,
            Some(&reference),
            &f.worker,
        )
        .map_err(|_| "S21_MISSING_KEY_INTAKE")?;
    for reopen in [false, true] {
        if reopen {
            receiver = f.reopen(receiver)?;
        }
        need(
            receiver
                .wallet
                .store
                .pndr_delivery_state(sequence)
                .map_err(|_| "S21_MISSING_KEY_STATE")?
                .disposition
                == ImportDisposition::WaitingKey,
            "S21_MISSING_KEY_WAITING_INTAKE",
        )?;
        let plan = receiver
            .wallet
            .pndr_prepare(&mut receiver.view, sequence, &f.worker, &f.genesis.crypto())
            .map_err(|_| "S21_MISSING_KEY_PREPARE")?;
        need(
            plan.disposition() == ImportDisposition::WaitingKey,
            "S21_MISSING_KEY_PREPARE_REFUSAL",
        )?;
        drop(plan);
        need(
            fixture::note_count(&mut receiver)? == 0
                && receiver
                    .wallet
                    .store
                    .pndr_progress()
                    .map_err(|_| "S21_MISSING_KEY_PROGRESS")?
                    .completed
                    == 0,
            "S21_MISSING_KEY_NO_NATIVE_CREDIT",
        )?;
    }
    println!("S21_NATIVE_MISSING_REQUIRED_KEY_NO_CREDIT_REOPEN=true");
    Ok(())
}

/// Read the only enrolled contact from authenticated recovered native rows.
/// No updated root, selected bundle, generation or key arrives in the plan.
pub(crate) fn verify_protected_contact(
    wallet: &mut WalletV2,
    g: &ApplicationGenesis,
    config: &Config,
    now: u64,
    generation: u64,
) -> Check<CheckedReceivingPolicy> {
    let roots = wallet
        .pndr_contact_roots()
        .map_err(|_| "S21_CONTACT_ROOT_RECOVERY")?;
    need(roots.len() == 1, "S21_SINGLE_CONTACT_RECOVERY")?;
    let root = roots[0];
    need(
        wallet
            .pndr_contact_generation(root)
            .map_err(|_| "S21_CONTACT_FLOOR")?
            == generation,
        "S21_PROTECTED_CONTACT_GENERATION",
    )?;
    let worker =
        PinnedContactWorker::pin(&config.contact_worker.path, config.contact_worker.sha256)
            .map_err(|_| "S21_CONTACT_PIN")?;
    let policy = wallet
        .pndr_current_contact(&worker, root, &context(g, 1, Purpose::Note, 1)?, now)
        .map_err(|_| "S21_RECOVERED_CURRENT_CONTACT")?;
    need(
        policy.context().generation() == generation,
        "S21_SELECTED_DELIVERY_GENERATION",
    )?;
    let ring = wallet.store.pndr_ring().map_err(|_| "S21_RECOVERED_RING")?;
    need(
        ring.len() == generation as usize * 2,
        "S21_RECOVERED_COMPLETE_RING",
    )?;
    for keygen in 1..=generation {
        for purpose in [Purpose::Note, Purpose::LaterReference] {
            let expected = context(g, keygen, purpose, 1)?.encode();
            need(
                ring.iter()
                    .filter(|row| {
                        row.context.as_slice() == expected.as_slice() && row.seed.is_some()
                    })
                    .count()
                    == 1,
                "S21_REQUIRED_GENERATION_AND_PURPOSE_RECOVERED",
            )?;
        }
    }
    let selected_context = context(g, generation, Purpose::Note, 1)?.encode();
    let selected_seed = Zeroizing::new(
        ring.iter()
            .find(|row| row.context.as_slice() == selected_context.as_slice())
            .and_then(|row| row.seed)
            .ok_or("S21_RECOVERED_SELECTED_SEED")?,
    );
    for purpose in [Purpose::Note, Purpose::LaterReference] {
        let selected_context = context(g, generation, purpose, 1)?.encode();
        need(
            ring.iter().any(|row| {
                row.context.as_slice() == selected_context.as_slice()
                    && row.seed == Some(*selected_seed)
            }),
            "S21_RECOVERED_SELECTED_KEY_PAIR",
        )?;
    }
    let history = wallet
        .pndr_contact_history(root)
        .map_err(|_| "S21_RECOVERED_HISTORY")?;
    wallet
        .pndr_prepare_contact_history(
            &worker,
            root,
            &context(g, 1, Purpose::Note, 1)?,
            &history,
            now,
            Some(&*selected_seed),
        )
        .map_err(|_| "S21_RECOVERED_KEY_PUBLIC_AUTHENTICATION")?;
    Ok(policy)
}

/// One atomic protected mutation under the genuine checked-history/FENCE wallet.
/// Generation two does not exist until this function is called after original
/// provider enrollment and remote protection of the complete generation-one kit.
pub(crate) fn rotate(
    wallet: &mut WalletV2,
    view: &mut VerifiedIncremental,
    g: &ApplicationGenesis,
    config: &Config,
    now: u64,
) -> Check {
    let initial = verify_protected_contact(wallet, g, config, now, 1)?;
    let roots = wallet
        .pndr_contact_roots()
        .map_err(|_| "S21_CONTACT_ROOT")?;
    let root = roots[0];
    let mut history = wallet
        .pndr_contact_history(root)
        .map_err(|_| "S21_CONTACT_HISTORY")?;
    need(history.len() == 1, "S21_ORIGINAL_CONTACT_HISTORY")?;
    let issuer_path = config.issuer_file.as_ref().ok_or("S21_ROTATION_INPUT")?;
    let material = fixture::read_private(issuer_path, 32)?;
    let issuer = ContactIssuer::import_owner_recovery(
        OwnerRecoveryMaterial::from_owner_recovery_bytes(
            material
                .as_slice()
                .try_into()
                .map_err(|_| "S21_ISSUER_LENGTH")?,
        ),
        ContactPublicKey::parse(root).map_err(|_| "S21_ISSUER_ROOT")?,
    )
    .map_err(|_| "S21_ISSUER_AUTHORITY")?;
    let fixture_pin = config.fixture_worker.as_ref().ok_or("S21_ROTATION_INPUT")?;
    let key_worker = PinnedSealWorker::pin(&fixture_pin.path, fixture_pin.sha256)
        .map_err(|_| "S21_KEYGEN_PIN")?;
    let generated = exchange_bounded(&key_worker, b"PNDRND1F\x01\x01", Duration::from_secs(10))
        .map_err(|_| "S21_ROTATION_KEYGEN")?;
    need(generated.len() == 32 + 1216, "S21_ROTATION_KEYGEN_LENGTH")?;
    let seed: Zeroizing<[u8; 32]> = Zeroizing::new(
        generated[..32]
            .try_into()
            .map_err(|_| "S21_ROTATION_SEED")?,
    );
    let delivery = &generated[32..];
    let refs = EnrollmentRefs {
        recovery_key: *initial.recovery_key(),
        directory: initial.directory_root(),
        arrangement: initial.arrangement_root(),
        policy: initial.policy_commitment(),
        locator: initial.locator(),
    };
    let bundle = signed_bundle(
        &issuer,
        &context(g, 2, Purpose::Note, 1)?,
        initial.destination(),
        delivery,
        &refs,
        2,
        initial.bundle_id(),
        now,
        config.rotation_until.ok_or("S21_ROTATION_INPUT")?,
    )?;
    history.push(bundle);
    let grants = [
        DeliveryGrant::new(*seed, context(g, 2, Purpose::Note, 1)?),
        DeliveryGrant::new(*seed, context(g, 2, Purpose::LaterReference, 1)?),
    ];
    let before_ring = wallet.store.pndr_ring().map_err(|_| "S21_ORIGINAL_RING")?;
    let worker =
        PinnedContactWorker::pin(&config.contact_worker.path, config.contact_worker.sha256)
            .map_err(|_| "S21_CONTACT_PIN")?;
    let current = wallet
        .pndr_rotate_contact_with_grants(
            &worker,
            view,
            root,
            &context(g, 1, Purpose::Note, 1)?,
            &history,
            &grants,
            now,
        )
        .map_err(|_| "S21_ATOMIC_NATIVE_ROTATION")?;
    let after_ring = wallet.store.pndr_ring().map_err(|_| "S21_ROTATED_RING")?;
    for old in before_ring {
        need(
            after_ring
                .iter()
                .filter(|row| row.context == old.context && row.seed == old.seed)
                .count()
                == 1,
            "S21_REQUIRED_OLD_KEY_RETAINED",
        )?;
    }
    verify_protected_contact(wallet, g, config, now, 2)?;
    need(
        wallet
            .store
            .pndr_progress()
            .map_err(|_| "S21_DELAYED_PROGRESS")?
            .completed
            == 0,
        "S21_DELAYED_NOTE_STILL_UNIMPORTED",
    )?;
    // A separate new native candidate uses the established offline signed
    // history. It neither accepts another payment nor starts a financial chain.
    new_generation_sender(
        &initial, &current, &history, &worker, &seed, &issuer, config, now,
    )?;
    drop(issuer);
    println!("S21_NATIVE_AUTHENTICATED_ROTATION_AND_CREATION=true");
    Ok(())
}

fn new_generation_sender(
    old: &CheckedReceivingPolicy,
    current: &CheckedReceivingPolicy,
    history: &[Vec<u8>],
    contact_worker: &PinnedContactWorker,
    seed: &[u8; 32],
    issuer: &ContactIssuer,
    config: &Config,
    now: u64,
) -> Check {
    let f = Fixture::load_s21_rotation()?;
    let mut sender = f.fresh_sender("generation-two-sender")?;
    let root: Id = current.signed_bundle()[11..43]
        .try_into()
        .map_err(|_| "S21_SEND_ROOT")?;
    sender
        .wallet
        .pndr_check_contact_history(
            contact_worker,
            root,
            &context(&f.genesis, 1, Purpose::Note, 1)?,
            history,
            now,
        )
        .map_err(|_| "S21_SENDER_AUTHENTICATED_FLOOR")?;
    sender
        .wallet
        .refresh_view(&mut sender.view)
        .map_err(|_| "S21_SENDER_VIEW")?;
    let recovery = f.raw("recipient-delivery-public.bin")?;
    let mut opaque = [[0; 32]; 4];
    for value in &mut opaque {
        OsRng
            .try_fill_bytes(value)
            .map_err(|_| "S21_SENDER_ENTROPY")?;
    }
    let refs = EnrollmentRefs {
        recovery_key: recovery
            .as_slice()
            .try_into()
            .map_err(|_| "S21_SENDER_RECOVERY")?,
        directory: opaque[0],
        arrangement: opaque[1],
        policy: opaque[2],
        locator: opaque[3],
    };
    let change = f.original_policy(
        1,
        2,
        &f.raw("sender-delivery-public.bin")?,
        &refs,
        &f.cases.join("change-contact"),
        now,
        1000,
    )?;
    let receiver = Option::<cec_crypto::Address>::from(
        cec_crypto::Address::from_raw_address_bytes(&current.destination()),
    )
    .ok_or("S21_SEND_DESTINATION")?;
    let request = PaymentRequest {
        network: f.genesis.ledger().context().network,
        receiver,
        amount: 500,
    };
    stale_saved_intent(
        &f,
        old,
        current,
        history,
        contact_worker,
        &change,
        &request,
        now,
    )?;
    let mut command = [0; 32];
    OsRng
        .try_fill_bytes(&mut command)
        .map_err(|_| "S21_SEND_ENTROPY")?;
    need(
        matches!(
            sender
                .wallet
                .pndr_begin_send(&mut sender.view, command, &request, old, &change, now),
            Err(WalletError::RecoveryGuarded)
        ),
        "S21_STALE_GENERATION_REAL_CALLER_REFUSED",
    )?;
    let proof = match sender
        .wallet
        .pndr_begin_send(&mut sender.view, command, &request, current, &change, now)
        .map_err(|_| "S21_CURRENT_GENERATION_BEGIN")?
    {
        PndrBegin::Proof(proof) => proof,
        PndrBegin::Retained => return Err("S21_CURRENT_GENERATION_NEW_EXPECTED"),
    };
    sender
        .wallet
        .refresh_view(&mut sender.view)
        .map_err(|_| "S21_CURRENT_GENERATION_RESERVED_VIEW")?;
    let result = sender
        .wallet
        .pndr_prove_current(&mut sender.view, &f.genesis.crypto(), proof, now)
        .map_err(|_| "S21_CURRENT_GENERATION_PROOF")?;
    sender
        .wallet
        .pndr_commit_signed(&mut sender.view, &f.genesis.crypto(), result)
        .map_err(|_| "S21_CURRENT_GENERATION_SIGNED")?;
    sender
        .wallet
        .refresh_view(&mut sender.view)
        .map_err(|_| "S21_CURRENT_GENERATION_VIEW")?;
    let pin = config.seal_worker.as_ref().ok_or("S21_ROTATION_INPUT")?;
    let sealer = PinnedSealWorker::pin(&pin.path, pin.sha256).map_err(|_| "S21_SEAL_PIN")?;
    need(
        sender
            .wallet
            .store
            .pndr_frames(&command)
            .map_err(|_| "S21_PRESEAL_FRAMES")?
            .is_none(),
        "S21_PRESEAL_NO_RETAINED_FRAMES",
    )?;
    let before_time_refusal = pndr_recovery::selected_native_data(&mut sender.wallet.store)
        .map_err(|_| "S21_PRESEAL_NATIVE")?;
    need(
        matches!(
            sender.wallet.pndr_seal_outbox(
                &mut sender.view,
                command,
                &sealer,
                Duration::from_secs(30),
                current.valid_until()
            ),
            Err(WalletError::Request)
        ),
        "S21_FIRST_SEAL_TIME_WINDOW_REFUSED",
    )?;
    let after_time_refusal = pndr_recovery::selected_native_data(&mut sender.wallet.store)
        .map_err(|_| "S21_PRESEAL_NATIVE")?;
    need(
        before_time_refusal.same(&after_time_refusal)
            && sender
                .wallet
                .store
                .pndr_frames(&command)
                .map_err(|_| "S21_PRESEAL_FRAMES")?
                .is_none(),
        "S21_FIRST_SEAL_REFUSAL_PRESERVES_TIME_FLOOR_AND_BYTES",
    )?;
    println!("S21_NATIVE_FIRST_SEAL_EXPIRED_TIME_REFUSED=true");
    sender
        .wallet
        .pndr_seal_outbox(
            &mut sender.view,
            command,
            &sealer,
            Duration::from_secs(30),
            now,
        )
        .map_err(|_| "S21_CURRENT_GENERATION_SEAL")?;
    let frames = sender
        .wallet
        .store
        .pndr_frames(&command)
        .map_err(|_| "S21_CURRENT_FRAMES")?
        .ok_or("S21_CURRENT_FRAMES")?;
    let signed = sender
        .wallet
        .store
        .pndr_outbox(&command)
        .map_err(|_| "S21_CURRENT_OUTBOX")?
        .ok_or("S21_CURRENT_OUTBOX")?;
    need(
        frames.len() == 2 && signed.packages.len() == 2,
        "S21_CURRENT_COMPLETE_CAPTURE",
    )?;
    for (purpose, frame, expected) in [
        (Purpose::Note, &frames[0].note, &signed.packages[0]),
        (
            Purpose::LaterReference,
            &frames[0].reference,
            &signed.references[0],
        ),
    ] {
        let opened = pndr_envelope::open(
            &f.worker,
            &DeliveryGrant::new(*seed, context(&f.genesis, 2, purpose, 1)?),
            frame,
            Duration::from_secs(10),
        )
        .map_err(|_| "S21_CURRENT_GENERATION_AUTHENTICATED_OPEN")?;
        need(
            opened.plaintext() == expected.as_slice() && opened.request_bound(),
            "S21_CURRENT_GENERATION_EXACT_NATIVE_BYTES",
        )?;
    }
    fixture::write_private_new(
        &f.cases.join("generation-two-note-frame.bin"),
        &frames[0].note,
    )?;
    fixture::write_private_new(
        &f.cases.join("generation-two-reference-frame.bin"),
        &frames[0].reference,
    )?;
    fixture::write_private_new(&f.cases.join("generation-two-candidate.bin"), &signed.bytes)?;
    println!("S21_NATIVE_GENERATION_TWO_FRESH_ENCRYPTION=true");
    println!("S21_NATIVE_STALE_GENERATION_ONE_CREATION_REFUSED=true");
    persisted_contact_conflict(
        &f,
        sender,
        current,
        history,
        contact_worker,
        issuer,
        &change,
        &request,
        now,
    )?;
    Ok(())
}

#[test]
#[ignore = "explicit fresh S21 original-enrollment fixture with pinned native contact worker"]
fn s21_native_enrollment_export() {
    std::panic::set_hook(Box::new(|_| eprintln!("S21_NATIVE_EXPORT FAIL PANIC")));
    let result = enrollment_export();
    if let Err(class) = result {
        eprintln!("S21_NATIVE_EXPORT FAIL {class}");
    }
    assert!(result.is_ok(), "S21_NATIVE_EXPORT_FAILED");
}

fn stale_saved_intent(
    f: &Fixture,
    old: &CheckedReceivingPolicy,
    current: &CheckedReceivingPolicy,
    history: &[Vec<u8>],
    worker: &PinnedContactWorker,
    change: &CheckedReceivingPolicy,
    request: &PaymentRequest,
    now: u64,
) -> Check {
    let mut sender = f.fresh_sender("stale-reserved-intent")?;
    let root: Id = current.signed_bundle()[11..43]
        .try_into()
        .map_err(|_| "S21_INTENT_ROOT")?;
    sender
        .wallet
        .pndr_check_contact_history(
            worker,
            root,
            &context(&f.genesis, 1, Purpose::Note, 1)?,
            &history[..1],
            now,
        )
        .map_err(|_| "S21_INTENT_ORIGINAL_FLOOR")?;
    sender
        .wallet
        .refresh_view(&mut sender.view)
        .map_err(|_| "S21_INTENT_VIEW")?;
    let mut command = [0; 32];
    OsRng
        .try_fill_bytes(&mut command)
        .map_err(|_| "S21_INTENT_ENTROPY")?;
    let proof = match sender
        .wallet
        .pndr_begin_send(&mut sender.view, command, request, old, change, now)
        .map_err(|_| "S21_INTENT_BEFORE_ROTATION")?
    {
        PndrBegin::Proof(proof) => proof,
        PndrBegin::Retained => return Err("S21_INTENT_NEW_EXPECTED"),
    };
    sender
        .wallet
        .pndr_check_contact_history(
            worker,
            root,
            &context(&f.genesis, 1, Purpose::Note, 1)?,
            history,
            now,
        )
        .map_err(|_| "S21_INTENT_AUTHENTICATED_UPDATE")?;
    sender
        .wallet
        .refresh_view(&mut sender.view)
        .map_err(|_| "S21_INTENT_VIEW")?;
    let before = pndr_recovery::selected_native_data(&mut sender.wallet.store)
        .map_err(|_| "S21_INTENT_NATIVE")?;
    need(
        matches!(
            sender
                .wallet
                .pndr_prove_current(&mut sender.view, &f.genesis.crypto(), proof, now),
            Err(WalletError::RecoveryGuarded)
        ),
        "S21_STALE_RESERVED_INTENT_SIGNING_REFUSED",
    )?;
    let after = pndr_recovery::selected_native_data(&mut sender.wallet.store)
        .map_err(|_| "S21_INTENT_NATIVE")?;
    need(
        before.same(&after)
            && sender
                .wallet
                .store
                .pndr_outbox(&command)
                .map_err(|_| "S21_INTENT_OUTBOX")?
                .is_none(),
        "S21_STALE_INTENT_NO_SIGNING_EFFECT",
    )?;
    sender = f.reopen(sender)?;
    need(
        sender
            .wallet
            .pndr_contact_generation(root)
            .map_err(|_| "S21_INTENT_REOPEN_FLOOR")?
            == 2
            && sender
                .wallet
                .store
                .pndr_outbox(&command)
                .map_err(|_| "S21_INTENT_OUTBOX")?
                .is_none(),
        "S21_STALE_INTENT_REOPEN_PRESERVED",
    )?;
    let reopened = pndr_recovery::selected_native_data(&mut sender.wallet.store)
        .map_err(|_| "S21_INTENT_REOPEN_NATIVE")?;
    need(reopened.same(&after), "S21_STALE_INTENT_REOPEN_UNCHANGED")?;
    println!("S21_NATIVE_STALE_RESERVED_INTENT_SIGNING_REFUSED=true");
    Ok(())
}

fn persisted_contact_conflict(
    f: &Fixture,
    mut sender: Receiver,
    current: &CheckedReceivingPolicy,
    history: &[Vec<u8>],
    worker: &PinnedContactWorker,
    issuer: &ContactIssuer,
    change: &CheckedReceivingPolicy,
    request: &PaymentRequest,
    now: u64,
) -> Check {
    let root: Id = current.signed_bundle()[11..43]
        .try_into()
        .map_err(|_| "S21_CONFLICT_ROOT")?;
    sender = f.reopen(sender)?;
    need(
        sender
            .wallet
            .pndr_contact_generation(root)
            .map_err(|_| "S21_FLOOR_REOPEN")?
            == 2,
        "S21_FLOOR_TWO_REOPEN",
    )?;
    let before = pndr_recovery::selected_native_data(&mut sender.wallet.store)
        .map_err(|_| "S21_FLOOR_NATIVE")?;
    need(
        matches!(
            sender.wallet.pndr_check_contact_history(
                worker,
                root,
                &context(&f.genesis, 1, Purpose::Note, 1)?,
                &history[..1],
                now
            ),
            Err(WalletError::RecoveryGuarded)
        ),
        "S21_REOPENED_FLOOR_ROLLBACK_REFUSED",
    )?;
    let after = pndr_recovery::selected_native_data(&mut sender.wallet.store)
        .map_err(|_| "S21_FLOOR_NATIVE")?;
    need(before.same(&after), "S21_ROLLBACK_REFUSAL_UNCHANGED")?;
    let mut conflict = history[1][..BUNDLE_BODY_LEN].to_vec();
    // Same authenticated sequence and owner root; changed directory commitment
    // is actual owner equivocation, not an invalid-signature parser refusal.
    conflict[2726] ^= 1;
    conflict.extend(
        issuer
            .sign_bundle(&conflict)
            .map_err(|_| "S21_CONFLICT_SIGNATURE")?,
    );
    need(
        matches!(
            sender.wallet.pndr_check_contact_history(
                worker,
                root,
                &context(&f.genesis, 1, Purpose::Note, 1)?,
                &[history[0].clone(), conflict],
                now
            ),
            Err(WalletError::RecoveryGuarded)
        ),
        "S21_AUTHENTICATED_CONFLICT_REFUSED",
    )?;
    sender = f.reopen(sender)?;
    need(
        matches!(
            sender.wallet.pndr_contact_generation(root),
            Err(WalletError::RecoveryGuarded)
        ),
        "S21_CONFLICT_PERSISTED_REOPEN",
    )?;
    let before = pndr_recovery::selected_native_data(&mut sender.wallet.store)
        .map_err(|_| "S21_CONFLICT_NATIVE")?;
    let mut command = [0; 32];
    OsRng
        .try_fill_bytes(&mut command)
        .map_err(|_| "S21_CONFLICT_ENTROPY")?;
    need(
        matches!(
            sender
                .wallet
                .pndr_begin_send(&mut sender.view, command, request, current, change, now),
            Err(WalletError::RecoveryGuarded)
        ),
        "S21_PERSISTED_CONFLICT_REAL_CREATION_REFUSED",
    )?;
    let after = pndr_recovery::selected_native_data(&mut sender.wallet.store)
        .map_err(|_| "S21_CONFLICT_NATIVE")?;
    need(before.same(&after), "S21_CONFLICT_CREATION_NO_EFFECT")?;
    println!("S21_NATIVE_CONTACT_FLOOR_AND_CONFLICT_REOPEN_REFUSED=true");
    Ok(())
}
