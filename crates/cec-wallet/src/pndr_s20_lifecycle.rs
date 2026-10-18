//! Focused OFFLINE native financial truth and separable optional-history test.
//! It creates no financial network, broadcasts nothing, and grants no provider
//! protection/release authority. Provider TTL/retirement is qualified separately.
use crate::{
    WalletError,
    pndr_optional_history::HistoryTarget,
    pndr_s17_fixture::{
        self as fixture, Check, EnrollmentRefs, Fixture, NativeSnapshot, Receiver, need,
    },
    wallet_store::{IntentState, pndr_import::ImportDisposition, pndr_recovery},
};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use std::path::PathBuf;
use zeroize::Zeroizing;

fn private_bytes(value: &impl serde::Serialize) -> Check<Zeroizing<Vec<u8>>> {
    serde_json::to_vec(value)
        .map(Zeroizing::new)
        .map_err(|_| "S20_PRIVATE_CODEC")
}
fn sealer() -> Check<crate::pndr_seal::PinnedSealWorker> {
    let path = std::env::var_os("CEC_PNDR_S17_SEAL_WORKER")
        .map(PathBuf::from)
        .ok_or("S20_SEAL_ENVIRONMENT")?;
    let digest = hex::decode(
        std::env::var("CEC_PNDR_S17_SEAL_WORKER_SHA256").map_err(|_| "S20_SEAL_ENVIRONMENT")?,
    )
    .map_err(|_| "S20_SEAL_BINDING")?
    .try_into()
    .map_err(|_| "S20_SEAL_BINDING")?;
    crate::pndr_seal::PinnedSealWorker::pin(&path, digest).map_err(|_| "S20_SEAL_PIN")
}

/// Real native export consumed by the bounded separate provider constructor.
/// Its original inputs, descriptor and binding all describe these exact bytes.
fn export_native(f: &Fixture, receiver: &mut Receiver, allocation: &str) -> Check {
    let root = f.cases.join(allocation);
    fixture::new_dir(&root)?;
    let original = pndr_recovery::joint_enrollment(&mut receiver.wallet.store)
        .map_err(|_| "S20_ORIGINAL_ENROLLMENT")?;
    let archive = root.join("native.archive");
    let descriptor = pndr_recovery::export_joint(&mut receiver.wallet.store, &original, &archive)
        .map_err(|_| "S20_NATIVE_EXPORT")?;
    let bytes = fixture::read_private(&archive, 1_300_000)?;
    let head = receiver
        .wallet
        .store
        .joint_head()
        .map_err(|_| "S20_NATIVE_HEAD")?;
    let selected = head.selection_hash().map_err(|_| "S20_NATIVE_HEAD")?;
    let private = head.private_selection().map_err(|_| "S20_NATIVE_HEAD")?;
    let public = head.public_record_hash().map_err(|_| "S20_NATIVE_HEAD")?;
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
        &descriptor.encode().map_err(|_| "S20_DESCRIPTOR_ENCODE")?,
    )?;
    fixture::write_private_new(&root.join("native-binding.bin"), &binding.encode())?;
    fixture::write_private_new(
        &root.join("native-seed.bin"),
        &receiver
            .wallet
            .store
            .seed_copy()
            .map_err(|_| "S20_NATIVE_SEED")?[..],
    )?;
    Ok(())
}

fn finalized_unimported(f: &Fixture) -> Check {
    let mut receiver = f.fresh("finalized-unimported", 1, 3)?;
    fixture::enroll(f, &mut receiver, 1, 1)?;
    export_native(f, &mut receiver, "provider-native")?;
    let frame = f.raw("package-0-0-frame.bin")?;
    let reference = f.raw("package-0-0-reference-frame.bin")?;
    let sequence = receiver
        .wallet
        .pndr_intake(
            &mut receiver.view,
            b"s20-original-delivery",
            &frame,
            Some(&reference),
            &f.worker,
        )
        .map_err(|_| "S20_FINALIZED_INTAKE")?;
    let expected = private_bytes(
        &receiver
            .wallet
            .store
            .pndr_delivery(sequence)
            .map_err(|_| "S20_DELIVERY_READ")?,
    )?;
    for reopen in [false, true] {
        if reopen {
            receiver = f.reopen(receiver)?;
        }
        let plan = receiver
            .wallet
            .pndr_prepare(&mut receiver.view, sequence, &f.worker, &f.genesis.crypto())
            .map_err(|_| "S20_AUTHENTIC_FINALIZED_PREPARE")?;
        // Only the actual native verifier and authenticated history can produce
        // this plan; deliberately do not commit/install the note yet.
        need(
            plan.disposition() == ImportDisposition::Imported,
            "S20_AUTHENTIC_FINALIZED_PLAN",
        )?;
        drop(plan);
        need(
            receiver
                .wallet
                .store
                .pndr_delivery_state(sequence)
                .map_err(|_| "S20_DELIVERY_STATE")?
                .disposition
                == ImportDisposition::Pending
                && fixture::note_count(&mut receiver)? == 0
                && private_bytes(
                    &receiver
                        .wallet
                        .store
                        .pndr_delivery(sequence)
                        .map_err(|_| "S20_DELIVERY_READ")?,
                )? == expected,
            "S20_FINALIZED_UNIMPORTED_RETAINED",
        )?;
    }
    // Normal local import changes native note state, not remote retirement.
    let plan = receiver
        .wallet
        .pndr_prepare(&mut receiver.view, sequence, &f.worker, &f.genesis.crypto())
        .map_err(|_| "S20_FINALIZED_REPREPARE")?;
    need(
        receiver
            .wallet
            .pndr_commit(plan)
            .map_err(|_| "S20_FINALIZED_IMPORT")?
            == ImportDisposition::Imported,
        "S20_FINALIZED_IMPORTED",
    )?;
    receiver
        .wallet
        .refresh_view(&mut receiver.view)
        .map_err(|_| "S20_FINALIZED_REFRESH")?;
    need(
        private_bytes(
            &receiver
                .wallet
                .store
                .pndr_delivery(sequence)
                .map_err(|_| "S20_DELIVERY_READ")?,
        )? == expected,
        "S20_LOCAL_IMPORT_PRESERVES_DELIVERY",
    )?;
    println!("S20_NATIVE_CHECK FINALIZED_UNIMPORTED_AND_LOCAL_IMPORT_REOPEN PASS");
    Ok(())
}

/// Separate producer phase for A02: enrollment precedes local intake and any
/// remote deposit. The subsequently exported financial archive really contains
/// the admitted complete note/reference and its matching key-generation ring.
fn enrollment_export() -> Check {
    use cec_crypto::pndr_nd1::Purpose;
    let f = Fixture::load_s20_enrollment()?;
    let mut receiver = f.fresh("original-receiver", 1, 3)?;
    fixture::enroll(&f, &mut receiver, 1, 1)?;
    let original = pndr_recovery::joint_enrollment(&mut receiver.wallet.store)
        .map_err(|_| "S20_ORIGINAL_BEFORE_INTAKE")?;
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
            b"s20-original-complete-delivery",
            &frame,
            Some(&reference),
            &f.worker,
        )
        .map_err(|_| "S20_ENROLLMENT_COMPLETE_INTAKE")?;
    let plan = receiver
        .wallet
        .pndr_prepare(&mut receiver.view, sequence, &f.worker, &f.genesis.crypto())
        .map_err(|_| "S20_ENROLLMENT_AUTHENTIC_FINALITY")?;
    need(
        plan.disposition() == ImportDisposition::Imported,
        "S20_ENROLLMENT_AUTHENTIC_IMPORT_PLAN",
    )?;
    drop(plan);
    let delivery = receiver
        .wallet
        .store
        .pndr_delivery(sequence)
        .map_err(|_| "S20_ENROLLMENT_DELIVERY")?;
    let state = receiver
        .wallet
        .store
        .pndr_delivery_state(sequence)
        .map_err(|_| "S20_ENROLLMENT_DELIVERY")?;
    need(
        delivery.frame == frame.as_slice()
            && delivery.reference.as_deref() == Some(reference.as_slice())
            && state.disposition == ImportDisposition::Pending
            && fixture::note_count(&mut receiver)? == 0,
        "S20_ENROLLMENT_COMPLETE_UNIMPORTED_RECORD",
    )?;
    let ring = receiver
        .wallet
        .store
        .pndr_ring()
        .map_err(|_| "S20_ENROLLMENT_KEY_RING")?;
    let seed = f.raw("delivery-generation-1-seed.bin")?;
    need(ring.len() == 2, "S20_ENROLLMENT_EXACT_KEY_RING")?;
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
            "S20_ENROLLMENT_MATCHING_REQUIRED_KEY_GENERATION",
        )?;
    }
    need(
        pndr_recovery::joint_enrollment(&mut receiver.wallet.store)
            .map_err(|_| "S20_ORIGINAL_AFTER_INTAKE")?
            .0
            == original.0,
        "S20_ENROLLMENT_ORIGINAL_IDENTITY_PRESERVED",
    )?;
    export_native(&f, &mut receiver, "provider-native")?;
    println!(
        "S20_NATIVE_CHECK ORIGINAL_ENROLLMENT_COMPLETE_NOTE_REFERENCE_KEY_ARCHIVE_EXPORT PASS"
    );
    Ok(())
}

/// Checked contacts used only to construct a real offline native candidate.
/// These random opaque references are fixture declarations, not service
/// enrollment, authenticated provider coverage, release permission or assurance.
fn fixture_contacts(
    f: &Fixture,
) -> Check<(
    crate::pndr_send_contact::CheckedReceivingPolicy,
    crate::pndr_send_contact::CheckedReceivingPolicy,
)> {
    let recipient = f.raw("recipient-delivery-public.bin")?;
    let sender = f.raw("sender-delivery-public.bin")?;
    let refs = |recovery: &[u8]| -> Check<EnrollmentRefs> {
        let mut fields = [[0; 32]; 4];
        for field in &mut fields {
            OsRng.fill_bytes(field);
        }
        Ok(EnrollmentRefs {
            recovery_key: recovery.try_into().map_err(|_| "S20_FIXTURE_CONTACT_KEY")?,
            directory: fields[0],
            arrangement: fields[1],
            policy: fields[2],
            locator: fields[3],
        })
    };
    Ok((
        f.original_policy(
            2,
            1,
            &recipient,
            &refs(&sender)?,
            &f.cases.join("fixture-recipient-contact"),
            100,
            900,
        )?,
        f.original_policy(
            1,
            2,
            &sender,
            &refs(&recipient)?,
            &f.cases.join("fixture-sender-contact"),
            100,
            900,
        )?,
    ))
}

fn optional_history(f: &Fixture) -> Check {
    let alice = f.fresh_sender("pending-sender")?;
    let (recipient, sender) = fixture_contacts(f)?;
    let candidate = f.prepare_native_candidate(alice, &recipient, &sender, &sealer()?, None)?;
    let mut alice = candidate.alice;
    let command = candidate.command;
    let outbox = alice
        .wallet
        .store
        .pndr_outbox(&command)
        .map_err(|_| "S20_PENDING_OUTBOX")?
        .ok_or("S20_PENDING_OUTBOX")?;
    let request = alice
        .wallet
        .store
        .pndr_send_request(&command)
        .map_err(|_| "S20_PENDING_REQUEST")?
        .ok_or("S20_PENDING_REQUEST")?;
    need(
        matches!(alice.wallet.store.intent_state(&command).map_err(|_| "S20_PENDING_INTENT")?, Some(IntentState::Proved { tx }) if tx == outbox.tx)
            && request.fee == 1
            && request.completion_reserve >= 32768
            && alice
                .view
                .applied(&outbox.tx)
                .map_err(|_| "S20_PENDING_NATIVE_HISTORY")?
                .is_none(),
        "S20_NATIVE_ACTIONABLE_PENDING",
    )?;
    let frames = alice
        .wallet
        .store
        .pndr_frames(&command)
        .map_err(|_| "S20_PENDING_FRAMES")?
        .ok_or("S20_PENDING_FRAMES")?;
    need(frames.len() == 2, "S20_COMPLETE_PENDING_FRAMES")?;
    fixture::write_private_new(&f.cases.join("pending-candidate.bin"), &outbox.bytes)?;
    fixture::write_private_new(&f.cases.join("pending-note-frame.bin"), &frames[0].note)?;
    fixture::write_private_new(
        &f.cases.join("pending-reference-frame.bin"),
        &frames[0].reference,
    )?;
    let before = NativeSnapshot::take(&mut alice.wallet, command)?;
    // The horizon bundle admits this exact complete pending financial archive,
    // rather than treating standalone frames or a source assertion as closure.
    export_native(f, &mut alice, "pending-native")?;
    before.matches(&mut alice.wallet, command)?;
    let ancestry = private_bytes(
        &alice
            .wallet
            .store
            .joint_head()
            .map_err(|_| "S20_NATIVE_HEAD")?
            .private_selection()
            .map_err(|_| "S20_NATIVE_HEAD")?,
    )?;
    let data = alice.root.join("optional-history");
    let keys = alice.root.join("optional-history-keys");
    need(!data.exists() && !keys.exists(), "S20_OPTIONAL_DEFAULT_OFF")?;
    let mut history = alice
        .wallet
        .pndr_optional_history_create(&data, &keys)
        .map_err(|_| "S20_OPTIONAL_CREATE")?;
    let mut id = [0; 32];
    OsRng.fill_bytes(&mut id);
    alice
        .wallet
        .pndr_optional_annotate(
            &mut history,
            id,
            command,
            b"owner optional display annotation",
        )
        .map_err(|_| "S20_OPTIONAL_ANNOTATE")?;
    need(
        alice
            .wallet
            .pndr_optional_annotation(&mut history, id)
            .map_err(|_| "S20_OPTIONAL_READ")?
            .as_deref()
            .map(|v| v.as_slice())
            == Some(b"owner optional display annotation".as_slice()),
        "S20_OPTIONAL_PRESENT",
    )?;
    before.matches(&mut alice.wallet, command)?;
    need(
        matches!(
            alice.wallet.pndr_optional_history_remove(
                &mut history,
                HistoryTarget::FinancialRecord(command)
            ),
            Err(WalletError::Permissions)
        ),
        "S20_CRITICAL_RECORD_REFUSED",
    )?;
    for target in [
        alice.root.join("wallet"),
        alice.root.join("keyring"),
        alice.root.join("wallet/optional"),
    ] {
        need(
            matches!(
                alice
                    .wallet
                    .pndr_optional_history_create(&target, &f.cases.join("refused-keys")),
                Err(WalletError::Permissions)
            ),
            "S20_CRITICAL_PATH_REFUSED",
        )?;
    }
    let alias = f.cases.join("critical-wallet-alias");
    std::os::unix::fs::symlink(alice.root.join("wallet"), &alias)
        .map_err(|_| "S20_ALIAS_FIXTURE")?;
    need(
        matches!(
            alice.wallet.pndr_optional_history_open(&alias, &keys),
            Err(WalletError::Permissions)
        ),
        "S20_CRITICAL_ALIAS_REFUSED",
    )?;
    let absent_keys = alice.root.join("absent-optional-keys");
    need(
        matches!(
            alice.wallet.pndr_optional_history_open(&data, &absent_keys),
            Err(WalletError::Permissions)
        ) && !absent_keys.exists(),
        "S20_OPTIONAL_MISSING_KEYS_NO_REGENERATION",
    )?;
    before.matches(&mut alice.wallet, command)?;
    drop(history);
    alice = f.reopen(alice)?;
    let mut history = alice
        .wallet
        .pndr_optional_history_open(&data, &keys)
        .map_err(|_| "S20_OPTIONAL_REOPEN")?;
    need(
        alice
            .wallet
            .pndr_optional_annotation(&mut history, id)
            .map_err(|_| "S20_OPTIONAL_REOPEN_READ")?
            .is_some(),
        "S20_OPTIONAL_REOPEN_PRESENT",
    )?;
    before.matches(&mut alice.wallet, command)?;
    need(
        alice
            .wallet
            .pndr_optional_history_remove(&mut history, HistoryTarget::Annotation(id))
            .map_err(|_| "S20_OPTIONAL_REMOVE")?,
        "S20_OPTIONAL_ACTUALLY_REMOVED",
    )?;
    drop(history);
    alice = f.reopen(alice)?;
    let mut history = alice
        .wallet
        .pndr_optional_history_open(&data, &keys)
        .map_err(|_| "S20_OPTIONAL_REMOVAL_REOPEN")?;
    need(
        alice
            .wallet
            .pndr_optional_annotation(&mut history, id)
            .map_err(|_| "S20_OPTIONAL_ABSENT_READ")?
            .is_none()
            && !alice
                .wallet
                .pndr_optional_history_remove(&mut history, HistoryTarget::Annotation(id))
                .map_err(|_| "S20_OPTIONAL_REMOVE_RETRY")?,
        "S20_OPTIONAL_ABSENT_AFTER_REOPEN",
    )?;
    before.matches(&mut alice.wallet, command)?;
    need(
        private_bytes(
            &alice
                .wallet
                .store
                .joint_head()
                .map_err(|_| "S20_NATIVE_HEAD")?
                .private_selection()
                .map_err(|_| "S20_NATIVE_HEAD")?,
        )? == ancestry,
        "S20_REQUIRED_NATIVE_ANCESTRY_UNCHANGED",
    )?;
    alice
        .wallet
        .store
        .audit()
        .map_err(|_| "S20_NATIVE_REOPEN_AUDIT")?;
    before.matches(&mut alice.wallet, command)?;
    println!("S20_NATIVE_CHECK OPTIONAL_REMOVAL_REOPEN_NATIVE_FEES_LOCKS_ANCESTRY PASS");
    println!("S20_NATIVE_CHECK CRITICAL_RECORD_AND_PATH_REFUSALS PASS");
    println!("S20_NATIVE_CHECK ACTIONABLE_PENDING_NATIVE_STATE_REOPEN PASS");
    Ok(())
}

#[test]
#[ignore = "explicit fresh S20 OFFLINE native fixture; produces role3 original-only enrollment inputs"]
fn s20_native_enrollment_export() {
    std::panic::set_hook(Box::new(|_| eprintln!("S20_NATIVE_EXPORT FAIL PANIC")));
    let result = enrollment_export();
    if let Err(class) = result {
        eprintln!("S20_NATIVE_EXPORT FAIL {class}");
    }
    assert!(result.is_ok(), "S20_NATIVE_EXPORT_FAILED");
}

#[test]
#[ignore = "explicit fresh S20 OFFLINE native fixture and pinned workers required"]
fn s20_native_financial_lifecycle() {
    std::panic::set_hook(Box::new(|_| eprintln!("S20_NATIVE_TEST FAIL PANIC")));
    let result = (|| -> Check {
        let fixture = Fixture::load_s20_lifecycle()?;
        finalized_unimported(&fixture)?;
        optional_history(&fixture)
    })();
    if let Err(class) = result {
        eprintln!("S20_NATIVE_TEST FAIL {class}");
    }
    assert!(result.is_ok(), "S20_NATIVE_TEST_FAILED");
}
