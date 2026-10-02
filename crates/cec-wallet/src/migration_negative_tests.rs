//! Explicit Ironwood migration component negatives. Four generated proofs total.
//! No daemon, engine replay token, production bypass, or historical private data.
//! All private assertions use fixed failure codes and retain disposable fixtures.
use super::*;
use cec_core::{
    certificate::{Certificate, Vote},
    cj,
    wire::Phase,
};
use cec_crypto::{ACTIONS, BODY_BYTES, PAYMENT_FLAGS, PROOF_BYTES, PaymentContext};
use cec_ledger::{NetworkDescriptor, generate_genesis};
use ed25519_dalek::{Signer, SigningKey};
use libp2p_identity::Keypair;
use orchard::{
    Action, Bundle,
    builder::{Builder, BundleType},
    bundle::Authorized,
    circuit::{ProvingKey, VerifyingKey},
    keys::SpendAuthorizingKey,
    value::NoteValue,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Read,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::PathBuf,
};

type Check<T = ()> = std::result::Result<T, &'static str>;

// Native Orchard 0.16 consumes rand_core 0.10; unrelated wallet/identity
// randomness retains its existing rand_core 0.6 interface.
fn native_rng() -> rand_core_10::UnwrapErr<rand_10::rngs::SysRng> {
    rand_core_10::UnwrapErr(rand_10::rngs::SysRng)
}

fn checked<T, E>(result: std::result::Result<T, E>, code: &'static str) -> Check<T> {
    result.map_err(|_| code)
}

fn need(condition: bool, code: &'static str) -> Check {
    if condition { Ok(()) } else { Err(code) }
}

fn scratch() -> Check<PathBuf> {
    let parent =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.local/wallet-migration-negative-tests");
    checked(
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&parent),
        "PRIVATE_PARENT_CREATE",
    )?;
    let metadata = checked(fs::symlink_metadata(&parent), "PRIVATE_PARENT_METADATA")?;
    // SAFETY: geteuid only reads the current process's effective user identity.
    let uid = unsafe { libc::geteuid() };
    need(
        metadata.is_dir() && metadata.uid() == uid && metadata.mode() & 0o077 == 0,
        "PRIVATE_PARENT_IDENTITY",
    )?;
    let parent = checked(parent.canonicalize(), "PRIVATE_PARENT_CANONICAL")?;
    let mut nonce = [0; 16];
    checked(OsRng.try_fill_bytes(&mut nonce), "OS_ENTROPY")?;
    let root = parent.join(hex::encode(nonce));
    checked(
        fs::DirBuilder::new().mode(0o700).create(&root),
        "PRIVATE_ROOT_CREATE",
    )?;
    Ok(root)
}

#[derive(PartialEq, Eq)]
struct FileImage {
    uid: u32,
    mode: u32,
    file: Option<(u64, Id)>,
}

// Fixed disposable fixture only. Digests of wrapping identities remain in memory.
// No Debug/serialization or match excerpt can reveal private contents on failure.
fn image(root: &Path) -> Check<BTreeMap<PathBuf, FileImage>> {
    fn visit(
        root: &Path,
        path: &Path,
        depth: usize,
        total: &mut usize,
        out: &mut BTreeMap<PathBuf, FileImage>,
    ) -> Check {
        need(depth <= 3 && out.len() < 64, "IMAGE_ENTRY_BOUND")?;
        let metadata = checked(fs::symlink_metadata(path), "IMAGE_METADATA")?;
        // SAFETY: geteuid has no side effects.
        need(
            metadata.uid() == unsafe { libc::geteuid() } && metadata.mode() & 0o077 == 0,
            "IMAGE_PRIVATE_MODE",
        )?;
        let file = if metadata.is_file() {
            need(
                metadata.nlink() == 1 && metadata.len() <= 1024 * 1024,
                "IMAGE_FILE_BOUND",
            )?;
            let input = checked(
                fs::OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                    .open(path),
                "IMAGE_OPEN",
            )?;
            let opened = checked(input.metadata(), "IMAGE_OPEN_METADATA")?;
            need(
                opened.is_file()
                    && opened.dev() == metadata.dev()
                    && opened.ino() == metadata.ino()
                    && opened.len() == metadata.len()
                    && opened.mode() == metadata.mode(),
                "IMAGE_OPEN_IDENTITY",
            )?;
            let mut raw = Zeroizing::new(Vec::new());
            checked(
                input.take(1024 * 1024 + 1).read_to_end(&mut raw),
                "IMAGE_READ",
            )?;
            need(raw.len() as u64 == metadata.len(), "IMAGE_LENGTH")?;
            *total = total.checked_add(raw.len()).ok_or("IMAGE_TOTAL_BOUND")?;
            need(*total <= 4 * 1024 * 1024, "IMAGE_TOTAL_BOUND")?;
            Some((metadata.len(), Sha256::digest(&*raw).into()))
        } else {
            need(metadata.is_dir(), "IMAGE_FILE_TYPE")?;
            None
        };
        let relative = checked(path.strip_prefix(root), "IMAGE_PATH")?.to_path_buf();
        out.insert(
            relative,
            FileImage {
                uid: metadata.uid(),
                mode: metadata.mode(),
                file,
            },
        );
        if metadata.is_dir() {
            for child in checked(fs::read_dir(path), "IMAGE_READ_DIRECTORY")? {
                visit(
                    root,
                    &checked(child, "IMAGE_DIRECTORY_ENTRY")?.path(),
                    depth + 1,
                    total,
                    out,
                )?;
            }
        }
        Ok(())
    }
    let mut out = BTreeMap::new();
    let mut total = 0;
    visit(root, root, 0, &mut total, &mut out)?;
    Ok(out)
}

fn source_image(root: &Path) -> Check<BTreeMap<PathBuf, FileImage>> {
    let mut out = image(root)?;
    out.retain(|path, _| {
        ["source-wallet", "source-keyring", "seed.age", "journal.age"]
            .iter()
            .any(|name| path.starts_with(name))
    });
    Ok(out)
}

fn signing_key() -> Check<SigningKey> {
    let mut seed = Zeroizing::new([0; 32]);
    checked(OsRng.try_fill_bytes(seed.as_mut()), "OS_ENTROPY")?;
    Ok(SigningKey::from_bytes(&seed))
}

fn descriptor(key: &SigningKey) -> Check<Vec<u8>> {
    let comet = signing_key()?;
    let transport = Keypair::generate_ed25519();
    let mut nonce = [0; 32];
    checked(OsRng.try_fill_bytes(&mut nonce), "OS_ENTROPY")?;
    checked(
        cj::encode(&json!({
            "schema_version":"cec-network-descriptor-v0", "protocol_version":0, "epoch":0,
            "network_nonce_hex":hex::encode(nonce), "mode":"cec",
            "profile_id_hex":hex::encode(cec_crypto::reference_profile_id()),
            "roster":[{
                "cec_public_key_hex":hex::encode(key.verifying_key().to_bytes()),
                "comet_public_key_hex":hex::encode(comet.verifying_key().to_bytes()),
                "transport_peer_id":transport.public().to_peer_id().to_string()
            }],
            "fixed_fee_atomic":"1",
            "consensus_limits":{"max_transaction_bytes":10000, "max_frame_bytes":65536,
                "max_checkpoint_bytes":65536, "max_checkpoint_transactions":16}
        })),
        "DESCRIPTOR_ENCODE",
    )
}

fn ledger(crypto: &NativeCrypto, raw: &[u8], outputs: &[PaymentOutput]) -> Check<Ledger> {
    let descriptor = checked(NetworkDescriptor::parse(raw), "DESCRIPTOR_PARSE")?;
    let genesis = checked(
        generate_genesis(crypto, &descriptor, outputs),
        "GENESIS_BUILD",
    )?;
    checked(
        Ledger::initialize(crypto, raw, &genesis.metadata, &genesis.bundles),
        "GENESIS_VERIFY",
    )
}

fn receipt(ledger: &Ledger, payment: &[u8], key: &SigningKey) -> Check<Vec<u8>> {
    let tx = cec_crypto::transaction_id(payment);
    let certificate = |phase| {
        checked(
            Certificate::collect(
                &ledger.context(),
                ledger.descriptor().roster(),
                phase,
                tx,
                &[Vote {
                    phase,
                    tx,
                    signer: 0,
                    signature: key.sign(&ledger.context().statement(phase, tx)).to_bytes(),
                }],
            ),
            "STRICT_CERTIFICATE",
        )
    };
    checked(
        Receipt::encode(
            payment,
            &certificate(Phase::Reserve)?,
            &certificate(Phase::Publish)?,
        ),
        "RECEIPT_ENCODE",
    )
}

// Test-local fixed document-05 encoding, with no selectable native policy.
// Every result must pass the unchanged production parser and native verifier.
fn unsigned_bytes(context: &PaymentContext, bundle: &Bundle<Authorized, i64>) -> Check<Vec<u8>> {
    need(
        bundle.bundle_version() == cec_crypto::VERSION
            && bundle.actions().len() == ACTIONS
            && bundle.flag_byte() == PAYMENT_FLAGS.to_byte(cec_crypto::VERSION).ok_or("FLAGS")?
            && bundle.authorization().proof().as_ref().len() == PROOF_BYTES,
        "NATIVE_BUNDLE_SHAPE",
    )?;
    let mut raw = checked(context.header_bytes(), "CEC_HEADER")?.to_vec();
    raw.push(bundle.flag_byte());
    raw.extend_from_slice(&bundle.value_balance().to_le_bytes());
    raw.extend_from_slice(&bundle.anchor().to_bytes());
    raw.push(u8::try_from(ACTIONS).map_err(|_| "ACTION_COUNT")?);
    for action in bundle.actions() {
        raw.extend_from_slice(&action.cv_net().to_bytes());
        raw.extend_from_slice(&action.nullifier().to_bytes());
        raw.extend_from_slice(&<[u8; 32]>::from(action.rk()));
        raw.extend_from_slice(&action.cmx().to_bytes());
        raw.extend_from_slice(&action.encrypted_note().epk_bytes);
        raw.extend_from_slice(&action.encrypted_note().enc_ciphertext.0);
        raw.extend_from_slice(&action.encrypted_note().out_ciphertext);
    }
    raw.extend_from_slice(
        &u32::try_from(PROOF_BYTES)
            .map_err(|_| "PROOF_LENGTH")?
            .to_le_bytes(),
    );
    raw.extend_from_slice(bundle.authorization().proof().as_ref());
    need(raw.len() == HEADER_BYTES + BODY_BYTES, "UNSIGNED_LENGTH")?;
    Ok(raw)
}

fn signed_bytes(context: &PaymentContext, bundle: &Bundle<Authorized, i64>) -> Check<Vec<u8>> {
    let mut raw = unsigned_bytes(context, bundle)?;
    for action in bundle.actions() {
        raw.extend_from_slice(&<[u8; 64]>::from(action.authorization()));
    }
    raw.extend_from_slice(&<[u8; 64]>::from(
        bundle.authorization().binding_signature(),
    ));
    need(raw.len() == PAYMENT_BYTES, "PAYMENT_LENGTH")?;
    Ok(raw)
}

fn corrupt_recipient_tag(
    bundle: &Bundle<Authorized, i64>,
    index: usize,
) -> Check<Bundle<Authorized, i64>> {
    need(
        index < ACTIONS && bundle.actions().len() == ACTIONS,
        "RECIPIENT_ACTION",
    )?;
    let mut actions = bundle.actions().clone();
    let original = &actions[index];
    let mut ciphertext = original.encrypted_note().clone();
    // Only the last AEAD tag byte changes. epk, plaintext length, commitments,
    // nullifiers, balance, flags, anchor and proof stay exactly the same.
    *ciphertext
        .enc_ciphertext
        .0
        .last_mut()
        .ok_or("CIPHERTEXT_LENGTH")? ^= 1;
    let replacement = checked(
        Action::from_parts(
            *original.nullifier(),
            original.rk().clone(),
            *original.cmx(),
            ciphertext,
            original.cv_net().clone(),
            original.authorization().clone(),
        ),
        "NATIVE_ACTION_CONSTRUCTOR",
    )?;
    actions[index] = replacement;
    checked(
        Bundle::try_from_parts(
            actions,
            *bundle.flags(),
            *bundle.value_balance(),
            *bundle.anchor(),
            bundle.authorization().clone(),
            cec_crypto::VERSION,
        ),
        "NATIVE_BUNDLE_CONSTRUCTOR",
    )
}

fn native_authorizations(bundle: &Bundle<Authorized, i64>, digest: &Id) -> Check {
    for action in bundle.actions() {
        checked(
            action.rk().verify(digest, action.authorization()),
            "NATIVE_SPEND_AUTHORIZATION",
        )?;
    }
    checked(
        bundle
            .binding_validating_key()
            .verify(digest, bundle.authorization().binding_signature()),
        "NATIVE_BINDING_AUTHORIZATION",
    )
}

#[test]
#[ignore = "two genuine Ironwood proofs; explicit RAM-only release suite, Rayon2, one test thread"]
fn authenticated_unusable_ciphertext_and_genuine_commitment_mismatch() -> Check {
    let root = scratch()?;
    let crypto = checked(NativeCrypto::checked_new(), "QUALIFIED_CRYPTO")?;
    let validator = signing_key()?;
    let raw_descriptor = descriptor(&validator)?;
    let descriptor = checked(
        NetworkDescriptor::parse(&raw_descriptor),
        "DESCRIPTOR_PARSE",
    )?;
    let owner = cec_crypto::generate_spending_key();
    let owner_viewing = FullViewingKey::from(&owner);
    let ledger = ledger(
        &crypto,
        &raw_descriptor,
        &[PaymentOutput::new(
            owner_viewing.address_at(0_u32, Scope::External),
            100,
        )],
    )?;
    let mut recipient = checked(
        Wallet::create(
            &root.join("recipient"),
            &root.join("recipient-keyring"),
            descriptor.network_id(),
            descriptor.profile_id(),
        ),
        "RECIPIENT_CREATE",
    )?;
    let recipient_address = checked(recipient.receiver(), "RECIPIENT_ADDRESS")?;
    let request = checked(
        PaymentRequest::from_address(&recipient_address, &descriptor.network_id(), 99),
        "PAYMENT_REQUEST",
    )?;
    checked(
        recipient.initialize_genesis(&crypto, &ledger, ledger.genesis_hash()),
        "RECIPIENT_GENESIS",
    )?;
    need(recipient.notes.is_empty(), "RECIPIENT_NOT_INITIAL_EMPTY")?;

    let mut funding =
        ledger.genesis_entries()[0].trial_decrypt(&owner_viewing.to_ivk(Scope::External));
    need(funding.len() == 1, "GENESIS_DECRYPT_COUNT")?;
    let funding = funding.remove(0);
    let path = checked(
        ledger.tree().witness(funding.action_index as u64),
        "COMMITTED_INPUT_WITNESS",
    )?;
    let mut builder = checked(
        Builder::new(
            BundleType::Transactional {
                bundle_required: true,
                pad_to_minimum: Some(u8::try_from(ACTIONS).map_err(|_| "ACTION_COUNT")?),
            },
            cec_crypto::VERSION,
            PAYMENT_FLAGS,
            ledger.tree().root(),
        ),
        "NATIVE_BUILDER",
    )?;
    checked(
        builder.add_spend(owner_viewing, funding.note, path),
        "NATIVE_ADD_SPEND",
    )?;
    checked(
        builder.add_output(None, request.receiver, NoteValue::from_raw(99), [0x6d; 512]),
        "NATIVE_ADD_OUTPUT",
    )?;
    let (unsigned, _) = checked(builder.build::<i64>(&mut native_rng()), "NATIVE_BUILD")?
        .ok_or("NATIVE_EMPTY_BUNDLE")?;
    need(
        unsigned.circuit_version() == cec_crypto::VERSION.circuit_version(),
        "NATIVE_CIRCUIT",
    )?;
    let proving_key = ProvingKey::build(cec_crypto::VERSION.circuit_version());
    let verifying_key = VerifyingKey::build(cec_crypto::VERSION.circuit_version());
    let proven = checked(
        unsigned.create_proof(&proving_key, &mut native_rng()),
        "NATIVE_PAYMENT_PROOF",
    )?;
    let asks = [SpendAuthorizingKey::from(&owner)];
    let preview = checked(
        proven
            .clone()
            .apply_signatures(native_rng(), [0; 32], &asks),
        "PREVIEW_AUTHORIZATION",
    )?;
    let context = ledger.payment_context();
    let good_unsigned = unsigned_bytes(&context, &preview)?;
    let good_digest = cec_crypto::wallet_digest(&good_unsigned);
    let good = checked(
        proven
            .clone()
            .apply_signatures(native_rng(), good_digest, &asks),
        "GOOD_AUTHORIZATION",
    )?;
    checked(good.verify_proof(&verifying_key), "GOOD_NATIVE_PROOF")?;
    native_authorizations(&good, &good_digest)?;
    let good_bytes = signed_bytes(&context, &good)?;
    let good_payment = checked(
        crypto.verify_payment(&good_bytes, &context, ledger.accepted_roots()),
        "GOOD_COMPLETE_ADAPTER",
    )?;
    let recipient_viewing = checked(recipient.viewing_key(), "RECIPIENT_VIEWING")?;
    let mut decrypted = good_payment.trial_decrypt(&recipient_viewing.to_ivk(Scope::External));
    need(decrypted.len() == 1, "GOOD_RECIPIENT_COUNT")?;
    let received = decrypted.remove(0);
    need(
        received.note.version() == orchard::NoteVersion::V3
            && received.note.value().inner() == request.amount
            && received.memo == [0x6d; 512],
        "GOOD_RECIPIENT_NOTE",
    )?;
    let action_index = received.action_index;

    let bad_preview = corrupt_recipient_tag(&preview, action_index)?;
    let bad_unsigned = unsigned_bytes(&context, &bad_preview)?;
    need(
        good_unsigned
            .iter()
            .zip(&bad_unsigned)
            .filter(|(a, b)| a != b)
            .count()
            == 1,
        "EXACT_SINGLE_TAG_MUTATION",
    )?;
    let bad_digest = cec_crypto::wallet_digest(&bad_unsigned);
    need(bad_digest != good_digest, "CHANGED_CEC_DIGEST")?;
    let reauthorized = checked(
        proven.apply_signatures(native_rng(), bad_digest, &asks),
        "BAD_BODY_GENUINE_AUTHORIZATION",
    )?;
    let bad = corrupt_recipient_tag(&reauthorized, action_index)?;
    need(
        unsigned_bytes(&context, &bad)? == bad_unsigned,
        "EXACT_AUTHORIZED_BODY",
    )?;
    need(
        bad.authorization().proof().as_ref() == good.authorization().proof().as_ref(),
        "UNCHANGED_NATIVE_PROOF",
    )?;
    checked(
        bad.verify_proof(&verifying_key),
        "BAD_CIPHERTEXT_NATIVE_PROOF",
    )?;
    native_authorizations(&bad, &bad_digest)?;
    let bad_bytes = signed_bytes(&context, &bad)?;
    let bad_payment = checked(
        crypto.verify_payment(&bad_bytes, &context, ledger.accepted_roots()),
        "BAD_CIPHERTEXT_COMPLETE_ADAPTER",
    )?;
    need(
        bad_payment.nullifiers() == good_payment.nullifiers()
            && bad_payment.commitments() == good_payment.commitments()
            && bad_payment.anchor() == good_payment.anchor()
            && bad_payment.fee() == good_payment.fee(),
        "UNCHANGED_MONETARY_EFFECTS",
    )?;
    for scope in [Scope::External, Scope::Internal] {
        need(
            bad_payment
                .trial_decrypt(&recipient_viewing.to_ivk(scope))
                .is_empty(),
            "BAD_CIPHERTEXT_DECRYPTION",
        )?;
    }
    let bad_receipt = receipt(&ledger, &bad_bytes, &validator)?;
    let verified = checked(
        verify_receipt(&crypto, &ledger, &bad_receipt),
        "BAD_RECEIPT_NATIVE_AND_CERTIFICATES",
    )?;
    need(verified.bytes() == bad_bytes, "BAD_RECEIPT_EXACT_PAYMENT")?;
    let disk_before = recipient.disk.clone();
    let files_before = image(&root)?;
    need(
        matches!(
            recipient.receive_final(&crypto, &bad_receipt, Some(&request)),
            Err(WalletError::Request)
        ),
        "RECIPIENT_REFUSAL_LAYER",
    )?;
    need(
        recipient.disk == disk_before && recipient.notes.is_empty() && !recipient.uncertain,
        "RECIPIENT_MEMORY_UNCHANGED",
    )?;
    need(
        recipient.ledger.as_ref().is_some_and(|current| {
            current.context() == ledger.context()
                && current.height() == ledger.height()
                && current.state_hash() == ledger.state_hash()
        }),
        "RECIPIENT_LEDGER_UNCHANGED",
    )?;
    need(
        image(&root)? == files_before,
        "RECIPIENT_PERSISTENCE_UNCHANGED",
    )?;

    // Exercise the actual private commitment guard with a genuinely decrypted
    // note. This is not a fabricated native-verifier rejection or AEAD claim.
    let mut wrong_commitments = *good_payment.commitments();
    let other_commitment = ledger.genesis_entries()[0].commitments()[funding.action_index];
    need(
        other_commitment != wrong_commitments[action_index],
        "DISTINCT_GENUINE_COMMITMENTS",
    )?;
    wrong_commitments[action_index] = other_commitment;
    let mut collected = BTreeMap::new();
    need(
        matches!(
            collect_notes(
                &mut collected,
                &recipient_viewing,
                *good_payment.tx_id(),
                &wrong_commitments,
                vec![received],
                None
            ),
            Err(WalletError::Note)
        ),
        "COMMITMENT_GUARD_REJECTION",
    )?;
    need(
        collected.is_empty() && image(&root)? == files_before,
        "COMMITMENT_GUARD_NO_EFFECT",
    )?;
    checked(
        collect_payment(&mut collected, &recipient_viewing, &good_payment, None),
        "COMMITMENT_GUARD_POSITIVE",
    )?;
    need(collected.len() == 1, "COMMITMENT_GUARD_POSITIVE_COUNT")?;
    let good_receipt = receipt(&ledger, &good_bytes, &validator)?;
    checked(
        recipient.receive_final(&crypto, &good_receipt, Some(&request)),
        "RECIPIENT_POSITIVE_RECEIPT",
    )?;
    let balances = checked(recipient.balances(), "RECIPIENT_POSITIVE_BALANCES")?;
    need(
        balances.final_not_yet_spendable == u128::from(request.amount) && balances.spendable == 0,
        "RECIPIENT_POSITIVE_FINAL_ONLY",
    )?;
    println!(
        "IRONWOOD_AUTHENTICATED_BAD_CIPHERTEXT native proof+both spend+binding+RC+PC PASS; recipient Request/no mutation PASS; genuine-note commitment guard Note/no effect PASS"
    );
    Ok(())
}

fn refuse_foreign_attachment(
    wallet: &mut Wallet,
    crypto: &NativeCrypto,
    foreign: &Ledger,
    root: &Path,
) -> Check {
    let files_before = image(root)?;
    let disk_before = wallet.disk.clone();
    need(
        wallet.notes.is_empty() && wallet.ledger.is_none(),
        "RESTORED_BEFORE_ATTACH",
    )?;
    need(
        matches!(
            wallet.initialize_genesis(crypto, foreign, foreign.genesis_hash()),
            Err(WalletError::Network)
        ),
        "FOREIGN_ATTACH_REFUSAL_LAYER",
    )?;
    need(
        wallet.disk == disk_before
            && wallet.notes.is_empty()
            && wallet.ledger.is_none()
            && !wallet.uncertain,
        "FOREIGN_ATTACH_MEMORY_UNCHANGED",
    )?;
    need(
        image(root)? == files_before,
        "FOREIGN_ATTACH_ALL_FILES_UNCHANGED",
    )
}

#[test]
#[ignore = "two genuine Ironwood proofs; encrypted restore binding, allocated RAM-only release suite"]
fn restored_seed_and_pending_journal_refuse_foreign_run_attachment() -> Check {
    let root = scratch()?;
    let crypto = checked(NativeCrypto::checked_new(), "QUALIFIED_CRYPTO")?;
    let validator = signing_key()?;
    let raw_descriptor = descriptor(&validator)?;
    let descriptor = checked(
        NetworkDescriptor::parse(&raw_descriptor),
        "DESCRIPTOR_PARSE",
    )?;
    let mut source = checked(
        Wallet::create(
            &root.join("source-wallet"),
            &root.join("source-keyring"),
            descriptor.network_id(),
            descriptor.profile_id(),
        ),
        "SOURCE_CREATE",
    )?;
    let source_address = checked(source.receiver(), "SOURCE_ADDRESS")?;
    let original = ledger(
        &crypto,
        &raw_descriptor,
        &[PaymentOutput::new(
            checked(
                address::decode_address(&source_address, &descriptor.network_id()),
                "SOURCE_ADDRESS_DECODE",
            )?,
            100,
        )],
    )?;
    checked(
        source.initialize_genesis(&crypto, &original, original.genesis_hash()),
        "SOURCE_GENESIS",
    )?;
    let payee = FullViewingKey::from(&cec_crypto::generate_spending_key())
        .address_at(0_u32, Scope::External);
    let payee_address = checked(
        address::encode_address(&descriptor.network_id(), &payee),
        "PAYEE_ADDRESS",
    )?;
    let request = checked(
        PaymentRequest::from_address(&payee_address, &descriptor.network_id(), 99),
        "PAYMENT_REQUEST",
    )?;
    let submission = checked(
        source.prepare_payment(&crypto, &request),
        "DURABLE_PENDING_PAYMENT",
    )?;
    let tx = *submission.tx_id();
    let pending_bytes = submission.bytes().to_vec();
    checked(
        crypto.verify_payment(
            &pending_bytes,
            &original.payment_context(),
            original.accepted_roots(),
        ),
        "PENDING_NATIVE_VERIFICATION",
    )?;
    let operation = source
        .disk
        .operations
        .first()
        .ok_or("PENDING_OPERATION")?
        .clone();
    need(
        source.disk.operations.len() == 1 && operation.state == OperationState::Pending,
        "EXACT_PENDING_OPERATION",
    )?;
    checked(source.export_seed(&root.join("seed.age")), "SEED_EXPORT")?;
    checked(
        source.export_journal(&root.join("journal.age")),
        "JOURNAL_EXPORT",
    )?;
    drop(source);
    let sources_before = source_image(&root)?;

    // Both generic restores correctly retain the backup's own context. They do
    // not take a target configuration and must not pretend to reject one here.
    let mut seed = checked(
        Wallet::restore_seed(
            &root.join("seed-wallet"),
            &root.join("seed-keyring"),
            &root.join("source-keyring"),
            &root.join("seed.age"),
        ),
        "GENERIC_SEED_RESTORE",
    )?;
    let mut journal = checked(
        Wallet::restore_journal(
            &root.join("journal-wallet"),
            &root.join("source-keyring"),
            &root.join("journal.age"),
        ),
        "GENERIC_JOURNAL_RESTORE",
    )?;
    need(
        source_image(&root)? == sources_before,
        "RESTORE_SOURCE_FILES_UNCHANGED",
    )?;
    need(
        seed.disk.seed_only_guard && seed.disk.operations.is_empty(),
        "SEED_FORMAT_HAS_NO_OPERATION_JOURNAL",
    )?;
    need(
        seed.disk.binding == journal.disk.binding
            && seed.disk.network == descriptor.network_id()
            && journal.disk.network == descriptor.network_id(),
        "RESTORE_ORIGINAL_CONTEXT",
    )?;
    need(
        journal.disk.operations == vec![operation.clone()]
            && checked(journal.retry(&tx), "JOURNAL_EXACT_RETRY")?.bytes() == pending_bytes,
        "RESTORE_EXACT_PENDING_BYTES",
    )?;

    let mut other_network: Value =
        checked(serde_json::from_slice(&raw_descriptor), "DESCRIPTOR_JSON")?;
    let mut nonce = [0; 32];
    checked(OsRng.try_fill_bytes(&mut nonce), "OS_ENTROPY")?;
    other_network["network_nonce_hex"] = json!(hex::encode(nonce));
    let other_network = ledger(
        &crypto,
        &checked(cj::encode(&other_network), "FOREIGN_NETWORK_ENCODE")?,
        &[],
    )?;
    need(
        other_network.context().network != original.context().network,
        "FOREIGN_NETWORK_DISTINCT",
    )?;
    let mut other_config: Value =
        checked(serde_json::from_slice(&raw_descriptor), "DESCRIPTOR_JSON")?;
    other_config["fixed_fee_atomic"] = json!("2");
    let other_config = ledger(
        &crypto,
        &checked(cj::encode(&other_config), "FOREIGN_CONFIG_ENCODE")?,
        &[],
    )?;
    need(
        other_config.context().network == original.context().network
            && other_config.descriptor().boot_id() != original.descriptor().boot_id(),
        "FOREIGN_CONFIG_DISTINCT",
    )?;
    let other_genesis = ledger(&crypto, &raw_descriptor, &[])?;
    need(
        other_genesis.descriptor().bytes() == original.descriptor().bytes()
            && other_genesis.genesis_hash() != original.genesis_hash()
            && other_genesis.context().config != original.context().config,
        "FOREIGN_GENESIS_DISTINCT",
    )?;

    for foreign in [&other_network, &other_config, &other_genesis] {
        need(
            foreign.context().profile == original.context().profile,
            "SAME_ACTIVE_PROFILE",
        )?;
        refuse_foreign_attachment(&mut seed, &crypto, foreign, &root)?;
        refuse_foreign_attachment(&mut journal, &crypto, foreign, &root)?;
    }
    for wallet in [&mut seed, &mut journal] {
        let files_before = image(&root)?;
        let disk_before = wallet.disk.clone();
        need(
            matches!(
                wallet.initialize_genesis(&crypto, &original, other_genesis.genesis_hash()),
                Err(WalletError::History)
            ),
            "TRUSTED_GENESIS_REFUSAL_LAYER",
        )?;
        need(
            wallet.disk == disk_before
                && wallet.notes.is_empty()
                && wallet.ledger.is_none()
                && image(&root)? == files_before,
            "TRUSTED_GENESIS_NO_EFFECT",
        )?;
        checked(
            wallet.initialize_genesis(&crypto, &original, original.genesis_hash()),
            "MATCHING_ATTACH_POSITIVE",
        )?;
    }
    let balances = checked(seed.balances(), "SEED_BALANCES")?;
    need(
        balances.guarded == 100 && balances.spendable == 0 && balances.pending == 0,
        "SEED_REMAINS_GUARDED",
    )?;
    need(
        matches!(
            seed.prepare_payment(&crypto, &request),
            Err(WalletError::Insufficient)
        ),
        "SEED_CANNOT_UNLOCK",
    )?;
    let balances = checked(journal.balances(), "JOURNAL_BALANCES")?;
    need(
        balances.pending == 100
            && balances.spendable == 0
            && journal.disk.operations == vec![operation]
            && checked(journal.retry(&tx), "MATCHING_EXACT_RETRY")?.bytes() == pending_bytes,
        "JOURNAL_LOCKS_AND_BYTES_RETAINED",
    )?;
    need(
        source_image(&root)? == sources_before,
        "ALL_ORIGINAL_SOURCES_PRESERVED",
    )?;
    println!(
        "IRONWOOD_RESTORE_BINDING generic seed+journal restore PASS; foreign network/config/genesis and trusted-genesis attach refusal/no mutation PASS; matching restore and conservative pending locks PASS"
    );
    Ok(())
}
