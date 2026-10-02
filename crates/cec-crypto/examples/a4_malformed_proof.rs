//! Test-only generator for a canonical CEC payment with an invalid native proof.
//!
//! The generator creates a fresh disposable Orchard note and a genuine proof in
//! memory. It then substitutes the caller's public accepted anchor, changes one
//! proof byte, and authorizes the exact resulting CEC header/body. The production
//! verifier must classify the finished bytes as `InvalidProof` before they are
//! written. No key, seed, note, witness, amount, or authorization is reported.

use cec_crypto::{
    ACTIONS, BODY_BYTES, CommitmentTree, CryptoError, FullViewingKey, NativeCrypto, PAYMENT_BYTES,
    PAYMENT_FLAGS, PaymentContext, Scope, VERSION, generate_spending_key, wallet_digest,
};
use orchard::{
    Action, Bundle,
    builder::{Builder, BundleType},
    bundle::Authorized,
    circuit::ProvingKey,
    keys::SpendAuthorizingKey,
    value::NoteValue,
};
use rand_10::rngs::SysRng;
use rand_core_10::UnwrapErr;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    env,
    fs::{File, OpenOptions},
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};

const REPORT_SCHEMA: &str = "cec-a4-malformed-proof-v1";
const PROOF_OFFSET: usize = BODY_BYTES - cec_crypto::PROOF_BYTES;

#[derive(Debug)]
struct Failure(&'static str);
type Result<T> = std::result::Result<T, Failure>;

fn stage<T, E>(value: std::result::Result<T, E>, code: &'static str) -> Result<T> {
    value.map_err(|_| Failure(code))
}

fn require(value: bool, code: &'static str) -> Result<()> {
    if value { Ok(()) } else { Err(Failure(code)) }
}

fn decode_hex(value: &str, code: &'static str) -> Result<[u8; 32]> {
    let raw = stage(hex::decode(value), code)?;
    stage(raw.try_into(), code)
}

#[derive(Debug)]
struct Args {
    context: PaymentContext,
    accepted_root: [u8; 32],
    output: PathBuf,
    report: PathBuf,
}

fn parse_args() -> Result<Args> {
    let mut network = None;
    let mut config = None;
    let mut profile = None;
    let mut accepted_root = None;
    let mut fee = None;
    let mut output = None;
    let mut report = None;
    let mut values = env::args().skip(1);
    while let Some(flag) = values.next() {
        let value = values.next().ok_or(Failure("ARGUMENT_VALUE"))?;
        match flag.as_str() {
            "--network-id-hex" => network = Some(decode_hex(&value, "NETWORK_ID")?),
            "--config-hash-hex" => config = Some(decode_hex(&value, "CONFIG_HASH")?),
            "--profile-id-hex" => profile = Some(decode_hex(&value, "PROFILE_ID")?),
            "--accepted-root-hex" => accepted_root = Some(decode_hex(&value, "ACCEPTED_ROOT")?),
            "--fee-atomic" => fee = Some(stage(value.parse::<u64>(), "FEE")?),
            "--output" => output = Some(PathBuf::from(value)),
            "--report" => report = Some(PathBuf::from(value)),
            _ => return Err(Failure("ARGUMENT_FLAG")),
        }
    }
    let output = output.ok_or(Failure("OUTPUT_PATH"))?;
    let report = report.ok_or(Failure("REPORT_PATH"))?;
    require(
        output.is_absolute() && report.is_absolute() && output != report,
        "OUTPUT_PATH",
    )?;
    Ok(Args {
        context: PaymentContext {
            network_id: network.ok_or(Failure("NETWORK_ID"))?,
            config_hash: config.ok_or(Failure("CONFIG_HASH"))?,
            profile_id: profile.ok_or(Failure("PROFILE_ID"))?,
            fee: fee.ok_or(Failure("FEE"))?,
        },
        accepted_root: accepted_root.ok_or(Failure("ACCEPTED_ROOT"))?,
        output,
        report,
    })
}

fn encode_action<A>(out: &mut Vec<u8>, action: &Action<A>) {
    out.extend_from_slice(&action.cv_net().to_bytes());
    out.extend_from_slice(&action.nullifier().to_bytes());
    out.extend_from_slice(&<[u8; 32]>::from(action.rk()));
    out.extend_from_slice(&action.cmx().to_bytes());
    let ciphertext = action.encrypted_note();
    out.extend_from_slice(&ciphertext.epk_bytes);
    out.extend_from_slice(&ciphertext.enc_ciphertext.0);
    out.extend_from_slice(&ciphertext.out_ciphertext);
}

fn encode_body(bundle: &Bundle<Authorized, i64>) -> Vec<u8> {
    let mut body = Vec::with_capacity(BODY_BYTES);
    body.push(bundle.flag_byte());
    body.extend_from_slice(&bundle.value_balance().to_le_bytes());
    body.extend_from_slice(&bundle.anchor().to_bytes());
    body.push(ACTIONS as u8);
    for action in bundle.actions() {
        encode_action(&mut body, action);
    }
    let proof = bundle.authorization().proof().as_ref();
    body.extend_from_slice(&(proof.len() as u32).to_le_bytes());
    body.extend_from_slice(proof);
    body
}

fn append_authorization(bytes: &mut Vec<u8>, bundle: &Bundle<Authorized, i64>) {
    for action in bundle.actions() {
        bytes.extend_from_slice(&<[u8; 64]>::from(action.authorization()));
    }
    bytes.extend_from_slice(&<[u8; 64]>::from(
        bundle.authorization().binding_signature(),
    ));
}

fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    require(
        path.parent().is_some_and(|parent| parent.is_dir()),
        "OUTPUT_PARENT",
    )?;
    let mut file = stage(
        OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(path),
        "OUTPUT_CREATE",
    )?;
    stage(file.write_all(bytes), "OUTPUT_WRITE")?;
    stage(file.sync_all(), "OUTPUT_SYNC")?;
    stage(
        File::open(path.parent().ok_or(Failure("OUTPUT_PARENT"))?)
            .and_then(|directory| directory.sync_all()),
        "OUTPUT_PARENT_SYNC",
    )
}

fn construct(args: &Args) -> Result<Vec<u8>> {
    let mut rng = UnwrapErr(SysRng);
    let proving_key = ProvingKey::build(VERSION.circuit_version());
    let verifying_key = proving_key.verifying_key();
    let sender = generate_spending_key();
    let receiver = generate_spending_key();
    let sender_view = FullViewingKey::from(&sender);
    let receiver_view = FullViewingKey::from(&receiver);
    let issued = args
        .context
        .fee
        .checked_add(1)
        .ok_or(Failure("VALUE_BOUND"))?;

    // Build a disposable genuine mint only to obtain an owned note and witness.
    let mut mint = stage(
        Builder::new(
            BundleType::Transactional {
                bundle_required: true,
                pad_to_minimum: Some(ACTIONS as u8),
            },
            VERSION,
            cec_crypto::GENESIS_FLAGS,
            cec_crypto::Anchor::empty_tree(),
        ),
        "MINT_BUILDER",
    )?;
    stage(
        mint.add_output(
            None,
            sender_view.address_at(0_u32, Scope::External),
            NoteValue::from_raw(issued),
            [0; 512],
        ),
        "MINT_OUTPUT",
    )?;
    let (mint_unsigned, _) =
        stage(mint.build::<i64>(&mut rng), "MINT_UNSIGNED")?.ok_or(Failure("MINT_UNSIGNED"))?;
    let mint_proven = stage(
        mint_unsigned.create_proof(&proving_key, &mut rng),
        "MINT_PROOF",
    )?;
    let no_spend_keys: [SpendAuthorizingKey; 0] = [];
    let mint_bundle = stage(
        mint_proven.apply_signatures(rng, [0; 32], &no_spend_keys),
        "MINT_AUTHORIZATION",
    )?;
    stage(
        mint_bundle.verify_proof(&verifying_key),
        "MINT_PROOF_VERIFY",
    )?;
    let commitments: [[u8; 32]; ACTIONS] =
        std::array::from_fn(|index| mint_bundle.actions()[index].cmx().to_bytes());
    let tree = stage(CommitmentTree::from_commitments(&commitments), "MINT_TREE")?;
    let incoming = sender_view.to_ivk(Scope::External);
    let (position, note) = (0..ACTIONS)
        .find_map(|index| {
            mint_bundle
                .decrypt_output_with_key(index, &incoming)
                .map(|(note, _, _)| (index as u64, note))
        })
        .ok_or(Failure("MINT_NOTE"))?;

    // Build and independently verify the genuine spend before altering it.
    let mut payment = stage(
        Builder::new(
            BundleType::Transactional {
                bundle_required: true,
                pad_to_minimum: Some(ACTIONS as u8),
            },
            VERSION,
            PAYMENT_FLAGS,
            tree.root(),
        ),
        "PAYMENT_BUILDER",
    )?;
    stage(
        payment.add_spend(
            FullViewingKey::from(&sender),
            note,
            stage(tree.witness(position), "PAYMENT_WITNESS")?,
        ),
        "PAYMENT_SPEND",
    )?;
    stage(
        payment.add_output(
            None,
            receiver_view.address_at(0_u32, Scope::External),
            NoteValue::from_raw(issued - args.context.fee),
            [0; 512],
        ),
        "PAYMENT_OUTPUT",
    )?;
    let (unsigned, _) = stage(payment.build::<i64>(&mut rng), "PAYMENT_UNSIGNED")?
        .ok_or(Failure("PAYMENT_UNSIGNED"))?;
    let proven = stage(
        unsigned.create_proof(&proving_key, &mut rng),
        "PAYMENT_PROOF",
    )?;
    let signing_keys = [SpendAuthorizingKey::from(&sender)];
    let preview = stage(
        proven.clone().apply_signatures(rng, [0; 32], &signing_keys),
        "PAYMENT_PREVIEW",
    )?;
    stage(
        preview.verify_proof(&verifying_key),
        "GENUINE_PAYMENT_PROOF_VERIFY",
    )?;

    let mut body = encode_body(&preview);
    require(
        body.len() == BODY_BYTES && PROOF_OFFSET < body.len(),
        "PAYMENT_BODY",
    )?;
    body[9..41].copy_from_slice(&args.accepted_root);
    body[PROOF_OFFSET] ^= 1;
    let mut bytes = args
        .context
        .header_bytes()
        .map_err(|_| Failure("PAYMENT_HEADER"))?
        .to_vec();
    bytes.extend_from_slice(&body);
    let digest = wallet_digest(&bytes);
    let authorized = stage(
        proven.apply_signatures(rng, digest, &signing_keys),
        "PAYMENT_AUTHORIZATION",
    )?;
    append_authorization(&mut bytes, &authorized);
    require(bytes.len() == PAYMENT_BYTES, "PAYMENT_LENGTH")?;

    drop(authorized);
    drop(preview);
    drop(proving_key);
    drop(verifying_key);
    let verifier = NativeCrypto::new();
    match verifier
        .verify_payment(&bytes, &args.context, &[args.accepted_root])
        .err()
    {
        Some(CryptoError::InvalidProof) => {}
        Some(CryptoError::InvalidAuthorization) => {
            return Err(Failure("UNEXPECTED_INVALID_AUTHORIZATION"));
        }
        Some(CryptoError::UnknownAnchor) => return Err(Failure("UNEXPECTED_UNKNOWN_ANCHOR")),
        Some(CryptoError::Malformed(_)) => return Err(Failure("UNEXPECTED_MALFORMED")),
        Some(CryptoError::WrongContext) => return Err(Failure("UNEXPECTED_WRONG_CONTEXT")),
        Some(CryptoError::InvalidFee) => return Err(Failure("UNEXPECTED_INVALID_FEE")),
        Some(CryptoError::DuplicateNullifier) => {
            return Err(Failure("UNEXPECTED_DUPLICATE_NULLIFIER"));
        }
        Some(CryptoError::MissingProfile | CryptoError::ProfileMismatch) => {
            return Err(Failure("UNEXPECTED_PROFILE"));
        }
        Some(
            CryptoError::Build
            | CryptoError::TreeFull
            | CryptoError::Witness
            | CryptoError::VerificationBusy
            | CryptoError::VerificationExecution,
        ) => {
            return Err(Failure("UNEXPECTED_INTERNAL_CLASS"));
        }
        None => return Err(Failure("UNEXPECTED_PAYMENT_ACCEPTANCE")),
    }
    Ok(bytes)
}

fn run() -> Result<()> {
    let args = parse_args()?;
    require(
        !args.output.exists() && !args.report.exists(),
        "OUTPUT_EXISTS",
    )?;
    let bytes = construct(&args)?;
    let payment_sha256 = hex::encode(Sha256::digest(&bytes));
    write_new(&args.output, &bytes)?;
    let report = serde_json::to_vec_pretty(&json!({
        "schema": REPORT_SCHEMA,
        "status": "PASS",
        "classification": "INVALID_PROOF",
        "payment_bytes": bytes.len(),
        "payment_sha256": payment_sha256,
        "network_id_hex": hex::encode(args.context.network_id),
        "config_hash_hex": hex::encode(args.context.config_hash),
        "profile_id_hex": hex::encode(args.context.profile_id),
        "accepted_root_hex": hex::encode(args.accepted_root),
        "fee_atomic": args.context.fee,
        "private_material_persisted": false
    }))
    .map_err(|_| Failure("REPORT_ENCODING"))?;
    write_new(&args.report, &report)
}

fn main() {
    if let Err(error) = run() {
        eprintln!("A4_MALFORMED_PROOF_ERROR {}", error.0);
        std::process::exit(1);
    }
    println!("A4_MALFORMED_PROOF_PASS");
}
