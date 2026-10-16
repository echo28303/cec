//! Finite S14 component qualification. Fixtures are invocation-owned, never cached.
//! Only explicit new public vector fields may leave this module. Builder mappings,
//! legacy ciphertext bytes, authority and openings remain private and lack Debug.

use super::*;
use crate::{
    ACTIONS, AUTH_BYTES, Address, CommitmentTree, FullViewingKey, HEADER_BYTES, Note,
    PAYMENT_BYTES, PAYMENT_FLAGS, PROOF_BYTES, PaymentContext, PaymentKind, ProfileArtifacts,
    Scope, VERSION, anchor_hint, append_signatures, encode_unsigned, generate_spending_key,
    native_rng, reference_profile_id, wallet_digest,
};
use orchard::{
    Bundle,
    builder::{Builder, BundleType},
    bundle::{Authorization, Authorized},
    keys::SpendAuthorizingKey,
    note::{ExtractedNoteCommitment, NoteVersion, RandomSeed, Rho},
    tree::Anchor,
    value::NoteValue,
};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use std::{fs::OpenOptions, io::Write, os::unix::fs::OpenOptionsExt, path::Path};
use zeroize::{Zeroize, Zeroizing};

type Check<T = ()> = std::result::Result<T, &'static str>;

/// Exact inventory frozen before qualification. No Cartesian expansion.
const CASES: [&str; 24] = [
    "T01.one_input_two_outputs",
    "T01.two_inputs_one_output",
    "T01.checked_native_startup",
    "T01.verifier_public_inputs_only",
    "T02.proof_statement_binding",
    "T02.every_action_authorized",
    "T02.binding_authorized",
    "T02.context_and_value_policy",
    "T03.public_field_allowlist",
    "T03.payload_injection_refused",
    "T03.private_records_not_verifier_inputs",
    "T03.financial_validity_not_delivery",
    "T04.output_commitment_identity",
    "T04.input_nullifier_identity",
    "T04.padding_semantics",
    "T04.identity_under_authorization_change",
    "T05.canonical_roundtrip",
    "T05.lengths_before_allocation",
    "T05.canonical_fields_and_duplicates",
    "T05.version_kind_and_dispatch",
    "T06.profile_descriptor_validation",
    "T06.frozen_public_vectors",
    "T06.legacy_verification_preserved",
    "T06.disabled_and_scoped_handoff",
];

// Independent fixed offsets: these do not derive their locations from the codec.
// Public context/effects/proof/signatures exhaust the wire; there is no payload slot.
const FIELD_MAP: [(&str, usize, usize); 28] = [
    ("transaction_tag", 0, 15),
    ("effects_tag", 15, 15),
    ("native_selector", 30, 1),
    ("revision", 31, 2),
    ("network", 33, 32),
    ("config", 65, 32),
    ("profile", 97, 32),
    ("epoch", 129, 8),
    ("fee", 137, 8),
    ("kind", 145, 1),
    ("genesis", 146, 32),
    ("flags", 178, 1),
    ("action_count", 179, 1),
    ("value_balance", 180, 8),
    ("anchor", 188, 32),
    ("action0_cv_net", 220, 32),
    ("action0_nullifier", 252, 32),
    ("action0_rk", 284, 32),
    ("action0_cmx", 316, 32),
    ("action1_cv_net", 348, 32),
    ("action1_nullifier", 380, 32),
    ("action1_rk", 412, 32),
    ("action1_cmx", 444, 32),
    ("proof_length", 476, 4),
    ("proof", 480, 7264),
    ("action0_signature", 7744, 64),
    ("action1_signature", 7808, 64),
    ("binding_signature", 7872, 64),
];

fn require(condition: bool, stage: &'static str) -> Check {
    if condition { Ok(()) } else { Err(stage) }
}

#[derive(Clone, Copy)]
enum Outcome {
    NotRun,
    Started,
    Pass,
    Fail,
}
impl Outcome {
    fn label(self) -> &'static str {
        match self {
            Self::NotRun => "NOT_RUN",
            Self::Started => "START",
            Self::Pass => "PASS",
            Self::Fail => "FAIL",
        }
    }
}
#[derive(Default)]
struct Counts {
    proof_attempts: u64,
    proofs_completed: u64,
    signing_attempts: u64,
    signing_completed: u64,
    checked_startup_attempts: u64,
    checked_startups_completed: u64,
    explicit_legacy_kat_calls: u64,
}
struct Receipt {
    cases: [Outcome; 24],
    counts: Counts,
    stage: &'static str,
}
impl Default for Receipt {
    fn default() -> Self {
        Self {
            cases: [Outcome::NotRun; 24],
            counts: Counts::default(),
            stage: "NOT_RUN",
        }
    }
}
impl Receipt {
    // Closed output: only fixed case/status labels and measured counters. No caller
    // supplied values, native errors, paths, digests or nested arbitrary object.
    fn write(&self) -> Check {
        let Some(path) = std::env::var_os("CEC_PNDR_S14_RECEIPT") else {
            return Ok(());
        };
        let rows: Vec<_> = CASES
            .iter()
            .zip(self.cases)
            .map(|(id, outcome)| serde_json::json!({"case_id":id,"status":outcome.label()}))
            .collect();
        let data = serde_json::json!({
            "schema":"cec-pndr-s14-private-receipt-v1", "stage":self.stage, "cases":rows,
            "proof_attempts":self.counts.proof_attempts,
            "proofs_completed":self.counts.proofs_completed,
            "signing_round_attempts":self.counts.signing_attempts,
            "signing_rounds_completed":self.counts.signing_completed,
            "checked_startup_attempts":self.counts.checked_startup_attempts,
            "checked_startups_completed":self.counts.checked_startups_completed,
            "explicit_legacy_kat_calls":self.counts.explicit_legacy_kat_calls,
            "startup_stored_proof_verifications":"UNKNOWN",
            "low_level_native_verification_count":"UNKNOWN",
            "handoff_requires_external_source_review_commits_and_cleanup":true
        });
        write_new(
            Path::new(&path),
            &serde_json::to_vec_pretty(&data).map_err(|_| "RECEIPT_ENCODING")?,
            0o600,
        )
    }
}
fn write_new(path: &Path, bytes: &[u8], mode: u32) -> Check {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)
        .map_err(|_| "WRITE_NEW_OPEN")?;
    file.write_all(bytes).map_err(|_| "WRITE_NEW_DATA")?;
    file.sync_all().map_err(|_| "WRITE_NEW_SYNC")
}

struct InputIdentity {
    note: Note,
    owner: FullViewingKey,
    slot: usize,
}
struct OutputIdentity {
    opening: crate::pndr_private::Opening,
    owner: FullViewingKey,
    scope: Scope,
    slot: usize,
    native_cmx: [u8; 32],
    native_nf: [u8; 32],
}
struct Fixture {
    context: PaymentContext,
    legacy_context: PaymentContext,
    genesis: [u8; 32],
    roots: [[u8; 32]; 1],
    candidate: Vec<u8>,
    resigned: Vec<u8>,
    legacy: Zeroizing<Vec<u8>>,
    native_bvk: [u8; 32],
    inputs: Vec<InputIdentity>,
    outputs: Vec<OutputIdentity>,
    delivery_records: Vec<Zeroizing<Vec<u8>>>,
}
impl Drop for Fixture {
    fn drop(&mut self) {
        self.native_bvk.zeroize();
        for output in &mut self.outputs {
            output.native_cmx.zeroize();
            output.native_nf.zeroize();
        }
        // Opening and delivery/legacy buffers clear their supported owned storage.
        // Upstream Note/FVK/compiler temporaries have their upstream lifetimes;
        // scope exit is deliberately not a forensic erasure claim.
    }
}

fn make_note(address: Address, value: u64) -> Check<Note> {
    for _ in 0..128 {
        let mut rho = Zeroizing::new([0; 32]);
        let mut seed = Zeroizing::new([0; 32]);
        OsRng.fill_bytes(rho.as_mut());
        OsRng.fill_bytes(seed.as_mut());
        if let Some(rho) = Option::<Rho>::from(Rho::from_bytes(&rho))
            && let Some(seed) = Option::<RandomSeed>::from(RandomSeed::from_bytes(*seed, &rho))
            && let Some(note) = Option::<Note>::from(Note::from_parts(
                address,
                NoteValue::from_raw(value),
                rho,
                seed,
                NoteVersion::V3,
            ))
        {
            return Ok(note);
        }
    }
    Err("NOTE_CONSTRUCTION")
}
fn effects<A: Authorization>(
    bundle: &Bundle<A, i64>,
    context: &PaymentContext,
    genesis: [u8; 32],
) -> Check<Effects> {
    require(bundle.actions().len() == 2, "NATIVE_SHAPE")?;
    Ok(Effects {
        native_version: 3,
        header: context.header_bytes().map_err(|_| "HEADER")?,
        genesis,
        flags: bundle.flag_byte(),
        count: 2,
        balance: *bundle.value_balance(),
        anchor: bundle.anchor().to_bytes(),
        actions: std::array::from_fn(|i| {
            let action = &bundle.actions()[i];
            Action {
                cv: action.cv_net().to_bytes(),
                nf: action.nullifier().to_bytes(),
                rk: action.rk().into(),
                cmx: action.cmx().to_bytes(),
            }
        }),
    })
}
fn signed_candidate(bundle: &Bundle<Authorized, i64>, effects: Effects) -> Check<Candidate> {
    Ok(Candidate {
        effects,
        proof: bundle
            .authorization()
            .proof()
            .as_ref()
            .try_into()
            .map_err(|_| "PROOF_SIZE")?,
        signatures: std::array::from_fn(|i| bundle.actions()[i].authorization().into()),
        binding: bundle.authorization().binding_signature().into(),
    })
}
fn build_fixture(profile: &CheckedProfile, shape: usize, counts: &mut Counts) -> Check<Fixture> {
    require(shape == 1 || shape == 2, "FIXTURE_SHAPE")?;
    let sender = generate_spending_key();
    let recipient = generate_spending_key();
    let sender_fvk = FullViewingKey::from(&sender);
    let recipient_fvk = FullViewingKey::from(&recipient);
    let mut notes = vec![make_note(
        sender_fvk.address_at(0_u32, Scope::External),
        1000,
    )?];
    if shape == 2 {
        notes.push(make_note(
            sender_fvk.address_at(1_u32, Scope::External),
            700,
        )?);
    }
    let commitments: Vec<_> = notes
        .iter()
        .map(|note| ExtractedNoteCommitment::from(note.commitment()).to_bytes())
        .collect();
    let tree = CommitmentTree::from_commitments(&commitments).map_err(|_| "FIXTURE_TREE")?;
    let anchor = tree.root();
    let mut network = [0; 32];
    let mut config = [0; 32];
    let mut genesis = [0; 32];
    OsRng.fill_bytes(&mut network);
    OsRng.fill_bytes(&mut config);
    OsRng.fill_bytes(&mut genesis);
    let context = PaymentContext {
        network_id: network,
        config_hash: config,
        profile_id: descriptor_id(),
        fee: 1,
    };
    let legacy_context = PaymentContext {
        profile_id: reference_profile_id(),
        ..context.clone()
    };
    let mut builder = Builder::new(
        BundleType::Transactional {
            bundle_required: true,
            pad_to_minimum: Some(2),
        },
        VERSION,
        PAYMENT_FLAGS,
        anchor,
    )
    .map_err(|_| "FIXTURE_BUILDER")?;
    for (i, note) in notes.iter().enumerate() {
        builder
            .add_spend(
                sender_fvk.clone(),
                *note,
                tree.witness(i as u64).map_err(|_| "FIXTURE_WITNESS")?,
            )
            .map_err(|_| "FIXTURE_SPEND")?;
    }
    let mut output_owners = vec![(recipient_fvk, Scope::External, 600_u64)];
    if shape == 1 {
        output_owners.push((sender_fvk.clone(), Scope::Internal, 399));
    } else {
        output_owners[0].2 = 1699;
    }
    for (owner, scope, value) in &output_owners {
        builder
            .add_output(
                None,
                owner.address_at(0_u32, *scope),
                NoteValue::from_raw(*value),
                [0x53; 512],
            )
            .map_err(|_| "FIXTURE_OUTPUT")?;
    }
    let mut rng = native_rng();
    let (unsigned, metadata) = builder
        .build::<i64>(&mut rng)
        .map_err(|_| "FIXTURE_BUILD")?
        .ok_or("FIXTURE_EMPTY")?;
    require(
        unsigned.circuit_version() == VERSION.circuit_version(),
        "NATIVE_CIRCUIT_VERSION",
    )?;
    let e = effects(&unsigned, &context, genesis)?;
    require(
        e.balance == 1 && e.anchor == anchor.to_bytes(),
        "FIXTURE_VALUE_ANCHOR",
    )?;
    let mut inputs = Vec::new();
    for (i, note) in notes.into_iter().enumerate() {
        let slot = metadata.spend_action_index(i).ok_or("SPEND_MAPPING")?;
        require(
            slot < ACTIONS && e.actions[slot].nf == note.nullifier(&sender_fvk).to_bytes(),
            "SPEND_MAPPING_IDENTITY",
        )?;
        inputs.push(InputIdentity {
            note,
            owner: sender_fvk.clone(),
            slot,
        });
    }
    require(
        inputs.len() < 2 || inputs[0].slot != inputs[1].slot,
        "SPEND_MAPPING_UNIQUE",
    )?;
    let mut outputs = Vec::new();
    let mut delivery_records = Vec::new();
    for (i, (owner, scope, value)) in output_owners.into_iter().enumerate() {
        let slot = metadata.output_action_index(i).ok_or("OUTPUT_MAPPING")?;
        require(
            slot < ACTIONS && outputs.iter().all(|o: &OutputIdentity| o.slot != slot),
            "OUTPUT_MAPPING_UNIQUE",
        )?;
        let (note, address, mut memo) = unsigned
            .decrypt_output_with_key(slot, &owner.to_ivk(scope))
            .ok_or("NATIVE_DECRYPT")?;
        let cmx = ExtractedNoteCommitment::from(note.commitment()).to_bytes();
        require(
            note.version() == NoteVersion::V3
                && address == owner.address_at(0_u32, scope)
                && note.value().inner() == value
                && cmx == e.actions[slot].cmx
                && note.rho().to_bytes() == e.actions[slot].nf,
            "OUTPUT_IDENTITY",
        )?;
        let opening = crate::pndr_private::Opening {
            version: 3,
            cmx,
            address: address.to_raw_address_bytes(),
            value: note.value().inner(),
            rho: note.rho().to_bytes(),
            rseed: *note.rseed().as_bytes(),
            memo,
        };
        memo.zeroize();
        let mut record = Zeroizing::new(Vec::new());
        record.extend_from_slice(b"CEC-S14-PRIVATE-OPENING\x01");
        record.extend_from_slice(&opening.address);
        record.extend_from_slice(&opening.value.to_le_bytes());
        record.extend_from_slice(&opening.rho);
        record.extend_from_slice(&opening.rseed);
        record.extend_from_slice(&opening.memo);
        delivery_records.push(record);
        outputs.push(OutputIdentity {
            opening,
            native_cmx: cmx,
            native_nf: note.nullifier(&owner).to_bytes(),
            owner,
            scope,
            slot,
        });
    }
    counts.proof_attempts += 1;
    println!("S14_OPERATION PROOF START");
    let proven = unsigned
        .create_proof(&profile.native.proving_key, &mut rng)
        .map_err(|_| "NATIVE_PROOF")?;
    counts.proofs_completed += 1;
    println!("S14_OPERATION PROOF PASS");
    let keys = [SpendAuthorizingKey::from(&sender)];
    counts.signing_attempts += 1;
    let preview = proven
        .clone()
        .apply_signatures(native_rng(), [0; 32], &keys)
        .map_err(|_| "PREVIEW_SIGNATURES")?;
    counts.signing_completed += 1;
    let mut legacy = Zeroizing::new(
        legacy_context
            .header_bytes()
            .map_err(|_| "LEGACY_HEADER")?
            .to_vec(),
    );
    let encoded_unsigned = Zeroizing::new(encode_unsigned(&preview));
    legacy.extend_from_slice(&encoded_unsigned);
    drop(encoded_unsigned);
    counts.signing_attempts += 1;
    let legacy_signed = proven
        .clone()
        .apply_signatures(native_rng(), wallet_digest(&legacy), &keys)
        .map_err(|_| "LEGACY_SIGNATURES")?;
    counts.signing_completed += 1;
    append_signatures(&mut legacy, &legacy_signed);
    let q = preview.authorization().proof().as_ref();
    let ad = authorization_digest(&e, q);
    counts.signing_attempts += 1;
    let signed = proven
        .clone()
        .apply_signatures(native_rng(), ad, &keys)
        .map_err(|_| "CANDIDATE_SIGNATURES")?;
    counts.signing_completed += 1;
    counts.signing_attempts += 1;
    let resigned = proven
        .apply_signatures(native_rng(), ad, &keys)
        .map_err(|_| "REAUTHORIZED_SIGNATURES")?;
    counts.signing_completed += 1;
    require(
        effects(&signed, &context, genesis)?.encode() == e.encode()
            && effects(&legacy_signed, &context, genesis)?.encode() == e.encode()
            && effects(&resigned, &context, genesis)?.encode() == e.encode(),
        "SHARED_NATIVE_EFFECTS",
    )?;
    require(
        legacy_signed.authorization().proof().as_ref() == q
            && signed.authorization().proof().as_ref() == q
            && resigned.authorization().proof().as_ref() == q,
        "SHARED_NATIVE_PROOF",
    )?;
    Ok(Fixture {
        context,
        legacy_context,
        genesis,
        roots: [anchor.to_bytes()],
        candidate: signed_candidate(&signed, e.clone())?.encode(),
        resigned: signed_candidate(&resigned, e)?.encode(),
        legacy,
        native_bvk: signed.binding_validating_key().into(),
        inputs,
        outputs,
        delivery_records,
    })
}

// This separately constructed helper has only public bytes, checked policy and
// trusted root inputs. It cannot access fixture authority, records or callbacks.
fn public_worker(bytes: &[u8], policy: &CheckedPolicy<'_>, roots: &[[u8; 32]]) -> Check<Verified> {
    policy.verify(bytes, roots).map_err(|_| "PUBLIC_VERIFY")
}
fn verify(profile: &CheckedProfile, f: &Fixture, bytes: &[u8]) -> Check<Verified> {
    let policy = profile
        .policy(f.context.clone(), f.genesis)
        .map_err(|_| "POLICY")?;
    public_worker(bytes, &policy, &f.roots)
}
fn rejected(profile: &CheckedProfile, f: &Fixture, bytes: &[u8], expected: Reject) -> Check {
    let policy = profile
        .policy(f.context.clone(), f.genesis)
        .map_err(|_| "POLICY")?;
    require(
        policy.verify(bytes, &f.roots).err() == Some(expected),
        "WRONG_REJECTION_LAYER",
    )
}
fn parsed(f: &Fixture) -> Check<Candidate> {
    parse(&f.candidate).map_err(|_| "VALID_PARSE")
}
fn reconstructed(output: &OutputIdentity, action: &Action, wrong: bool) -> Check<[u8; 32]> {
    let mut opening = output.opening.clone();
    if wrong {
        opening.value = opening.value.checked_add(1).ok_or("OPENING_VALUE")?;
    }
    let native_action = crate::pndr_private::public::Action {
        cv: action.cv,
        nf: action.nf,
        rk: action.rk,
        cmx: action.cmx,
    };
    let expectation = crate::pndr_private::OwnerExpectation {
        address: output.owner.address_at(0_u32, output.scope),
        scope: output.scope,
    };
    let result =
        crate::pndr_private::reconstruct(&opening, &native_action, &expectation, &output.owner);
    if wrong {
        require(
            result.err() == Some(crate::pndr_private::ImportReject::Commitment),
            "WRONG_OPENING_REJECTION",
        )?;
        Ok([0; 32])
    } else {
        let result = result.map_err(|_| "OPENING_RECONSTRUCTION")?;
        require(
            result.future_nullifier() == output.native_nf,
            "OUTPUT_NULLIFIER_IDENTITY",
        )?;
        Ok(result.commitment())
    }
}

fn check_map(candidate: &Candidate, bytes: &[u8]) -> Check {
    require(
        bytes.len() == 7936 && candidate.effects.encode().len() == 461 && PROOF_BYTES == 7264,
        "MEASURED_LENGTHS",
    )?;
    let e = &candidate.effects;
    let slices: Vec<&[u8]> = vec![
        T_TAG,
        E_TAG,
        std::slice::from_ref(&e.native_version),
        &e.header[0..2],
        &e.header[2..34],
        &e.header[34..66],
        &e.header[66..98],
        &e.header[98..106],
        &e.header[106..114],
        &e.header[114..115],
        &e.genesis,
        std::slice::from_ref(&e.flags),
        std::slice::from_ref(&e.count),
        // Integer temporaries are checked below rather than borrowed here.
    ];
    for (index, expected) in slices.iter().enumerate() {
        let (_, offset, length) = FIELD_MAP[index];
        require(
            expected.len() == length && &bytes[offset..offset + length] == *expected,
            "ALLOWLIST_FIELD",
        )?;
    }
    require(
        bytes[180..188] == e.balance.to_le_bytes() && bytes[188..220] == e.anchor,
        "ALLOWLIST_BALANCE_ANCHOR",
    )?;
    for i in 0..2 {
        for (j, expected) in [
            &e.actions[i].cv,
            &e.actions[i].nf,
            &e.actions[i].rk,
            &e.actions[i].cmx,
        ]
        .iter()
        .enumerate()
        {
            let (_, offset, length) = FIELD_MAP[15 + i * 4 + j];
            require(
                &bytes[offset..offset + length] == expected.as_slice(),
                "ALLOWLIST_ACTION",
            )?;
        }
    }
    require(
        bytes[476..480] == (PROOF_BYTES as u32).to_le_bytes()
            && bytes[480..7744] == candidate.proof,
        "ALLOWLIST_PROOF",
    )?;
    require(
        bytes[7744..7808] == candidate.signatures[0]
            && bytes[7808..7872] == candidate.signatures[1]
            && bytes[7872..7936] == candidate.binding,
        "ALLOWLIST_AUTH",
    )?;
    let mut end = 0;
    for (_, start, length) in FIELD_MAP {
        require(start == end && length > 0, "ALLOWLIST_COVERAGE")?;
        end += length;
    }
    require(end == bytes.len(), "ALLOWLIST_EXHAUSTIVE")
}

// Independent transcript implementation: no call to hash/id/digest functions in
// the candidate under test. Frozen expected IDs are loaded, never refreshed by
// an assertion. Only explicit write-new generation computes new expected IDs.
fn independent_hash(tag: &[u8], fields: &[&[u8]]) -> [u8; 32] {
    let mut frame = Vec::new();
    frame.extend_from_slice(b"CEC\0");
    frame.extend_from_slice(&(tag.len() as u16).to_le_bytes());
    frame.extend_from_slice(tag);
    frame.extend_from_slice(&(fields.len() as u16).to_le_bytes());
    for field in fields {
        frame.extend_from_slice(&(field.len() as u64).to_le_bytes());
        frame.extend_from_slice(field);
    }
    Sha256::digest(frame).into()
}
fn vector_json(f: &Fixture) -> Check<Vec<u8>> {
    let bytes = &f.candidate;
    let eid = independent_hash(b"PNDR-PUBLIC-EFFECTS-v1", &[&bytes[15..476]]);
    let ad = independent_hash(
        b"PNDR-PUBLIC-AUTH-v1",
        &[&bytes[15..476], &bytes[480..7744]],
    );
    let tid = independent_hash(b"PNDR-PUBLIC-TXID-v1", &[bytes]);
    let value = serde_json::json!({
        "schema":"cec-pndr-public-vector-v1", "public_candidate_hex":hex::encode(bytes),
        "network_hex":hex::encode(f.context.network_id), "config_hex":hex::encode(f.context.config_hash),
        "profile_hex":hex::encode(f.context.profile_id), "fee":f.context.fee,
        "genesis_hex":hex::encode(f.genesis), "trusted_root_hex":hex::encode(f.roots[0]),
        "transcripts":{"eid_hex":hex::encode(eid),"ad_hex":hex::encode(ad),"tid_hex":hex::encode(tid)}
    });
    serde_json::to_vec_pretty(&value).map_err(|_| "VECTOR_ENCODING")
}
fn decode32(value: &serde_json::Value) -> Check<[u8; 32]> {
    let text = value.as_str().ok_or("VECTOR_FIELD_TYPE")?;
    require(
        text.len() == 64
            && text
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "VECTOR_CANONICAL_HEX",
    )?;
    hex::decode(text)
        .map_err(|_| "VECTOR_HEX")?
        .try_into()
        .map_err(|_| "VECTOR_FIELD_LENGTH")
}
fn consume_vector(profile: &CheckedProfile, path: &Path) -> Check {
    let raw = std::fs::read(path).map_err(|_| "FROZEN_VECTOR_READ")?;
    require(raw.len() < 20000, "VECTOR_BOUNDS")?;
    let value: serde_json::Value = serde_json::from_slice(&raw).map_err(|_| "VECTOR_JSON")?;
    let keys = [
        "schema",
        "public_candidate_hex",
        "network_hex",
        "config_hex",
        "profile_hex",
        "fee",
        "genesis_hex",
        "trusted_root_hex",
        "transcripts",
    ];
    let object = value.as_object().ok_or("VECTOR_SCHEMA")?;
    require(
        object.len() == keys.len()
            && keys.iter().all(|key| object.contains_key(*key))
            && value["schema"] == "cec-pndr-public-vector-v1",
        "VECTOR_SCHEMA",
    )?;
    let text = value["public_candidate_hex"]
        .as_str()
        .ok_or("VECTOR_BYTES_TYPE")?;
    require(
        text.len() == 15872
            && text
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "VECTOR_BYTES_ENCODING",
    )?;
    let bytes = hex::decode(text).map_err(|_| "VECTOR_BYTES_HEX")?;
    let context = PaymentContext {
        network_id: decode32(&value["network_hex"])?,
        config_hash: decode32(&value["config_hex"])?,
        profile_id: decode32(&value["profile_hex"])?,
        fee: value["fee"].as_u64().ok_or("VECTOR_FEE")?,
    };
    let genesis = decode32(&value["genesis_hex"])?;
    let roots = [decode32(&value["trusted_root_hex"])?];
    let transcripts = value["transcripts"]
        .as_object()
        .ok_or("VECTOR_TRANSCRIPTS")?;
    require(
        transcripts.len() == 3
            && ["eid_hex", "ad_hex", "tid_hex"]
                .iter()
                .all(|key| transcripts.contains_key(*key)),
        "VECTOR_TRANSCRIPTS_SCHEMA",
    )?;
    let eid = decode32(&value["transcripts"]["eid_hex"])?;
    let ad = decode32(&value["transcripts"]["ad_hex"])?;
    let tid = decode32(&value["transcripts"]["tid_hex"])?;
    require(
        eid == independent_hash(b"PNDR-PUBLIC-EFFECTS-v1", &[&bytes[15..476]])
            && ad
                == independent_hash(
                    b"PNDR-PUBLIC-AUTH-v1",
                    &[&bytes[15..476], &bytes[480..7744]],
                )
            && tid == independent_hash(b"PNDR-PUBLIC-TXID-v1", &[&bytes]),
        "FROZEN_TRANSCRIPT_EXPECTATIONS",
    )?;
    let candidate = parse(&bytes).map_err(|_| "VECTOR_PARSE")?;
    check_map(&candidate, &bytes)?;
    require(
        candidate.effects.id() == eid && candidate.digest() == ad && transaction_id(&bytes) == tid,
        "IMPLEMENTATION_TRANSCRIPTS",
    )?;
    let policy = profile
        .policy(context, genesis)
        .map_err(|_| "VECTOR_POLICY")?;
    let verified = public_worker(&bytes, &policy, &roots)?;
    require(
        verified.eid() == eid && verified.tid() == tid,
        "FROZEN_NATIVE_VERIFY",
    )
}

fn run_case(
    index: usize,
    profile: &CheckedProfile,
    fixtures: &mut [Fixture],
    counts: &mut Counts,
) -> Check {
    let f = fixtures.first().ok_or("FIXTURE_REQUIRED")?;
    match index {
        0 => {
            require(f.inputs.len() == 1 && f.outputs.len() == 2, "F1_SHAPE")?;
            verify(profile, f, &f.candidate)?;
            Ok(())
        }
        1 => {
            let f = fixtures.get(1).ok_or("F2_REQUIRED")?;
            require(
                f.inputs.len() == 2 && f.outputs.len() == 1 && f.inputs[0].slot != f.inputs[1].slot,
                "F2_SHAPE",
            )?;
            verify(profile, f, &f.candidate)?;
            Ok(())
        }
        2 => {
            let mut missing = ProfileArtifacts::embedded();
            missing.profile = None;
            counts.checked_startup_attempts += 1;
            require(
                matches!(
                    CheckedProfile::with_artifacts(
                        missing,
                        &reference_profile_id(),
                        Some(DESCRIPTOR)
                    ),
                    Err(StartupError::Base(crate::CryptoError::MissingProfile))
                ),
                "MISSING_BASE_REFUSAL",
            )?;
            let mut mismatched = ProfileArtifacts::embedded();
            mismatched.verification_key = Some(&[0; 32]);
            counts.checked_startup_attempts += 1;
            require(
                matches!(
                    CheckedProfile::with_artifacts(
                        mismatched,
                        &reference_profile_id(),
                        Some(DESCRIPTOR)
                    ),
                    Err(StartupError::Base(crate::CryptoError::ProfileMismatch))
                ),
                "MISMATCHED_BASE_REFUSAL",
            )?;
            let mut wrong = reference_profile_id();
            wrong[0] ^= 1;
            counts.checked_startup_attempts += 1;
            require(
                matches!(
                    CheckedProfile::with_artifacts(
                        ProfileArtifacts::embedded(),
                        &wrong,
                        Some(DESCRIPTOR)
                    ),
                    Err(StartupError::Base(crate::CryptoError::ProfileMismatch))
                ),
                "WRONG_BASE_ID_REFUSAL",
            )
        }
        3 => {
            let policy = profile
                .policy(f.context.clone(), f.genesis)
                .map_err(|_| "POLICY")?;
            public_worker(&f.candidate, &policy, &f.roots)?;
            require(
                policy.verify(&f.candidate, &[] as &[[u8; 32]]).err() == Some(Reject::Anchor),
                "EXTERNAL_TRUSTED_ROOT",
            )
        }
        4 => {
            let c = parsed(f)?;
            for mutation in 0..5 {
                let mut e = c.effects.clone();
                match mutation {
                    0 => {
                        require(e.actions[0].cv != e.actions[1].cv, "MUTATION_DISTINCT")?;
                        e.actions[0].cv = e.actions[1].cv;
                    }
                    1 => {
                        require(
                            e.actions[0].nf != [3; 32] && e.actions[1].nf != [3; 32],
                            "MUTATION_DISTINCT",
                        )?;
                        e.actions[0].nf = [3; 32];
                    }
                    2 => {
                        require(e.actions[0].rk != e.actions[1].rk, "MUTATION_DISTINCT")?;
                        e.actions[0].rk = e.actions[1].rk;
                    }
                    3 => {
                        require(e.actions[0].cmx != e.actions[1].cmx, "MUTATION_DISTINCT")?;
                        e.actions[0].cmx = e.actions[1].cmx;
                    }
                    _ => {
                        require(
                            e.anchor != Anchor::empty_tree().to_bytes(),
                            "MUTATION_DISTINCT",
                        )?;
                        e.anchor = Anchor::empty_tree().to_bytes();
                    }
                }
                require(instances(&e).is_ok(), "MUTATION_CANONICAL_INSTANCES")?;
                require(
                    direct_proof(&e, &c.proof, &profile.native.verifying_key) == Err(Reject::Proof),
                    "NATIVE_PROOF_STATEMENT_BINDING",
                )?;
            }
            Ok(())
        }
        5 => {
            let c = parsed(f)?;
            let padded = (0..2)
                .find(|slot| f.inputs.iter().all(|input| input.slot != *slot))
                .ok_or("PADDED_SPEND_MAPPING")?;
            require(padded < 2, "PADDED_SPEND_PRESENT")?;
            for i in 0..2 {
                let mut bad = c.clone();
                bad.signatures[i] = [0; 64];
                rejected(profile, f, &bad.encode(), Reject::ActionSignature(i))?;
            }
            Ok(())
        }
        6 => {
            let mut c = parsed(f)?;
            let derived: [u8; 32] = binding_key(&c.effects)
                .map_err(|_| "PUBLIC_BINDING_KEY")?
                .into();
            require(derived == f.native_bvk, "NATIVE_BINDING_KEY_CONTROL")?;
            c.binding = [0; 64];
            rejected(profile, f, &c.encode(), Reject::BindingSignature)
        }
        7 => {
            let c = parsed(f)?;
            for mutation in 0..10 {
                let mut bad = c.clone();
                let expected = match mutation {
                    0 => {
                        bad.effects.header[2] ^= 1;
                        Reject::Network
                    }
                    1 => {
                        bad.effects.header[34] ^= 1;
                        Reject::ConfigGenesis
                    }
                    2 => {
                        bad.effects.genesis[0] ^= 1;
                        Reject::ConfigGenesis
                    }
                    3 => {
                        bad.effects.header[66] ^= 1;
                        Reject::Profile
                    }
                    4 => {
                        bad.effects.header[0] = 1;
                        Reject::Context
                    }
                    5 => {
                        bad.effects.header[98] = 1;
                        Reject::Context
                    }
                    6 => {
                        bad.effects.header[114] = PaymentKind::Recovery as u8;
                        Reject::Kind
                    }
                    7 => {
                        bad.effects.header[106..114].copy_from_slice(&2_u64.to_le_bytes());
                        Reject::Fee
                    }
                    8 => {
                        bad.effects.balance = -1;
                        Reject::Fee
                    }
                    _ => {
                        bad.effects.header[106..114].copy_from_slice(&u64::MAX.to_le_bytes());
                        Reject::Fee
                    }
                };
                rejected(profile, f, &bad.encode(), expected)?;
            }
            let mut overflow = f.context.clone();
            overflow.fee = u64::MAX;
            require(
                overflow.header_bytes() == Err(crate::CryptoError::InvalidFee)
                    && profile.policy(overflow, f.genesis).err() == Some(Reject::Fee),
                "TRUSTED_FEE_TYPE_BOUND",
            )
        }
        8 => check_map(&parsed(f)?, &f.candidate),
        9 => {
            let payload = [b"CEC-PNDR-PRIVATE-PACKAGE\x01".as_slice(), &[0x53; 128]].concat();
            let mut appended = f.candidate.clone();
            appended.extend_from_slice(&payload);
            require(
                parse(&appended).err() == Some(Reject::Length),
                "APPENDED_PAYLOAD_FRAMING",
            )?;
            let mut inserted = f.candidate.clone();
            inserted.splice(476..476, payload);
            require(
                parse(&inserted).err() == Some(Reject::Length),
                "INSERTED_PAYLOAD_FRAMING",
            )
        }
        10 => {
            for f in fixtures.iter_mut() {
                let bytes = f.candidate.clone();
                let records = std::mem::take(&mut f.delivery_records);
                drop(records);
                f.delivery_records
                    .push(Zeroizing::new(b"REPLACED_PRIVATE_DELIVERY_RECORD".to_vec()));
                verify(profile, f, &bytes)?;
                require(bytes == f.candidate, "PRIVATE_RECORD_INDEPENDENCE")?;
            }
            Ok(())
        }
        11 => {
            for f in fixtures.iter_mut() {
                f.delivery_records.clear();
                require(f.delivery_records.is_empty(), "PACKAGE_ABSENT")?;
                verify(profile, f, &f.candidate)?;
                let c = parsed(f)?;
                for output in &f.outputs {
                    reconstructed(output, &c.effects.actions[output.slot], true)?;
                }
            }
            Ok(())
        }
        12 => {
            for f in fixtures.iter() {
                let c = parsed(f)?;
                let legacy = profile
                    .native
                    .verify_payment(&f.legacy, &f.legacy_context, &f.roots)
                    .map_err(|_| "LEGACY_CONTROL")?;
                for output in &f.outputs {
                    let cmx = reconstructed(output, &c.effects.actions[output.slot], false)?;
                    require(
                        cmx == output.native_cmx
                            && cmx == c.effects.actions[output.slot].cmx
                            && cmx == legacy.commitments()[output.slot],
                        "REAL_OUTPUT_NATIVE_IDENTITY",
                    )?;
                }
            }
            Ok(())
        }
        13 => {
            for f in fixtures.iter() {
                let c = parsed(f)?;
                let legacy = profile
                    .native
                    .verify_payment(&f.legacy, &f.legacy_context, &f.roots)
                    .map_err(|_| "LEGACY_CONTROL")?;
                require(
                    legacy.nullifiers() == &std::array::from_fn(|i| c.effects.actions[i].nf),
                    "ALL_ACTION_NULLIFIER_IDENTITY",
                )?;
                for input in &f.inputs {
                    require(
                        input.note.nullifier(&input.owner).to_bytes()
                            == c.effects.actions[input.slot].nf
                            && input.note.version() == NoteVersion::V3,
                        "REAL_INPUT_NATIVE_IDENTITY",
                    )?;
                }
            }
            Ok(())
        }
        14 => {
            let f2 = fixtures.get(1).ok_or("F2_REQUIRED")?;
            require(
                f.inputs.len() == 1
                    && f.outputs.len() == 2
                    && f2.inputs.len() == 2
                    && f2.outputs.len() == 1,
                "NATIVE_PADDING_SHAPES",
            )?;
            for f in fixtures.iter() {
                let c = parsed(f)?;
                require(
                    c.effects.count == 2
                        && c.proof.len() == PROOF_BYTES
                        && c.effects
                            .actions
                            .iter()
                            .all(|a| a.nf != [0; 32] && a.cmx != [0; 32] && a.rk != [0; 32]),
                    "UNCHANGED_TWO_ACTION_INTERPRETATION",
                )?;
                verify(profile, f, &f.candidate)?;
            }
            let c = parsed(f2)?;
            let padded_output = (0..2)
                .find(|slot| f2.outputs.iter().all(|output| output.slot != *slot))
                .ok_or("PADDED_OUTPUT_MAPPING")?;
            require(
                c.effects.actions[padded_output].cmx != [0; 32],
                "NATIVE_PADDED_OUTPUT_PRESENT",
            )
        }
        15 => {
            for f in fixtures.iter() {
                let a = verify(profile, f, &f.candidate)?;
                let b = verify(profile, f, &f.resigned)?;
                require(
                    a.eid() == b.eid()
                        && a.tid() != b.tid()
                        && a.tid() == independent_hash(b"PNDR-PUBLIC-TXID-v1", &[&f.candidate])
                        && b.tid() == independent_hash(b"PNDR-PUBLIC-TXID-v1", &[&f.resigned]),
                    "REAUTHORIZATION_TRANSCRIPTS",
                )?;
                require(
                    a.effects().encode() == b.effects().encode()
                        && crate::transaction_id(&f.legacy) != a.tid(),
                    "WIRE_PROFILE_TRANSCRIPT_DISTINCTION",
                )?;
            }
            Ok(())
        }
        16 => {
            for f in fixtures.iter() {
                let c = parsed(f)?;
                require(
                    c.encode() == f.candidate
                        && c.effects.encode().len() == E_LEN
                        && f.candidate.len() == T_LEN,
                    "CANONICAL_ROUNDTRIP",
                )?;
                check_map(&c, &f.candidate)?;
            }
            Ok(())
        }
        17 => {
            require(
                parse(&f.candidate[..f.candidate.len() - 1]).err() == Some(Reject::Length),
                "SHORT_FRAME",
            )?;
            let mut long = f.candidate.clone();
            long.push(0);
            require(parse(&long).err() == Some(Reject::Length), "LONG_FRAME")?;
            for length in [PROOF_BYTES as u32 - 1, PROOF_BYTES as u32 + 1, u32::MAX] {
                let mut bad = if length == u32::MAX {
                    f.candidate[..480].to_vec()
                } else {
                    f.candidate.clone()
                };
                bad[476..480].copy_from_slice(&length.to_le_bytes());
                require(
                    parse(&bad).err()
                        == Some(if length == u32::MAX {
                            Reject::Length
                        } else {
                            Reject::ProofLength
                        }),
                    "PROOF_LENGTH_BOUND",
                )?;
            }
            let mut bad = parsed(f)?;
            bad.effects.count = 3;
            require(
                parse(&bad.encode()).err() == Some(Reject::ActionCount),
                "ACTION_COUNT_BOUND",
            )
        }
        18 => {
            let c = parsed(f)?;
            verify(profile, f, &f.candidate)?;
            let mut bad = c.clone();
            bad.effects.actions[0].cv = [0xff; 32];
            require(
                parse(&bad.encode()).err() == Some(Reject::Canonical),
                "NONCANONICAL_POINT",
            )?;
            let mut bad = c.clone();
            bad.effects.actions[0].rk = [0; 32];
            require(
                parse(&bad.encode()).err() == Some(Reject::IdentityRk),
                "IDENTITY_RK",
            )?;
            let mut bad = c.clone();
            bad.effects.actions[0].nf = bad.effects.actions[1].nf;
            require(
                parse(&bad.encode()).err() == Some(Reject::DuplicateNullifier),
                "DUPLICATE_NULLIFIER",
            )?;
            let mut bad = c;
            bad.effects.flags = 0xff;
            require(
                parse(&bad.encode()).err() == Some(Reject::Flags),
                "UNSUPPORTED_FLAGS",
            )
        }
        19 => {
            let mut bad = f.candidate.clone();
            bad[..15].copy_from_slice(b"CEC-PNDR-S03-T\x01");
            require(parse(&bad).err() == Some(Reject::Format), "S03_TAG_REFUSAL")?;
            let mut bad = f.candidate.clone();
            bad[14] = 2;
            require(
                parse(&bad).err() == Some(Reject::Format),
                "UNKNOWN_WIRE_VERSION",
            )?;
            let mut bad = parsed(f)?;
            bad.effects.header[114] = PaymentKind::Recovery as u8;
            require(
                parse(&bad.encode()).err() == Some(Reject::Kind),
                "RECOVERY_KIND_REFUSAL",
            )?;
            require(
                parse(&f.legacy).err() == Some(Reject::Length),
                "NO_LEGACY_FALLBACK",
            )?;
            require(
                anchor_hint::parse_payment(&f.legacy, &f.legacy_context).is_ok(),
                "LEGACY_DECODER_REACHABLE",
            )
        }
        20 => {
            require(
                descriptor_id() == independent_hash(b"PNDR-PUBLIC-PROFILE-v1", &[DESCRIPTOR])
                    && descriptor_id() != reference_profile_id(),
                "DISTINCT_EXACT_DESCRIPTOR_ID",
            )?;
            counts.checked_startup_attempts += 1;
            require(
                matches!(
                    CheckedProfile::with_artifacts(
                        ProfileArtifacts::embedded(),
                        &reference_profile_id(),
                        None
                    ),
                    Err(StartupError::MissingDescriptor)
                ),
                "MISSING_DESCRIPTOR_NO_FALLBACK",
            )?;
            let mut tampered = DESCRIPTOR.to_vec();
            tampered.push(b' ');
            counts.checked_startup_attempts += 1;
            require(
                matches!(
                    CheckedProfile::with_artifacts(
                        ProfileArtifacts::embedded(),
                        &reference_profile_id(),
                        Some(&tampered)
                    ),
                    Err(StartupError::Descriptor)
                ),
                "TAMPERED_DESCRIPTOR_NO_FALLBACK",
            )
        }
        21 => {
            require(fixtures.len() == 2, "TWO_FROZEN_VECTORS")?;
            let root = if let Some(path) = std::env::var_os("CEC_PNDR_S14_WRITE_VECTORS") {
                let root = std::path::PathBuf::from(path);
                for (i, f) in fixtures.iter().enumerate() {
                    write_new(
                        &root.join(format!("vector-{}.json", i + 1)),
                        &vector_json(f)?,
                        0o644,
                    )?;
                }
                root
            } else {
                Path::new(env!("CARGO_MANIFEST_DIR")).join("../../artifacts/pndr-public-v1")
            };
            for i in 1..=2 {
                consume_vector(profile, &root.join(format!("vector-{i}.json")))?;
            }
            Ok(())
        }
        22 => {
            counts.explicit_legacy_kat_calls += 1;
            profile
                .native
                .verify_known_answers()
                .map_err(|_| "MAINTAINED_LEGACY_KAT")?;
            for f in fixtures.iter() {
                require(f.legacy.len() == PAYMENT_BYTES, "LEGACY_EXACT_LENGTH")?;
                let legacy = profile
                    .native
                    .verify_payment(&f.legacy, &f.legacy_context, &f.roots)
                    .map_err(|_| "GENUINE_LEGACY_VERIFY")?;
                let c = parsed(f)?;
                require(
                    legacy.nullifiers() == &std::array::from_fn(|i| c.effects.actions[i].nf)
                        && legacy.commitments()
                            == &std::array::from_fn(|i| c.effects.actions[i].cmx),
                    "LEGACY_NATIVE_EFFECTS_PRESERVED",
                )?;
            }
            Ok(())
        }
        23 => {
            for f in fixtures.iter() {
                require(
                    matches!(
                        anchor_hint::parse_payment(&f.candidate, &f.legacy_context),
                        Err(crate::CryptoError::Malformed("payment length"))
                    ),
                    "ACTIVE_PARSER_REJECTS_CANDIDATE",
                )?;
                require(
                    matches!(
                        profile
                            .native
                            .verify_payment(&f.candidate, &f.legacy_context, &f.roots),
                        Err(crate::CryptoError::Malformed("payment length"))
                    ),
                    "ORDINARY_NATIVE_API_REJECTS_CANDIDATE",
                )?;
            }
            // Default-off Cargo configuration and committed handoff are independently
            // checked by the primary; this row asserts only compiled parser isolation.
            Ok(())
        }
        _ => Err("UNDECLARED_CASE"),
    }
}

#[test]
fn codec_contract() -> Check {
    validate_descriptor(Some(DESCRIPTOR)).map_err(|_| "EXACT_DESCRIPTOR_CONTRACT")?;
    require(
        E_TAG.len() == 15
            && T_TAG.len() == 15
            && E_LEN == 461
            && T_LEN == 7936
            && PROOF_BYTES == 7264
            && AUTH_BYTES == 192
            && HEADER_BYTES == 115,
        "CODEC_ARITHMETIC",
    )?;
    require(
        CASES.len() == 24 && (0..24).all(|i| CASES[..i].iter().all(|id| *id != CASES[i])),
        "FINITE_INVENTORY",
    )?;
    let mut end = 0;
    for (_, start, len) in FIELD_MAP {
        require(start == end, "FIELD_MAP_CONTIGUITY")?;
        end += len;
    }
    require(end == 7936, "FIELD_MAP_LENGTH")
}

#[test]
#[ignore = "finite S14 native proof qualification; primary owns private capture and deadline"]
fn s14_suite() -> Check {
    let mut receipt = Receipt::default();
    let selection = std::env::var("CEC_PNDR_S14_SELECT").ok();
    let selected: Vec<usize> = (0..24)
        .filter(|i| {
            selection.as_ref().is_none_or(|selection| {
                CASES[*i] == selection || CASES[*i].split('.').next() == Some(selection.as_str())
            })
        })
        .collect();
    let result = (|| {
        require(!selected.is_empty(), "UNKNOWN_SELECTOR")?;
        receipt.stage = "CHECKED_STARTUP";
        receipt.counts.checked_startup_attempts += 1;
        let profile = CheckedProfile::new().map_err(|_| "CHECKED_STARTUP")?;
        receipt.counts.checked_startups_completed += 1;
        receipt.stage = "FIXTURE_CONSTRUCTION";
        let mut fixtures = vec![build_fixture(&profile, 1, &mut receipt.counts)?];
        // A focused initial positive uses F1 only. All other selections use the
        // same two declared shapes and never regenerate a failed construction.
        if selected != [0] {
            fixtures.push(build_fixture(&profile, 2, &mut receipt.counts)?);
        }
        for index in selected {
            receipt.stage = "CASE_EXECUTION";
            receipt.cases[index] = Outcome::Started;
            println!("S14_CASE {} START", CASES[index]);
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                run_case(index, &profile, &mut fixtures, &mut receipt.counts)
            }));
            match outcome {
                Ok(Ok(())) => {
                    receipt.cases[index] = Outcome::Pass;
                    println!("S14_CASE {} PASS", CASES[index]);
                }
                Ok(Err(stage)) => {
                    receipt.cases[index] = Outcome::Fail;
                    receipt.stage = stage;
                    println!("S14_CASE {} FAIL", CASES[index]);
                    return Err(stage);
                }
                Err(_) => {
                    receipt.cases[index] = Outcome::Fail;
                    receipt.stage = "CASE_PANIC";
                    println!("S14_CASE {} FAIL", CASES[index]);
                    return Err("CASE_PANIC");
                }
            }
        }
        if selection.is_none() {
            require(
                receipt.counts.proof_attempts == 2
                    && receipt.counts.proofs_completed == 2
                    && receipt.counts.signing_attempts == 8
                    && receipt.counts.signing_completed == 8,
                "EXACT_NEW_OPERATION_COUNTS",
            )?;
        }
        // Owned fixtures, authority, openings and legacy buffers end here before
        // the closed receipt is written. No static secret fixture survives.
        drop(fixtures);
        drop(profile);
        receipt.stage = "COMPLETE";
        Ok(())
    })();
    if let Err(stage) = result
        && (receipt.stage == "FIXTURE_CONSTRUCTION" || receipt.stage == "CHECKED_STARTUP")
    {
        receipt.stage = stage;
    }
    receipt.write()?;
    result
}
