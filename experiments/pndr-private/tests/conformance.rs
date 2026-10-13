//! One bounded S06c inventory. No runtime suite discovery or predecessor invocation.
use cec_crypto::{FullViewingKey, PaymentOutput, Scope, generate_spending_key, pndr_private as n};
use pndr_private as p;
use std::{
    sync::{
        OnceLock,
        atomic::{AtomicU64, Ordering},
    },
    time::Instant,
};
use zeroize::{Zeroize, Zeroizing};

type R<T> = Result<T, &'static str>;
const CASES: [&str; 32] = [
    "T01.recipient_roundtrip",
    "T01.change_roundtrip",
    "T01.output_mapping",
    "T01.sender_isolation",
    "T02.effects",
    "T02.slot",
    "T02.owner",
    "T02.network",
    "T02.profile",
    "T02.final_reference",
    "T03.role",
    "T03.generation",
    "T03.note_version",
    "T03.memo_authenticated",
    "T04.truncated_package",
    "T04.trailing_package",
    "T04.duplicate_slot",
    "T04.noncanonical_order",
    "T04.unknown_package_version",
    "T04.oversize_declaration",
    "T05.recipient_open",
    "T05.change_open",
    "T05.wrong_delivery_key",
    "T05.cross_purpose_context",
    "T06.retained_exact_frame",
    "T06.fresh_encapsulation",
    "T06.rewrap_note_identity",
    "T07.public_header_allowlist",
    "T07.no_secret_export",
    "T07.base_not_sender_identity",
    "T08.package_128",
    "T08.envelope_128",
];
static PACKAGE_INPUTS: AtomicU64 = AtomicU64::new(0);
static ENVELOPE_INPUTS: AtomicU64 = AtomicU64::new(0);
fn need(b: bool, code: &'static str) -> R<()> {
    if b { Ok(()) } else { Err(code) }
}
fn ok<T, E>(r: Result<T, E>, code: &'static str) -> R<T> {
    r.map_err(|_| code)
}
fn rejected<T, E: PartialEq>(r: Result<T, E>, expected: E, code: &'static str) -> R<()> {
    match r {
        Err(e) if e == expected => Ok(()),
        _ => Err(code),
    }
}
struct Fixture {
    crypto: n::CheckedNative,
    policy: n::public::Policy,
    roots: [[u8; 32]; 1],
    candidate: Vec<u8>,
    verified: n::public::Verified,
    packages: [p::Package; 2],
    pair: Zeroizing<Vec<u8>>,
    expected: [p::Expected; 2],
    owners: [FullViewingKey; 2],
    control_cmx: [[u8; 32]; 2],
    control_nf: Zeroizing<[[u8; 32]; 2]>,
    keys: [p::DeliveryKey; 2],
    contexts: [p::Context; 2],
    frames: [Vec<u8>; 2],
}
fn fixture(cell: &OnceLock<R<Fixture>>) -> R<&Fixture> {
    cell.get_or_init(|| std::panic::catch_unwind(build_fixture).unwrap_or(Err("FIXTURE_PANIC")))
        .as_ref()
        .map_err(|e| *e)
}
fn build_fixture() -> R<Fixture> {
    let crypto = n::CheckedNative::new()?;
    let sender = generate_spending_key();
    let recipient = generate_spending_key();
    let owners = [
        FullViewingKey::from(&recipient),
        FullViewingKey::from(&sender),
    ];
    drop(recipient);
    let (input, anchor) = n::component_input(&sender)?;
    let policy = n::component_policy(anchor);
    let addresses = [
        owners[0].address_at(0_u32, Scope::External),
        owners[1].address_at(0_u32, Scope::Internal),
    ];
    let plans = [
        n::OutputPlan {
            output: PaymentOutput {
                address: addresses[0],
                value: 600,
                memo: [0x52; 512],
            },
            role: 1,
            generation: 1,
        },
        n::OutputPlan {
            output: PaymentOutput {
                address: addresses[1],
                value: 399,
                memo: [0x43; 512],
            },
            role: 2,
            generation: 1,
        },
    ];
    // This call has only sender spending inputs and public destinations. Owner
    // authority above is retained solely on the independent receiver/control side.
    let construction = n::capture(&[input], &policy, anchor, &plans)?;
    let packages = std::array::from_fn(|i| {
        p::Package::from_capture(&construction.outputs()[i], construction.effects())
    });
    let expected = std::array::from_fn(|i| p::Expected {
        owner: n::OwnerExpectation {
            address: addresses[i],
            scope: if i == 0 {
                Scope::External
            } else {
                Scope::Internal
            },
        },
        role: (i + 1) as u8,
        slot: packages[i].slot,
        generation: 1,
    });
    let mut control_cmx = [[0; 32]; 2];
    let mut control_nf = Zeroizing::new([[0; 32]; 2]);
    for i in 0..2 {
        let (cmx, mut nullifier) = construction.outputs()[i].control_identity(&owners[i]);
        control_cmx[i] = cmx;
        control_nf[i] = nullifier;
        nullifier.zeroize();
    }
    let mut ordered = [packages[0].clone(), packages[1].clone()];
    ordered.sort_by_key(|p| p.slot);
    let pair = ok(p::encode_set(&ordered), "PAIR_ENCODE")?;
    let keys = [
        ok(p::DeliveryKey::generate(), "DELIVERY_KEY")?,
        ok(p::DeliveryKey::generate(), "DELIVERY_KEY")?,
    ];
    let contexts = [
        ok(p::Context::new(&policy, p::Purpose::Note, 1, 1), "CONTEXT")?,
        ok(p::Context::new(&policy, p::Purpose::Note, 2, 1), "CONTEXT")?,
    ];
    let frames = [
        ok(
            p::seal(keys[0].public_key(), &packages[0].encode(), &contexts[0]),
            "INITIAL_SEAL",
        )?,
        ok(
            p::seal(keys[1].public_key(), &packages[1].encode(), &contexts[1]),
            "INITIAL_SEAL",
        )?,
    ];
    need(
        n::metrics().proof_attempts == 0 && n::metrics().signing_attempts == 0,
        "PACKAGE_ORDER",
    )?;
    println!("OBS PACKAGES_BEFORE_PROOF PASS");
    let signed = construction.finish(&crypto)?;
    need(signed.legacy_control_passed, "LEGACY_CONTROL")?;
    let roots = [anchor.to_bytes()];
    // Public verification gets only T, trusted public context/roots and checked VK.
    let verified = ok(
        crypto.verify(&signed.bytes, &policy, &roots),
        "PUBLIC_VERIFY",
    )?;
    let parsed = ok(n::public::parse(&signed.bytes), "PUBLIC_PARSE")?;
    let reference = ok(p::later_reference(&verified, packages[0].slot), "REFERENCE")?;
    println!(
        "OBS SIZES package={} pair={} effects={} proof={} candidate={} reference={} info={} note_frame={}",
        packages[0].encode().len(),
        pair.len(),
        verified.effects().encode().len(),
        parsed.proof.len(),
        signed.bytes.len(),
        reference.len(),
        contexts[0].info().len(),
        frames[0].len()
    );
    need(
        packages.iter().all(|p| p.encode().len() == 717)
            && pair.len() == 1435
            && verified.effects().encode().len() == 461
            && parsed.proof.len() == 7264
            && signed.bytes.len() == 7936
            && reference.len() == 80
            && contexts.iter().all(|c| c.info().len() == 156)
            && frames.iter().all(|f| f.len() == 1875),
        "MEASURED_SIZES",
    )?;
    Ok(Fixture {
        crypto,
        policy,
        roots,
        candidate: signed.bytes,
        verified,
        packages,
        pair,
        expected,
        owners,
        control_cmx,
        control_nf,
        keys,
        contexts,
        frames,
    })
}
fn valid(f: &Fixture, i: usize) -> R<p::PrivateValidation> {
    let imported = ok(
        p::receive_note(
            &f.keys[i],
            &f.frames[i],
            &f.contexts[i],
            &f.verified,
            &f.expected[i],
            &f.owners[i],
        ),
        "VALID_RECEIVER",
    )?;
    need(
        imported.material.commitment() == f.control_cmx[i]
            && imported.material.future_nullifier() == f.control_nf[i]
            && imported.material.memo() == &f.packages[i].opening.memo,
        "NATIVE_IDENTITY",
    )?;
    Ok(imported)
}
fn reseal_reject(f: &Fixture, plaintext: &[u8], expected: p::Reject, code: &'static str) -> R<()> {
    let before = p::metrics().authenticated_opens;
    let frame = ok(
        p::seal(f.keys[0].public_key(), plaintext, &f.contexts[0]),
        "NEGATIVE_SEAL",
    )?;
    rejected(
        p::receive_note(
            &f.keys[0],
            &frame,
            &f.contexts[0],
            &f.verified,
            &f.expected[0],
            &f.owners[0],
        ),
        expected,
        code,
    )?;
    need(
        p::metrics().authenticated_opens == before + 1,
        "POST_AUTH_LAYER",
    )
}
fn reference_context(f: &Fixture) -> R<p::Context> {
    ok(
        p::Context::new(&f.policy, p::Purpose::LaterReference, 1, 1),
        "REFERENCE_CONTEXT",
    )
}
fn valid_reference(f: &Fixture) -> R<(Zeroizing<Vec<u8>>, Vec<u8>)> {
    let bytes = ok(
        p::later_reference(&f.verified, f.expected[0].slot),
        "REFERENCE_CREATE",
    )?;
    let context = reference_context(f)?;
    let frame = ok(
        p::seal(f.keys[0].public_key(), &bytes, &context),
        "REFERENCE_SEAL",
    )?;
    let decoded = ok(p::open(&f.keys[0], &frame, &context), "REFERENCE_OPEN")?;
    ok(
        p::validate_reference(&decoded, &f.verified, f.expected[0].slot),
        "REFERENCE_CONTROL",
    )?;
    need(bytes.len() == 80 && frame.len() == 1238, "REFERENCE_SIZE")?;
    println!(
        "OBS REFERENCE_SIZES plaintext={} frame={}",
        bytes.len(),
        frame.len()
    );
    Ok((bytes, frame))
}
// An explicit third-party boundary: public delivery key and fixture-owned
// plaintext/context only. No recipient key or financial signing capability.
fn third_party(public_key: &[u8], plaintext: &[u8], context: &p::Context) -> p::Result<Vec<u8>> {
    p::seal(public_key, plaintext, context)
}
fn run_case(cell: &OnceLock<R<Fixture>>, id: &str) -> R<()> {
    let f = fixture(cell)?;
    match id {
        "T01.recipient_roundtrip" => {
            valid(f, 0)?;
            let c = ok(n::public::parse(&f.candidate), "CONTROL_PARSE")?;
            ok(f.crypto.proof_only(&c.effects, &c.proof), "PROOF_CONTROL")?;
            let mut q = c.proof.clone();
            q[0] ^= 1;
            rejected(
                f.crypto.proof_only(&c.effects, &q),
                n::public::Reject::Proof,
                "PROOF_LAYER",
            )?;
            for i in 0..2 {
                let mut bad = c.clone();
                bad.signatures[i][0] ^= 1;
                rejected(
                    f.crypto.verify(&bad.encode(), &f.policy, &f.roots),
                    n::public::Reject::ActionSignature(i),
                    "ACTION_SIGNATURE_LAYER",
                )?;
            }
            let mut bad = c;
            bad.binding[0] ^= 1;
            rejected(
                f.crypto.verify(&bad.encode(), &f.policy, &f.roots),
                n::public::Reject::BindingSignature,
                "BINDING_SIGNATURE_LAYER",
            )?;
            println!(
                "OBS NATIVE_CONTROLS proof=1 action_signatures=2 binding_signature=1 legacy=1 PASS"
            );
        }
        "T01.change_roundtrip" => {
            valid(f, 1)?;
        }
        "T01.output_mapping" => {
            valid(f, 0)?;
            valid(f, 1)?;
            n::validate_mapping([
                usize::from(f.packages[0].slot),
                usize::from(f.packages[1].slot),
            ])?;
            for layout in [[0, 1], [1, 0]] {
                n::validate_mapping(layout)?;
            }
            let set = ok(p::decode_set(&f.pair), "MAPPING_SET")?;
            need(
                set[0].slot == 0 && set[1].slot == 1 && set[0].role != set[1].role,
                "MAPPING_ORDER",
            )?;
            println!(
                "OBS MAPPING actual=1 synthetic_layouts=2 independently_proved_bundles=1 PASS"
            );
        }
        "T01.sender_isolation" => {
            let _sender_only_signature: fn(
                &[cec_crypto::SpendInput],
                &n::public::Policy,
                cec_crypto::Anchor,
                &[n::OutputPlan; 2],
            ) -> n::PrivateResult<n::Construction> = n::capture;
            for i in 0..2 {
                valid(f, i)?;
                rejected(
                    p::receive_note(
                        &f.keys[i],
                        &f.frames[i],
                        &f.contexts[i],
                        &f.verified,
                        &f.expected[i],
                        &f.owners[1 - i],
                    ),
                    p::Reject::Owner,
                    "OWNER_REQUIRED",
                )?;
            }
            need(
                n::metrics().capture_calls == 1 && n::metrics().captured_outputs == 2,
                "CAPTURE_COUNT",
            )?;
            println!("OBS SENDER_AUTHORITY signature_boundary=PASS independent_owner_checks=2");
        }
        "T02.effects" => {
            valid(f, 0)?;
            let mut bad = f.packages[0].clone();
            bad.eid[0] ^= 1;
            reseal_reject(f, &bad.encode(), p::Reject::Effects, "EFFECTS_LAYER")?;
            let mut bad = f.packages[0].clone();
            bad.opening.cmx = f.packages[1].opening.cmx;
            reseal_reject(f, &bad.encode(), p::Reject::Commitment, "CMX_LAYER")?;
            let mut bad = f.packages[0].clone();
            bad.opening.value += 1;
            reseal_reject(f, &bad.encode(), p::Reject::Commitment, "VALUE_LAYER")?;
            let mut bad = f.packages[0].clone();
            bad.opening.rho = f.packages[1].opening.rho;
            reseal_reject(f, &bad.encode(), p::Reject::Rho, "RHO_LAYER")?;
            let mut bad = f.packages[0].clone();
            bad.opening.rseed[0] ^= 1;
            reseal_reject(f, &bad.encode(), p::Reject::Commitment, "RSEED_LAYER")?;
            println!("OBS POST_AUTH effects=1 cmx=1 value=1 rho=1 rseed=1 PASS");
        }
        "T02.slot" => {
            valid(f, 0)?;
            let mut bad = f.packages[0].clone();
            bad.slot ^= 1;
            reseal_reject(f, &bad.encode(), p::Reject::Slot, "SLOT_LAYER")?;
            println!("OBS POST_AUTH SLOT PASS");
        }
        "T02.owner" => {
            valid(f, 0)?;
            let mut bad = f.packages[0].clone();
            bad.opening.address = f.packages[1].opening.address;
            reseal_reject(f, &bad.encode(), p::Reject::Owner, "OWNER_LAYER")?;
            println!("OBS POST_AUTH OWNER PASS");
        }
        "T02.network" | "T02.profile" => {
            valid(f, 0)?;
            let frame = ok(
                p::seal(
                    f.keys[0].public_key(),
                    &f.packages[0].encode(),
                    &f.contexts[0],
                ),
                "POLICY_SEAL",
            )?;
            ok(
                p::open(&f.keys[0], &frame, &f.contexts[0]),
                "POLICY_AUTH_CONTROL",
            )?;
            let mut wrong = f.policy.clone();
            let expect = if id == "T02.network" {
                wrong.context.network_id[0] ^= 1;
                n::public::Reject::Network
            } else {
                wrong.context.profile_id[0] ^= 1;
                n::public::Reject::Profile
            };
            rejected(
                f.crypto.verify(&f.candidate, &wrong, &f.roots),
                expect,
                "TRUSTED_PUBLIC_POLICY",
            )?;
            println!("OBS INDEPENDENT_PUBLIC_POLICY PASS");
        }
        "T02.final_reference" => {
            valid(f, 0)?;
            let (reference, _) = valid_reference(f)?;
            let context = reference_context(f)?;
            for offset in [15, 47, 79] {
                let mut bad = reference.clone();
                bad[offset] ^= 1;
                let frame = ok(
                    p::seal(f.keys[0].public_key(), &bad, &context),
                    "REFERENCE_MUTATION_SEAL",
                )?;
                let plaintext = ok(
                    p::open(&f.keys[0], &frame, &context),
                    "REFERENCE_MUTATION_AUTH",
                )?;
                rejected(
                    p::validate_reference(&plaintext, &f.verified, f.expected[0].slot),
                    p::Reject::FinalReference,
                    "REFERENCE_LAYER",
                )?;
            }
            println!("OBS POST_AUTH REFERENCE tid=1 eid=1 slot=1 PASS");
        }
        "T03.role" => {
            valid(f, 0)?;
            let mut bad = f.packages[0].clone();
            bad.role = 2;
            reseal_reject(f, &bad.encode(), p::Reject::Role, "ROLE_LAYER")?;
            bad.role = 0;
            reseal_reject(f, &bad.encode(), p::Reject::Role, "ROLE_ENCODING")?;
            println!("OBS POST_AUTH ROLE PASS");
        }
        "T03.generation" => {
            valid(f, 0)?;
            let mut bad = f.packages[0].clone();
            bad.generation = 2;
            reseal_reject(f, &bad.encode(), p::Reject::Generation, "GENERATION_LAYER")?;
            bad.generation = 0;
            reseal_reject(
                f,
                &bad.encode(),
                p::Reject::Generation,
                "GENERATION_ENCODING",
            )?;
            println!("OBS POST_AUTH GENERATION PASS");
        }
        "T03.note_version" => {
            valid(f, 0)?;
            let mut bad = f.packages[0].clone();
            bad.opening.version = 2;
            reseal_reject(f, &bad.encode(), p::Reject::NoteVersion, "VERSION_LAYER")?;
            println!("OBS POST_AUTH NOTE_VERSION_NO_FALLBACK PASS");
        }
        "T03.memo_authenticated" => {
            valid(f, 0)?;
            let before = p::metrics().authenticated_opens;
            let mut bad = f.frames[0].clone();
            bad[p::HEADER_LEN + 205] ^= 1;
            rejected(
                p::open(&f.keys[0], &bad, &f.contexts[0]),
                p::Reject::Authentication,
                "MEMO_AUTHENTICATION",
            )?;
            need(
                before == p::metrics().authenticated_opens,
                "NO_TAMPERED_PLAINTEXT",
            )?;
            println!("OBS MEMO_TAMPER_AUTH_REJECT PASS");
        }
        "T04.truncated_package" => {
            let bytes = f.packages[0].encode();
            ok(p::Package::decode(&bytes), "PACKAGE_CONTROL")?;
            rejected(
                p::Package::decode(&bytes[..716]),
                p::Reject::Length,
                "TRUNCATION",
            )?;
        }
        "T04.trailing_package" => {
            let mut bytes = f.packages[0].encode();
            ok(p::Package::decode(&bytes), "PACKAGE_CONTROL")?;
            bytes.push(0);
            rejected(p::Package::decode(&bytes), p::Reject::Length, "TRAILING")?;
        }
        "T04.duplicate_slot" => {
            let mut set = ok(p::decode_set(&f.pair), "SET_CONTROL")?;
            let mut raw = f.pair.clone();
            raw[1 + 717 + 48] = raw[1 + 48];
            rejected(
                p::decode_set(&raw),
                p::Reject::DuplicateSlot,
                "DUPLICATE_SLOT",
            )?;
            set[1].role = set[0].role;
            let mut raw = Zeroizing::new(vec![2]);
            for x in &set {
                raw.extend_from_slice(&x.encode());
            }
            rejected(
                p::decode_set(&raw),
                p::Reject::DuplicateRole,
                "DUPLICATE_ROLE",
            )?;
            println!("OBS DUPLICATE_SLOT PASS");
            println!("OBS DUPLICATE_ROLE PASS");
        }
        "T04.noncanonical_order" => {
            let mut set = ok(p::decode_set(&f.pair), "SET_CONTROL")?;
            set.reverse();
            let mut raw = Zeroizing::new(vec![2]);
            for x in &set {
                raw.extend_from_slice(&x.encode());
            }
            rejected(p::decode_set(&raw), p::Reject::Order, "NONCANONICAL_ORDER")?;
        }
        "T04.unknown_package_version" => {
            let mut raw = f.packages[0].encode();
            ok(p::Package::decode(&raw), "PACKAGE_CONTROL")?;
            raw[14] = 2;
            rejected(
                p::Package::decode(&raw),
                p::Reject::PackageTag,
                "PACKAGE_VERSION",
            )?;
        }
        "T04.oversize_declaration" => {
            ok(p::decode_set(&f.pair), "SET_CONTROL")?;
            ok(p::parse_frame(&f.frames[0]), "FRAME_CONTROL")?;
            for count in [0, 3, 255] {
                let mut raw = f.pair.clone();
                raw[0] = count;
                rejected(p::decode_set(&raw), p::Reject::Count, "COUNT_BOUND")?;
            }
            let mut frame = f.frames[0].clone();
            frame[18..22].copy_from_slice(&u32::MAX.to_be_bytes());
            rejected(
                p::parse_frame(&frame),
                p::Reject::FrameLength,
                "CHECKED_LENGTH",
            )?;
            rejected(
                p::parse_frame(&vec![0; p::FRAME_CAP + 1]),
                p::Reject::FrameLength,
                "FRAME_CAP",
            )?;
        }
        "T05.recipient_open" => {
            valid(f, 0)?;
        }
        "T05.change_open" => {
            valid(f, 1)?;
        }
        "T05.wrong_delivery_key" => {
            valid(f, 0)?;
            let key = ok(p::DeliveryKey::generate(), "WRONG_KEY_GENERATE")?;
            rejected(
                p::open(&key, &f.frames[0], &f.contexts[0]),
                p::Reject::Authentication,
                "WRONG_KEY_AUTH",
            )?;
        }
        "T05.cross_purpose_context" => {
            valid(f, 0)?;
            let (_, frame) = valid_reference(f)?;
            let context = reference_context(f)?;
            let before = p::metrics().receiver_setups;
            rejected(
                p::open(&f.keys[0], &f.frames[0], &context),
                p::Reject::PurposeLength,
                "NOTE_AS_REFERENCE",
            )?;
            rejected(
                p::open(&f.keys[0], &frame, &f.contexts[0]),
                p::Reject::PurposeLength,
                "REFERENCE_AS_NOTE",
            )?;
            need(p::metrics().receiver_setups == before, "PURPOSE_PRE_SETUP")?;
            let wrong = ok(
                p::Context::new(&f.policy, p::Purpose::Note, 1, 2),
                "WRONG_INFO",
            )?;
            rejected(
                p::open(&f.keys[0], &f.frames[0], &wrong),
                p::Reject::Authentication,
                "INFO_AUTH",
            )?;
            println!("OBS PURPOSE_PRE_SETUP_AND_INDEPENDENT_INFO_AUTH PASS");
        }
        "T06.retained_exact_frame" => {
            valid(f, 0)?;
            let before = p::metrics().seals;
            let retained = f.frames[0].clone();
            need(retained == f.frames[0], "EXACT_RETRY_BYTES")?;
            ok(
                p::receive_note(
                    &f.keys[0],
                    &retained,
                    &f.contexts[0],
                    &f.verified,
                    &f.expected[0],
                    &f.owners[0],
                ),
                "RETRY_OPEN",
            )?;
            need(p::metrics().seals == before, "ZERO_RESEAL")?;
            println!("OBS EXACT_RETRY reseals=0 PASS");
        }
        "T06.fresh_encapsulation" => {
            valid(f, 0)?;
            let before = p::metrics().sender_setups;
            let frame = ok(
                p::seal(
                    f.keys[0].public_key(),
                    &f.packages[0].encode(),
                    &f.contexts[0],
                ),
                "FRESH_SEAL",
            )?;
            need(
                p::metrics().sender_setups == before + 1
                    && frame[22..p::HEADER_LEN] != f.frames[0][22..p::HEADER_LEN],
                "FRESH_CONTEXT",
            )?;
            ok(
                p::receive_note(
                    &f.keys[0],
                    &frame,
                    &f.contexts[0],
                    &f.verified,
                    &f.expected[0],
                    &f.owners[0],
                ),
                "FRESH_OPEN",
            )?;
        }
        "T06.rewrap_note_identity" => {
            let original = valid(f, 0)?;
            let key = ok(p::DeliveryKey::generate(), "REWRAP_KEY")?;
            let context = ok(
                p::Context::new(&f.policy, p::Purpose::Note, 1, 2),
                "REWRAP_CONTEXT",
            )?;
            let mut package = f.packages[0].clone();
            package.generation = 2;
            let expected = p::Expected {
                owner: n::OwnerExpectation {
                    address: f.expected[0].owner.address,
                    scope: Scope::External,
                },
                role: 1,
                slot: package.slot,
                generation: 2,
            };
            let before = n::metrics();
            let frame = ok(
                p::seal(key.public_key(), &package.encode(), &context),
                "REWRAP_SEAL",
            )?;
            let imported = ok(
                p::receive_note(&key, &frame, &context, &f.verified, &expected, &f.owners[0]),
                "REWRAP_OPEN",
            )?;
            need(
                imported.material.commitment() == original.material.commitment()
                    && imported.material.future_nullifier() == original.material.future_nullifier()
                    && n::metrics().proof_attempts == before.proof_attempts
                    && n::metrics().signing_attempts == before.signing_attempts,
                "REWRAP_NATIVE_IDENTITY",
            )?;
        }
        "T07.public_header_allowlist" => {
            valid(f, 0)?;
            need(
                f.crypto.active_parser_refuses(&f.candidate, &f.policy),
                "ACTIVE_PARSER_BOUNDARY",
            )?;
            let frame = ok(p::parse_frame(&f.frames[0]), "HEADER_PARSE")?;
            need(
                frame.header.len() == 1142
                    && frame.encapsulation.len() == 1120
                    && frame.ciphertext.len() == 733
                    && &frame.header[..22]
                        == b"PNDRS06E\x01\x00\x64\x7a\x00\x01\x00\x03\x04\x60\x00\x00\x02\xdd",
                "HEADER_ALLOWLIST",
            )?;
            let mut tampered = f.frames[0].clone();
            tampered[22] ^= 1;
            rejected(
                p::open(&f.keys[0], &tampered, &f.contexts[0]),
                p::Reject::Authentication,
                "ENCAPSULATION_AUTH",
            )?;
            let mut tampered = f.frames[0].clone();
            tampered[8] = 2;
            rejected(
                p::open(&f.keys[0], &tampered, &f.contexts[0]),
                p::Reject::FrameHeader,
                "HEADER_VERSION",
            )?;
            println!("OBS PUBLIC_HEADER_FIELDS_ONLY_AND_ACTIVE_PARSER_REFUSAL PASS");
        }
        "T07.no_secret_export" => {
            valid(f, 0)?;
            let c = ok(n::public::parse(&f.candidate), "PUBLIC_PROJECTION_PARSE")?;
            need(
                c.encode() == f.candidate && c.effects.encode().len() == 461,
                "PUBLIC_PROJECTION",
            )?;
            for package in &f.packages {
                for secret in [
                    package.opening.address.as_slice(),
                    package.opening.rseed.as_slice(),
                    package.opening.memo.as_slice(),
                ] {
                    need(
                        !f.candidate.windows(secret.len()).any(|w| w == secret),
                        "SECRET_EXPORT",
                    )?;
                }
            }
            let mut expected = b"CEC-PNDR-S06-INFO\x01".to_vec();
            for x in [
                &f.policy.context.network_id,
                &f.policy.context.config_hash,
                &f.policy.context.profile_id,
                &f.policy.genesis,
            ] {
                expected.extend_from_slice(x);
            }
            expected.extend_from_slice(&[1, 1]);
            expected.extend_from_slice(&1_u64.to_le_bytes());
            need(
                expected == f.contexts[0].info().as_slice(),
                "INFO_ALLOWLIST",
            )?;
            println!("OBS PUBLIC_PROJECTION_NO_PRIVATE_FIELDS PASS");
        }
        "T07.base_not_sender_identity" => {
            let original = valid(f, 0)?;
            let frame = ok(
                third_party(
                    f.keys[0].public_key(),
                    &f.packages[0].encode(),
                    &f.contexts[0],
                ),
                "THIRD_PARTY_SEAL",
            )?;
            let imported = ok(
                p::receive_note(
                    &f.keys[0],
                    &frame,
                    &f.contexts[0],
                    &f.verified,
                    &f.expected[0],
                    &f.owners[0],
                ),
                "THIRD_PARTY_OPEN",
            )?;
            need(
                frame != f.frames[0]
                    && imported.material.commitment() == original.material.commitment()
                    && imported.material.future_nullifier() == original.material.future_nullifier()
                    && imported.sender_authentication()
                        == p::SenderAuthentication::UnauthenticatedBase
                    && imported.financial_status() == p::FinancialStatus::PrivateMaterialOnly,
                "BASE_NOT_IDENTITY_OR_CREDIT",
            )?;
            println!(
                "OBS THIRD_PARTY_VALID_ENVELOPE sender_identity=UNAUTHENTICATED credit=NOT_ESTABLISHED PASS"
            );
        }
        "T08.package_128" => {
            parser_smoke(f, true)?;
        }
        "T08.envelope_128" => {
            parser_smoke(f, false)?;
        }
        _ => return Err("UNKNOWN_CASE"),
    }
    Ok(())
}
// Fixed 128-input corpora: two held valid controls, then 126 cyclic bounded
// truncations, appends, one-byte XOR mutations and invalid count/length declarations.
// Envelope parsing is unauthenticated. Loops contain no crypto contexts or proofs.
fn parser_smoke(f: &Fixture, package: bool) -> R<()> {
    let single = ok(
        p::encode_set(&[f.packages[0].clone()]),
        "PARSER_SINGLE_CONTROL",
    )?;
    let before_n = n::metrics();
    let before_p = p::metrics();
    let mut accepted = 0_u64;
    for i in 0..128_usize {
        let mut bytes = Zeroizing::new(if package {
            if i % 2 == 0 {
                f.pair.to_vec()
            } else {
                single.to_vec()
            }
        } else {
            f.frames[i % 2].clone()
        });
        if i >= 2 {
            match (i - 2) % 4 {
                0 => {
                    let len = (i * 37) % bytes.len();
                    bytes.truncate(len);
                }
                1 => {
                    bytes.extend(std::iter::repeat_n(0_u8, 1 + i % 7));
                }
                2 => {
                    let pos = (i * 97) % bytes.len();
                    bytes[pos] ^= 1;
                }
                _ => {
                    if package {
                        bytes[0] = if i % 8 == 5 { 0 } else { 255 };
                    } else {
                        bytes[18..22].copy_from_slice(&u32::MAX.to_be_bytes());
                    }
                }
            }
        }
        need(bytes.len() <= 4096, "PARSER_INPUT_CAP")?;
        if package {
            PACKAGE_INPUTS.fetch_add(1, Ordering::SeqCst);
            if let Ok(decoded) = p::decode_set(&bytes) {
                need(
                    ok(p::encode_set(&decoded), "PARSER_REENCODE")?.as_slice() == bytes.as_slice(),
                    "PARSER_CANONICAL",
                )?;
                need((1..=2).contains(&decoded.len()), "PARSER_COUNT_INVARIANT")?;
                accepted += 1;
            }
        } else {
            ENVELOPE_INPUTS.fetch_add(1, Ordering::SeqCst);
            if let Ok(decoded) = p::parse_frame(&bytes) {
                need(
                    decoded.encode() == bytes.as_slice()
                        && decoded.header.len() == 1142
                        && decoded.encapsulation.len() == 1120
                        && [733, 96].contains(&decoded.ciphertext.len()),
                    "FRAME_CANONICAL",
                )?;
                accepted += 1;
            }
        }
    }
    let after_n = n::metrics();
    let after_p = p::metrics();
    need(
        after_n.proof_attempts == before_n.proof_attempts
            && after_n.signing_attempts == before_n.signing_attempts
            && after_n.reconstruction_attempts == before_n.reconstruction_attempts
            && after_p.sender_setups == before_p.sender_setups
            && after_p.receiver_setups == before_p.receiver_setups
            && after_p.seals == before_p.seals
            && after_p.opens == before_p.opens,
        "PARSER_NO_CRYPTO",
    )?;
    println!(
        "OBS PARSER kind={} inputs=128 accepted={} rejected={} crypto_contexts=0",
        if package { "package" } else { "envelope" },
        accepted,
        128 - accepted
    );
    Ok(())
}
fn print_metrics() {
    let n = n::metrics();
    let p = p::metrics();
    println!(
        "METRICS native startup_calls={} startup_ns={} capture_calls={} captured_outputs={} capture_ns={} proof_attempts={} proofs_completed={} proof_ns={} signing_attempts={} signing_completed={} signing_ns={} public_verifications={} reconstruction_attempts={} reconstructions_completed={} reconstruction_ns={}",
        n.startup_calls,
        n.startup_ns,
        n.capture_calls,
        n.captured_outputs,
        n.capture_ns,
        n.proof_attempts,
        n.proofs_completed,
        n.proof_ns,
        n.signing_attempts,
        n.signing_completed,
        n.signing_ns,
        n.public_verifications,
        n.reconstruction_attempts,
        n.reconstructions_completed,
        n.reconstruction_ns
    );
    println!(
        "METRICS hpke sender_setups={} sender_setup_ns={} seals={} seal_ns={} receiver_setups={} receiver_setup_ns={} opens={} open_ns={} authenticated_opens={} authentication_rejections={}",
        p.sender_setups,
        p.sender_setup_ns,
        p.seals,
        p.seal_ns,
        p.receiver_setups,
        p.receiver_setup_ns,
        p.opens,
        p.open_ns,
        p.authenticated_opens,
        p.authentication_rejections
    );
    println!(
        "METRICS parser package_inputs={} envelope_inputs={}",
        PACKAGE_INPUTS.load(Ordering::SeqCst),
        ENVELOPE_INPUTS.load(Ordering::SeqCst)
    );
}
fn main() {
    // Do not expose panic payloads, notes, keys or upstream Error Debug output.
    std::panic::set_hook(Box::new(|_| {}));
    let start = Instant::now();
    // A local cell caches success, failure and panic for every case, then drops
    // owned private buffers before returning or calling process::exit.
    let fixture_cell = OnceLock::new();
    let mut failed = false;
    let mut passed = 0;
    for id in CASES {
        if failed {
            println!("NOT_RUN {id}");
            continue;
        }
        println!("START {id}");
        let result =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run_case(&fixture_cell, id)))
                .unwrap_or(Err("CASE_PANIC"));
        match result {
            Ok(()) => {
                passed += 1;
                println!("PASS {id}");
            }
            Err(code) => {
                failed = true;
                println!("FAIL {id} {code}");
            }
        }
    }
    drop(fixture_cell);
    println!("OBS OWNED_FIXTURE_DROP PASS");
    print_metrics();
    println!(
        "TOTAL pass={} fail={} not_run={} elapsed_ns={}",
        passed,
        usize::from(failed),
        32 - passed - usize::from(failed),
        start.elapsed().as_nanos()
    );
    if failed {
        std::process::exit(10);
    }
}
