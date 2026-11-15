//! Public synthetic seeds only. This is cryptographic component evidence, not
//! authenticated genesis installation, exclusion eligibility or ledger admission.
use cec_nam::{
    Id, Reject,
    note::{self, FieldBytes, NATIVE, Opening},
    operation::{Candidate, Context, Kind},
    proof::{
        Artifacts, Effects, NoteTree, Prover, SpendWitness, TransferKind, VerifiedOperation,
        Verifier,
    },
    registry::{AllocationState, GenesisConfig},
    supply::{self, Allocation, Bootstrap, NativeSupply, SupplyPolicy, TokenRecord},
};
use ed25519_dalek::SigningKey;
use ff::Field;
use pasta_curves::Fp;
use std::{path::Path, sync::Arc, time::Instant};

const A: Id = [1; 32];
const B: Id = [2; 32];
// These are public test constants, not wallet keys. The sponsor owns separate CEC.
const SECRETS: [u64; 8] = [11, 77, 88, 11, 44, 44, 11, 44];
fn owner(secret: u64) -> FieldBytes {
    FieldBytes::from_field(note::owner(Fp::from(secret)).unwrap())
}
fn opening(asset: Id, amount: u64, secret: u64) -> Opening {
    Opening::new(asset, amount, owner(secret)).unwrap()
}
fn allocation_state() -> AllocationState {
    let bootstrap = Bootstrap {
        network: [10; 32],
        native_precision: 0,
        admission_key: SigningKey::from_bytes(&[1; 32]).verifying_key().to_bytes(),
    };
    let native = NativeSupply {
        precision: 0,
        genesis_issued: supply::GENESIS_CEC,
        future_issued: 0,
        burned: 0,
        eligible_rewards: 0,
    };
    let issuer = SigningKey::from_bytes(&[2; 32]).verifying_key().to_bytes();
    let tokens = [
        TokenRecord {
            asset: A,
            precision: 0,
            issuer,
            policy: SupplyPolicy::LifetimeCap(2000),
            lifetime_issued: 1400,
            burned: 0,
            authority_nonce: 0,
        },
        TokenRecord {
            asset: B,
            precision: 0,
            issuer,
            policy: SupplyPolicy::IssuerManaged,
            lifetime_issued: 1800,
            burned: 0,
            authority_nonce: 0,
        },
    ];
    let declarations = [
        (NATIVE, 0, 1000),
        (NATIVE, 1, 100),
        (NATIVE, 2, supply::GENESIS_CEC as u64 - 1100),
        (A, 0, 700),
        (A, 1, 300),
        (A, 2, 400),
        (B, 0, 900),
        (B, 1, 900),
    ];
    let allocations: Vec<_> = declarations
        .iter()
        .enumerate()
        .map(|(i, &(asset, ordinal, amount))| Allocation {
            asset,
            ordinal,
            amount,
            owner: owner(SECRETS[i]),
        })
        .collect();
    let bootstrap = bootstrap.encode().unwrap();
    let registry = supply::encode_registry(&native, &tokens).unwrap();
    let allocations = supply::encode_allocations(&allocations).unwrap();
    // Independently chosen, explicit test configuration authorizes these exact
    // declarations. This does not authenticate the synthetic descriptor below.
    let trusted = GenesisConfig {
        bootstrap: &bootstrap,
        registry: &registry,
        allocations: &allocations,
    };
    AllocationState::initialize(&trusted, &trusted).unwrap()
}
fn spends(notes: &[Opening], tree: &NoteTree, positions: &[usize]) -> Vec<SpendWitness> {
    positions
        .iter()
        .map(|&i| {
            let witness = SpendWitness::new(
                notes[i].clone(),
                Fp::from(SECRETS[i]),
                tree.membership(i as u32).unwrap(),
            )
            .unwrap();
            assert!(witness.root().unwrap() == tree.root());
            assert!(
                witness.nullifier().unwrap() == notes[i].nullifier(Fp::from(SECRETS[i])).unwrap()
            );
            witness
        })
        .collect()
}
fn hex(id: Id) -> String {
    id.iter().map(|b| format!("{b:02x}")).collect()
}
fn export(dir: Option<&Path>, name: &str, bytes: &[u8]) {
    if let Some(dir) = dir {
        std::fs::write(dir.join(name), bytes).unwrap();
    }
}
fn reject(verifier: &Verifier, bytes: &[u8], expected: Reject, name: &str) {
    match verifier.verify(bytes) {
        Err(actual) => assert_eq!(actual, expected, "{name}"),
        Ok(_) => panic!("unexpected verifier acceptance: {name}"),
    }
    println!("refusal {name} {expected:?} PASS");
}
fn mutate(
    verifier: &Verifier,
    candidate: &Candidate,
    name: &str,
    change: impl FnOnce(&mut Candidate),
) {
    let mut changed = candidate.clone();
    change(&mut changed);
    // Transfer authorization is the ownership proof over the entire intent.
    // No stale outer signature masks these actual proof-verifier refusals.
    reject(verifier, &changed.encode().unwrap(), Reject::Proof, name);
}
fn run_case(
    prover: &Prover,
    verifier: &Verifier,
    context: &Context,
    name: &str,
    kind: TransferKind,
    inputs: Vec<SpendWitness>,
    outputs: &[Opening],
    fee: u64,
    dir: Option<&Path>,
) -> VerifiedOperation {
    let started = Instant::now();
    let bytes = prover.build(context, kind, inputs, outputs, fee).unwrap();
    let prove_ms = started.elapsed().as_secs_f64() * 1000.;
    let started = Instant::now();
    let verified = verifier.verify(&bytes).unwrap();
    let verify_ms = started.elapsed().as_secs_f64() * 1000.;
    let candidate = Candidate::decode(&bytes).unwrap();
    assert!(candidate.signature.is_none());
    assert!(verified.bytes() == bytes);
    assert!(verified.identity() == candidate.identity().unwrap());
    assert!(verified.body() == &candidate.body);
    for (i, output) in outputs.iter().enumerate() {
        assert!(
            Opening::decode(&output.encode().unwrap())
                .unwrap()
                .commitment()
                .unwrap()
                == verified.body().outputs[i]
        );
    }
    println!(
        "case {name} PASS samples=1 prove_ms={prove_ms:.6} verify_ms={verify_ms:.6} proof_bytes={} extra_signature_bytes=0 candidate_bytes={} real_inputs={} dummy_inputs={} real_outputs={} dummy_outputs={}",
        candidate.proof.len(),
        bytes.len(),
        candidate.body.nullifiers.len(),
        3 - candidate.body.nullifiers.len(),
        outputs.len(),
        7 - outputs.len()
    );
    export(dir, &format!("{name}.candidate"), &bytes);
    verified
}

#[test]
#[ignore = "real proof/key setup; run in release for S04 component evidence"]
fn complete_transfer_forms() {
    let dir = std::env::var_os("CEC_NAM_EVIDENCE_DIR").map(std::path::PathBuf::from);
    if let Some(dir) = &dir {
        std::fs::create_dir_all(dir).unwrap();
    }
    let dir = dir.as_deref();
    let started = Instant::now();
    let artifacts = Arc::new(Artifacts::derive().unwrap());
    let artifacts_ms = started.elapsed().as_secs_f64() * 1000.;
    let started = Instant::now();
    let prover = Prover::new(artifacts.clone()).unwrap();
    let proving_key_ms = started.elapsed().as_secs_f64() * 1000.;
    let profile = format!(
        "profile={}\nsource={}\nparameter_digest={}\nverifier_digest={}\nparameters_bytes={}\nverifier_bytes={}\nlayout={}\n",
        hex(artifacts.identity()),
        hex(artifacts.source_identity()),
        hex(cec_nam::digest(
            b"NAM/parameters",
            &[artifacts.parameter_bytes()]
        )),
        hex(cec_nam::digest(
            b"NAM/verifier",
            &[artifacts.verifier_bytes()]
        )),
        artifacts.parameter_bytes().len(),
        artifacts.verifier_bytes().len(),
        String::from_utf8_lossy(cec_nam::proof::LAYOUT)
    );
    println!(
        "setup artifacts_ms={artifacts_ms:.6} proving_key_ms={proving_key_ms:.6} cached_keys=false\n{profile}"
    );
    export(dir, "parameters.bin", artifacts.parameter_bytes());
    export(dir, "verifier.txt", artifacts.verifier_bytes());
    export(dir, "profile.txt", profile.as_bytes());
    artifacts
        .check_material(artifacts.parameter_bytes(), artifacts.verifier_bytes())
        .unwrap();
    let mut bad_parameters = artifacts.parameter_bytes().to_vec();
    bad_parameters[0] ^= 1;
    assert_eq!(
        artifacts.check_material(&bad_parameters, artifacts.verifier_bytes()),
        Err(Reject::Artifact)
    );
    let mut bad_verifier = artifacts.verifier_bytes().to_vec();
    bad_verifier[0] ^= 1;
    assert_eq!(
        artifacts.check_material(artifacts.parameter_bytes(), &bad_verifier),
        Err(Reject::Artifact)
    );

    let state = allocation_state();
    let context = Context {
        bootstrap: state.bootstrap().identity().unwrap(),
        genesis: [20; 32],
        proof: artifacts.identity(),
        policy: [40; 32],
    };
    let verifier = Verifier::new(context.clone(), artifacts.clone()).unwrap();
    let notes: Vec<_> = state
        .allocations()
        .iter()
        .map(|a| {
            let note = Opening::from_allocation(a).unwrap();
            assert!(note.asset == a.asset && note.amount == a.amount && note.owner == a.owner);
            note
        })
        .collect();
    let tree = NoteTree::new(
        &notes
            .iter()
            .map(|n| n.commitment().unwrap())
            .collect::<Vec<_>>(),
    )
    .unwrap();
    let mixed_outputs = [
        opening(NATIVE, 100, 22),
        opening(NATIVE, 893, 11),
        opening(A, 200, 22),
        opening(A, 150, 33),
        opening(A, 350, 11),
        opening(B, 300, 22),
        opening(B, 600, 11),
    ];
    let mixed = run_case(
        &prover,
        &verifier,
        &context,
        "mixed",
        TransferKind::Payment,
        spends(&notes, &tree, &[0, 3, 6]),
        &mixed_outputs,
        7,
        dir,
    );
    match mixed.effects() {
        Effects::Payment {
            nullifiers,
            outputs,
            fee,
        } => assert!(nullifiers.len() == 3 && outputs.len() == 7 && fee == 7),
        _ => panic!("ordinary payment relabeled"),
    }
    let retained_target_bytes = mixed.bytes().to_vec();
    let retained_target_id = mixed.identity();
    let token_outputs = [
        opening(A, 200, 55),
        opening(A, 150, 66),
        opening(A, 350, 44),
        opening(B, 300, 55),
        opening(B, 600, 44),
    ];
    let zero = run_case(
        &prover,
        &verifier,
        &context,
        "token-only",
        TransferKind::Payment,
        spends(&notes, &tree, &[4, 5, 7]),
        &token_outputs,
        0,
        dir,
    );
    assert!(token_outputs.iter().all(|n| n.asset != NATIVE));
    assert!(
        zero.body().fee == 0 && zero.body().nullifiers.len() == 3 && zero.body().outputs.len() == 5
    );
    let contribution = run_case(
        &prover,
        &verifier,
        &context,
        "contribution",
        TransferKind::Contribution {
            target: retained_target_id,
            exclusion: [50; 32],
        },
        spends(&notes, &tree, &[1]),
        &[opening(NATIVE, 97, 77)],
        3,
        dir,
    );
    match contribution.effects() {
        Effects::ConditionalContribution {
            nullifiers,
            change,
            offer,
            target,
            exclusion,
        } => assert!(
            nullifiers.len() == 1
                && change.len() == 1
                && offer == 3
                && target == retained_target_id
                && exclusion == [50; 32]
        ),
        _ => panic!("conditional funding relabeled"),
    }
    assert!(mixed.bytes() == retained_target_bytes && mixed.identity() == retained_target_id);
    assert!(
        mixed
            .body()
            .nullifiers
            .iter()
            .all(|nf| !contribution.body().nullifiers.contains(nf))
    );

    // A generated output reconstructs the exact commitment and can construct a
    // current path/owner witness. No authenticated append/spendability is claimed.
    let new_tree = NoteTree::new(&mixed.body().outputs).unwrap();
    let reconstructed = Opening::decode(&mixed_outputs[4].encode().unwrap()).unwrap();
    let new_witness =
        SpendWitness::new(reconstructed, Fp::from(11), new_tree.membership(4).unwrap()).unwrap();
    assert!(new_witness.root().unwrap() == new_tree.root());
    assert!(new_witness.nullifier().unwrap() == mixed_outputs[4].nullifier(Fp::from(11)).unwrap());
    assert!(
        SpendWitness::new(
            mixed_outputs[4].clone(),
            Fp::from(12),
            new_tree.membership(4).unwrap()
        )
        .is_err()
    );

    let candidate = Candidate::decode(mixed.bytes()).unwrap();
    mutate(&verifier, &candidate, "root", |c| {
        c.body.root = FieldBytes::from_field(c.body.root.field() + Fp::ONE)
    });
    mutate(&verifier, &candidate, "fee", |c| c.body.fee += 1);
    mutate(&verifier, &candidate, "nullifier", |c| {
        c.body.nullifiers[0] = FieldBytes::from_field(c.body.nullifiers[0].field() + Fp::ONE);
        c.body.nullifiers.sort_by_key(|n| n.bytes());
    });
    mutate(&verifier, &candidate, "output-commitment", |c| {
        c.body.outputs[0] = FieldBytes::from_field(c.body.outputs[0].field() + Fp::ONE)
    });
    mutate(&verifier, &candidate, "output-order", |c| {
        c.body.outputs.swap(0, 1)
    });
    mutate(&verifier, &candidate, "operation-kind", |c| {
        c.body.kind = Kind::FeeContribution {
            target: [60; 32],
            exclusion: [50; 32],
        }
    });
    mutate(&verifier, &candidate, "proof-corruption", |c| {
        c.proof[0] ^= 1
    });
    mutate(&verifier, &candidate, "proof-suffix", |c| c.proof.push(0));
    let conditional = Candidate::decode(contribution.bytes()).unwrap();
    mutate(&verifier, &conditional, "contribution-target", |c| {
        if let Kind::FeeContribution { target, .. } = &mut c.body.kind {
            target[0] ^= 1;
        }
    });
    mutate(&verifier, &conditional, "contribution-exclusion", |c| {
        if let Kind::FeeContribution { exclusion, .. } = &mut c.body.kind {
            exclusion[0] ^= 1;
        }
    });
    mutate(&verifier, &conditional, "contribution-relabel", |c| {
        c.body.kind = Kind::Transfer
    });
    for name in ["bootstrap", "genesis", "policy", "artifact"] {
        let mut c = candidate.clone();
        match name {
            "bootstrap" => c.body.context.bootstrap[0] ^= 1,
            "genesis" => c.body.context.genesis[0] ^= 1,
            "policy" => c.body.context.policy[0] ^= 1,
            _ => c.body.context.proof[0] ^= 1,
        }
        let changed_bytes = c.encode().unwrap();
        reject(&verifier, &changed_bytes, Reject::Context, name);
        if name != "artifact" {
            // Matching the new trusted context must not make the retained proof
            // authorize a different intent. This reaches the proof verifier.
            let changed_verifier =
                Verifier::new(c.body.context.clone(), artifacts.clone()).unwrap();
            reject(
                &changed_verifier,
                &changed_bytes,
                Reject::Proof,
                &format!("intent-{name}"),
            );
        }
    }
    let mut wrong_context = context.clone();
    wrong_context.genesis[0] ^= 1;
    reject(
        &Verifier::new(wrong_context, artifacts.clone()).unwrap(),
        mixed.bytes(),
        Reject::Context,
        "changed-trusted-context",
    );
    let mut wrong_artifact = context.clone();
    wrong_artifact.proof[0] ^= 1;
    assert!(matches!(
        Verifier::new(wrong_artifact, artifacts.clone()),
        Err(Reject::Artifact)
    ));
    // Canonical parser guards are driven through the real verifier using raw
    // bytes: producer encode() would reject these duplicate effects first.
    let nf_offset = 4 + 1 + 128 + 32 + 1;
    let mut duplicate_nf = mixed.bytes().to_vec();
    let first = duplicate_nf[nf_offset..nf_offset + 32].to_vec();
    duplicate_nf[nf_offset + 32..nf_offset + 64].copy_from_slice(&first);
    reject(
        &verifier,
        &duplicate_nf,
        Reject::Shape,
        "duplicate-nullifier",
    );
    let output_offset = nf_offset + candidate.body.nullifiers.len() * 32 + 1;
    let mut duplicate_output = mixed.bytes().to_vec();
    let first = duplicate_output[output_offset..output_offset + 32].to_vec();
    duplicate_output[output_offset + 32..output_offset + 64].copy_from_slice(&first);
    reject(
        &verifier,
        &duplicate_output,
        Reject::Shape,
        "duplicate-output",
    );
    let mut unsupported = mixed.bytes().to_vec();
    unsupported[0] = b'X';
    reject(
        &verifier,
        &unsupported,
        Reject::Encoding,
        "unsupported-framing",
    );
    unsupported = mixed.bytes().to_vec();
    unsupported[4] = 255;
    reject(
        &verifier,
        &unsupported,
        Reject::Encoding,
        "unsupported-kind-tag",
    );
    let mut issuance = candidate.clone();
    issuance.body.kind = Kind::Burn {
        asset: A,
        amount: 1,
        nonce: 1,
    };
    issuance.signature = Some([0; 64]);
    reject(
        &verifier,
        &issuance.encode().unwrap(),
        Reject::Proof,
        "ordinary-issuance-bypass",
    );
    // Neither editing a producer object nor a cloned view edits checked evidence.
    let mut editable = mixed.body().clone();
    editable.outputs.reverse();
    editable.fee = 0;
    editable.kind = Kind::FeeContribution {
        target: [60; 32],
        exclusion: [50; 32],
    };
    assert!(
        mixed.body() != &editable
            && mixed.bytes() == retained_target_bytes
            && mixed.identity() == retained_target_id
    );
    assert!(verifier.verify(mixed.bytes()).unwrap().identity() == retained_target_id);
    println!(
        "immutable-evidence, exact retry verification, artifact corruption, output reconstruction and unchanged target PASS; current-state/cache guard NOT_IMPLEMENTED"
    );
}

#[test]
#[ignore = "real monetary proof/key setup; run in release for S08 component evidence"]
fn complete_supply_forms() {
    use ed25519_dalek::Signer;
    let artifacts = Arc::new(Artifacts::derive().unwrap());
    println!(
        "monetary source={} artifacts={} layout={}",
        hex(artifacts.source_identity()),
        hex(artifacts.identity()),
        String::from_utf8_lossy(cec_nam::proof::LAYOUT)
    );
    let prover = Prover::new(artifacts.clone()).unwrap();
    let context = Context {
        bootstrap: [10; 32],
        genesis: [20; 32],
        proof: artifacts.identity(),
        policy: [40; 32],
    };
    let verifier = Verifier::new(context.clone(), artifacts.clone()).unwrap();
    let issuer = SigningKey::from_bytes(&[71; 32]);
    let wrong = SigningKey::from_bytes(&[72; 32]);
    let asset = [0xff; 32];
    let record = TokenRecord {
        asset,
        precision: 0,
        issuer: issuer.verifying_key().to_bytes(),
        policy: SupplyPolicy::IssuerManaged,
        lifetime_issued: 100,
        burned: 0,
        authority_nonce: 0,
    };
    let sign = |mut candidate: Candidate| {
        assert!(candidate.signature.is_none());
        assert!(candidate.encode().is_err());
        candidate.signature = Some(
            issuer
                .sign(&candidate.authorization_message().unwrap())
                .to_bytes(),
        );
        candidate
    };
    let funding = opening(NATIVE, 1000, 11);
    let anchor = NoteTree::new(&[funding.commitment().unwrap()]).unwrap();
    let minted = opening(asset, 80, 22);
    let mint = sign(
        prover
            .mint(&context, anchor.root(), asset, 80, 1, &[minted.clone()])
            .unwrap(),
    );
    mint.check_token_authority(&context, &record).unwrap();
    let mint_bytes = mint.encode().unwrap();
    let verified = verifier.verify(&mint_bytes).unwrap();
    assert!(
        matches!(verified.effects(), Effects::Mint { asset: a, amount: 80, nonce: 1, outputs, .. } if a == asset && outputs.len() == 1)
    );
    assert!(mint.body.nullifiers.is_empty());
    let minted_tree = NoteTree::new(&mint.body.outputs).unwrap();
    let returned = opening(asset, 30, 11);
    let holder_change = opening(asset, 50, 22);
    let transfer_bytes = prover
        .build(
            &context,
            TransferKind::Payment,
            vec![
                SpendWitness::new(
                    minted.clone(),
                    Fp::from(22),
                    minted_tree.membership(0).unwrap(),
                )
                .unwrap(),
            ],
            &[returned.clone(), holder_change],
            0,
        )
        .unwrap();
    verifier.verify(&transfer_bytes).unwrap();
    let returned_tree = NoteTree::new(&[
        returned.commitment().unwrap(),
        funding.commitment().unwrap(),
    ])
    .unwrap();
    let token_change = opening(asset, 10, 11);
    let native_change = opening(NATIVE, 993, 11);
    let burn = sign(
        prover
            .burn(
                &context,
                asset,
                20,
                1,
                vec![
                    SpendWitness::new(
                        returned.clone(),
                        Fp::from(11),
                        returned_tree.membership(0).unwrap(),
                    )
                    .unwrap(),
                    SpendWitness::new(funding, Fp::from(11), returned_tree.membership(1).unwrap())
                        .unwrap(),
                ],
                &[token_change.clone(), native_change],
                7,
            )
            .unwrap(),
    );
    burn.check_token_authority(&context, &record).unwrap();
    let burn_bytes = burn.encode().unwrap();
    let verified = verifier.verify(&burn_bytes).unwrap();
    assert!(
        matches!(verified.effects(), Effects::Burn { asset: a, amount: 20, nonce: 1, nullifiers, outputs, fee: 7 } if a == asset && nullifiers.len() == 2 && outputs.len() == 2)
    );
    let change_tree = NoteTree::new(&burn.body.outputs).unwrap();
    let full = sign(
        prover
            .burn(
                &context,
                asset,
                10,
                1,
                vec![
                    SpendWitness::new(
                        token_change,
                        Fp::from(11),
                        change_tree.membership(0).unwrap(),
                    )
                    .unwrap(),
                ],
                &[],
                0,
            )
            .unwrap(),
    );
    let full_bytes = full.encode().unwrap();
    verifier.verify(&full_bytes).unwrap();
    assert!(full.body.outputs.is_empty() && full.body.nullifiers.len() == 1 && full.body.fee == 0);
    assert!(
        mint.check_signature(&context, wrong.verifying_key().to_bytes())
            .is_err()
    );
    assert!(
        burn.check_signature(&context, wrong.verifying_key().to_bytes())
            .is_err()
    );
    let mut holder_only = burn.clone();
    holder_only.signature = None;
    assert!(holder_only.encode().is_err());
    for original in [&mint, &burn] {
        for mutation in ["asset", "delta", "nonce", "effects", "proof", "root"] {
            let mut changed = original.clone();
            match mutation {
                "asset" => match &mut changed.body.kind {
                    Kind::Mint { asset, .. } | Kind::Burn { asset, .. } => asset[31] ^= 1,
                    _ => unreachable!(),
                },
                "delta" => match &mut changed.body.kind {
                    Kind::Mint { amount, .. } | Kind::Burn { amount, .. } => *amount += 1,
                    _ => unreachable!(),
                },
                "nonce" => match &mut changed.body.kind {
                    Kind::Mint { nonce, .. } | Kind::Burn { nonce, .. } => *nonce += 1,
                    _ => unreachable!(),
                },
                "effects" => {
                    changed.body.outputs[0] =
                        FieldBytes::from_field(changed.body.outputs[0].field() + Fp::ONE)
                }
                "proof" => changed.proof[0] ^= 1,
                "root" => {
                    changed.body.root = FieldBytes::from_field(changed.body.root.field() + Fp::ONE)
                }
                _ => unreachable!(),
            }
            // A fresh valid current issuer signature eliminates stale outer
            // authorization as an explanation for cryptographic proof rejection.
            changed.signature = Some(
                issuer
                    .sign(&changed.authorization_message().unwrap())
                    .to_bytes(),
            );
            changed.check_signature(&context, record.issuer).unwrap();
            reject(
                &verifier,
                &changed.encode().unwrap(),
                Reject::Proof,
                mutation,
            );
        }
    }
    let mut changed_context = mint.clone();
    changed_context.body.context.policy[0] ^= 1;
    changed_context.signature = Some(
        issuer
            .sign(&changed_context.authorization_message().unwrap())
            .to_bytes(),
    );
    changed_context
        .check_signature(&changed_context.body.context, record.issuer)
        .unwrap();
    let changed_verifier =
        Verifier::new(changed_context.body.context.clone(), artifacts.clone()).unwrap();
    reject(
        &changed_verifier,
        &changed_context.encode().unwrap(),
        Reject::Proof,
        "mint-rebound-context",
    );
    let mut reordered = burn.clone();
    reordered.body.outputs.swap(0, 1);
    reordered.signature = Some(
        issuer
            .sign(&reordered.authorization_message().unwrap())
            .to_bytes(),
    );
    reordered.check_signature(&context, record.issuer).unwrap();
    reject(
        &verifier,
        &reordered.encode().unwrap(),
        Reject::Proof,
        "burn-ordered-output-association",
    );
    let mut relabeled = burn.clone();
    relabeled.body.kind = Kind::Transfer;
    relabeled.signature = None;
    reject(
        &verifier,
        &relabeled.encode().unwrap(),
        Reject::Proof,
        "burn-as-transfer",
    );
    let mut signature_only = burn.clone();
    signature_only.proof = mint.proof.clone();
    signature_only.signature = Some(
        issuer
            .sign(&signature_only.authorization_message().unwrap())
            .to_bytes(),
    );
    signature_only
        .check_signature(&context, record.issuer)
        .unwrap();
    reject(
        &verifier,
        &signature_only.encode().unwrap(),
        Reject::Proof,
        "issuer-without-spend-proof",
    );
    for (name, expected) in [
        ("mint", &mint_bytes),
        ("return-transfer", &transfer_bytes),
        ("burn", &burn_bytes),
        ("full-burn", &full_bytes),
    ] {
        assert!(verifier.verify(expected).unwrap().bytes() == expected);
        println!("production monetary proof {name}: PASS");
    }
    if let Some(dir) = std::env::var_os("CEC_NAM_EVIDENCE_DIR").map(std::path::PathBuf::from) {
        std::fs::create_dir_all(&dir).unwrap();
        for (name, bytes) in [
            ("mint.candidate", &mint_bytes),
            ("return-transfer.candidate", &transfer_bytes),
            ("burn.candidate", &burn_bytes),
            ("full-burn.candidate", &full_bytes),
        ] {
            export(Some(&dir), name, bytes);
        }
        export(Some(&dir), "parameters.bin", artifacts.parameter_bytes());
        export(Some(&dir), "verifier.txt", artifacts.verifier_bytes());
        export(
            Some(&dir),
            "source-id.txt",
            hex(artifacts.source_identity()).as_bytes(),
        );
        export(
            Some(&dir),
            "artifact-id.txt",
            hex(artifacts.identity()).as_bytes(),
        );
    }
    // Synthetic authenticated-state substitutes are not used: this test proves
    // cryptographic composition only, and makes no native settlement claim.
}

#[test]
#[ignore = "genuine joined funded staking proof; run bounded in release"]
fn genuine_funded_entry_joins_principal_fee_change_and_private_owner() {
    use cec_nam::{
        dpos::{Class, Exposure, Metadata, Q, Units, Witness},
        genesis_partition::Role,
    };
    let artifacts = Arc::new(Artifacts::derive().unwrap());
    let context = Context {
        bootstrap: [1; 32],
        genesis: [2; 32],
        proof: artifacts.identity(),
        policy: [4; 32],
    };
    let prover = Prover::new(artifacts.clone()).unwrap();
    let verifier = Verifier::new(context.clone(), artifacts).unwrap();
    let claims = cec_nam::dpos::Artifacts::shared().unwrap();
    for (role, fee) in [(Role::Delegation, 3), (Role::SelfBond, 0)] {
        let note = opening(NATIVE, 100, 11);
        let tree = NoteTree::new(&[note.commitment().unwrap()]).unwrap();
        let source = [42; 32];
        let units = Units::new(60 * Q).unwrap();
        let pending = Metadata {
            pool: [9; 32],
            role,
            class: Class::PendingEntry,
            units: units.into(),
            effective_height: 1,
            maturity_seconds: 0,
            reservation: source,
            target_lineage: [0; 32],
            move_lineage: [0; 32],
            exposures: vec![Exposure::new(source, units)],
        };
        let witness = Witness::deposit(
            [3; 32],
            [8; 32],
            source,
            Fp::from(11),
            pending,
            context.identity(),
            tree.root(),
        )
        .unwrap();
        assert_eq!(witness.statement.principal_atoms().unwrap(), 60);
        if role == Role::Delegation {
            assert!(witness.statement.genesis_owner != owner(11));
        } else {
            assert!(witness.statement.genesis_owner == owner(11));
        }
        let inputs = || {
            vec![
                SpendWitness::new(note.clone(), Fp::from(11), tree.membership(0).unwrap()).unwrap(),
            ]
        };
        let change = opening(NATIVE, 40 - fee, 11);
        let candidate = prover
            .fund_claim(&context, &claims, &witness, inputs(), &[change], fee)
            .unwrap();
        let bytes = candidate.encode().unwrap();
        let checked = verifier.verify(&bytes).unwrap();
        assert_eq!(checked.body().fee, fee);
        assert_eq!(
            checked
                .dpos_claim()
                .unwrap()
                .statement()
                .principal_atoms()
                .unwrap(),
            60
        );
        assert_eq!(
            checked
                .body()
                .claim_funding_nullifiers(&witness.statement)
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            checked
                .body()
                .claim_funding_outputs(&witness.statement)
                .unwrap()
                .len(),
            1
        );
        for tamper in 0..5 {
            let mut changed = candidate.clone();
            let mut statement = witness.statement.clone();
            match tamper {
                0 => statement.outputs[0].1.pool = [10; 32],
                1 => {
                    statement.outputs[0].1.role = if role == Role::Delegation {
                        Role::SelfBond
                    } else {
                        Role::Delegation
                    }
                }
                2 => {
                    statement.outputs[0].1.units = Units::new(59 * Q).unwrap().into();
                    statement.outputs[0].1.exposures[0].basis = statement.outputs[0].1.units;
                }
                3 => statement.genesis_owner = owner(88),
                _ => changed.body.fee += 1,
            }
            changed.body.kind = Kind::DposClaim {
                statement: statement.encode().unwrap(),
            };
            assert!(verifier.verify(&changed.encode().unwrap()).is_err());
        }
        let (claim_proof, _) = cec_nam::proof::decode_claim_proofs(&candidate.proof).unwrap();
        let mut missing = candidate.clone();
        missing.proof = cec_nam::proof::encode_claim_proofs(&claim_proof, &[]).unwrap();
        assert_eq!(
            verifier.verify(&missing.encode().unwrap()).err(),
            Some(Reject::Shape)
        );
        assert!(
            prover
                .fund_claim(
                    &context,
                    &claims,
                    &witness,
                    inputs(),
                    &[opening(NATIVE, 40, 11)],
                    fee + 1
                )
                .is_err()
        );
        let wrong = opening(A, 100, 11);
        let wrong_tree = NoteTree::new(&[wrong.commitment().unwrap()]).unwrap();
        let wrong_input =
            SpendWitness::new(wrong, Fp::from(11), wrong_tree.membership(0).unwrap()).unwrap();
        assert!(
            prover
                .fund_claim(&context, &claims, &witness, vec![wrong_input], &[], fee)
                .is_err()
        );
    }
}

/// Real proof composition only: authenticated entitlement and native economics
/// are exercised by the owner integration, rather than fabricated in this test.
#[test]
#[ignore = "genuine zero-/positive-fee owner policy proofs; primary owns bounded execution"]
fn genuine_claim_admission_policy_binds_owner_proof_with_and_without_fee() {
    use cec_nam::{
        dpos::{Class, Evidence, Metadata, Units, Witness},
        genesis_partition::Role,
        operation::AdmissionPolicy,
    };
    let artifacts = Arc::new(Artifacts::derive().unwrap());
    let context = Context {
        bootstrap: [1; 32],
        genesis: [2; 32],
        proof: artifacts.identity(),
        policy: [4; 32],
    };
    let prover = Prover::new(artifacts.clone()).unwrap();
    let verifier = Verifier::new(context.clone(), artifacts).unwrap();
    let claims = cec_nam::dpos::Artifacts::shared().unwrap();
    // The sponsor's independent native note cannot be confused with claim value
    // or with the claim owner's private opening.
    let funding = opening(NATIVE, 10, 77);
    let tree = NoteTree::new(&[funding.commitment().unwrap()]).unwrap();
    let witness = Witness::adoption(
        [3; 32],
        [8; 32],
        [42; 32],
        Fp::from(11),
        Metadata {
            pool: [9; 32],
            role: Role::Delegation,
            class: Class::Pending,
            units: Units::from_atoms(2).unwrap().into(),
            effective_height: 1,
            maturity_seconds: 0,
            reservation: [0; 32],
            target_lineage: [0; 32],
            move_lineage: [0; 32],
            exposures: vec![],
        },
        context.identity(),
        tree.root(),
    )
    .unwrap();
    assert_eq!(witness.statement.principal_atoms().unwrap(), 0);
    for fee in [0, 3] {
        for admission in [
            AdmissionPolicy::NoExpiration,
            AdmissionPolicy::ThroughHeight(9),
        ] {
            let inputs = if fee == 0 {
                vec![]
            } else {
                vec![
                    SpendWitness::new(funding.clone(), Fp::from(77), tree.membership(0).unwrap())
                        .unwrap(),
                ]
            };
            let change = if fee == 0 {
                vec![]
            } else {
                vec![opening(NATIVE, 10 - fee, 77)]
            };
            let candidate = prover
                .fund_claim_with_admission(
                    &context, &claims, &witness, inputs, &change, fee, admission,
                )
                .unwrap();
            let checked = verifier.verify(&candidate.encode().unwrap()).unwrap();
            assert_eq!(checked.body().admission, admission);
            assert_eq!(checked.body().fee, fee);
            assert_eq!(
                checked
                    .body()
                    .claim_funding_nullifiers(&witness.statement)
                    .unwrap()
                    .len(),
                usize::from(fee != 0),
            );
            let (claim_proof, funding_proof) =
                cec_nam::proof::decode_claim_proofs(&candidate.proof).unwrap();
            assert_eq!(funding_proof.is_empty(), fee == 0);
            let evidence = Evidence {
                statement: witness.statement.clone(),
                proof: claim_proof,
            };
            claims
                .verify_bound(&evidence, candidate.body.intent().unwrap())
                .unwrap();
            for replacement in [
                AdmissionPolicy::HistoricalNam2,
                AdmissionPolicy::NoExpiration,
                AdmissionPolicy::ThroughHeight(8),
                AdmissionPolicy::ThroughHeight(9),
                AdmissionPolicy::ThroughHeight(10),
            ] {
                if replacement == admission {
                    continue;
                }
                let mut changed = candidate.clone();
                changed.body.admission = replacement;
                // Public encoding and fresh IDs remain well formed. Refusal
                // must come from the unchanged genuine proof's authorization.
                let bytes = changed.encode().unwrap();
                assert_ne!(changed.identity().unwrap(), candidate.identity().unwrap());
                assert!(
                    claims
                        .verify_bound(&evidence, changed.body.intent().unwrap())
                        .is_err(),
                    "claim proof accepted fee={fee} changed policy {replacement:?}",
                );
                assert_eq!(verifier.verify(&bytes).err(), Some(Reject::Proof));
            }
        }
    }
}
