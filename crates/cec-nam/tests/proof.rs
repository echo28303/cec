//! Public synthetic seeds only. This is cryptographic component evidence, not
//! authenticated genesis installation, exclusion eligibility or ledger admission.
use cec_nam::{
    Id, Reject,
    note::{self, FieldBytes, NATIVE, Opening},
    operation::{Candidate, Context, Kind},
    proof::{
        Artifacts, Effects, NoteTree, Prover, SpendWitness, TransferKind, VerifiedTransfer,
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
) -> VerifiedTransfer {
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
    };
    reject(
        &verifier,
        &issuance.encode().unwrap(),
        Reject::Shape,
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
