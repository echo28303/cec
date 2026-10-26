use cec_nam_s01::{DEPTH, INPUTS, K, OUTPUTS, check_public, fixtures};
use ff::{Field, PrimeField};
use halo2_proofs::{
    dev::MockProver,
    plonk::{SingleVerifier, create_proof, keygen_pk, keygen_vk, verify_proof},
    poly::commitment::Params,
    transcript::{Blake2bRead, Blake2bWrite, Challenge255},
};
use pasta_curves::{Fp, vesta};
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use serde_json::json;
use std::{process::ExitCode, time::Instant};

fn constraints(path: &str) -> bool {
    let cases = fixtures::cases();
    std::fs::write(
        path,
        serde_json::to_vec_pretty(&fixtures::oracle_cases(&cases)).unwrap(),
    )
    .unwrap();
    let mut pass = 0;
    for case in &cases {
        // Mutations reach the backend directly; no builder validation intervenes.
        let result = MockProver::run(K, &case.payment, vec![case.payment.public()])
            .unwrap()
            .verify();
        let accepted = result.is_ok();
        let ok = accepted == case.constraints;
        pass += usize::from(ok);
        println!(
            "{}",
            json!({"case":case.name,"status":if ok {"PASS"}else{"FAIL"},"constraint_accepted":accepted,"diagnostic_count":result.as_ref().err().map_or(0,Vec::len)})
        );
        if !ok {
            eprintln!("unexpected diagnostics: {result:?}");
        }
        if case.name == "duplicate-input-circuit-only" {
            let rejected = !check_public(&case.payment.public());
            println!(
                "{}",
                json!({"case":"duplicate-nullifier-checked-guard","status":if rejected {"PASS"}else{"FAIL"}})
            );
            if !rejected {
                return false;
            }
        }
    }
    let p = fixtures::mixed().public();
    assert!(!check_public(&p[..p.len() - 1]));
    println!(
        "constraints: {pass} PASS / {} FAIL; shape guard PASS",
        cases.len() - pass
    );
    pass == cases.len()
}
fn verify(
    params: &Params<vesta::Affine>,
    pk: &halo2_proofs::plonk::ProvingKey<vesta::Affine>,
    proof: &[u8],
    public: &[Fp],
) -> bool {
    if !check_public(public) {
        return false;
    }
    let mut transcript = Blake2bRead::<_, _, Challenge255<_>>::init(proof);
    verify_proof(
        params,
        pk.get_vk(),
        SingleVerifier::new(params),
        &[&[public]],
        &mut transcript,
    )
    .is_ok()
}
fn prove() -> bool {
    let p = fixtures::mixed();
    let public = p.public();
    let public_bytes: Vec<u8> = public.iter().flat_map(|v| v.to_repr()).collect();
    let started = Instant::now();
    let params: Params<vesta::Affine> = Params::new(K);
    let params_ms = started.elapsed().as_secs_f64() * 1000.;
    let started = Instant::now();
    let vk = keygen_vk(&params, &p).unwrap();
    let pk = keygen_pk(&params, vk, &p).unwrap();
    let keys_ms = started.elapsed().as_secs_f64() * 1000.;
    println!(
        "{}",
        json!({"stage":"setup","parameters_ms":params_ms,"keys_ms":keys_ms,"cached_keys":false})
    );
    let started = Instant::now();
    let mut transcript = Blake2bWrite::<_, _, Challenge255<_>>::init(vec![]);
    create_proof(
        &params,
        &pk,
        &[p],
        &[&[&public]],
        UnwrapErr(SysRng),
        &mut transcript,
    )
    .unwrap();
    let proof = transcript.finalize();
    let prove_ms = started.elapsed().as_secs_f64() * 1000.;
    let started = Instant::now();
    let accepted = verify(&params, &pk, &proof, &public);
    let verify_ms = started.elapsed().as_secs_f64() * 1000.;
    println!(
        "{}",
        json!({"case":"mixed","proof_verified":accepted,"samples":1,"prove_ms":prove_ms,"verify_ms":verify_ms,"proof_bytes":proof.len(),"public_field_elements":public.len(),"public_instance_bytes":public_bytes.len(),"depth":DEPTH,"k":K,"input_slots":INPUTS,"real_inputs":3,"dummy_inputs":0,"output_slots":OUTPUTS,"real_outputs":7,"dummy_outputs":0,"distinct_assets":3})
    );
    let mut all = accepted;
    for (name, index) in [
        ("root", 0),
        ("fee", 1),
        ("nullifier", 2),
        ("output-commitment", 2 + INPUTS),
    ] {
        let mut changed = public.clone();
        changed[index] += Fp::ONE;
        let rejected = !verify(&params, &pk, &proof, &changed);
        all &= rejected;
        println!(
            "{}",
            json!({"case":format!("real-verifier-mutation-{name}"),"status":if rejected {"PASS"}else{"FAIL"}})
        );
    }
    // No keys, proof, private openings or verbose transcript are written to disk.
    all
}
fn main() -> ExitCode {
    let args: Vec<_> = std::env::args().collect();
    let ok = match args.get(1).map(String::as_str) {
        Some("constraints") if args.len() == 3 => constraints(&args[2]),
        Some("prove") if args.len() == 2 => prove(),
        _ => {
            eprintln!("usage: cec-nam-s01 constraints SYNTHETIC_CASES.json | prove");
            return ExitCode::FAILURE;
        }
    };
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
