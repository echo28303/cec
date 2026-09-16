//! Explicit public artificial fixture exporter; never used by normal nodes.
use cec_core::{
    certificate::{Certificate, Roster, Vote},
    wire::{Context, Phase},
};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::json;

fn main() {
    let context = Context {
        network: [1; 32],
        config: [2; 32],
        profile: [3; 32],
    };
    let tx = [4; 32];
    let keys = (1..=4)
        .map(|n| SigningKey::from_bytes(&[n; 32]))
        .collect::<Vec<_>>();
    let public = keys
        .iter()
        .map(|k| k.verifying_key().to_bytes())
        .collect::<Vec<_>>();
    let roster = Roster::from_keys(&public).unwrap();
    let mut phases = Vec::new();
    for (phase, indices) in [
        (Phase::Reserve, vec![0, 1, 2]),
        (Phase::Publish, vec![1, 2, 3]),
    ] {
        let statement = context.statement(phase, tx);
        let votes = indices
            .iter()
            .map(|&i| Vote {
                phase,
                tx,
                signer: i as u32,
                signature: keys[i].sign(&statement).to_bytes(),
            })
            .collect::<Vec<_>>();
        let certificate = Certificate::collect(&context, &roster, phase, tx, &votes).unwrap();
        certificate.verify(&context, &roster).unwrap();
        phases.push(json!({"phase":phase as u8,"statement_hex":hex::encode(statement),"votes_hex":votes.iter().map(|v|hex::encode(v.encode())).collect::<Vec<_>>(),"certificate_hex":hex::encode(certificate.encode().unwrap())}));
    }
    println!("{}", serde_json::to_string_pretty(&json!({
        "warning":"Public artificial Ed25519 fixtures. Four public test seeds are byte repetitions 01,02,03,04. Never runtime keys. Transaction ID is synthetic; no native payment validity claim.",
        "public_keys_hex":public.iter().map(hex::encode).collect::<Vec<_>>(),
        "context":{"network_hex":hex::encode(context.network),"config_hex":hex::encode(context.config),"profile_hex":hex::encode(context.profile)},
        "tx_id_hex":hex::encode(tx),"header_fee_7_hex":hex::encode(context.header(7)),"phases":phases
    })).unwrap());
}
