//! Private stdin/stdout driver for bounded local Core qualification; never use a public RPC.
use bitcoin::{Address, Network, OutPoint, ScriptBuf, consensus, psbt::Psbt, secp256k1::SecretKey};
use cec_swap_btc::*;
use serde_json::{Value, json};
use std::{
    io::{self, Read},
    str::FromStr,
};
#[path = "cec-swap-btc-tool/confirmed_component.rs"]
mod confirmed_component;
#[path = "cec-swap-btc-tool/pair_component.rs"]
mod pair_component;
fn run(v: Value) -> std::result::Result<Value, Box<dyn std::error::Error>> {
    let claim = SoftwareSigner::new(SecretKey::from_slice(&hex::decode(
        v["claim_key"].as_str().ok_or("key")?,
    )?)?);
    let refund = SoftwareSigner::new(SecretKey::from_slice(&hex::decode(
        v["refund_key"].as_str().ok_or("key")?,
    )?)?);
    let mut hash = [0; 32];
    hash.copy_from_slice(&hex::decode(v["hash"].as_str().ok_or("hash")?)?);
    let escrow = Escrow {
        hash,
        claim_key: claim.public_key(),
        refund_key: refund.public_key(),
        expiry: v["expiry"].as_u64().ok_or("expiry")?.try_into()?,
    };
    if v["op"] == "tamper" {
        let mut tx: bitcoin::Transaction =
            consensus::deserialize(&hex::decode(v["tx"].as_str().ok_or("tx")?)?)?;
        let mut witness: Vec<Vec<u8>> = tx.input[0].witness.iter().map(|w| w.to_vec()).collect();
        match v["kind"].as_str().ok_or("kind")? {
            "signature" => witness[0][10] ^= 1,
            "script" => {
                let n = witness[3].len();
                witness[3][n - 1] ^= 1;
            }
            "recipient" => {
                tx.output[0].script_pubkey = ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_str(
                    "3333333333333333333333333333333333333333",
                )?)
            }
            "length" => {
                witness[1].pop();
            }
            "sighash" => {
                let n = witness[0].len();
                witness[0][n - 1] = 2;
            }
            _ => return Err("kind".into()),
        }
        tx.input[0].witness = bitcoin::Witness::from_slice(&witness);
        return Ok(json!({"tx":transaction_hex(&tx)}));
    }
    if v["op"] == "pair-component" {
        return pair_component::run(&v, escrow, refund);
    }
    if v["op"] == "confirmed-component" {
        return confirmed_component::run(&v, escrow, claim);
    }
    if v["op"] == "resolution-policy" {
        return pair_component::resolution_policy(&v, &escrow);
    }
    if v["op"] == "script" {
        return Ok(
            json!({"script":hex::encode(escrow.witness_script()?.as_bytes()),"script_pubkey":hex::encode(escrow.script_pubkey()?.as_bytes()),"address":Address::p2wsh(&escrow.witness_script()?,Network::Regtest).to_string()}),
        );
    }
    if v["op"] == "scan" {
        let mut state: ObservationState = serde_json::from_value(v["state"].clone())?;
        let block = consensus::deserialize(&hex::decode(v["block"].as_str().ok_or("block")?)?)?;
        state.scan_block(
            v["height"].as_u64().ok_or("height")?.try_into()?,
            &block,
            &escrow,
        )?;
        return Ok(serde_json::to_value(state)?);
    }
    let intent = SpendIntent {
        escrow,
        outpoint: OutPoint::from_str(v["outpoint"].as_str().ok_or("outpoint")?)?,
        gross_sats: v["gross"].as_u64().ok_or("gross")?,
        destination: ScriptBuf::from_bytes(hex::decode(
            v["destination"].as_str().ok_or("destination")?,
        )?),
        fee_sats: v["fee"].as_u64().ok_or("fee")?,
        policy: FeePolicy {
            maximum_sats: v["max_fee"].as_u64().unwrap_or(10000),
            minimum_net_sats: v["min_net"].as_u64().unwrap_or(330),
            minimum_sat_vbyte: 1,
        },
        path: if v["op"] == "claim" {
            Path::Claim
        } else {
            Path::Refund
        },
    };
    let mut p = intent.psbt()?;
    match intent.path {
        Path::Claim => claim.sign(&intent, &mut p)?,
        Path::Refund => refund.sign(&intent, &mut p)?,
    };
    let roundtrip = Psbt::deserialize(&p.serialize())?;
    intent.validate_psbt(&roundtrip)?;
    let secret = if intent.path == Path::Claim {
        Some(hex::decode(v["secret"].as_str().ok_or("secret")?)?)
    } else {
        None
    };
    let tx = intent.finalize(&roundtrip, secret.as_deref())?;
    Ok(
        json!({"tx":transaction_hex(&tx),"txid":tx.compute_txid().to_string(),"vsize":tx.vsize(),"fee":intent.fee_sats,"psbt":hex::encode(roundtrip.serialize())}),
    )
}
fn main() {
    let mut s = String::new();
    if io::stdin()
        .take(16 * 1024 * 1024 + 1)
        .read_to_string(&mut s)
        .is_err()
        || s.len() > 16 * 1024 * 1024
    {
        std::process::exit(2)
    };
    let result = serde_json::from_str(&s)
        .map_err(|_| ())
        .and_then(|v| run(v).map_err(|_| ()));
    match result {
        Ok(v) => println!("{v}"),
        Err(_) => {
            eprintln!("bitcoin adapter request rejected");
            std::process::exit(1)
        }
    }
}
