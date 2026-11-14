//! Private stdin/stdout tools. Component paths are synthetic-native evidence only.
use bitcoin::{Address, Network, consensus, secp256k1::SecretKey};
use cec_swap_btc::*;
use serde_json::{Value, json};
use std::io::{self, Read};
fn run(v: Value) -> std::result::Result<Value, Box<dyn std::error::Error>> {
    let signer = SoftwareSigner::new(SecretKey::from_slice(&hex::decode(
        v["key"].as_str().ok_or("key")?,
    )?)?);
    if v["op"] == "key-info" {
        let key = signer.public_key();
        let script = bitcoin::ScriptBuf::new_p2wpkh(&key.wpubkey_hash()?);
        return Ok(
            json!({"public_key":key.to_string(),"script":hex::encode(script.as_bytes()),"address":Address::from_script(&script,Network::Regtest)?.to_string()}),
        );
    }
    #[cfg(feature = "engine-boundary")]
    if v["op"] == "component-refund" {
        return component_refund(&v, signer);
    }
    if v["op"] == "fund-component" {
        let inputs: Vec<FundingCoin> = serde_json::from_value(v["inputs"].clone())?;
        let script =
            bitcoin::ScriptBuf::from_bytes(hex::decode(v["script"].as_str().ok_or("script")?)?);
        let principal = v["principal_sats"].as_u64().ok_or("principal")?;
        let fee = v["fee_sats"].as_u64().ok_or("fee")?;
        let total = inputs
            .iter()
            .try_fold(0u64, |n, c| n.checked_add(c.output().ok()?.value.to_sat()))
            .ok_or("sum")?;
        let change = total
            .checked_sub(principal)
            .and_then(|n| n.checked_sub(fee))
            .ok_or("change")?;
        if total > MAX_MONEY || change < 294 {
            return Err("money".into());
        }
        let unsigned = bitcoin::Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: inputs
                .iter()
                .map(|c| bitcoin::TxIn {
                    previous_output: c.outpoint(),
                    script_sig: bitcoin::ScriptBuf::new(),
                    sequence: bitcoin::Sequence(0xfffffffd),
                    witness: bitcoin::Witness::new(),
                })
                .collect(),
            output: vec![
                bitcoin::TxOut {
                    value: bitcoin::Amount::from_sat(principal),
                    script_pubkey: script,
                },
                bitcoin::TxOut {
                    value: bitcoin::Amount::from_sat(change),
                    script_pubkey: bitcoin::ScriptBuf::new_p2wpkh(
                        &signer.public_key().wpubkey_hash()?,
                    ),
                },
            ],
        };
        let signed = signer.sign_p2wpkh(&unsigned, &inputs)?;
        return Ok(
            json!({"scope":"synthetic-native funding primitive component","tx":transaction_hex(&signed),"txid":signed.compute_txid().to_string(),"wtxid":signed.compute_wtxid().to_string()}),
        );
    }
    let escrow: Escrow = serde_json::from_value(v["escrow"].clone())?;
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
    let intent: SpendIntent = serde_json::from_value(v["intent"].clone())?;
    let mut p = intent.psbt()?;
    signer.sign(&intent, &mut p)?;
    let secret = v["secret"].as_str().map(hex::decode).transpose()?;
    let raw = intent.finalize(&p, secret.as_deref())?;
    intent.validate_finalized(&raw)?;
    Ok(
        json!({"tx":transaction_hex(&raw),"txid":raw.compute_txid().to_string(),"wtxid":raw.compute_wtxid().to_string(),"vsize":raw.vsize(),"fee":intent.fee_sats,"psbt":hex::encode(p.serialize())}),
    )
}
#[cfg(feature = "engine-boundary")]
fn component_refund(
    v: &Value,
    signer: SoftwareSigner,
) -> std::result::Result<Value, Box<dyn std::error::Error>> {
    use cec_swap_btc::nam::*;
    use cec_swap_core::nam_terms::*;
    use ed25519_dalek::SigningKey;
    let selected: SelectedLocalPolicy = serde_json::from_value(v["policy"].clone())?;
    let synthetic = selected.escrow.expiry as u64 - 2000;
    let a = SigningKey::from_bytes(&[41; 32]);
    let b = SigningKey::from_bytes(&[42; 32]);
    let ctx = NativeContext {
        nam: NamContext {
            bootstrap: [1; 32],
            genesis: [2; 32],
            proof: [3; 32],
            policy: [4; 32],
        },
        network: [5; 32],
        configuration: [6; 32],
        suite: 1,
        profile: [7; 32],
        engine_genesis: [8; 32],
    };
    let mut owner = [0; 32];
    owner[0] = 1;
    let mut other = [0; 32];
    other[0] = 2;
    let terms = Terms {
        format: Format::V1,
        protocol: Protocol::WholeSha256Htlc,
        context: ctx.clone(),
        native_asset: [0; 32],
        native_atoms: 40,
        external: External::Bitcoin {
            genesis: bitcoin::blockdata::constants::genesis_block(Network::Regtest)
                .block_hash()
                .to_byte_array(),
            script_template: selected.script_template()?,
        },
        external_atoms: 1_000_000,
        external_minimum: 1_000_000,
        native_identity: a.verifying_key().to_bytes(),
        external_identity: b.verifying_key().to_bytes(),
        beneficiaries: Beneficiaries {
            native_claim: owner,
            native_refund: other,
            external_claim: ExternalDestination::BitcoinScript(
                selected.claim_script()?.into_bytes(),
            ),
            external_refund: ExternalDestination::BitcoinScript(
                selected.refund_script()?.into_bytes(),
            ),
        },
        fees: Fees {
            native_funding: NativeFee {
                ceiling: 1,
                payer: Role::NativeContributor,
            },
            native_claim: NativeFee {
                ceiling: 1,
                payer: Role::ExternalContributor,
            },
            native_refund: NativeFee {
                ceiling: 1,
                payer: Role::NativeContributor,
            },
            external_funding: ExternalFee {
                ceiling: 10_000,
                payer: Role::ExternalContributor,
            },
            external_claim: ExternalFee {
                ceiling: 10_000,
                payer: Role::NativeContributor,
            },
            external_refund: ExternalFee {
                ceiling: 10_000,
                payer: Role::ExternalContributor,
            },
            external_withdrawal: ExternalFee {
                ceiling: 0,
                payer: Role::NativeContributor,
            },
        },
        timing: Timing {
            quote_expiry: synthetic + 100,
            last_new_exposure: synthetic + 100,
            native_refund: synthetic + 20000,
            external_refund: selected.escrow.expiry as u64,
            native_clock_lag: 7200,
            external_clock_lag: 7200,
            clock_uncertainty: 1,
            max_observation_age: 30,
            external_resolution: 1,
            secret_observation: 1,
            native_claim: 1,
            native_recovery: 1,
            external_claim: 1,
            safety_margin: 1,
        },
        hashlock: selected.escrow.hash,
        nonce: [9; 32],
        execution_policy: selected.execution_digest(),
        finality_policy: selected.finality_digest(),
        asset_behavior_policy: SelectedLocalPolicy::asset_behavior_digest(),
    };
    let expected_a = ExpectedTerms::new(
        &terms,
        Role::NativeContributor,
        a.verifying_key().to_bytes(),
    )?;
    let expected_b = ExpectedTerms::new(
        &terms,
        Role::ExternalContributor,
        b.verifying_key().to_bytes(),
    )?;
    let expected = if v["role"] == "claim" {
        expected_a.clone()
    } else {
        expected_b.clone()
    };
    let offer = SignedOffer::create(terms, &a, &expected_a, synthetic)?;
    let signed = offer.countersign(&b, &expected_b, synthetic)?;
    let synthetic_reveal_before = signed
        .offer
        .terms
        .timing
        .reveal_before(&signed.offer.terms.external)?;
    let rpc = rpc::CoreRpc {
        bitcoin_cli: selected.bitcoin_cli.clone(),
        datadir: selected.datadir.clone(),
        port: selected.port,
    };
    let directory = std::path::Path::new(v["directory"].as_str().ok_or("directory")?);
    let keyring = std::path::Path::new(v["keyring"].as_str().ok_or("keyring")?);
    let mut engine = if (v["phase"] == "prepare" || v["phase"] == "observe-create") {
        LocalNamAdapter::create(
            rpc,
            &signed,
            &expected,
            &ctx,
            selected,
            Some(signer),
            directory,
            keyring,
        )?
    } else {
        LocalNamAdapter::open_retained(
            rpc,
            &signed,
            &expected,
            &ctx,
            selected,
            Some(signer),
            directory,
            keyring,
        )?
    };
    if v["phase"] == "track" {
        let funding = bitcoin::Txid::from_str(v["funding_txid"].as_str().ok_or("funding")?)?;
        let checked = engine.track_funding(funding.to_byte_array())?;
        return Ok(json!({"scope":"synthetic-native real-Core component","funding":checked}));
    }
    if v["phase"] == "retained" {
        return Ok(
            json!({"possibly_exposed":engine.possibly_exposed(),"preimage_known":engine.observed_preimage().is_some(),"synthetic_reveal_before":synthetic_reveal_before}),
        );
    }
    if v["phase"] == "observe-only" {
        // Synthetic native terms only; measure the actual funded Bitcoin
        // observation without the separate preliminary preimage scan below.
        let started = std::time::Instant::now();
        let observation = engine.observe_abort()?;
        let observation_us = started.elapsed().as_micros();
        let checked = std::time::Instant::now();
        engine.check_abort_observation(&observation)?;
        return Ok(json!({
            "scope":"synthetic-native real-Core component",
            "observation":observation,
            "observe_abort_us":observation_us,
            "check_abort_observation_us":checked.elapsed().as_micros(),
            "attempt_count":engine.attempt_ids().len(),
        }));
    }
    if v["phase"] == "observe-create" || v["phase"] == "observe" {
        if v["phase"] == "observe-create" {
            let funding = bitcoin::Txid::from_str(v["funding_txid"].as_str().ok_or("funding")?)?;
            engine.track_funding(funding.to_byte_array())?;
        }
        let known = engine.scan_preimages()?.is_some();
        return Ok(
            json!({"possibly_exposed":engine.possibly_exposed(),"preimage_known":known,"observation":engine.observe_abort()?,"synthetic_reveal_before":synthetic_reveal_before}),
        );
    }
    let id = if v["phase"] == "prepare" {
        let funding = bitcoin::Txid::from_str(v["funding_txid"].as_str().ok_or("funding")?)?;
        engine.track_funding(funding.to_byte_array())?;
        let id = engine.prepare(
            ExternalAction::Refund {
                fee_coin: serde_json::from_value(v["fee_coin"].clone())?,
                fee_sats: v["fee_sats"].as_u64().ok_or("fee")?,
            },
            None,
        )?;
        engine.sign_original(id, None, None)?;
        id
    } else {
        let bytes = hex::decode(v["attempt_id"].as_str().ok_or("attempt")?)?;
        bytes.try_into().map_err(|_| "attempt")?
    };
    if v["phase"] == "replace" {
        let next = engine.prepare_replacement(id, v["fee_sats"].as_u64().ok_or("fee")?, None)?;
        engine.sign_original(next, None, None)?;
        return Ok(
            json!({"scope":"synthetic-native real-Core component","attempt_id":hex::encode(next)}),
        );
    }
    if v["phase"] == "submit" {
        let result = engine.submit_original(id, None);
        return Ok(
            json!({"scope":"synthetic-native real-Core component","accepted_result":result.is_ok(),"attempt_id":hex::encode(id),"transaction":result.ok().map(hex::encode)}),
        );
    }
    if v["phase"] == "query" {
        return Ok(
            json!({"scope":"synthetic-native real-Core component","charge":engine.query_original(id)?,"accounting":engine.accounting(FeeClass::Refund)?,"observation":engine.observe_abort()?}),
        );
    }
    Ok(json!({"scope":"synthetic-native real-Core component","attempt_id":hex::encode(id)}))
}
use bitcoin::hashes::Hash;
use std::str::FromStr;
fn main() {
    let mut input = String::new();
    if io::stdin()
        .take(16 * 1024 * 1024 + 1)
        .read_to_string(&mut input)
        .is_err()
        || input.len() > 16 * 1024 * 1024
    {
        std::process::exit(2)
    };
    match serde_json::from_str(&input)
        .map_err(|_| ())
        .and_then(|v| run(v).map_err(|_| ()))
    {
        Ok(v) => println!("{v}"),
        Err(_) => {
            eprintln!("bitcoin adapter request rejected");
            std::process::exit(1)
        }
    }
}
