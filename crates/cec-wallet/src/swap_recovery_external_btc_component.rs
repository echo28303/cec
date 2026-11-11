use cec_swap_btc::{
    bitcoin::{self, Network, hashes::Hash, secp256k1::SecretKey},
    *,
};
use serde_json::{Value, json};
use std::str::FromStr;
pub(super) fn execute(v: &Value) -> std::result::Result<Value, Box<dyn std::error::Error>> {
    let signer = v["key"]
        .as_str()
        .map(|s| -> std::result::Result<_, Box<dyn std::error::Error>> {
            Ok(SoftwareSigner::new(SecretKey::from_slice(&hex::decode(
                s,
            )?)?))
        })
        .transpose()?;
    use cec_swap_btc::nam::*;
    use cec_swap_core::nam_terms::*;
    use ed25519_dalek::SigningKey;
    let selected: SelectedLocalPolicy = serde_json::from_value(v["policy"].clone())?;
    if v["phase"] == "service-preflight" {
        let rpc = rpc::CoreRpc {
            bitcoin_cli: selected.bitcoin_cli.clone(),
            datadir: selected.datadir.clone(),
            port: selected.port,
        };
        LocalNamAdapter::verify_selected_service(&rpc, &selected)?;
        return Ok(
            json!({"selected_service_verified":true,"scope":"Core provenance and transport only; no native or trade authority"}),
        );
    }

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
    let mut terms = Terms {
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
    if !v["approved_terms"].is_null() {
        terms = serde_json::from_value(v["approved_terms"].clone())?;
    }
    if v["phase"] == "fixture" {
        return Ok(serde_json::to_value(terms)?);
    }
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
            rpc, &signed, &expected, &ctx, selected, signer, directory, keyring,
        )?
    } else if v["relocated"] == true {
        LocalNamAdapter::open_relocated(
            rpc, &signed, &expected, &ctx, selected, signer, directory, keyring,
        )?
    } else {
        LocalNamAdapter::open_retained(
            rpc, &signed, &expected, &ctx, selected, signer, directory, keyring,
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
        if v["sign_now"] == true {
            engine.sign_original(id, None, None)?;
        }
        id
    } else {
        let bytes = hex::decode(v["attempt_id"].as_str().ok_or("attempt")?)?;
        bytes.try_into().map_err(|_| "attempt")?
    };
    if v["phase"] == "sign" {
        let transaction = engine.sign_original(id, None, None)?;
        return Ok(json!({"attempt_id":hex::encode(id),"transaction":hex::encode(transaction)}));
    }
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
