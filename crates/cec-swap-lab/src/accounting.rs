//! Per-swap external accounting from actual canonical transaction/state bytes.
//! Never use aggregate miner-wallet balances as swap payment evidence.
use super::*;
use bitcoin::{Amount, Denomination, Transaction};
use cec_swap_core::engine::Status;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    stage: String,
    funding_locator: Option<Vec<u8>>,
}

fn raw(rpc: &cec_swap_btc::rpc::CoreRpc, id: &str) -> Result<(Transaction, Value)> {
    let value = rpc.call("getrawtransaction", &[id.to_owned(), "true".into()], None)?;
    let encoded = value["hex"]
        .as_str()
        .ok_or("SWAP_LAB_EXTERNAL_TRANSACTION")?;
    check(
        encoded.len() <= 2 * 1024 * 1024,
        "SWAP_LAB_EXTERNAL_TRANSACTION_BOUND",
    )?;
    let tx: Transaction = bitcoin::consensus::deserialize(&hex::decode(encoded)?)?;
    check(
        tx.compute_txid().to_string() == id,
        "SWAP_LAB_EXTERNAL_TRANSACTION_ID",
    )?;
    Ok((tx, value))
}
fn amount(v: &Value) -> Result<u64> {
    Ok(Amount::from_str_in(&v.to_string(), Denomination::Bitcoin)?.to_sat())
}
fn quantity(v: &Value) -> Result<u128> {
    Ok(u128::from_str_radix(
        v.as_str()
            .ok_or("SWAP_LAB_EXTERNAL_QUANTITY")?
            .strip_prefix("0x")
            .ok_or("SWAP_LAB_EXTERNAL_QUANTITY")?,
        16,
    )?)
}
fn locator(state: &LegState) -> Option<&[u8]> {
    match state {
        LegState::Funded(f) => Some(&f.locator),
        LegState::Claimed { locator, .. } | LegState::Refunded { locator, .. } => Some(locator),
        _ => None,
    }
}
pub(super) fn snapshot(
    c: &ActorConfig,
    a: &Agreement,
    status: &Status,
    path: &Path,
) -> Result<Value> {
    let input: Input = read(path)?;
    let expected = match input.stage.as_str() {
        "before-fund" | "no-external" => matches!(status.external, LegState::Unfunded),
        "funded" => matches!(status.external, LegState::Funded(_)),
        "claimed" => matches!(status.external, LegState::Claimed { .. }),
        "refunded" => matches!(status.external, LegState::Refunded { .. }),
        "reorged" => c.pair == "base" && matches!(status.external, LegState::Reorged { .. }),
        _ => false,
    };
    check(expected, "SWAP_LAB_EXTERNAL_ACCOUNTING_STATE")?;
    if c.pair == "btc" {
        btc(c, a, status, &input)
    } else {
        base(c, a, status, &input)
    }
}
fn btc(c: &ActorConfig, a: &Agreement, status: &Status, input: &Input) -> Result<Value> {
    let peers: [PublicActor; 2] = read(&c.run.join("swap-peers.json"))?;
    let script = escrow(a, &peers)?.script_pubkey()?;
    let rpc = c.core()?;
    let utxos = rpc.call(
        "scantxoutset",
        &[
            "start".into(),
            json!([{"desc":format!("raw({})",hex::encode(script.as_bytes()))}]).to_string(),
        ],
        None,
    )?;
    check(utxos["success"] == true, "SWAP_LAB_EXTERNAL_UTXO_SCAN")?;
    let unspent = utxos["unspents"]
        .as_array()
        .ok_or("SWAP_LAB_EXTERNAL_UTXO_SCAN")?;
    if input.funding_locator.is_none() {
        check(unspent.is_empty(), "SWAP_LAB_UNEXPECTED_EXTERNAL_FUNDING")?;
        return Ok(
            json!({"stage":input.stage,"scope":"actual swap-script UTXO scan","escrow_sat":0,
            "funding_fee_sat":0,"settlement_fee_sat":0,"cec_party_credit_sat":0,"external_party_debit_sat":0}),
        );
    }
    let funding_id = std::str::from_utf8(input.funding_locator.as_ref().unwrap())?;
    let (funding, fund_raw) = raw(&rpc, funding_id)?;
    check(
        fund_raw["confirmations"].as_u64().unwrap_or(0) >= u64::from(c.confirmations),
        "SWAP_LAB_FUNDING_CONFIRMATIONS",
    )?;
    let mut input_sum = 0u64;
    for vin in &funding.input {
        let (previous, metadata) = raw(&rpc, &vin.previous_output.txid.to_string())?;
        let confirmations = metadata["confirmations"].as_u64().unwrap_or(0);
        check(
            confirmations > 0 && (!previous.is_coinbase() || confirmations >= 100),
            "SWAP_LAB_FUNDING_INPUT_MATURITY",
        )?;
        let output = previous
            .output
            .get(vin.previous_output.vout as usize)
            .ok_or("SWAP_LAB_FUNDING_OUTPOINT")?;
        let address =
            bitcoin::Address::from_script(&output.script_pubkey, bitcoin::Network::Regtest)?;
        check(
            rpc.call("getaddressinfo", &[address.to_string()], Some("funder"))?["ismine"] == true,
            "SWAP_LAB_FUNDING_INPUT_AUTHORITY",
        )?;
        input_sum = input_sum
            .checked_add(output.value.to_sat())
            .ok_or("SWAP_LAB_EXTERNAL_ACCOUNTING_OVERFLOW")?;
    }
    let matches: Vec<_> = funding
        .output
        .iter()
        .enumerate()
        .filter(|(_, o)| o.script_pubkey == script)
        .collect();
    check(matches.len() == 1, "SWAP_LAB_EXACT_FUNDING_OUTPOINT")?;
    let (vout, locked) = matches[0];
    check(
        u128::from(locked.value.to_sat()) == a.external_gross,
        "SWAP_LAB_EXACT_FUNDING_AMOUNT",
    )?;
    let output_sum: u64 = funding.output.iter().map(|o| o.value.to_sat()).sum();
    let funding_fee = input_sum
        .checked_sub(output_sum)
        .ok_or("SWAP_LAB_EXTERNAL_ACCOUNTING_OVERFLOW")?;
    check(
        funding_fee == 1000 && u128::from(funding_fee) <= a.fees.external_funding_max,
        "SWAP_LAB_FUNDING_FEE",
    )?;
    for output in &funding.output {
        if output.script_pubkey != script {
            let address =
                bitcoin::Address::from_script(&output.script_pubkey, bitcoin::Network::Regtest)?;
            check(
                rpc.call("getaddressinfo", &[address.to_string()], Some("funder"))?["ismine"]
                    == true,
                "SWAP_LAB_EXACT_FUNDING_CHANGE",
            )?;
        }
    }
    if input.stage == "funded" {
        check(
            unspent.len() == 1
                && unspent[0]["txid"] == funding_id
                && unspent[0]["vout"].as_u64() == Some(vout as u64)
                && amount(&unspent[0]["amount"])? == locked.value.to_sat(),
            "SWAP_LAB_CANONICAL_ESCROW_OUTPOINT",
        )?;
        return Ok(
            json!({"stage":input.stage,"funding_transaction":funding_id,"funding_vout":vout,
            "funding_inputs_sat":input_sum,"funding_outputs_sat":output_sum,"funding_fee_sat":funding_fee,
            "escrow_sat":locked.value.to_sat(),"external_party_debit_sat":locked.value.to_sat()+funding_fee,
            "cec_party_credit_sat":0,"settlement_fee_sat":0}),
        );
    }
    check(unspent.is_empty(), "SWAP_LAB_ESCROW_NOT_CONSUMED")?;
    let settlement_id =
        std::str::from_utf8(locator(&status.external).ok_or("SWAP_LAB_SETTLEMENT_LOCATOR")?)?;
    let (settlement, settled_raw) = raw(&rpc, settlement_id)?;
    check(
        settled_raw["confirmations"].as_u64().unwrap_or(0) >= u64::from(c.confirmations),
        "SWAP_LAB_SETTLEMENT_CONFIRMATIONS",
    )?;
    check(
        settlement.input.len() == 1
            && settlement.input[0].previous_output.txid == funding.compute_txid()
            && settlement.input[0].previous_output.vout == vout as u32,
        "SWAP_LAB_EXACT_SETTLEMENT_INPUT",
    )?;
    let claimed = input.stage == "claimed";
    let destination = if claimed {
        &a.external_claim_destination
    } else {
        &a.external_refund_destination
    };
    check(
        settlement.output.len() == 1
            && settlement.output[0].script_pubkey.as_bytes() == destination,
        "SWAP_LAB_EXACT_SETTLEMENT_PAYEE",
    )?;
    let receive = settlement.output[0].value.to_sat();
    let fee = locked
        .value
        .to_sat()
        .checked_sub(receive)
        .ok_or("SWAP_LAB_EXTERNAL_ACCOUNTING_OVERFLOW")?;
    let cap = if claimed {
        a.fees.external_claim_max
    } else {
        a.fees.external_refund_max
    };
    check(
        fee == 1000 && u128::from(fee) <= cap && u128::from(receive) >= a.external_min_receive,
        "SWAP_LAB_SETTLEMENT_FEE",
    )?;
    Ok(
        json!({"stage":input.stage,"funding_transaction":funding_id,"funding_vout":vout,"settlement_transaction":settlement_id,
        "funding_inputs_sat":input_sum,"funding_outputs_sat":output_sum,"funding_fee_sat":funding_fee,
        "settlement_fee_sat":fee,"actual_payee_script":hex::encode(destination),"actual_receive_sat":receive,"escrow_sat":0,
        "external_party_debit_sat":locked.value.to_sat()+funding_fee,
        "cec_party_credit_sat":if claimed {receive}else{0},"external_party_refund_sat":if claimed {0}else{receive}}),
    )
}
fn base(c: &ActorConfig, a: &Agreement, status: &Status, input: &Input) -> Result<Value> {
    let identity = c.base_identity.as_ref().ok_or("SWAP_LAB_BASE_CONFIG")?;
    let rpc =
        cec_swap_base::local_rpc::LocalRpc::new(c.base_endpoint.ok_or("SWAP_LAB_BASE_CONFIG")?)?;
    let cursor = status
        .external_cursor
        .as_ref()
        .ok_or("SWAP_LAB_EXTERNAL_CURSOR")?;
    let at =
        json!({"blockHash":format!("0x{}",hex::encode(cursor.block_hash)),"requireCanonical":true});
    let claim: [u8; 20] = a.external_claim_destination.as_slice().try_into()?;
    let refund: [u8; 20] = a.external_refund_destination.as_slice().try_into()?;
    let call = |to: [u8; 20], data: Vec<u8>| -> Result<u128> {
        quantity(&rpc.call("eth_call",json!([{"to":format!("0x{}",hex::encode(to)),"data":format!("0x{}",hex::encode(data))},at]))?)
    };
    let balance = |address: [u8; 20]| -> Result<u128> {
        let mut word = [0; 32];
        word[12..].copy_from_slice(&address);
        call(
            identity.token,
            cec_swap_base::calldata("balanceOf(address)", &[word]),
        )
    };
    let ca = balance(claim)?;
    let cb = balance(refund)?;
    let escrow = balance(identity.escrow)?;
    let liabilities = call(
        identity.escrow,
        cec_swap_base::calldata("liabilities()", &[]),
    )?;
    let gross = a.external_gross;
    let expected = match input.stage.as_str() {
        "before-fund" | "no-external" | "reorged" => (0, gross, 0, 0),
        "funded" => (0, 0, gross, gross),
        "claimed" => (gross, 0, 0, 0),
        "refunded" => (0, gross, 0, 0),
        _ => return Err("SWAP_LAB_EXTERNAL_ACCOUNTING_STAGE".into()),
    };
    check(
        (ca, cb, escrow, liabilities) == expected,
        "SWAP_LAB_EXACT_USDC_ACCOUNTING",
    )?;
    let eth = |address: [u8; 20]| -> Result<u128> {
        quantity(&rpc.call(
            "eth_getBalance",
            json!([format!("0x{}", hex::encode(address)), at]),
        )?)
    };
    let mut fees = Vec::new();
    let mut receipt = |locator: &[u8], payer: [u8; 20], cap: u128, label: &str| -> Result<()> {
        check(locator.len() == 32, "SWAP_LAB_EXTERNAL_TRANSACTION_ID")?;
        let id = format!("0x{}", hex::encode(locator));
        let r = rpc.call("eth_getTransactionReceipt", json!([id]))?;
        let block = rpc.call("eth_getBlockByNumber", json!([r["blockNumber"], false]))?;
        check(
            r["status"] == "0x1"
                && r["from"] == format!("0x{}", hex::encode(payer))
                && r["blockHash"] == block["hash"]
                && quantity(&r["blockNumber"])? <= u128::from(cursor.height),
            "SWAP_LAB_CANONICAL_GAS_RECEIPT",
        )?;
        let gas = quantity(&r["gasUsed"])?;
        let price = quantity(&r["effectiveGasPrice"])?;
        let charged = gas
            .checked_mul(price)
            .ok_or("SWAP_LAB_EXTERNAL_ACCOUNTING_OVERFLOW")?;
        check(gas > 0 && charged <= cap, "SWAP_LAB_REALIZED_GAS_CAP")?;
        fees.push(json!({"effect":label,"transaction":id,"payer":format!("0x{}",hex::encode(payer)),
                        "gas_used":gas.to_string(),"effective_gas_price":price.to_string(),"charged_wei":charged.to_string()}));
        Ok(())
    };
    if let Some(funding) = &input.funding_locator {
        if input.stage == "reorged" {
            check(funding.len() == 32, "SWAP_LAB_EXTERNAL_TRANSACTION_ID")?;
            check(
                rpc.call(
                    "eth_getTransactionReceipt",
                    json!([format!("0x{}", hex::encode(funding))]),
                )?
                .is_null(),
                "SWAP_LAB_REORG_FUNDING_RECEIPT_PRESENT",
            )?;
        } else {
            receipt(funding, refund, a.fees.external_funding_max, "fund")?;
        }
    }
    if matches!(input.stage.as_str(), "claimed" | "refunded") {
        let claimed = input.stage == "claimed";
        receipt(
            locator(&status.external).ok_or("SWAP_LAB_SETTLEMENT_LOCATOR")?,
            if claimed { claim } else { refund },
            if claimed {
                a.fees.external_claim_max
            } else {
                a.fees.external_refund_max
            },
            if claimed { "claim" } else { "refund" },
        )?;
    }
    Ok(
        json!({"stage":input.stage,"block_hash":hex::encode(cursor.block_hash),"block_height":cursor.height,
        "cec_party_token":ca.to_string(),"external_party_token":cb.to_string(),"escrow_token":escrow.to_string(),
        "liabilities":liabilities.to_string(),"cec_party_eth_wei":eth(claim)?.to_string(),
        "external_party_eth_wei":eth(refund)?.to_string(),"receipts":fees,"assurance":"SYNTHETIC_LOCAL_ONLY"}),
    )
}
