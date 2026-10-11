//! Per-swap external accounting from actual canonical transaction/state bytes.
//! Never use aggregate miner-wallet balances as swap payment evidence.
use super::*;
use bitcoin::{Amount, Denomination, Transaction};
use cec_swap_base::BaseRpc;
use cec_swap_core::engine::Status;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    stage: String,
    funding_locator: Option<Vec<u8>>,
    #[serde(default)]
    resolution_locator: Option<Vec<u8>>,
    #[serde(default)]
    withdrawal_locator: Option<Vec<u8>>,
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
        LegState::Claimed { locator, .. }
        | LegState::Refunded { locator, .. }
        | LegState::WithdrawalCredit { locator, .. } => Some(locator),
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
        "credit" => c.pair == "eth" && matches!(status.external, LegState::WithdrawalCredit { .. }),
        "claimed" => matches!(status.external, LegState::Claimed { .. }),
        "refunded" => matches!(status.external, LegState::Refunded { .. }),
        "reorged" => c.pair == "base" && matches!(status.external, LegState::Reorged { .. }),
        _ => false,
    };
    check(expected, "SWAP_LAB_EXTERNAL_ACCOUNTING_STATE")?;
    if c.pair == "btc" {
        btc(c, a, status, &input)
    } else if c.pair == "eth" {
        eth(c, a, status, &input)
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

fn eth(c: &ActorConfig, a: &Agreement, status: &Status, input: &Input) -> Result<Value> {
    let identity = c.eth_identity.as_ref().ok_or("SWAP_LAB_ETH_CONFIG")?;
    let rpc = cec_swap_eth::LocalRpc::new(c.eth_endpoint.ok_or("SWAP_LAB_ETH_CONFIG")?)?;
    let cursor = status
        .external_cursor
        .as_ref()
        .ok_or("SWAP_LAB_EXTERNAL_CURSOR")?;
    let head = rpc.canonical_header(cursor.height)?;
    check(
        head.hash == cursor.block_hash && head.timestamp == cursor.native_time,
        "SWAP_LAB_ETH_ACCOUNTING_CURSOR",
    )?;
    let terms = cec_swap_eth::Terms {
        funder: a.external_refund_destination.as_slice().try_into()?,
        recipient: a.external_claim_destination.as_slice().try_into()?,
        refund_recipient: a.external_refund_destination.as_slice().try_into()?,
        amount: a.external_gross,
        hashlock: a.hashlock,
        refund_at: a.external_expiry,
        nonce: a.nonce,
        offer: a.digest()?,
    };
    let swap = terms.id(identity.chain, identity.escrow);
    let record = cec_swap_eth::record(&rpc, identity, swap, head.hash)?;
    let totals = cec_swap_eth::accounting_at(&rpc, identity, head.hash)?;
    let at = json!({"blockHash":format!("0x{}",hex::encode(head.hash)),"requireCanonical":true});
    let credit = quantity(&rpc.call(
        "eth_call",
        json!([{
        "to":format!("0x{}",hex::encode(identity.escrow)),
        "data":format!("0x{}",hex::encode(cec_swap_eth::calldata("credits(bytes32)", &[swap])))
    },at]),
    )?)?;
    let state = match input.stage.as_str() {
        "before-fund" | "no-external" => 0,
        "funded" => 1,
        "credit" => match &status.external {
            LegState::WithdrawalCredit {
                beneficiary,
                amount,
                resolution,
                withdrawal,
                ..
            } => {
                let claim = *resolution == ExternalResolution::Claim;
                check(
                    *beneficiary
                        == if claim {
                            terms.recipient
                        } else {
                            terms.refund_recipient
                        }
                        && *amount == terms.amount
                        && *withdrawal == WithdrawalState::Unpaid,
                    "SWAP_LAB_ETH_UNPAID_CREDIT",
                )?;
                if claim { 2 } else { 3 }
            }
            _ => return Err("SWAP_LAB_ETH_UNPAID_CREDIT".into()),
        },
        "claimed" => 2,
        "refunded" => 3,
        _ => return Err("SWAP_LAB_EXTERNAL_ACCOUNTING_STAGE".into()),
    };
    check(
        record.state == state && (state == 0 || record.terms == terms),
        "SWAP_LAB_ETH_EXACT_TERMS",
    )?;
    check(
        credit
            == if input.stage == "credit" {
                terms.amount
            } else {
                0
            },
        "SWAP_LAB_ETH_EXACT_CREDIT",
    )?;
    check(
        (state != 1 || totals.active_liabilities >= terms.amount)
            && totals.unpaid_credits >= credit,
        "SWAP_LAB_ETH_LIABILITY_CONSERVATION",
    )?;
    // Global totals establish solvency; this swap's own record and receipts
    // establish principal. Donations and unrelated escrows are never payments.
    let mut fees = Vec::new();
    let mut payment_recipient = None;
    let mut receipt = |locator: &[u8],
                       payer: [u8; 20],
                       cap: u128,
                       label: &str,
                       value: u128|
     -> Result<()> {
        let hash: [u8; 32] = locator.try_into()?;
        let r = rpc.receipt(hash)?;
        check(
            r.block.number <= head.number && head.number - r.block.number <= 8192,
            "SWAP_LAB_ETH_RECEIPT_BOUND",
        )?;
        let mut ancestor = head.clone();
        while ancestor.number > r.block.number {
            let previous = rpc.header(ancestor.parent)?;
            check(
                previous.number.checked_add(1) == Some(ancestor.number)
                    && previous.hash == ancestor.parent
                    && previous.timestamp <= ancestor.timestamp,
                "SWAP_LAB_ETH_RECEIPT_ANCESTRY",
            )?;
            ancestor = previous;
        }
        check(
            r.success
                && r.transaction == hash
                && ancestor == r.block
                && rpc.canonical_header(r.block.number)? == r.block,
            "SWAP_LAB_CANONICAL_GAS_RECEIPT",
        )?;
        let txid = format!("0x{}", hex::encode(hash));
        let tx = rpc.call("eth_getTransactionByHash", json!([txid]))?;
        check(
            tx["from"] == format!("0x{}", hex::encode(payer))
                && tx["to"] == format!("0x{}", hex::encode(identity.escrow))
                && quantity(&tx["value"])? == value
                && tx["blockHash"] == format!("0x{}", hex::encode(r.block.hash)),
            "SWAP_LAB_ETH_TRANSACTION_PRINCIPAL",
        )?;
        if label == "fund" {
            check(
                tx["input"] == format!("0x{}", hex::encode(terms.fund_calldata())),
                "SWAP_LAB_ETH_EXACT_FUNDING_CALL",
            )?;
            let (topics, data) = terms.funding_event(identity.chain, identity.escrow);
            check(
                r.logs
                    .iter()
                    .filter(|l| {
                        l.address == identity.escrow && l.topics == topics && l.data == data
                    })
                    .count()
                    == 1,
                "SWAP_LAB_ETH_FUNDING_EVENT",
            )?;
        } else if label == "claim" || label == "refund" {
            let topic = cec_swap_eth::code_hash(if label == "claim" {
                b"Claimed(bytes32,bytes32)".as_slice()
            } else {
                b"Refunded(bytes32)".as_slice()
            });
            let matching: Vec<_> = r
                .logs
                .iter()
                .filter(|l| l.address == identity.escrow && l.topics == vec![topic, swap])
                .collect();
            check(matching.len() == 1, "SWAP_LAB_ETH_EXACT_RESOLUTION_EVENT")?;
            check(
                if label == "claim" {
                    cec_swap_eth::hash_secret(&matching[0].data)? == terms.hashlock
                } else {
                    matching[0].data.is_empty()
                },
                "SWAP_LAB_ETH_EXACT_RESOLUTION_DATA",
            )?;
        } else if label == "withdraw" {
            let calldata = hex::decode(
                tx["input"]
                    .as_str()
                    .and_then(|v| v.strip_prefix("0x"))
                    .ok_or("SWAP_LAB_ETH_WITHDRAWAL_CALL")?,
            )?;
            let destination = eth_withdrawal_destination(&calldata, swap, payer, identity.escrow)?;
            check(
                r.logs
                    .iter()
                    .filter(|log| {
                        eth_payment_event(
                            log,
                            identity.escrow,
                            swap,
                            payer,
                            destination,
                            terms.amount,
                        )
                    })
                    .count()
                    == 1,
                "SWAP_LAB_ETH_EXACT_PAYMENT_EVENT",
            )?;
            payment_recipient = Some(destination);
        }
        let metadata = rpc.call("eth_getTransactionReceipt", json!([txid]))?;
        check(
            metadata["transactionHash"] == txid
                && metadata["blockHash"] == format!("0x{}", hex::encode(r.block.hash))
                && quantity(&metadata["blockNumber"])? == u128::from(r.block.number)
                && metadata["status"] == "0x1",
            "SWAP_LAB_ETH_GAS_RECEIPT_IDENTITY",
        )?;
        let gas = quantity(&metadata["gasUsed"])?;
        let price = quantity(&metadata["effectiveGasPrice"])?;
        let charged = gas
            .checked_mul(price)
            .ok_or("SWAP_LAB_EXTERNAL_ACCOUNTING_OVERFLOW")?;
        check(gas > 0 && charged <= cap, "SWAP_LAB_REALIZED_GAS_CAP")?;
        fees.push(json!({"effect":label,"transaction":txid,"payer":format!("0x{}",hex::encode(payer)),
            "gas_used":gas.to_string(),"effective_gas_price":price.to_string(),"charged_wei":charged.to_string(),
            "native_value_wei":value.to_string()}));
        Ok(())
    };
    if let Some(funding) = &input.funding_locator {
        receipt(
            funding,
            terms.funder,
            a.fees.external_funding_max,
            "fund",
            terms.amount,
        )?;
    } else {
        check(state == 0, "SWAP_LAB_ETH_FUNDING_RECEIPT_REQUIRED")?;
    }
    if state >= 2 {
        let claimed = state == 2;
        let owner = if claimed {
            terms.recipient
        } else {
            terms.refund_recipient
        };
        receipt(
            input
                .resolution_locator
                .as_deref()
                .ok_or("SWAP_LAB_ETH_RESOLUTION_RECEIPT")?,
            owner,
            if claimed {
                a.fees.external_claim_max
            } else {
                a.fees.external_refund_max
            },
            if claimed { "claim" } else { "refund" },
            0,
        )?;
        if input.stage != "credit" {
            let withdrawal = input
                .withdrawal_locator
                .as_deref()
                .ok_or("SWAP_LAB_ETH_WITHDRAWAL_RECEIPT")?;
            check(
                locator(&status.external) == Some(withdrawal),
                "SWAP_LAB_ETH_WITHDRAWAL_LOCATOR",
            )?;
            receipt(
                withdrawal,
                owner,
                a.fees.external_withdrawal_max,
                "withdraw",
                0,
            )?;
        }
    }
    check(
        rpc.canonical_header(head.number)? == head,
        "SWAP_LAB_ETH_ACCOUNTING_HEAD_CHANGED",
    )?;
    Ok(
        json!({"stage":input.stage,"swap_id":hex::encode(swap),"block_hash":hex::encode(head.hash),
        "block_height":head.number,"principal_wei":terms.amount.to_string(),
        "swap_active_escrow_wei":if state == 1 {terms.amount} else {0}.to_string(),
        "swap_unpaid_credit_wei":credit.to_string(),
        "cec_party_payment_wei":if input.stage == "claimed" && payment_recipient == Some(terms.recipient) {terms.amount} else {0}.to_string(),
        "external_party_refund_wei":if input.stage == "refunded" && payment_recipient == Some(terms.refund_recipient) {terms.amount} else {0}.to_string(),
        "actual_eth_recipient":payment_recipient.map(|address|format!("0x{}",hex::encode(address))),
        "actual_eth_payment_wei":if payment_recipient.is_some() {terms.amount} else {0}.to_string(),
        "contract_balance_wei":totals.balance.to_string(),"active_liabilities_wei":totals.active_liabilities.to_string(),
        "total_credits_wei":totals.unpaid_credits.to_string(),"unallocated_donations_wei":totals.donations.to_string(),
        "receipts":fees,"assurance":"SYNTHETIC_LOCAL_ONLY","scope":"EXACT_SWAP_CANONICAL_RECEIPTS_STATE_AND_WITHDRAWAL_EVENT"}),
    )
}

fn eth_withdrawal_destination(
    input: &[u8],
    swap: [u8; 32],
    beneficiary: [u8; 20],
    escrow: [u8; 20],
) -> Result<[u8; 20]> {
    let destination = if input == cec_swap_eth::calldata("withdraw(bytes32)", &[swap]) {
        beneficiary
    } else {
        check(input.len() == 68, "SWAP_LAB_ETH_WITHDRAWAL_CALL")?;
        check(input[36..48] == [0u8; 12], "SWAP_LAB_ETH_WITHDRAWAL_CALL")?;
        let destination: [u8; 20] = input[48..68].try_into()?;
        check(
            input == cec_swap_eth::withdraw_calldata(swap, destination),
            "SWAP_LAB_ETH_WITHDRAWAL_CALL",
        )?;
        destination
    };
    check(
        destination != [0u8; 20] && destination != escrow,
        "SWAP_LAB_ETH_WITHDRAWAL_DESTINATION",
    )?;
    Ok(destination)
}

fn eth_payment_event(
    log: &cec_swap_eth::Log,
    escrow: [u8; 20],
    swap: [u8; 32],
    beneficiary: [u8; 20],
    destination: [u8; 20],
    amount: u128,
) -> bool {
    let mut beneficiary_word = [0u8; 32];
    beneficiary_word[12..].copy_from_slice(&beneficiary);
    let mut destination_word = [0u8; 32];
    destination_word[12..].copy_from_slice(&destination);
    let mut amount_word = [0u8; 32];
    amount_word[16..].copy_from_slice(&amount.to_be_bytes());
    log.address == escrow
        && log.topics
            == vec![
                cec_swap_eth::code_hash(b"Withdrawn(bytes32,address,address,uint256)"),
                swap,
                beneficiary_word,
                destination_word,
            ]
        && log.data == amount_word
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eth_withdrawal_destination_is_bound_to_exact_actual_calldata() {
        let (swap, owner, alternate, escrow) = ([1; 32], [2; 20], [3; 20], [4; 20]);
        let own = cec_swap_eth::calldata("withdraw(bytes32)", &[swap]);
        let alt = cec_swap_eth::withdraw_calldata(swap, alternate);
        assert_eq!(
            eth_withdrawal_destination(&own, swap, owner, escrow).unwrap(),
            owner
        );
        assert_eq!(
            eth_withdrawal_destination(&alt, swap, owner, escrow).unwrap(),
            alternate
        );
        let mut padded = alt.clone();
        padded[36] = 1;
        let mut selector = alt.clone();
        selector[0] ^= 1;
        let mut trailing = alt.clone();
        trailing.push(0);
        for bad in [
            padded,
            selector,
            trailing,
            alt[..67].to_vec(),
            cec_swap_eth::withdraw_calldata([9; 32], alternate),
            cec_swap_eth::withdraw_calldata(swap, [0; 20]),
            cec_swap_eth::withdraw_calldata(swap, escrow),
        ] {
            assert!(eth_withdrawal_destination(&bad, swap, owner, escrow).is_err());
        }
    }

    #[test]
    fn eth_payment_event_binds_actual_destination_beneficiary_amount_and_swap() {
        let (swap, owner, alternate, escrow) = ([1; 32], [2; 20], [3; 20], [4; 20]);
        let mut beneficiary = [0; 32];
        beneficiary[12..].copy_from_slice(&owner);
        let mut destination = [0; 32];
        destination[12..].copy_from_slice(&alternate);
        let mut amount = [0; 32];
        amount[16..].copy_from_slice(&10u128.pow(18).to_be_bytes());
        let mut log = cec_swap_eth::Log {
            address: escrow,
            topics: vec![
                cec_swap_eth::code_hash(b"Withdrawn(bytes32,address,address,uint256)"),
                swap,
                beneficiary,
                destination,
            ],
            data: amount.to_vec(),
        };
        assert!(eth_payment_event(
            &log,
            escrow,
            swap,
            owner,
            alternate,
            10u128.pow(18)
        ));
        assert!(!eth_payment_event(
            &log,
            escrow,
            swap,
            owner,
            owner,
            10u128.pow(18)
        ));
        assert!(!eth_payment_event(
            &log,
            escrow,
            swap,
            alternate,
            alternate,
            10u128.pow(18)
        ));
        assert!(!eth_payment_event(
            &log,
            escrow,
            [9; 32],
            owner,
            alternate,
            10u128.pow(18)
        ));
        assert!(!eth_payment_event(
            &log,
            [9; 20],
            swap,
            owner,
            alternate,
            10u128.pow(18)
        ));
        assert!(!eth_payment_event(
            &log,
            escrow,
            swap,
            owner,
            alternate,
            10u128.pow(18) - 1
        ));
        log.topics.push([0; 32]);
        assert!(!eth_payment_event(
            &log,
            escrow,
            swap,
            owner,
            alternate,
            10u128.pow(18)
        ));
    }
}
