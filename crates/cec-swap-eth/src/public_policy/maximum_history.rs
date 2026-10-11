//! Fresh, owner-private signed fixtures. Every retained version passes the
//! production exact signature, allocation, replacement and nonce checks.
use super::*;
use std::{fs, io::Write, os::unix::fs::OpenOptionsExt, path::Path, process::Command};

pub(crate) fn install(root: &Path, f: &mut Fixture) -> Hash {
    let signer = std::path::PathBuf::from(
        std::env::var_os("CEC_PUBLIC_VECTOR_SIGNER").expect("FROZEN_VECTOR_SIGNER_REQUIRED"),
    );
    assert!(signer.is_absolute());
    assert!(fs::symlink_metadata(&signer).unwrap().is_file());
    let address = f.recovery.account.address;
    let id = f.recovery.terms.id(SEPOLIA, f.recovery.pins.escrow);
    // Each second allocation follows a retained failed canonical receipt.
    // Leave the final claim unmined for independently public retirement.
    let actions = [
        Action::WithdrawExternal {
            destination: address,
        },
        Action::WithdrawExternal {
            destination: address,
        },
        Action::ClaimExternal,
        Action::ClaimExternal,
    ];
    let mut requests = Vec::new();
    for (nonce, action) in actions.iter().enumerate() {
        let (input, gas) = match action {
            Action::ClaimExternal => (claim_calldata(id, &[11; 32]).unwrap(), GAS[1]),
            Action::WithdrawExternal { destination } => {
                (withdraw_calldata(id, *destination), GAS[3])
            }
            _ => unreachable!(),
        };
        let (mut fee, mut priority) = (2_000_000_000u128, 1_000_000_000u128);
        for _ in 0..4 {
            let plan = TransactionPlan {
                chain: SEPOLIA,
                signer: address,
                to: f.recovery.pins.escrow,
                value: 0,
                nonce: nonce as u64,
                calldata_digest: digest(&input),
                gas,
                max_fee: fee,
                priority_fee: priority,
                l1_fee_cap: 0,
            };
            requests.push(json!({"plan":plan,"input":input}));
            fee = (fee * 1125).div_ceil(1000);
            priority = (priority * 1125).div_ceil(1000);
        }
    }
    let request = root.join("private-signature-request.json");
    let output = root.join("private-signature-output.json");
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&request)
        .unwrap();
    let request_bytes = zeroize::Zeroizing::new(
        serde_json::to_vec(&json!({
            "key":f.recovery.key.as_ref().unwrap().as_bytes(), "plans":requests
        }))
        .unwrap(),
    );
    file.write_all(&request_bytes).unwrap();
    file.sync_all().unwrap();
    drop(file);
    let result = Command::new(&signer)
        .arg("transaction::tests::emit_public_policy_signature_vectors")
        .arg("--exact")
        .env("CEC_PUBLIC_VECTOR_REQUEST", &request)
        .env("CEC_PUBLIC_VECTOR_OUTPUT", &output)
        .output()
        .unwrap();
    assert!(result.status.success(), "PUBLIC_VECTOR_SIGNER_FAILED");
    let raw = zeroize::Zeroizing::new(fs::read(&output).unwrap());
    let result: Value = serde_json::from_slice(&raw).unwrap();
    let rows = result["plans"].as_array().unwrap();
    assert_eq!(rows.len(), 16);
    let balance = f.rpc.0.lock().unwrap().balance;
    let mut account = f.recovery.account.clone();
    let mut receipts = BTreeMap::new();
    let mut last = [0; 32];
    for (nonce, action) in actions.iter().enumerate() {
        let mut previous = None;
        for version in 0..4 {
            let row = &rows[nonce * 4 + version];
            let plan: TransactionPlan = serde_json::from_value(row["plan"].clone()).unwrap();
            let input: Vec<u8> = serde_json::from_value(row["input"].clone()).unwrap();
            let signed: Vec<u8> = serde_json::from_value(row["signed"].clone()).unwrap();
            cec_swap_base::transaction::verify_signed(&signed, &plan, &input).unwrap();
            let intent = digest(
                &[
                    b"l22-max-role-history".as_slice(),
                    &[nonce as u8, version as u8],
                ]
                .concat(),
            );
            let replacement_of = previous.and_then(|old| {
                account
                    .prepared
                    .get(&hex::encode(old))
                    .and_then(PublicPreparation::transaction)
            });
            let now = T0 + 60 * version as u64;
            let p = PublicPreparation {
                intent,
                action: *action,
                plan,
                input,
                signed: Some(signed),
                replacement_of,
                created_at: T0,
                last_replacement_at: now,
                broadcast_attempts: 1,
                possible_exposure: *action == Action::ClaimExternal,
                retirement: false,
                receipt: None,
                historical_receipts: vec![],
                finalized: false,
            };
            if let Some(old) = previous {
                account.replace(old, p, balance, now, false).unwrap();
            } else {
                account.allocate(p, balance).unwrap();
            }
            previous = Some(intent);
        }
        last = previous.unwrap();
        let p = &account.prepared[&hex::encode(last)];
        let tx = p.transaction().unwrap();
        let tx_json = json!({"hash":hx(&tx),"from":hx(&address),"to":hx(&p.plan.to),"input":hx(&p.input),"value":"0x0","nonce":format!("0x{nonce:x}"),"gas":format!("0x{:x}",p.plan.gas),"maxFeePerGas":format!("0x{:x}",p.plan.max_fee),"maxPriorityFeePerGas":format!("0x{:x}",p.plan.priority_fee),"chainId":format!("0x{SEPOLIA:x}"),"blockHash":if nonce<3 {json!(hx(&header(1).hash))} else {Value::Null}});
        f.rpc
            .0
            .lock()
            .unwrap()
            .transactions
            .insert(hx(&tx), tx_json.clone());
        if nonce < 3 {
            // Provider fixture facts only, never real inclusion/payment claims.
            let receipt = ReceiptCertificate {
                transaction: tx,
                block: header(1),
                success: false,
                gas_used: 21000,
                effective_gas_price: 1_000_000_000,
                logs: vec![],
            };
            receipts.insert(tx, receipt);
            f.rpc.0.lock().unwrap().receipts.insert(hx(&tx),json!({"transactionHash":hx(&tx),"blockNumber":"0x1","blockHash":hx(&header(1).hash),"status":"0x0","gasUsed":"0x5208","effectiveGasPrice":"0x3b9aca00","logs":[]}));
            account
                .synchronize(
                    nonce as u64 + 1,
                    nonce as u64 + 1,
                    nonce as u64 + 1,
                    receipts.clone(),
                    vec![],
                )
                .unwrap();
        } else {
            let mut rpc = f.rpc.0.lock().unwrap();
            rpc.pool = json!({"pending":{"3":tx_json},"queued":{}});
            rpc.pending_transactions = vec![tx_json];
            rpc.nonce = 3;
            rpc.finalized_nonce = 3;
            rpc.pending_nonce = 4;
            account
                .synchronize(3, 3, 4, receipts.clone(), vec![tx])
                .unwrap();
        }
    }
    account.validate_restore().unwrap();
    assert_eq!(account.prepared.len(), 16);
    assert_eq!(
        account
            .prepared
            .values()
            .map(|p| p.plan.nonce)
            .collect::<std::collections::BTreeSet<_>>()
            .len(),
        4
    );
    f.recovery.account = account;
    last
}
