//! Maintained actor route. The daemon retains the only native wallet lease.
use super::*;
use cec_swap_core::adapter::NativeCecLeg;
use cec_wallet::{
    runtime_ipc::{self, NativeBranch, TypedRuntimeCommand},
    swap_actor_client::{ActorCecWallet, actor_command_id},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct History {
    blocks: PathBuf,
    height: u64,
    #[serde(default)]
    ordinary_transaction: Option<String>,
    #[serde(default)]
    network_run: Option<PathBuf>,
}
fn replay(c: &ActorConfig, path: &Path) -> Result<cec_abci::observer::VerifiedReplay> {
    let input: History = read(path)?;
    let network = input.network_run.as_deref().unwrap_or(&c.run);
    let genesis = cec_lab::load_genesis(network)?;
    Ok(cec_abci::observer::VerifiedReplay::replay(
        &genesis,
        &network.join("bin/cec-engine-observer"),
        &network.join("engine-genesis.json"),
        &input.blocks,
        input.height,
    )?)
}
pub(super) fn run(c: &ActorConfig, s: &ActorState, op: &Operation) -> Result<Value> {
    let socket = c.actor_socket.as_ref().ok_or("SWAP_LAB_ACTOR_SOCKET")?;
    if op.action == "actor-status" {
        return Ok(serde_json::to_value(runtime_ipc::call(
            socket,
            TypedRuntimeCommand::Status,
        )?)?);
    }
    if op.action == "actor-stop" {
        return Ok(serde_json::to_value(runtime_ipc::call(
            socket,
            TypedRuntimeCommand::Stop,
        )?)?);
    }
    let q = s.quote.as_ref().ok_or("SWAP_LAB_QUOTE")?;
    let salt = s.salt.as_ref().ok_or("SWAP_LAB_SALT")?;
    if op.action == "prepare" {
        check(c.role == Role::CecContributor, "SWAP_LAB_ROLE")?;
        let intent = op.intent.ok_or("SWAP_LAB_INTENT")?;
        let response = ActorCecWallet::request_escrow(socket, intent, q, salt)?;
        check(
            response.error_code.is_none(),
            "SWAP_LAB_ACTOR_PREPARE_REFUSED",
        )?;
        let end = std::time::Instant::now() + std::time::Duration::from_secs(600);
        let mut resubmit = std::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            if let Some(prepared) = ActorCecWallet::prepared_escrow(socket, intent)? {
                check(
                    prepared.lock.len() == cec_crypto::swap::SWAP_LOCK_BYTES,
                    "SWAP_LAB_BRANCH_BYTES",
                )?;
                cec_lab::write_new(
                    op.output.as_deref().ok_or("SWAP_LAB_OUTPUT")?,
                    &prepared.lock,
                )?;
                return Ok(
                    json!({"state":"ROOTED_REAL_BRANCHES_DURABLE","lock_id":hex::encode(prepared.lock_id),"bytes":prepared.lock.len()}),
                );
            }
            check(
                std::time::Instant::now() < end,
                "SWAP_LAB_ACTOR_PREPARE_TIMEOUT",
            )?;
            if std::time::Instant::now() >= resubmit {
                let response = ActorCecWallet::request_escrow(socket, intent, q, salt)?;
                check(
                    response.error_code.is_none(),
                    "SWAP_LAB_ACTOR_PREPARE_REFUSED",
                )?;
                resubmit = std::time::Instant::now() + std::time::Duration::from_secs(2);
            }
            std::thread::sleep(std::time::Duration::from_millis(500));
        }
    }
    if op.action == "actor-send" {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct SendInput {
            address: String,
            amount: u64,
        }
        let request: SendInput = read(op.request.as_deref().ok_or("SWAP_LAB_REQUEST")?)?;
        cec_wallet::PaymentRequest::from_address(
            &request.address,
            &q.terms.cec_network,
            request.amount,
        )?;
        let intent = op.intent.ok_or("SWAP_LAB_INTENT")?;
        let id = actor_command_id(intent);
        let mut response = runtime_ipc::call(
            socket,
            TypedRuntimeCommand::Send {
                command_id: id.clone(),
                address: request.address,
                amount: request.amount,
            },
        )?;
        let end = std::time::Instant::now() + std::time::Duration::from_secs(300);
        loop {
            if let Some(tx) = response.transaction_id_hex {
                cec_api::id(&tx)?;
                return Ok(
                    json!({"state":"ROOTED_ORDINARY_SEND_DURABLE","tx_id_hex":tx,"command_id":id}),
                );
            }
            check(
                std::time::Instant::now() < end,
                "SWAP_LAB_ACTOR_SEND_TIMEOUT",
            )?;
            std::thread::sleep(std::time::Duration::from_millis(500));
            response = runtime_ipc::call(
                socket,
                TypedRuntimeCommand::CommandStatus {
                    command_id: id.clone(),
                },
            )?;
        }
    }
    let raw = fs::read(c.run.join("swap-lock.bin"))?;
    let mut native =
        ActorCecWallet::new(socket.clone(), q.clone(), raw.clone(), salt.clone(), c.role)?;
    // The protected actor verifies both proofs, historical accepted roots and
    // this role's exact payout. Genesis roots alone would reject later anchors.
    native.validate_native_lock(&q.terms, &raw)?;
    check(
        raw.len() == cec_crypto::swap::SWAP_LOCK_BYTES,
        "SWAP_LAB_BRANCH_BYTES",
    )?;
    let start = raw.len() - 2 * cec_crypto::GENESIS_BYTES;
    let branches = BranchArtifacts {
        claim: raw[start..start + cec_crypto::GENESIS_BYTES].to_vec(),
        refund: raw[start + cec_crypto::GENESIS_BYTES..].to_vec(),
        lock: raw.clone(),
    };
    if matches!(
        op.action.as_str(),
        "accounting" | "audit-final-history" | "respend-check"
    ) {
        let request = op.request.as_deref().ok_or("SWAP_LAB_REQUEST")?;
        let input: History = read(request)?;
        let history = replay(c, request)?;
        check(
            history.ledger().genesis_hash() == q.terms.cec_genesis,
            "SWAP_LAB_FINAL_GENESIS",
        )?;
        let crypto = NativeCrypto::checked_new()?;
        let ledger = history.ledger();
        let lock = crypto.verify_swap_lock(
            &raw,
            &ledger.payment_context(),
            &q.terms.cec_genesis,
            ledger.accepted_roots(),
        )?;
        if op.action == "respend-check" {
            let tx = cec_api::id(op.transaction.as_deref().ok_or("SWAP_LAB_TRANSACTION")?)?;
            let inclusion = ledger
                .applied()
                .get(&tx)
                .ok_or("SWAP_LAB_FINAL_RESPEND_MISSING")?;
            let branch = if c.role == Role::CecContributor {
                NativeBranch::Refund
            } else {
                NativeBranch::Claim
            };
            let end = std::time::Instant::now() + std::time::Duration::from_secs(300);
            loop {
                let p = native.released_note_provenance(*lock.lock_id(), branch, tx)?;
                if p.ordinary_included && p.consumed_by_ordinary_tx == 1 {
                    check(
                        p.checkpoint.height >= inclusion.0,
                        "SWAP_LAB_RESPEND_HISTORY",
                    )?;
                    return Ok(
                        json!({"state":"ROOTED_GENUINE_RELEASED_NOTE_SPENT","lock_id":hex::encode(p.lock_id),
                        "ordinary_tx_id":hex::encode(tx),"checkpoint_height":p.checkpoint.height,
                        "ordinary_inclusion_height":inclusion.0,"release_height":p.release_height,
                        "consumed_by_ordinary_tx":p.consumed_by_ordinary_tx}),
                    );
                }
                check(std::time::Instant::now() < end, "SWAP_LAB_RESPEND_DEADLINE")?;
                std::thread::sleep(std::time::Duration::from_secs(1));
            }
        }
        let mut value = native_accounting(history.ledger(), &lock)?;
        if op.action == "audit-final-history" {
            let tx = cec_api::id(
                input
                    .ordinary_transaction
                    .as_deref()
                    .ok_or("SWAP_LAB_TRANSACTION")?,
            )?;
            let inclusion = history
                .ledger()
                .applied()
                .get(&tx)
                .ok_or("SWAP_LAB_FINAL_RESPEND_MISSING")?;
            check(
                inclusion.0 <= input.height
                    && history.ledger().spends().values().any(|id| id == &tx)
                    && value["fees"] == "2",
                "SWAP_LAB_FINAL_RESPEND_NULLIFIERS",
            )?;
            value["state"] = json!("FINAL_SIGNED_HISTORY_SWAP_AND_RESPEND_VERIFIED");
            value["ordinary_inclusion_height"] = json!(inclusion.0);
            value["native_tip_hex"] = json!(hex::encode(history.native_tip()));
        }
        return Ok(value);
    }
    pair_with_native(c, s, op, native, branches)
}
