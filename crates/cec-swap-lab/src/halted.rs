//! Qualification probe over the original actor's frozen, authenticated prefix.
//! The actor retains its native wallet lease and live safety clock throughout.
use super::*;
use cec_abci::observer::VerifiedReplay;
use cec_wallet::swap_actor_client::ActorCecWallet;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    blocks: PathBuf,
    height: u64,
    network_run: PathBuf,
}

pub(super) fn run(c: &ActorConfig, s: &ActorState, op: &Operation) -> Result<Value> {
    check(
        c.actor_socket.is_some()
            && c.role == Role::CecContributor
            && std::env::var("CEC_SWAP_LOCAL_FAULT_POINT").as_deref() == Ok("risk-write-before"),
        "SWAP_LAB_HALT_PROBE_ROLE",
    )?;
    let input: Input = read(op.request.as_deref().ok_or("SWAP_LAB_REQUEST")?)?;
    check(
        input.network_run == c.run && input.height > 0 && input.height <= 4096,
        "SWAP_LAB_HALT_PROBE_HISTORY",
    )?;
    let q = s.quote.as_ref().ok_or("SWAP_LAB_QUOTE")?;
    let genesis = cec_lab::load_genesis(&input.network_run)?;
    check(
        genesis.ledger().genesis_hash() == q.terms.cec_genesis,
        "SWAP_LAB_HALT_PROBE_GENESIS",
    )?;
    let replay = VerifiedReplay::replay(
        &genesis,
        &input.network_run.join("bin/cec-engine-observer"),
        &input.network_run.join("engine-genesis.json"),
        &input.blocks,
        input.height,
    )?;
    let crypto = NativeCrypto::checked_new()?;
    let raw = fs::read(c.run.join("swap-lock.bin"))?;
    let lock = crypto.verify_swap_lock(
        &raw,
        &replay.ledger().payment_context(),
        &q.terms.cec_genesis,
        replay.ledger().accepted_roots(),
    )?;
    let branches = BranchArtifacts {
        claim: lock.branch_bytes(SwapBranch::Claim).to_vec(),
        refund: lock.branch_bytes(SwapBranch::Refund).to_vec(),
        lock: raw.clone(),
    };
    let mut native = ActorCecWallet::new(
        c.actor_socket()?.to_path_buf(),
        q.clone(),
        raw,
        s.salt.clone().ok_or("SWAP_LAB_SALT")?,
        c.role,
    )?;
    let (_, cursor, _, _) = native.observe_native(&q.terms)?;
    check(
        cursor.height == replay.ledger().height() && cursor.block_hash == replay.native_tip(),
        "SWAP_LAB_HALT_PROBE_ACTOR_PREFIX",
    )?;
    let claim = Operation {
        action: "claim".into(),
        request: None,
        output: None,
        intent: op.intent,
        transaction: None,
        fault: None,
    };
    pair_with_native(c, s, &claim, native, branches)
}
