//! Qualification-only native view: genuine frozen signed replay, live veto clock.
//! Comet RPC is unavailable while its recorded process is stopped. No native
//! monetary write is permitted through this transport.
use super::*;
use cec_abci::observer::VerifiedReplay;
use cec_core::swap::Control;
use cec_wallet::swap_native::NativeTransport;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    blocks: PathBuf,
    height: u64,
    network_run: PathBuf,
}

struct FrozenTransport {
    replay: VerifiedReplay,
    clock: HttpNativeTransport,
}
impl NativeTransport for FrozenTransport {
    fn safety_time(&mut self) -> cec_swap_core::Result<u64> {
        self.clock.safety_time()
    }
    fn refresh(&mut self, wallet: &mut Wallet, crypto: &NativeCrypto) -> cec_swap_core::Result<()> {
        wallet
            .scan(crypto, &self.replay)
            .map_err(|_| cec_swap_core::Error::Observation)
    }
    fn fund(
        &mut self,
        _wallet: &mut Wallet,
        _crypto: &NativeCrypto,
        _agreement: &Agreement,
        _permit: &FundingPermit,
        _lock: &[u8],
        _payload_digest: Hash,
    ) -> cec_swap_core::Result<Receipt> {
        Err(cec_swap_core::Error::Adapter)
    }
    fn release(
        &mut self,
        _control: &Control,
        _payload_digest: Hash,
        _permit: Option<&ExposurePermit<'_>>,
    ) -> cec_swap_core::Result<Receipt> {
        Err(cec_swap_core::Error::Adapter)
    }
}

pub(super) fn run(c: &ActorConfig, s: &ActorState, op: &Operation) -> Result<Value> {
    check(
        c.actor_socket.is_none()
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
    let mut wallet = Wallet::open(
        &c.run.join("wallets").join(c.name()),
        &c.run.join("keyrings").join(c.name()),
    )?;
    let crypto = NativeCrypto::checked_new()?;
    wallet.scan(&crypto, &replay)?;
    let raw = fs::read(c.run.join("swap-lock.bin"))?;
    let lock = crypto.verify_swap_lock(
        &raw,
        &wallet.synchronized_ledger()?.payment_context(),
        &q.terms.cec_genesis,
        wallet.synchronized_ledger()?.accepted_roots(),
    )?;
    let branches = BranchArtifacts {
        claim: lock.branch_bytes(SwapBranch::Claim).to_vec(),
        refund: lock.branch_bytes(SwapBranch::Refund).to_vec(),
        lock: raw.clone(),
    };
    let transport = FrozenTransport {
        replay,
        clock: HttpNativeTransport::open(&c.wallet_config())?,
    };
    let native = NativeCecWallet::new(
        &mut wallet,
        &crypto,
        transport,
        raw,
        s.salt.clone().ok_or("SWAP_LAB_SALT")?,
        c.role,
    );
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
