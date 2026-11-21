//! Exact CEC identity bytes inside the native engine's JSON genesis wrapper.
//!
//! The current wrapper carries exact NAM genesis bytes. Its independently
//! supplied complete-artifact trust anchor is checked by common initialization;
//! no predecessor monetary reader or old profile startup route is selected.

use cec_core::Id;
use cec_crypto::NativeCrypto;
use cec_ledger::{InitializationTrust, Ledger};
use cec_nam::proof::Artifacts;
use prost::Message;
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    ffi::OsStr,
    path::Path,
    sync::{Arc, atomic::AtomicBool},
    time::Instant,
};
use tendermint_proto::v0_38::{abci::RequestInitChain, crypto::public_key::Sum};

use cec_core::dpos_synthetic_candidate::SyntheticCandidate;
use crate::native::{NativeError, NativeExecutable, NativeProcess, check_control};

pub use cec_ledger::native_context::APP_STATE_SCHEMA;
pub const MAX_APPLICATION_FRAME_BYTES: usize = 64 * 1024 * 1024;
// Bounded room for outer Request/Response framing, native commit/evidence
// metadata, and CEC transaction results. Offered PrepareProposal transactions
// are bounded by native Data, before the application selects its CEC payload.
pub const APPLICATION_FRAME_OVERHEAD_BYTES: usize = 1024 * 1024;

pub fn application_frame_bytes(
    init_chain_bytes: usize,
    native_data_bytes: usize,
) -> Result<usize, BootstrapError> {
    init_chain_bytes
        .max(native_data_bytes)
        .checked_add(APPLICATION_FRAME_OVERHEAD_BYTES)
        .filter(|bytes| *bytes <= MAX_APPLICATION_FRAME_BYTES)
        .ok_or(BootstrapError::Contract)
}

pub use cec_ledger::native_context::{GenesisError, GenesisLimits};

#[derive(Debug, thiserror::Error)]
pub enum BootstrapError {
    #[error(transparent)]
    Native(#[from] NativeError),
    #[error(transparent)]
    Wrapper(#[from] GenesisError),
    #[error(transparent)]
    Ledger(#[from] cec_ledger::LedgerError),
    #[error(transparent)]
    Crypto(#[from] cec_crypto::CryptoError),
    #[error("ENGINE_GENESIS_CONTRACT_MISMATCH")]
    Contract,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NativeGenesisContract {
    schema: String,
    genesis_sha256: String,
    request_init_chain_proto_hex: String,
    max_data_bytes: u64,
}

/// Independently verified CEC genesis and its exact hash-checked native contract.
/// Private construction prevents a caller from substituting unchecked parameters.
pub struct ApplicationGenesis {
    ledger: Ledger,
    crypto: Arc<NativeCrypto>,
    expected: RequestInitChain,
    app_state: EngineAppState,
    engine_sha256: Id,
    transport_frame_bytes: usize,
    initialization_trust: InitializationTrust,
    native_executable: Option<Arc<NativeExecutable>>,
}

/// Membership semantics selected only from a checked descriptor and the pinned
/// observer execution capability. This is not a caller-selected count limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NativePowerMode {
    Fixed,
    S06Subset,
    S07Evidence,
    S08Rotation,
}

#[derive(Clone, Copy)]
enum ObserverProfile {
    Original,
    S06,
    S07,
    S08,
    S08Rotation,
    S08EmergencyRemoval,
    S08RotationRemoval,
    S08OperationalEntry,
    B01NativeLifecycle,
    B03AuthorityContinuity,
    B09Participation,
    B06Local,
    B07Local,
    B08Local,
    B10Local,
    B10OwnerLocal,
    B10SupplyVestingLocal,
    B10SupplyVestingF1Local,
    B10ConditionalLocal,
    B10SwapLocal,
    B10IntegratedLocal,
    B10LifetimeLocal,
    B10RetainedLocal,
    B10RetainedFrontierLocal,
    B10A7LiveLocal,
    B10A8LiveLocal,
    DposS01Candidate,
    DposS02Candidate,
    B04Local,
    SwapsS04,
    SwapsS08,
    SwapsS18,
    SwapsS09,
    SwapsS07,
}

/// Resolve public DATA storage from the independently configured canonical
/// engine file. This path calculation grants no admission: the retained loader
/// must authenticate the complete permit before returning a usable genesis.
/// Resolve only the independently configured canonical engine location. A
/// manifest cannot appoint this root; the owning loader still checks its full
/// authorization, genesis and native observer bindings.
pub fn retained_configured_root(engine_genesis: &Path) -> Result<&Path, BootstrapError> {
    let root = engine_genesis
        .ancestors()
        .nth(3)
        .ok_or(BootstrapError::Contract)?;
    if !root.is_absolute()
        || engine_genesis != root.join("engine/config/genesis.json")
        || root.canonicalize().ok().as_deref() != Some(root)
        || engine_genesis.canonicalize().ok().as_deref() != Some(engine_genesis)
    {
        return Err(BootstrapError::Contract);
    }
    Ok(root)
}
/// Select the A7 run from the independently configured node's engine path.
pub fn b10_a7_configured_root(engine_genesis: &Path) -> Result<&Path, BootstrapError> {
    let slot = retained_configured_root(engine_genesis)?;
    let root = slot.parent().ok_or(BootstrapError::Contract)?;
    if !cec_core::pndr_dpos_b10_a7_binding::checked_run_root(root)
        || !matches!(
            slot.file_name().and_then(|name| name.to_str()),
            Some("v0" | "v1" | "v2" | "v3")
        )
    {
        return Err(BootstrapError::Contract);
    }
    Ok(root)
}

/// Resolve the selected A8 run from one of its exact native role homes.
pub fn b10_a8_configured_root(engine_genesis: &Path) -> Result<&Path, BootstrapError> {
    membership_configured_root(
        engine_genesis,
        cec_core::pndr_dpos_b10_a8_binding::checked_run_root,
    )
}

/// Resolve an S01 role home only under the independent synthetic candidate namespace.
pub fn dpos_s01_configured_root(engine_genesis: &Path) -> Result<&Path, BootstrapError> {
    dpos_synthetic_configured_root(engine_genesis, SyntheticCandidate::S01)
}

/// Resolve an S02 role home only under its independent namespace.
pub fn dpos_s02_configured_root(engine_genesis: &Path) -> Result<&Path, BootstrapError> {
    dpos_synthetic_configured_root(engine_genesis, SyntheticCandidate::S02)
}

pub fn dpos_synthetic_configured_root(
    engine_genesis: &Path,
    candidate: SyntheticCandidate,
) -> Result<&Path, BootstrapError> {
    membership_configured_root(engine_genesis, |root| candidate.checked_run_root(root))
}

fn membership_configured_root(
    engine_genesis: &Path,
    check_root: impl FnOnce(&Path) -> bool,
) -> Result<&Path, BootstrapError> {
    use cec_core::pndr_dpos_b10_a8_binding as a8;
    let role = retained_configured_root(engine_genesis)?;
    let root = role.parent().ok_or(BootstrapError::Contract)?;
    let name = role.file_name().and_then(|name| name.to_str());
    if !check_root(root) || !(0..a8::ROLE_COUNT).any(|index| a8::role_home(index) == name) {
        return Err(BootstrapError::Contract);
    }
    Ok(root)
}

pub(crate) fn retained_native_history_path(
    genesis: &ApplicationGenesis,
    engine_genesis: &Path,
) -> Result<std::path::PathBuf, BootstrapError> {
    if let Some(candidate) = genesis.ledger().descriptor().synthetic_candidate() {
        Ok(dpos_synthetic_configured_root(engine_genesis, candidate)?.join("history"))
    } else if genesis.ledger().descriptor().dpos_b10_a8_live_local() {
        Ok(b10_a8_configured_root(engine_genesis)?.join("history"))
    } else if genesis.ledger().descriptor().dpos_b10_a7_live_local() {
        Ok(b10_a7_configured_root(engine_genesis)?.join("history"))
    } else {
        Ok(retained_configured_root(engine_genesis)?.join("public/blocks"))
    }
}

fn retained_staking_directory(engine_genesis: &Path) -> Result<std::path::PathBuf, BootstrapError> {
    Ok(retained_configured_root(engine_genesis)?.join("public/staking"))
}

fn native_validators(request: &RequestInitChain) -> Result<BTreeMap<Id, i64>, BootstrapError> {
    let mut validators = BTreeMap::new();
    let mut total = 0i64;
    for validator in &request.validators {
        let Some(Sum::Ed25519(key)) = validator.pub_key.as_ref().and_then(|key| key.sum.as_ref())
        else {
            return Err(BootstrapError::Contract);
        };
        let key: Id = key
            .as_slice()
            .try_into()
            .map_err(|_| BootstrapError::Contract)?;
        if validator.power <= 0
            || validator.power > i64::MAX / 8 - total
            || validators.insert(key, validator.power).is_some()
        {
            return Err(BootstrapError::Contract);
        }
        total += validator.power;
    }
    if validators.is_empty() {
        return Err(BootstrapError::Contract);
    }
    Ok(validators)
}

impl ApplicationGenesis {
    /// Current NAM startup with the existing checked, loopback-only development
    /// authorization. The permit is local and never changes consensus bytes.
    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn load_nam_local(
        helper: &Path,
        engine_genesis: &Path,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
        authorization: &[u8],
    ) -> Result<Self, BootstrapError> {
        Self::load_nam_local_with_cancel(
            helper,
            engine_genesis,
            expected_engine_sha256,
            expected_config_hash,
            artifacts,
            trusted,
            authorization,
            Arc::new(AtomicBool::new(false)),
            Instant::now() + crate::native::DEFAULT_NATIVE_WAIT,
        )
    }
    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn load_nam_local_with_cancel(
        helper: &Path,
        engine_genesis: &Path,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
        authorization: &[u8],
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<Self, BootstrapError> {
        let mut genesis = Self::load_nam_with_cancel(
            helper,
            engine_genesis,
            expected_engine_sha256,
            expected_config_hash,
            artifacts,
            trusted,
            cancel.clone(),
            deadline,
        )?;
        check_control(&cancel, deadline)?;
        genesis
            .ledger
            .authorize_pndr_local(authorization, expected_engine_sha256)?;
        check_control(&cancel, deadline)?;
        Ok(genesis)
    }
    /// A separate, descriptor-bound local permit selects DPoS admission. An
    /// ordinary NAM authorization can never open this unfinished public profile.
    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn load_dpos_i5_local(
        helper: &Path,
        engine_genesis: &Path,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
        authorization: &[u8],
    ) -> Result<Self, BootstrapError> {
        Self::load_dpos_i5_local_with_cancel(
            helper,
            engine_genesis,
            expected_engine_sha256,
            expected_config_hash,
            artifacts,
            trusted,
            authorization,
            Arc::new(AtomicBool::new(false)),
            Instant::now() + crate::native::DEFAULT_NATIVE_WAIT,
        )
    }
    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn load_dpos_i5_local_with_cancel(
        helper: &Path,
        engine_genesis: &Path,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
        authorization: &[u8],
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<Self, BootstrapError> {
        let mut genesis = Self::load_nam_with_cancel(
            helper,
            engine_genesis,
            expected_engine_sha256,
            expected_config_hash,
            artifacts,
            trusted,
            cancel.clone(),
            deadline,
        )?;
        check_control(&cancel, deadline)?;
        if genesis.ledger.staking().is_none() {
            return Err(BootstrapError::Contract);
        }
        genesis
            .ledger
            .authorize_dpos_i5_local(authorization, expected_engine_sha256)?;
        check_control(&cancel, deadline)?;
        Ok(genesis)
    }
    /// A separate, descriptor-bound local permit selects P3 reward-only admission. An
    /// ordinary NAM authorization can never open this unfinished public profile.
    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn load_dpos_p3_local(
        helper: &Path,
        engine_genesis: &Path,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
        authorization: &[u8],
    ) -> Result<Self, BootstrapError> {
        Self::load_dpos_p3_local_with_cancel(
            helper,
            engine_genesis,
            expected_engine_sha256,
            expected_config_hash,
            artifacts,
            trusted,
            authorization,
            Arc::new(AtomicBool::new(false)),
            Instant::now() + crate::native::DEFAULT_NATIVE_WAIT,
        )
    }
    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn load_dpos_p3_local_with_cancel(
        helper: &Path,
        engine_genesis: &Path,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
        authorization: &[u8],
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<Self, BootstrapError> {
        let mut genesis = Self::load_nam_with_cancel(
            helper,
            engine_genesis,
            expected_engine_sha256,
            expected_config_hash,
            artifacts,
            trusted,
            cancel.clone(),
            deadline,
        )?;
        check_control(&cancel, deadline)?;
        if genesis.ledger.staking().is_none() {
            return Err(BootstrapError::Contract);
        }
        genesis
            .ledger
            .authorize_dpos_p3_local(authorization, expected_engine_sha256)?;
        check_control(&cancel, deadline)?;
        Ok(genesis)
    }
    /// A separate, descriptor-bound local permit selects P5 native financial admission. An
    /// ordinary NAM authorization can never open this unfinished public profile.
    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn load_dpos_p5_local(
        helper: &Path,
        engine_genesis: &Path,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
        authorization: &[u8],
    ) -> Result<Self, BootstrapError> {
        Self::load_dpos_p5_local_with_cancel(
            helper,
            engine_genesis,
            expected_engine_sha256,
            expected_config_hash,
            artifacts,
            trusted,
            authorization,
            Arc::new(AtomicBool::new(false)),
            Instant::now() + crate::native::DEFAULT_NATIVE_WAIT,
        )
    }
    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn load_dpos_p5_local_with_cancel(
        helper: &Path,
        engine_genesis: &Path,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
        authorization: &[u8],
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<Self, BootstrapError> {
        Self::load_dpos_financial_local_with_cancel(
            helper,
            engine_genesis,
            expected_engine_sha256,
            expected_config_hash,
            artifacts,
            trusted,
            authorization,
            cancel,
            deadline,
            5,
        )
    }
    /// A separate, descriptor-bound local permit selects S07 swaps native financial admission. An
    /// ordinary NAM authorization can never open this unfinished public profile.
    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn load_swaps_s08_local(
        helper: &Path,
        engine_genesis: &Path,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
        authorization: &[u8],
    ) -> Result<Self, BootstrapError> {
        Self::load_swaps_s08_local_with_cancel(
            helper,
            engine_genesis,
            expected_engine_sha256,
            expected_config_hash,
            artifacts,
            trusted,
            authorization,
            Arc::new(AtomicBool::new(false)),
            Instant::now() + crate::native::DEFAULT_NATIVE_WAIT,
        )
    }
    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn load_swaps_s18_local(
        helper: &Path,
        engine_genesis: &Path,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
        authorization: &[u8],
    ) -> Result<Self, BootstrapError> {
        Self::load_swaps_s18_local_with_cancel(
            helper,
            engine_genesis,
            expected_engine_sha256,
            expected_config_hash,
            artifacts,
            trusted,
            authorization,
            Arc::new(AtomicBool::new(false)),
            Instant::now() + crate::native::DEFAULT_NATIVE_WAIT,
        )
    }
    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn load_swaps_s09_local(
        helper: &Path,
        engine_genesis: &Path,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
        authorization: &[u8],
    ) -> Result<Self, BootstrapError> {
        Self::load_swaps_s09_local_with_cancel(
            helper,
            engine_genesis,
            expected_engine_sha256,
            expected_config_hash,
            artifacts,
            trusted,
            authorization,
            Arc::new(AtomicBool::new(false)),
            Instant::now() + crate::native::DEFAULT_NATIVE_WAIT,
        )
    }
    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn load_swaps_s07_local(
        helper: &Path,
        engine_genesis: &Path,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
        authorization: &[u8],
    ) -> Result<Self, BootstrapError> {
        Self::load_swaps_s07_local_with_cancel(
            helper,
            engine_genesis,
            expected_engine_sha256,
            expected_config_hash,
            artifacts,
            trusted,
            authorization,
            Arc::new(AtomicBool::new(false)),
            Instant::now() + crate::native::DEFAULT_NATIVE_WAIT,
        )
    }
    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn load_swaps_s06_local(
        helper: &Path,
        engine_genesis: &Path,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
        authorization: &[u8],
    ) -> Result<Self, BootstrapError> {
        Self::load_swaps_s06_local_with_cancel(
            helper,
            engine_genesis,
            expected_engine_sha256,
            expected_config_hash,
            artifacts,
            trusted,
            authorization,
            Arc::new(AtomicBool::new(false)),
            Instant::now() + crate::native::DEFAULT_NATIVE_WAIT,
        )
    }
    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn load_swaps_s05_local(
        helper: &Path,
        engine_genesis: &Path,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
        authorization: &[u8],
    ) -> Result<Self, BootstrapError> {
        Self::load_swaps_s05_local_with_cancel(
            helper,
            engine_genesis,
            expected_engine_sha256,
            expected_config_hash,
            artifacts,
            trusted,
            authorization,
            Arc::new(AtomicBool::new(false)),
            Instant::now() + crate::native::DEFAULT_NATIVE_WAIT,
        )
    }
    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn load_swaps_s08_local_with_cancel(
        helper: &Path,
        engine_genesis: &Path,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
        authorization: &[u8],
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<Self, BootstrapError> {
        Self::load_dpos_financial_local_with_cancel(
            helper,
            engine_genesis,
            expected_engine_sha256,
            expected_config_hash,
            artifacts,
            trusted,
            authorization,
            cancel,
            deadline,
            19,
        )
    }
    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn load_swaps_s18_local_with_cancel(
        helper: &Path,
        engine_genesis: &Path,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
        authorization: &[u8],
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<Self, BootstrapError> {
        Self::load_dpos_financial_local_with_cancel(
            helper,
            engine_genesis,
            expected_engine_sha256,
            expected_config_hash,
            artifacts,
            trusted,
            authorization,
            cancel,
            deadline,
            21,
        )
    }
    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn load_swaps_s09_local_with_cancel(
        helper: &Path,
        engine_genesis: &Path,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
        authorization: &[u8],
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<Self, BootstrapError> {
        Self::load_dpos_financial_local_with_cancel(
            helper,
            engine_genesis,
            expected_engine_sha256,
            expected_config_hash,
            artifacts,
            trusted,
            authorization,
            cancel,
            deadline,
            20,
        )
    }
    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn load_swaps_s07_local_with_cancel(
        helper: &Path,
        engine_genesis: &Path,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
        authorization: &[u8],
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<Self, BootstrapError> {
        Self::load_dpos_financial_local_with_cancel(
            helper,
            engine_genesis,
            expected_engine_sha256,
            expected_config_hash,
            artifacts,
            trusted,
            authorization,
            cancel,
            deadline,
            18,
        )
    }
    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn load_swaps_s06_local_with_cancel(
        helper: &Path,
        engine_genesis: &Path,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
        authorization: &[u8],
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<Self, BootstrapError> {
        Self::load_dpos_financial_local_with_cancel(
            helper,
            engine_genesis,
            expected_engine_sha256,
            expected_config_hash,
            artifacts,
            trusted,
            authorization,
            cancel,
            deadline,
            17,
        )
    }
    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn load_swaps_s05_local_with_cancel(
        helper: &Path,
        engine_genesis: &Path,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
        authorization: &[u8],
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<Self, BootstrapError> {
        Self::load_dpos_financial_local_with_cancel(
            helper,
            engine_genesis,
            expected_engine_sha256,
            expected_config_hash,
            artifacts,
            trusted,
            authorization,
            cancel,
            deadline,
            16,
        )
    }
    /// A separate, descriptor-bound local permit selects S04 swaps native financial admission. An
    /// ordinary NAM authorization can never open this unfinished public profile.
    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn load_swaps_s04_local(
        helper: &Path,
        engine_genesis: &Path,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
        authorization: &[u8],
    ) -> Result<Self, BootstrapError> {
        Self::load_swaps_s04_local_with_cancel(
            helper,
            engine_genesis,
            expected_engine_sha256,
            expected_config_hash,
            artifacts,
            trusted,
            authorization,
            Arc::new(AtomicBool::new(false)),
            Instant::now() + crate::native::DEFAULT_NATIVE_WAIT,
        )
    }
    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn load_swaps_s04_local_with_cancel(
        helper: &Path,
        engine_genesis: &Path,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
        authorization: &[u8],
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<Self, BootstrapError> {
        Self::load_dpos_financial_local_with_cancel(
            helper,
            engine_genesis,
            expected_engine_sha256,
            expected_config_hash,
            artifacts,
            trusted,
            authorization,
            cancel,
            deadline,
            15,
        )
    }
    /// Exact fresh B04 permit over the current authority-continuity profile.
    /// Neither current history nor a historical local permit grants this selection.
    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn load_dpos_b04_local(
        helper: &Path,
        engine_genesis: &Path,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
        authorization: &[u8],
    ) -> Result<Self, BootstrapError> {
        Self::load_dpos_b04_local_with_cancel(
            helper,
            engine_genesis,
            expected_engine_sha256,
            expected_config_hash,
            artifacts,
            trusted,
            authorization,
            Arc::new(AtomicBool::new(false)),
            Instant::now() + crate::native::DEFAULT_NATIVE_WAIT,
        )
    }
    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn load_dpos_b04_local_with_cancel(
        helper: &Path,
        engine_genesis: &Path,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
        authorization: &[u8],
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<Self, BootstrapError> {
        let mut genesis = Self::load_nam_with_observer(
            helper,
            engine_genesis,
            expected_engine_sha256,
            expected_config_hash,
            artifacts,
            trusted,
            cancel.clone(),
            deadline,
            ObserverProfile::B04Local,
        )?;
        check_control(&cancel, deadline)?;
        genesis
            .ledger
            .authorize_dpos_b04_local(authorization, expected_engine_sha256)?;
        // Every B04 observer/fixture begins with the exact retained signed
        // history source. This authenticates each native input; it supplies no
        // current-time or financial signing authority.
        let history =
            Path::new(cec_core::pndr_dpos_b04_binding::RUN_ROOT).join("native/public/blocks");
        let verifier = cec_ledger::evidence_verifier::EvidenceVerifier::from_pinned(
            genesis
                .native_executable()
                .ok_or(BootstrapError::Contract)?,
            engine_genesis,
            &history,
            expected_engine_sha256,
        )?;
        genesis.ledger.bind_evidence_verifier(Arc::new(verifier))?;
        check_control(&cancel, deadline)?;
        Ok(genesis)
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn load_b10_conditional_local_with_cancel(
        helper: &Path,
        engine_genesis: &Path,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
        authorization: &[u8],
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<Self, BootstrapError> {
        let mut genesis = Self::load_nam_with_observer(
            helper,
            engine_genesis,
            expected_engine_sha256,
            expected_config_hash,
            artifacts,
            trusted,
            cancel.clone(),
            deadline,
            ObserverProfile::B10ConditionalLocal,
        )?;
        check_control(&cancel, deadline)?;
        genesis
            .ledger
            .authorize_dpos_b10_conditional_local(authorization)?;
        // Every P4 observer/fixture begins with the exact retained signed
        // history source. This authenticates each native input; it supplies no
        // current-time or financial signing authority.
        let history = Path::new(cec_core::pndr_dpos_b10_p4_binding::RUN_ROOT).join("public/blocks");
        let verifier = cec_ledger::evidence_verifier::EvidenceVerifier::from_pinned(
            genesis
                .native_executable()
                .ok_or(BootstrapError::Contract)?,
            engine_genesis,
            &history,
            expected_engine_sha256,
        )?;
        genesis.ledger.bind_evidence_verifier(Arc::new(verifier))?;
        check_control(&cancel, deadline)?;
        Ok(genesis)
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn load_b10_swap_local_with_cancel(
        helper: &Path,
        engine_genesis: &Path,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
        authorization: &[u8],
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<Self, BootstrapError> {
        let mut genesis = Self::load_nam_with_observer(
            helper,
            engine_genesis,
            expected_engine_sha256,
            expected_config_hash,
            artifacts,
            trusted,
            cancel.clone(),
            deadline,
            ObserverProfile::B10SwapLocal,
        )?;
        check_control(&cancel, deadline)?;
        genesis
            .ledger
            .authorize_dpos_b10_swap_local(authorization)?;
        // Every P5 observer/fixture begins with the exact retained signed
        // history source. This authenticates each native input; it supplies no
        // current-time or financial signing authority.
        let history = Path::new(cec_core::pndr_dpos_b10_p5_binding::RUN_ROOT).join("public/blocks");
        let verifier = cec_ledger::evidence_verifier::EvidenceVerifier::from_pinned(
            genesis
                .native_executable()
                .ok_or(BootstrapError::Contract)?,
            engine_genesis,
            &history,
            expected_engine_sha256,
        )?;
        genesis.ledger.bind_evidence_verifier(Arc::new(verifier))?;
        check_control(&cancel, deadline)?;
        Ok(genesis)
    }

    /// Production-feature P6 loading with independently supplied local root.
    pub fn load_b10_integrated_local_with_cancel(
        helper: &Path,
        engine_genesis: &Path,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
        authorization: &[u8],
        expected_root: &Path,
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<Self, BootstrapError> {
        let selected_genesis = expected_root.join("engine/config/genesis.json");
        if !expected_root.is_absolute()
            || expected_root.canonicalize().ok().as_deref() != Some(expected_root)
            || engine_genesis != selected_genesis
            || engine_genesis.canonicalize().ok().as_deref() != Some(engine_genesis)
        {
            return Err(BootstrapError::Contract);
        }
        let mut genesis = Self::load_nam_with_observer(
            helper,
            engine_genesis,
            expected_engine_sha256,
            expected_config_hash,
            artifacts,
            trusted,
            cancel.clone(),
            deadline,
            ObserverProfile::B10IntegratedLocal,
        )?;
        check_control(&cancel, deadline)?;
        genesis
            .ledger
            .authorize_dpos_b10_integrated_local(authorization, expected_root)?;
        // Every P6 observer/fixture begins with the exact retained signed
        // history source. This authenticates each native input; it supplies no
        // current-time or financial signing authority.
        let history = expected_root.join("public/blocks");
        if history.canonicalize().ok().as_deref() != Some(history.as_path()) {
            return Err(BootstrapError::Contract);
        }
        let verifier = cec_ledger::evidence_verifier::EvidenceVerifier::from_pinned(
            genesis
                .native_executable()
                .ok_or(BootstrapError::Contract)?,
            engine_genesis,
            &history,
            expected_engine_sha256,
        )?;
        genesis.ledger.bind_evidence_verifier(Arc::new(verifier))?;
        check_control(&cancel, deadline)?;
        Ok(genesis)
    }

    /// Production-feature P7 loading with independently supplied local root.
    pub fn load_b10_lifetime_local_with_cancel(
        helper: &Path,
        engine_genesis: &Path,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
        authorization: &[u8],
        expected_root: &Path,
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<Self, BootstrapError> {
        let selected_genesis = expected_root.join("engine/config/genesis.json");
        if !expected_root.is_absolute()
            || expected_root.canonicalize().ok().as_deref() != Some(expected_root)
            || engine_genesis != selected_genesis
            || engine_genesis.canonicalize().ok().as_deref() != Some(engine_genesis)
        {
            return Err(BootstrapError::Contract);
        }
        let mut genesis = Self::load_nam_with_observer(
            helper,
            engine_genesis,
            expected_engine_sha256,
            expected_config_hash,
            artifacts,
            trusted,
            cancel.clone(),
            deadline,
            ObserverProfile::B10LifetimeLocal,
        )?;
        check_control(&cancel, deadline)?;
        genesis
            .ledger
            .authorize_dpos_b10_lifetime_local(authorization, expected_root)?;
        // Every P7 observer/fixture begins with the exact retained signed
        // history source. This authenticates each native input; it supplies no
        // current-time or financial signing authority.
        let history = expected_root.join("public/blocks");
        if history.canonicalize().ok().as_deref() != Some(history.as_path()) {
            return Err(BootstrapError::Contract);
        }
        let verifier = cec_ledger::evidence_verifier::EvidenceVerifier::from_pinned(
            genesis
                .native_executable()
                .ok_or(BootstrapError::Contract)?,
            engine_genesis,
            &history,
            expected_engine_sha256,
        )?;
        genesis.ledger.bind_evidence_verifier(Arc::new(verifier))?;
        check_control(&cancel, deadline)?;
        Ok(genesis)
    }

    pub fn load_b10_retained_local_with_cancel(
        helper: &Path,
        engine_genesis: &Path,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
        authorization: &[u8],
        expected_root: &Path,
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<Self, BootstrapError> {
        let selected_genesis = expected_root.join("engine/config/genesis.json");
        if !expected_root.is_absolute()
            || expected_root.canonicalize().ok().as_deref() != Some(expected_root)
            || engine_genesis != selected_genesis
            || engine_genesis.canonicalize().ok().as_deref() != Some(engine_genesis)
        {
            return Err(BootstrapError::Contract);
        }
        // Early crossed-root refusal is not authorization. The full owning
        // verifier below binds schema/capability, every context/genesis pin,
        // actors, loopback endpoints and finite execution limits. It also keeps
        // historical schemas confined to their original exact root allowlist.
        let manifest =
            cec_core::cj::parse(authorization, cec_ledger::descriptor::MAX_DESCRIPTOR_BYTES)
                .map_err(|_| BootstrapError::Contract)?;
        if manifest["run_root"].as_str() != expected_root.to_str() {
            return Err(BootstrapError::Contract);
        }
        let mut genesis = Self::load_nam_with_observer(
            helper,
            engine_genesis,
            expected_engine_sha256,
            expected_config_hash,
            artifacts,
            trusted,
            cancel.clone(),
            deadline,
            if manifest["schema_version"]
                == cec_core::pndr_dpos_b10_a6_binding::OWNER_FRONTIER_AUTHORIZATION_SCHEMA
            {
                ObserverProfile::B10RetainedFrontierLocal
            } else {
                ObserverProfile::B10RetainedLocal
            },
        )?;
        check_control(&cancel, deadline)?;
        genesis
            .ledger
            .authorize_dpos_b10_retained_local(authorization, expected_root)?;
        // Every P7 observer/fixture begins with the exact retained signed
        // history source. This authenticates each native input; it supplies no
        // current-time or financial signing authority.
        let history = expected_root.join("public/blocks");
        if history.canonicalize().ok().as_deref() != Some(history.as_path()) {
            return Err(BootstrapError::Contract);
        }
        let verifier = cec_ledger::evidence_verifier::EvidenceVerifier::from_pinned(
            genesis
                .native_executable()
                .ok_or(BootstrapError::Contract)?,
            engine_genesis,
            &history,
            expected_engine_sha256,
        )?;
        genesis.ledger.bind_evidence_verifier(Arc::new(verifier))?;
        check_control(&cancel, deadline)?;
        Ok(genesis)
    }

    /// Explicit owner-frontier startup. Reuse the full retained bootstrap and
    /// permit verifier, then require its immutable v2 enrollment pin. A v1
    /// permit cannot select this owner format, even when otherwise valid.
    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn load_b10_owner_frontier_local_with_cancel(
        helper: &Path,
        engine_genesis: &Path,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
        authorization: &[u8],
        expected_root: &Path,
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<Self, BootstrapError> {
        let genesis = Self::load_b10_retained_local_with_cancel(
            helper,
            engine_genesis,
            expected_engine_sha256,
            expected_config_hash,
            artifacts,
            trusted,
            authorization,
            expected_root,
            cancel,
            deadline,
        )?;
        if genesis
            .ledger()
            .descriptor()
            .local_pndr_authorization()
            .and_then(|permit| permit.retained_owner_frontier_authorization())
            .is_none()
        {
            return Err(BootstrapError::Contract);
        }
        Ok(genesis)
    }

    /// Exact fresh B06 permit over the current authority-continuity profile.
    /// Neither current history nor a historical local permit grants this selection.
    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn load_dpos_b06_local(
        helper: &Path,
        engine_genesis: &Path,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
        authorization: &[u8],
    ) -> Result<Self, BootstrapError> {
        Self::load_dpos_b06_local_with_cancel(
            helper,
            engine_genesis,
            expected_engine_sha256,
            expected_config_hash,
            artifacts,
            trusted,
            authorization,
            Arc::new(AtomicBool::new(false)),
            Instant::now() + crate::native::DEFAULT_NATIVE_WAIT,
        )
    }
    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn load_dpos_b06_local_with_cancel(
        helper: &Path,
        engine_genesis: &Path,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
        authorization: &[u8],
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<Self, BootstrapError> {
        let mut genesis = Self::load_nam_with_observer(
            helper,
            engine_genesis,
            expected_engine_sha256,
            expected_config_hash,
            artifacts,
            trusted,
            cancel.clone(),
            deadline,
            ObserverProfile::B06Local,
        )?;
        check_control(&cancel, deadline)?;
        genesis
            .ledger
            .authorize_dpos_b06_local(authorization, expected_engine_sha256)?;
        // Every B06 observer/fixture begins with the exact retained signed
        // history source. This authenticates each native input; it supplies no
        // current-time or financial signing authority.
        let history =
            Path::new(cec_core::pndr_dpos_b06_binding::RUN_ROOT).join("native/public/blocks");
        let verifier = cec_ledger::evidence_verifier::EvidenceVerifier::from_pinned(
            genesis
                .native_executable()
                .ok_or(BootstrapError::Contract)?,
            engine_genesis,
            &history,
            expected_engine_sha256,
        )?;
        genesis.ledger.bind_evidence_verifier(Arc::new(verifier))?;
        check_control(&cancel, deadline)?;
        Ok(genesis)
    }

    /// Exact fresh B08 permit over the current authority-continuity profile.
    /// Neither current history nor a historical local permit grants this selection.
    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn load_dpos_b08_local(
        helper: &Path,
        engine_genesis: &Path,
        rpc: &str,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
        authorization: &[u8],
    ) -> Result<Self, BootstrapError> {
        Self::load_dpos_b08_local_with_cancel(
            helper,
            engine_genesis,
            rpc,
            expected_engine_sha256,
            expected_config_hash,
            artifacts,
            trusted,
            authorization,
            Arc::new(AtomicBool::new(false)),
            Instant::now() + crate::native::DEFAULT_NATIVE_WAIT,
        )
    }
    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn load_dpos_b08_local_with_cancel(
        helper: &Path,
        engine_genesis: &Path,
        rpc: &str,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
        authorization: &[u8],
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<Self, BootstrapError> {
        let mut genesis = Self::load_nam_with_observer(
            helper,
            engine_genesis,
            expected_engine_sha256,
            expected_config_hash,
            artifacts,
            trusted,
            cancel.clone(),
            deadline,
            ObserverProfile::B08Local,
        )?;
        check_control(&cancel, deadline)?;
        genesis
            .ledger
            .authorize_dpos_b08_local(authorization, expected_engine_sha256)?;
        let permit = genesis
            .ledger
            .descriptor()
            .local_pndr_authorization()
            .ok_or(BootstrapError::Contract)?
            .manifest();
        let node = permit["nodes"]
            .as_array()
            .ok_or(BootstrapError::Contract)?
            .iter()
            .find(|node| {
                node["engine_rpc"]
                    .as_str()
                    .map(|value| format!("http://{value}"))
                    == Some(rpc.to_owned())
            })
            .ok_or(BootstrapError::Contract)?;
        let selected = Path::new(
            node["engine_config_path"]
                .as_str()
                .ok_or(BootstrapError::Contract)?,
        )
        .with_file_name("genesis.json");
        let observer_lock: serde_json::Value = serde_json::from_slice(include_bytes!(
            "../../../artifacts/abci-observer-b08-lock.json"
        ))
        .map_err(|_| BootstrapError::Contract)?;
        if selected != engine_genesis
            || permit["native_artifacts"]["observer_sha256_hex"] != observer_lock["binary_sha256"]
        {
            return Err(BootstrapError::Contract);
        }
        let verifier = cec_ledger::evidence_verifier::EvidenceVerifier::from_pinned_rpc(
            genesis
                .native_executable()
                .ok_or(BootstrapError::Contract)?,
            engine_genesis,
            rpc,
            expected_engine_sha256,
        )?;
        genesis.ledger.bind_evidence_verifier(Arc::new(verifier))?;
        check_control(&cancel, deadline)?;
        Ok(genesis)
    }

    /// Exact fresh B07 permit over the current authority-continuity profile.
    /// Neither current history nor a historical local permit grants this selection.
    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn load_dpos_b07_local(
        helper: &Path,
        engine_genesis: &Path,
        rpc: &str,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
        authorization: &[u8],
    ) -> Result<Self, BootstrapError> {
        Self::load_dpos_b07_local_with_cancel(
            helper,
            engine_genesis,
            rpc,
            expected_engine_sha256,
            expected_config_hash,
            artifacts,
            trusted,
            authorization,
            Arc::new(AtomicBool::new(false)),
            Instant::now() + crate::native::DEFAULT_NATIVE_WAIT,
        )
    }
    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn load_dpos_b07_local_with_cancel(
        helper: &Path,
        engine_genesis: &Path,
        rpc: &str,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
        authorization: &[u8],
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<Self, BootstrapError> {
        let mut genesis = Self::load_nam_with_observer(
            helper,
            engine_genesis,
            expected_engine_sha256,
            expected_config_hash,
            artifacts,
            trusted,
            cancel.clone(),
            deadline,
            ObserverProfile::B07Local,
        )?;
        check_control(&cancel, deadline)?;
        genesis
            .ledger
            .authorize_dpos_b07_local(authorization, expected_engine_sha256)?;
        let permit = genesis
            .ledger
            .descriptor()
            .local_pndr_authorization()
            .ok_or(BootstrapError::Contract)?
            .manifest();
        let node = permit["nodes"]
            .as_array()
            .ok_or(BootstrapError::Contract)?
            .iter()
            .find(|node| {
                node["engine_rpc"]
                    .as_str()
                    .map(|value| format!("http://{value}"))
                    == Some(rpc.to_owned())
            })
            .ok_or(BootstrapError::Contract)?;
        let selected = Path::new(
            node["engine_config_path"]
                .as_str()
                .ok_or(BootstrapError::Contract)?,
        )
        .with_file_name("genesis.json");
        let observer_lock: serde_json::Value = serde_json::from_slice(include_bytes!(
            "../../../artifacts/abci-observer-b07-lock.json"
        ))
        .map_err(|_| BootstrapError::Contract)?;
        if selected != engine_genesis
            || permit["native_artifacts"]["observer_sha256_hex"] != observer_lock["binary_sha256"]
        {
            return Err(BootstrapError::Contract);
        }
        let verifier = cec_ledger::evidence_verifier::EvidenceVerifier::from_pinned_rpc(
            genesis
                .native_executable()
                .ok_or(BootstrapError::Contract)?,
            engine_genesis,
            rpc,
            expected_engine_sha256,
        )?;
        genesis.ledger.bind_evidence_verifier(Arc::new(verifier))?;
        check_control(&cancel, deadline)?;
        Ok(genesis)
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn load_dpos_b10_a7_live_local_with_cancel(
        helper: &Path,
        engine_genesis: &Path,
        rpc: &str,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
        authorization: &[u8],
        expected_root: &Path,
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<Self, BootstrapError> {
        Self::load_dpos_b10_retained_live_local(
            helper,
            engine_genesis,
            rpc,
            expected_engine_sha256,
            expected_config_hash,
            artifacts,
            trusted,
            authorization,
            expected_root,
            cancel,
            deadline,
            ObserverProfile::B10A7LiveLocal,
        )
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn load_dpos_b10_a8_live_local_with_cancel(
        helper: &Path,
        engine_genesis: &Path,
        rpc: &str,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
        authorization: &[u8],
        expected_root: &Path,
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<Self, BootstrapError> {
        Self::load_dpos_b10_retained_live_local(
            helper,
            engine_genesis,
            rpc,
            expected_engine_sha256,
            expected_config_hash,
            artifacts,
            trusted,
            authorization,
            expected_root,
            cancel,
            deadline,
            ObserverProfile::B10A8LiveLocal,
        )
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn load_dpos_s01_candidate_with_cancel(
        helper: &Path,
        engine_genesis: &Path,
        rpc: &str,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
        authorization: &[u8],
        expected_root: &Path,
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<Self, BootstrapError> {
        Self::load_dpos_b10_retained_live_local(
            helper,
            engine_genesis,
            rpc,
            expected_engine_sha256,
            expected_config_hash,
            artifacts,
            trusted,
            authorization,
            expected_root,
            cancel,
            deadline,
            ObserverProfile::DposS01Candidate,
        )
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn load_dpos_s02_candidate_with_cancel(
        helper: &Path,
        engine_genesis: &Path,
        rpc: &str,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
        authorization: &[u8],
        expected_root: &Path,
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<Self, BootstrapError> {
        Self::load_dpos_b10_retained_live_local(
            helper,
            engine_genesis,
            rpc,
            expected_engine_sha256,
            expected_config_hash,
            artifacts,
            trusted,
            authorization,
            expected_root,
            cancel,
            deadline,
            ObserverProfile::DposS02Candidate,
        )
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    fn load_dpos_b10_retained_live_local(
        helper: &Path,
        engine_genesis: &Path,
        rpc: &str,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
        authorization: &[u8],
        expected_root: &Path,
        cancel: Arc<AtomicBool>,
        deadline: Instant,
        observer: ObserverProfile,
    ) -> Result<Self, BootstrapError> {
        let (configured_root, authorize, observer_lock): (_, _, &[u8]) = match observer {
            ObserverProfile::DposS01Candidate => (
                dpos_s01_configured_root(engine_genesis)?,
                Ledger::authorize_dpos_s01_candidate
                    as fn(&mut Ledger, &[u8], &Path, Id) -> cec_ledger::Result<()>,
                cec_ledger::native_verifier::DPOS_S01_OBSERVER_LOCK,
            ),
            ObserverProfile::DposS02Candidate => (
                dpos_s02_configured_root(engine_genesis)?,
                Ledger::authorize_dpos_s02_candidate,
                cec_ledger::native_verifier::DPOS_S02_OBSERVER_LOCK,
            ),
            ObserverProfile::B10A8LiveLocal => (
                b10_a8_configured_root(engine_genesis)?,
                Ledger::authorize_dpos_b10_a8_live_local,
                include_bytes!("../../../artifacts/abci-observer-b10-a8-lock.json"),
            ),
            ObserverProfile::B10A7LiveLocal => (
                b10_a7_configured_root(engine_genesis)?,
                Ledger::authorize_dpos_b10_a7_live_local,
                include_bytes!("../../../artifacts/abci-observer-b10-a7-lock.json"),
            ),
            _ => return Err(BootstrapError::Contract),
        };
        if configured_root != expected_root {
            return Err(BootstrapError::Contract);
        }
        let mut genesis = Self::load_nam_with_observer(
            helper,
            engine_genesis,
            expected_engine_sha256,
            expected_config_hash,
            artifacts,
            trusted,
            cancel.clone(),
            deadline,
            observer,
        )?;
        check_control(&cancel, deadline)?;
        authorize(
            &mut genesis.ledger,
            authorization,
            expected_root,
            expected_engine_sha256,
        )?;
        let permit = genesis
            .ledger
            .descriptor()
            .local_pndr_authorization()
            .ok_or(BootstrapError::Contract)?
            .manifest();
        let node = permit["nodes"]
            .as_array()
            .ok_or(BootstrapError::Contract)?
            .iter()
            .find(|node| {
                node["engine_config_path"].as_str().is_some_and(|path| {
                    Path::new(path).with_file_name("genesis.json") == engine_genesis
                })
            })
            .ok_or(BootstrapError::Contract)?;
        let observer_lock: serde_json::Value =
            serde_json::from_slice(observer_lock).map_err(|_| BootstrapError::Contract)?;
        if node["engine_rpc"].as_str() != rpc.strip_prefix("http://")
            || permit["native_artifacts"]["observer_sha256_hex"] != observer_lock["binary_sha256"]
        {
            return Err(BootstrapError::Contract);
        }
        genesis.bind_b10_local_rpc(engine_genesis, expected_engine_sha256, rpc)?;
        check_control(&cancel, deadline)?;
        Ok(genesis)
    }

    /// A separate, descriptor-bound local permit selects S06 native financial admission. An
    /// ordinary NAM authorization can never open this unfinished public profile.
    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn load_dpos_s06_local(
        helper: &Path,
        engine_genesis: &Path,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
        authorization: &[u8],
    ) -> Result<Self, BootstrapError> {
        Self::load_dpos_s06_local_with_cancel(
            helper,
            engine_genesis,
            expected_engine_sha256,
            expected_config_hash,
            artifacts,
            trusted,
            authorization,
            Arc::new(AtomicBool::new(false)),
            Instant::now() + crate::native::DEFAULT_NATIVE_WAIT,
        )
    }
    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn load_dpos_s06_local_with_cancel(
        helper: &Path,
        engine_genesis: &Path,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
        authorization: &[u8],
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<Self, BootstrapError> {
        Self::load_dpos_financial_local_with_cancel(
            helper,
            engine_genesis,
            expected_engine_sha256,
            expected_config_hash,
            artifacts,
            trusted,
            authorization,
            cancel,
            deadline,
            14,
        )
    }
    /// A separate, descriptor-bound local permit selects NAM-S12 native financial admission. An
    /// ordinary NAM authorization can never open this unfinished public profile.
    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn load_nam_s12_local(
        helper: &Path,
        engine_genesis: &Path,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
        authorization: &[u8],
    ) -> Result<Self, BootstrapError> {
        Self::load_nam_s12_local_with_cancel(
            helper,
            engine_genesis,
            expected_engine_sha256,
            expected_config_hash,
            artifacts,
            trusted,
            authorization,
            Arc::new(AtomicBool::new(false)),
            Instant::now() + crate::native::DEFAULT_NATIVE_WAIT,
        )
    }
    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn load_nam_s12_local_with_cancel(
        helper: &Path,
        engine_genesis: &Path,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
        authorization: &[u8],
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<Self, BootstrapError> {
        Self::load_dpos_financial_local_with_cancel(
            helper,
            engine_genesis,
            expected_engine_sha256,
            expected_config_hash,
            artifacts,
            trusted,
            authorization,
            cancel,
            deadline,
            13,
        )
    }
    /// A separate, descriptor-bound local permit selects NAM-S10 native financial admission. An
    /// ordinary NAM authorization can never open this unfinished public profile.
    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn load_nam_s10_local(
        helper: &Path,
        engine_genesis: &Path,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
        authorization: &[u8],
    ) -> Result<Self, BootstrapError> {
        Self::load_nam_s10_local_with_cancel(
            helper,
            engine_genesis,
            expected_engine_sha256,
            expected_config_hash,
            artifacts,
            trusted,
            authorization,
            Arc::new(AtomicBool::new(false)),
            Instant::now() + crate::native::DEFAULT_NATIVE_WAIT,
        )
    }
    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn load_nam_s10_local_with_cancel(
        helper: &Path,
        engine_genesis: &Path,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
        authorization: &[u8],
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<Self, BootstrapError> {
        Self::load_dpos_financial_local_with_cancel(
            helper,
            engine_genesis,
            expected_engine_sha256,
            expected_config_hash,
            artifacts,
            trusted,
            authorization,
            cancel,
            deadline,
            12,
        )
    }
    /// A separate, descriptor-bound local permit selects P6 native financial admission. An
    /// ordinary NAM authorization can never open this unfinished public profile.
    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn load_dpos_p6_local(
        helper: &Path,
        engine_genesis: &Path,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
        authorization: &[u8],
    ) -> Result<Self, BootstrapError> {
        Self::load_dpos_p6_local_with_cancel(
            helper,
            engine_genesis,
            expected_engine_sha256,
            expected_config_hash,
            artifacts,
            trusted,
            authorization,
            Arc::new(AtomicBool::new(false)),
            Instant::now() + crate::native::DEFAULT_NATIVE_WAIT,
        )
    }
    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn load_dpos_p6_local_with_cancel(
        helper: &Path,
        engine_genesis: &Path,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
        authorization: &[u8],
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<Self, BootstrapError> {
        Self::load_dpos_financial_local_with_cancel(
            helper,
            engine_genesis,
            expected_engine_sha256,
            expected_config_hash,
            artifacts,
            trusted,
            authorization,
            cancel,
            deadline,
            6,
        )
    }
    /// A separate, descriptor-bound local permit selects P7 native financial admission. An
    /// ordinary NAM authorization can never open this unfinished public profile.
    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn load_dpos_p7_local(
        helper: &Path,
        engine_genesis: &Path,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
        authorization: &[u8],
    ) -> Result<Self, BootstrapError> {
        Self::load_dpos_p7_local_with_cancel(
            helper,
            engine_genesis,
            expected_engine_sha256,
            expected_config_hash,
            artifacts,
            trusted,
            authorization,
            Arc::new(AtomicBool::new(false)),
            Instant::now() + crate::native::DEFAULT_NATIVE_WAIT,
        )
    }
    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn load_dpos_p7_local_with_cancel(
        helper: &Path,
        engine_genesis: &Path,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
        authorization: &[u8],
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<Self, BootstrapError> {
        Self::load_dpos_financial_local_with_cancel(
            helper,
            engine_genesis,
            expected_engine_sha256,
            expected_config_hash,
            artifacts,
            trusted,
            authorization,
            cancel,
            deadline,
            7,
        )
    }
    /// A separate, descriptor-bound local permit selects P11 native financial admission. An
    /// ordinary NAM authorization can never open this unfinished public profile.
    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn load_dpos_p11_local(
        helper: &Path,
        engine_genesis: &Path,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
        authorization: &[u8],
    ) -> Result<Self, BootstrapError> {
        Self::load_dpos_p11_local_with_cancel(
            helper,
            engine_genesis,
            expected_engine_sha256,
            expected_config_hash,
            artifacts,
            trusted,
            authorization,
            Arc::new(AtomicBool::new(false)),
            Instant::now() + crate::native::DEFAULT_NATIVE_WAIT,
        )
    }
    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn load_dpos_p11_local_with_cancel(
        helper: &Path,
        engine_genesis: &Path,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
        authorization: &[u8],
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<Self, BootstrapError> {
        Self::load_dpos_financial_local_with_cancel(
            helper,
            engine_genesis,
            expected_engine_sha256,
            expected_config_hash,
            artifacts,
            trusted,
            authorization,
            cancel,
            deadline,
            11,
        )
    }
    /// A separate, descriptor-bound local permit selects P10 native financial admission. An
    /// ordinary NAM authorization can never open this unfinished public profile.
    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn load_dpos_p10_local(
        helper: &Path,
        engine_genesis: &Path,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
        authorization: &[u8],
    ) -> Result<Self, BootstrapError> {
        Self::load_dpos_p10_local_with_cancel(
            helper,
            engine_genesis,
            expected_engine_sha256,
            expected_config_hash,
            artifacts,
            trusted,
            authorization,
            Arc::new(AtomicBool::new(false)),
            Instant::now() + crate::native::DEFAULT_NATIVE_WAIT,
        )
    }
    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn load_dpos_p10_local_with_cancel(
        helper: &Path,
        engine_genesis: &Path,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
        authorization: &[u8],
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<Self, BootstrapError> {
        Self::load_dpos_financial_local_with_cancel(
            helper,
            engine_genesis,
            expected_engine_sha256,
            expected_config_hash,
            artifacts,
            trusted,
            authorization,
            cancel,
            deadline,
            10,
        )
    }
    /// A separate, descriptor-bound local permit selects P9 native financial admission. An
    /// ordinary NAM authorization can never open this unfinished public profile.
    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn load_dpos_p9_local(
        helper: &Path,
        engine_genesis: &Path,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
        authorization: &[u8],
    ) -> Result<Self, BootstrapError> {
        Self::load_dpos_p9_local_with_cancel(
            helper,
            engine_genesis,
            expected_engine_sha256,
            expected_config_hash,
            artifacts,
            trusted,
            authorization,
            Arc::new(AtomicBool::new(false)),
            Instant::now() + crate::native::DEFAULT_NATIVE_WAIT,
        )
    }
    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn load_dpos_p9_local_with_cancel(
        helper: &Path,
        engine_genesis: &Path,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
        authorization: &[u8],
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<Self, BootstrapError> {
        Self::load_dpos_financial_local_with_cancel(
            helper,
            engine_genesis,
            expected_engine_sha256,
            expected_config_hash,
            artifacts,
            trusted,
            authorization,
            cancel,
            deadline,
            9,
        )
    }
    #[cfg(feature = "pndr-local-network-candidate")]
    fn load_dpos_financial_local_with_cancel(
        helper: &Path,
        engine_genesis: &Path,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
        authorization: &[u8],
        cancel: Arc<AtomicBool>,
        deadline: Instant,
        profile: u8,
    ) -> Result<Self, BootstrapError> {
        let mut genesis = Self::load_nam_with_observer(
            helper,
            engine_genesis,
            expected_engine_sha256,
            expected_config_hash,
            artifacts,
            trusted,
            cancel.clone(),
            deadline,
            // Selected swaps profiles use the same complete fixed-four observer capability.
            // Their descriptor, root, authorization schema and profile stay distinct.
            if profile == 21 {
                ObserverProfile::SwapsS18
            } else if profile == 20 {
                ObserverProfile::SwapsS09
            } else if profile == 19 {
                ObserverProfile::SwapsS08
            } else if profile == 18 {
                ObserverProfile::SwapsS07
            } else if matches!(profile, 15 | 16 | 17) {
                ObserverProfile::SwapsS04
            } else if profile == 14 {
                ObserverProfile::S06
            } else {
                ObserverProfile::Original
            },
        )?;
        check_control(&cancel, deadline)?;
        if genesis.ledger.staking().is_none() {
            return Err(BootstrapError::Contract);
        }
        if profile == 19
            && genesis.ledger.staking().is_none_or(|staking| {
                staking.config().epoch_blocks()
                    != cec_core::pndr_s28_capacity::SwapsS08Local::EPOCH_BLOCKS
            })
        {
            return Err(BootstrapError::Contract);
        }
        if profile == 21
            && genesis.ledger.staking().is_none_or(|staking| {
                staking.config().epoch_blocks()
                    != cec_core::pndr_s28_capacity::SwapsS18Local::EPOCH_BLOCKS
            })
        {
            return Err(BootstrapError::Contract);
        }
        if profile == 20
            && genesis.ledger.staking().is_none_or(|staking| {
                staking.config().epoch_blocks()
                    != cec_core::pndr_s28_capacity::SwapsS09Local::EPOCH_BLOCKS
            })
        {
            return Err(BootstrapError::Contract);
        }
        if profile == 18
            && genesis.ledger.staking().is_none_or(|staking| {
                staking.config().epoch_blocks()
                    != cec_core::pndr_s28_capacity::SwapsS07Local::EPOCH_BLOCKS
            })
        {
            return Err(BootstrapError::Contract);
        }
        if profile == 17
            && genesis.ledger.staking().is_none_or(|staking| {
                staking.config().epoch_blocks()
                    != cec_core::pndr_s28_capacity::SwapsS06Local::EPOCH_BLOCKS
            })
        {
            return Err(BootstrapError::Contract);
        }
        match profile {
            19 => genesis
                .ledger
                .authorize_swaps_s08_local(authorization, expected_engine_sha256)?,
            21 => genesis
                .ledger
                .authorize_swaps_s18_local(authorization, expected_engine_sha256)?,
            20 => genesis
                .ledger
                .authorize_swaps_s09_local(authorization, expected_engine_sha256)?,
            18 => genesis
                .ledger
                .authorize_swaps_s07_local(authorization, expected_engine_sha256)?,
            17 => genesis
                .ledger
                .authorize_swaps_s06_local(authorization, expected_engine_sha256)?,
            16 => genesis
                .ledger
                .authorize_swaps_s05_local(authorization, expected_engine_sha256)?,
            15 => genesis
                .ledger
                .authorize_swaps_s04_local(authorization, expected_engine_sha256)?,
            14 => genesis
                .ledger
                .authorize_dpos_s06_local(authorization, expected_engine_sha256)?,
            13 => genesis
                .ledger
                .authorize_nam_s12_local(authorization, expected_engine_sha256)?,
            12 => genesis
                .ledger
                .authorize_nam_s10_local(authorization, expected_engine_sha256)?,
            11 => genesis
                .ledger
                .authorize_dpos_p11_local(authorization, expected_engine_sha256)?,
            10 => genesis
                .ledger
                .authorize_dpos_p10_local(authorization, expected_engine_sha256)?,
            9 => genesis
                .ledger
                .authorize_dpos_p9_local(authorization, expected_engine_sha256)?,
            7 => genesis
                .ledger
                .authorize_dpos_p7_local(authorization, expected_engine_sha256)?,
            6 => genesis
                .ledger
                .authorize_dpos_p6_local(authorization, expected_engine_sha256)?,
            5 => genesis
                .ledger
                .authorize_dpos_p5_local(authorization, expected_engine_sha256)?,
            _ => return Err(BootstrapError::Contract),
        }
        // NativeExecutable has already pinned the actual open observer against
        // this immutable build lock; bind that same identity to the selected exact permit.
        let observer_lock: serde_json::Value = serde_json::from_slice(if profile == 21 {
            include_bytes!("../../../artifacts/abci-observer-swaps-s18-lock.json").as_slice()
        } else if profile == 19 {
            include_bytes!("../../../artifacts/abci-observer-swaps-s08-lock.json").as_slice()
        } else if profile == 20 || profile == 18 {
            include_bytes!("../../../artifacts/abci-observer-swaps-s07-lock.json").as_slice()
        } else if profile == 17 {
            include_bytes!("../../../artifacts/abci-observer-swaps-s06-lock.json").as_slice()
        } else if matches!(profile, 15 | 16) {
            include_bytes!("../../../artifacts/abci-observer-swaps-s04-lock.json").as_slice()
        } else if profile == 14 {
            include_bytes!("../../../artifacts/abci-observer-s06-subset-lock.json").as_slice()
        } else {
            include_bytes!("../../../artifacts/abci-observer-lock.json").as_slice()
        })
        .map_err(|_| BootstrapError::Contract)?;
        let permit = genesis
            .ledger
            .descriptor()
            .local_pndr_authorization()
            .ok_or(BootstrapError::Contract)?
            .manifest();
        if permit["native_artifacts"]["observer_sha256_hex"] != observer_lock["binary_sha256"] {
            return Err(BootstrapError::Contract);
        }
        check_control(&cancel, deadline)?;
        Ok(genesis)
    }
    /// Component callback injection only: the supplied ledger and crypto have
    /// already passed real native verification. This does not authenticate a
    /// CometBFT executable/genesis or enable native engine startup.
    #[cfg(test)]
    pub(crate) fn from_verified_ledger_for_test(ledger: Ledger, crypto: Arc<NativeCrypto>) -> Self {
        // Test-only injection starts from the already authenticated opaque Ledger;
        // production retains the operator's original independently selected pins.
        let descriptor = ledger.descriptor();
        let genesis = descriptor.nam_genesis();
        let initialization_trust = InitializationTrust {
            genesis: cec_nam::genesis::Trust {
                artifact: genesis.artifact_identity(),
                proof: genesis.context().proof,
                policy: genesis.context().policy,
            },
            descriptor: cec_ledger::descriptor_digest(descriptor.bytes()),
        };
        let app_state = EngineAppState {
            network_descriptor: ledger.descriptor().bytes().to_vec(),
            nam_genesis: ledger.descriptor().nam_genesis().bytes().to_vec(),
            config_hash: ledger.context().config,
        };
        Self {
            ledger,
            crypto,
            expected: RequestInitChain::default(),
            app_state,
            engine_sha256: [0; 32],
            transport_frame_bytes: 32 * 1024 * 1024,
            initialization_trust,
            native_executable: None,
        }
    }
    /// Load the sole current monetary wrapper using complete-artifact and roster/
    /// limits descriptor pins selected independently of supplied app-state bytes.
    pub fn load_nam(
        helper: &Path,
        engine_genesis: &Path,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
    ) -> Result<Self, BootstrapError> {
        Self::load_nam_with_cancel(
            helper,
            engine_genesis,
            expected_engine_sha256,
            expected_config_hash,
            artifacts,
            trusted,
            Arc::new(AtomicBool::new(false)),
            Instant::now() + crate::native::DEFAULT_NATIVE_WAIT,
        )
    }

    /// Load the pinned S07 evidence component for retained public-history replay.
    /// This factory never authorizes a native application or financial service.
    pub fn load_s07_component(
        helper: &Path,
        engine_genesis: &Path,
        blocks_directory: &Path,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
    ) -> Result<Self, BootstrapError> {
        Self::load_evidence_component(
            helper,
            engine_genesis,
            blocks_directory,
            expected_engine_sha256,
            expected_config_hash,
            artifacts,
            trusted,
            ObserverProfile::S07,
        )
    }
    /// Fresh closed retirement format with an independently matched helper pin.
    pub fn load_s08_component(
        helper: &Path,
        engine_genesis: &Path,
        blocks_directory: &Path,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
    ) -> Result<Self, BootstrapError> {
        Self::load_evidence_component(
            helper,
            engine_genesis,
            blocks_directory,
            expected_engine_sha256,
            expected_config_hash,
            artifacts,
            trusted,
            ObserverProfile::S08,
        )
    }
    pub fn load_rotation_component(
        helper: &Path,
        engine_genesis: &Path,
        blocks_directory: &Path,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
    ) -> Result<Self, BootstrapError> {
        Self::load_evidence_component(
            helper,
            engine_genesis,
            blocks_directory,
            expected_engine_sha256,
            expected_config_hash,
            artifacts,
            trusted,
            ObserverProfile::S08Rotation,
        )
    }
    pub fn load_rotation_removal_component(
        helper: &Path,
        engine_genesis: &Path,
        blocks_directory: &Path,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
    ) -> Result<Self, BootstrapError> {
        Self::load_evidence_component(
            helper,
            engine_genesis,
            blocks_directory,
            expected_engine_sha256,
            expected_config_hash,
            artifacts,
            trusted,
            ObserverProfile::S08RotationRemoval,
        )
    }
    pub fn load_emergency_removal_component(
        helper: &Path,
        engine_genesis: &Path,
        blocks_directory: &Path,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
    ) -> Result<Self, BootstrapError> {
        Self::load_evidence_component(
            helper,
            engine_genesis,
            blocks_directory,
            expected_engine_sha256,
            expected_config_hash,
            artifacts,
            trusted,
            ObserverProfile::S08EmergencyRemoval,
        )
    }
    /// Genesis-only inspection for the fixed closed operational-entry audit.
    /// No RPC/history evidence verifier or runtime admission is attached.
    pub(crate) fn audit_operational_entry(
        helper: &Path,
        engine_genesis: &Path,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<Self, BootstrapError> {
        let genesis = Self::load_nam_with_observer(
            helper,
            engine_genesis,
            expected_engine_sha256,
            expected_config_hash,
            artifacts,
            trusted,
            cancel,
            deadline,
            ObserverProfile::S08OperationalEntry,
        )?;
        let descriptor = genesis.ledger.descriptor();
        if !descriptor.dpos_operational_entry()
            || descriptor.network_admission_allowed()
            || descriptor.staking_config().is_none_or(|config| {
                config.local_profile != cec_ledger::staking::operational_entry_profile()
            })
        {
            return Err(BootstrapError::Contract);
        }
        Ok(genesis)
    }

    /// Exact closed native application profile. The live evidence source is
    /// selected independently from the genesis bytes and bound to this loader.
    pub fn load_operational_entry(
        helper: &Path,
        engine_genesis: &Path,
        rpc: &str,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
    ) -> Result<Self, BootstrapError> {
        let mut genesis = Self::load_nam_with_observer(
            helper,
            engine_genesis,
            expected_engine_sha256,
            expected_config_hash,
            artifacts,
            trusted,
            Arc::new(AtomicBool::new(false)),
            Instant::now() + crate::native::DEFAULT_NATIVE_WAIT,
            ObserverProfile::S08OperationalEntry,
        )?;
        let verifier = cec_ledger::evidence_verifier::EvidenceVerifier::from_pinned_rpc(
            genesis
                .native_executable()
                .ok_or(BootstrapError::Contract)?,
            engine_genesis,
            rpc,
            expected_engine_sha256,
        )?;
        genesis.ledger.bind_evidence_verifier(Arc::new(verifier))?;
        Ok(genesis)
    }

    /// The P6 public observer accepts history only through its exact keyed pin.
    /// It cannot construct the live ABCI application.
    pub fn load_operational_entry_component(
        helper: &Path,
        engine_genesis: &Path,
        blocks_directory: &Path,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
    ) -> Result<Self, BootstrapError> {
        Self::load_evidence_component(
            helper,
            engine_genesis,
            blocks_directory,
            expected_engine_sha256,
            expected_config_hash,
            artifacts,
            trusted,
            ObserverProfile::S08OperationalEntry,
        )
    }

    pub fn load_native_lifecycle(
        helper: &Path,
        engine_genesis: &Path,
        rpc: &str,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
    ) -> Result<Self, BootstrapError> {
        let mut genesis = Self::load_nam_with_observer(
            helper,
            engine_genesis,
            expected_engine_sha256,
            expected_config_hash,
            artifacts,
            trusted,
            Arc::new(AtomicBool::new(false)),
            Instant::now() + crate::native::DEFAULT_NATIVE_WAIT,
            ObserverProfile::B01NativeLifecycle,
        )?;
        let verifier = cec_ledger::evidence_verifier::EvidenceVerifier::from_pinned_rpc(
            genesis
                .native_executable()
                .ok_or(BootstrapError::Contract)?,
            engine_genesis,
            rpc,
            expected_engine_sha256,
        )?;
        genesis.ledger.bind_evidence_verifier(Arc::new(verifier))?;
        Ok(genesis)
    }

    /// The B01 public observer accepts history only through its exact keyed pin.
    /// It cannot construct the live ABCI application.
    pub fn load_native_lifecycle_component(
        helper: &Path,
        engine_genesis: &Path,
        blocks_directory: &Path,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
    ) -> Result<Self, BootstrapError> {
        Self::load_evidence_component(
            helper,
            engine_genesis,
            blocks_directory,
            expected_engine_sha256,
            expected_config_hash,
            artifacts,
            trusted,
            ObserverProfile::B01NativeLifecycle,
        )
    }

    fn load_evidence_component(
        helper: &Path,
        engine_genesis: &Path,
        blocks_directory: &Path,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
        observer: ObserverProfile,
    ) -> Result<Self, BootstrapError> {
        let mut genesis = Self::load_nam_with_observer(
            helper,
            engine_genesis,
            expected_engine_sha256,
            expected_config_hash,
            artifacts,
            trusted,
            Arc::new(AtomicBool::new(false)),
            Instant::now() + crate::native::DEFAULT_NATIVE_WAIT,
            observer,
        )?;
        if !genesis.ledger.descriptor().dpos_s07_core()
            || genesis.ledger.descriptor().network_admission_allowed()
        {
            return Err(BootstrapError::Contract);
        }
        let executable = genesis
            .native_executable()
            .ok_or(BootstrapError::Contract)?;
        let verifier = cec_ledger::evidence_verifier::EvidenceVerifier::from_pinned(
            executable,
            engine_genesis,
            blocks_directory,
            expected_engine_sha256,
        )?;
        genesis.ledger.bind_evidence_verifier(Arc::new(verifier))?;
        Ok(genesis)
    }

    /// Select one complete frozen replay source for both the native observer
    /// and the ledger's evidence verifier. This changes no genesis or verdict:
    /// both verifiers still authenticate the bytes against the original pin.
    /// Only the incremental adapter calls this after capturing its input.
    pub(crate) fn for_component_history(
        &self,
        engine_genesis: &Path,
        blocks: &Path,
    ) -> Result<(Self, Arc<cec_ledger::evidence_verifier::EvidenceVerifier>), BootstrapError> {
        let descriptor = self.ledger.descriptor();
        let exact_local = descriptor.admission_deadlines_enabled()
            || descriptor.dpos_b08_local()
            || descriptor.dpos_b07_local()
            || descriptor.dpos_b06_local()
            || descriptor.dpos_b04_local();
        let admitted_local = exact_local && descriptor.network_admission_allowed();
        if !descriptor.dpos_s07_core()
            || exact_local && !admitted_local
            || descriptor.network_admission_allowed() && !admitted_local
        {
            return Err(BootstrapError::Contract);
        }
        let verifier = Arc::new(
            cec_ledger::evidence_verifier::EvidenceVerifier::from_pinned(
                self.native_executable().ok_or(BootstrapError::Contract)?,
                engine_genesis,
                blocks,
                self.engine_sha256,
            )?,
        );
        let mut ledger = self.ledger.clone();
        ledger.bind_evidence_verifier(verifier.clone())?;
        Ok((
            Self {
                ledger,
                crypto: self.crypto.clone(),
                expected: self.expected.clone(),
                app_state: self.app_state.clone(),
                engine_sha256: self.engine_sha256,
                transport_frame_bytes: self.transport_frame_bytes,
                initialization_trust: self.initialization_trust.clone(),
                native_executable: self.native_executable.clone(),
            },
            verifier,
        ))
    }

    /// Test-only live evidence execution with the same checked genesis and
    /// verifier pin as independent replay. This does not enable client admission.
    #[cfg(test)]
    pub(crate) fn load_s07_native_for_test(
        helper: &Path,
        engine_genesis: &Path,
        rpc: &str,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
    ) -> Result<Self, BootstrapError> {
        let mut genesis = Self::load_nam_with_observer(
            helper,
            engine_genesis,
            expected_engine_sha256,
            expected_config_hash,
            artifacts,
            trusted,
            Arc::new(AtomicBool::new(false)),
            Instant::now() + crate::native::DEFAULT_NATIVE_WAIT,
            ObserverProfile::S07,
        )?;
        if !genesis.ledger.descriptor().dpos_s07_core()
            || genesis.ledger.descriptor().network_admission_allowed()
        {
            return Err(BootstrapError::Contract);
        }
        let verifier = cec_ledger::evidence_verifier::EvidenceVerifier::from_pinned_rpc(
            genesis
                .native_executable()
                .ok_or(BootstrapError::Contract)?,
            engine_genesis,
            rpc,
            expected_engine_sha256,
        )?;
        genesis.ledger.bind_evidence_verifier(Arc::new(verifier))?;
        Ok(genesis)
    }

    /// Native helper ownership, cancellation and one startup deadline are the
    /// same as the maintained engine contract. NAM artifacts are compiled trusted
    /// material; no old monetary profile/KAT is consulted to authenticate them.
    pub fn load_authority_continuity(
        helper: &Path,
        engine_genesis: &Path,
        rpc: &str,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
    ) -> Result<Self, BootstrapError> {
        let mut genesis = Self::load_nam_with_observer(
            helper,
            engine_genesis,
            expected_engine_sha256,
            expected_config_hash,
            artifacts,
            trusted,
            Arc::new(AtomicBool::new(false)),
            Instant::now() + crate::native::DEFAULT_NATIVE_WAIT,
            ObserverProfile::B03AuthorityContinuity,
        )?;
        let verifier = cec_ledger::evidence_verifier::EvidenceVerifier::from_pinned_rpc(
            genesis
                .native_executable()
                .ok_or(BootstrapError::Contract)?,
            engine_genesis,
            rpc,
            expected_engine_sha256,
        )?;
        genesis.ledger.bind_evidence_verifier(Arc::new(verifier))?;
        Ok(genesis)
    }

    /// Fresh B10 normal operational role over retained signed history. The exact
    /// local permit authorizes only this selected component's financial writer.
    pub fn load_b10_local(
        helper: &Path,
        engine_genesis: &Path,
        blocks_directory: &Path,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
        authorization: &[u8],
    ) -> Result<Self, BootstrapError> {
        #[cfg(not(feature = "pndr-local-network-candidate"))]
        {
            // Keep the public API available to read-only consumers while refusing
            // local financial authority before helper execution in this build.
            let _ = (
                helper,
                engine_genesis,
                blocks_directory,
                expected_engine_sha256,
                expected_config_hash,
                artifacts,
                trusted,
                authorization,
            );
            Err(BootstrapError::Contract)
        }
        #[cfg(feature = "pndr-local-network-candidate")]
        {
            let mut genesis = Self::load_evidence_component(
                helper,
                engine_genesis,
                blocks_directory,
                expected_engine_sha256,
                expected_config_hash,
                artifacts,
                trusted,
                ObserverProfile::B10Local,
            )?;
            genesis.ledger.authorize_dpos_b10_local(authorization)?;
            Ok(genesis)
        }
    }

    /// P2 owner coverage has a distinct descriptor, permit and native helper.
    pub fn load_b10_owner_local(
        helper: &Path,
        engine_genesis: &Path,
        blocks_directory: &Path,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
        authorization: &[u8],
    ) -> Result<Self, BootstrapError> {
        #[cfg(not(feature = "pndr-local-network-candidate"))]
        {
            // Keep the public API available to read-only consumers while refusing
            // local financial authority before helper execution in this build.
            let _ = (
                helper,
                engine_genesis,
                blocks_directory,
                expected_engine_sha256,
                expected_config_hash,
                artifacts,
                trusted,
                authorization,
            );
            Err(BootstrapError::Contract)
        }
        #[cfg(feature = "pndr-local-network-candidate")]
        {
            let mut genesis = Self::load_evidence_component(
                helper,
                engine_genesis,
                blocks_directory,
                expected_engine_sha256,
                expected_config_hash,
                artifacts,
                trusted,
                ObserverProfile::B10OwnerLocal,
            )?;
            genesis
                .ledger
                .authorize_dpos_b10_owner_local(authorization)?;
            Ok(genesis)
        }
    }

    /// P3 supply/vesting has its own exact descriptor, permit and helper pin.
    pub fn load_b10_supply_vesting_local(
        helper: &Path,
        engine_genesis: &Path,
        blocks_directory: &Path,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
        authorization: &[u8],
    ) -> Result<Self, BootstrapError> {
        #[cfg(not(feature = "pndr-local-network-candidate"))]
        {
            // Keep the public API available to read-only consumers while refusing
            // local financial authority before helper execution in this build.
            let _ = (
                helper,
                engine_genesis,
                blocks_directory,
                expected_engine_sha256,
                expected_config_hash,
                artifacts,
                trusted,
                authorization,
            );
            Err(BootstrapError::Contract)
        }
        #[cfg(feature = "pndr-local-network-candidate")]
        {
            let mut genesis = Self::load_evidence_component(
                helper,
                engine_genesis,
                blocks_directory,
                expected_engine_sha256,
                expected_config_hash,
                artifacts,
                trusted,
                ObserverProfile::B10SupplyVestingLocal,
            )?;
            genesis
                .ledger
                .authorize_dpos_b10_supply_vesting_local(authorization)?;
            Ok(genesis)
        }
    }

    /// Independently selected fresh P3 F1 descriptor, permit and normal helper.
    pub fn load_b10_supply_vesting_f1_local(
        helper: &Path,
        engine_genesis: &Path,
        blocks_directory: &Path,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
        authorization: &[u8],
    ) -> Result<Self, BootstrapError> {
        #[cfg(not(feature = "pndr-local-network-candidate"))]
        {
            // Keep the public API available to read-only consumers while refusing
            // local financial authority before helper execution in this build.
            let _ = (
                helper,
                engine_genesis,
                blocks_directory,
                expected_engine_sha256,
                expected_config_hash,
                artifacts,
                trusted,
                authorization,
            );
            Err(BootstrapError::Contract)
        }
        #[cfg(feature = "pndr-local-network-candidate")]
        {
            let mut genesis = Self::load_evidence_component(
                helper,
                engine_genesis,
                blocks_directory,
                expected_engine_sha256,
                expected_config_hash,
                artifacts,
                trusted,
                ObserverProfile::B10SupplyVestingF1Local,
            )?;
            genesis
                .ledger
                .authorize_dpos_b10_supply_vesting_local(authorization)?;
            Ok(genesis)
        }
    }

    /// Independently selected fresh P4 conditional descriptor, permit and normal helper.
    pub fn load_b10_conditional_local(
        helper: &Path,
        engine_genesis: &Path,
        blocks_directory: &Path,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
        authorization: &[u8],
    ) -> Result<Self, BootstrapError> {
        let mut genesis = Self::load_evidence_component(
            helper,
            engine_genesis,
            blocks_directory,
            expected_engine_sha256,
            expected_config_hash,
            artifacts,
            trusted,
            ObserverProfile::B10ConditionalLocal,
        )?;
        genesis
            .ledger
            .authorize_dpos_b10_conditional_local(authorization)?;
        Ok(genesis)
    }

    /// Independently selected fresh P5 native Swap descriptor, permit and normal helper.
    pub fn load_b10_swap_local(
        helper: &Path,
        engine_genesis: &Path,
        blocks_directory: &Path,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
        authorization: &[u8],
    ) -> Result<Self, BootstrapError> {
        let mut genesis = Self::load_evidence_component(
            helper,
            engine_genesis,
            blocks_directory,
            expected_engine_sha256,
            expected_config_hash,
            artifacts,
            trusted,
            ObserverProfile::B10SwapLocal,
        )?;
        genesis
            .ledger
            .authorize_dpos_b10_swap_local(authorization)?;
        Ok(genesis)
    }

    /// Exact inactive P6 semantics; the local root supplies separate permit context.
    pub fn load_b10_integrated_local(
        helper: &Path,
        engine_genesis: &Path,
        blocks_directory: &Path,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
        authorization: &[u8],
        expected_root: &Path,
    ) -> Result<Self, BootstrapError> {
        if blocks_directory != expected_root.join("public/blocks")
            || blocks_directory.canonicalize().ok().as_deref() != Some(blocks_directory)
        {
            return Err(BootstrapError::Contract);
        }
        Self::load_b10_integrated_local_with_cancel(
            helper,
            engine_genesis,
            expected_engine_sha256,
            expected_config_hash,
            artifacts,
            trusted,
            authorization,
            expected_root,
            Arc::new(AtomicBool::new(false)),
            Instant::now() + crate::native::DEFAULT_NATIVE_WAIT,
        )
    }

    /// Exact inactive P7 semantics; the local root supplies separate permit context.
    pub fn load_b10_lifetime_local(
        helper: &Path,
        engine_genesis: &Path,
        blocks_directory: &Path,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
        authorization: &[u8],
        expected_root: &Path,
    ) -> Result<Self, BootstrapError> {
        if blocks_directory != expected_root.join("public/blocks")
            || blocks_directory.canonicalize().ok().as_deref() != Some(blocks_directory)
        {
            return Err(BootstrapError::Contract);
        }
        Self::load_b10_lifetime_local_with_cancel(
            helper,
            engine_genesis,
            expected_engine_sha256,
            expected_config_hash,
            artifacts,
            trusted,
            authorization,
            expected_root,
            Arc::new(AtomicBool::new(false)),
            Instant::now() + crate::native::DEFAULT_NATIVE_WAIT,
        )
    }

    pub fn load_b10_retained_local(
        helper: &Path,
        engine_genesis: &Path,
        blocks_directory: &Path,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
        authorization: &[u8],
        expected_root: &Path,
    ) -> Result<Self, BootstrapError> {
        if blocks_directory != expected_root.join("public/blocks")
            || blocks_directory.canonicalize().ok().as_deref() != Some(blocks_directory)
        {
            return Err(BootstrapError::Contract);
        }
        Self::load_b10_retained_local_with_cancel(
            helper,
            engine_genesis,
            expected_engine_sha256,
            expected_config_hash,
            artifacts,
            trusted,
            authorization,
            expected_root,
            Arc::new(AtomicBool::new(false)),
            Instant::now() + crate::native::DEFAULT_NATIVE_WAIT,
        )
    }

    /// Bind the normal callback's byte source before this exact admitted B10
    /// genesis advances. RPC supplies public evidence, never financial authority.
    pub fn bind_b10_local_rpc(
        &mut self,
        engine_genesis: &Path,
        genesis_sha: Id,
        rpc: &str,
    ) -> Result<(), BootstrapError> {
        if !self.ledger.descriptor().admission_deadlines_enabled()
            || !self.ledger.descriptor().network_admission_allowed()
            || self.ledger.height() != 0
            || genesis_sha != self.engine_sha256
        {
            return Err(BootstrapError::Contract);
        }
        let executable = self.native_executable().ok_or(BootstrapError::Contract)?;
        if !executable.operational_native()
            || !executable.authority_continuity()
            || executable.participation()
        {
            return Err(BootstrapError::Contract);
        }
        let verifier = cec_ledger::evidence_verifier::EvidenceVerifier::from_pinned_rpc(
            executable,
            engine_genesis,
            rpc,
            genesis_sha,
        )?;
        self.ledger.bind_evidence_verifier(Arc::new(verifier))?;
        Ok(())
    }

    /// The B03 public observer accepts history only through its exact keyed pin.
    /// It cannot construct the live ABCI application.
    pub fn load_authority_continuity_component(
        helper: &Path,
        engine_genesis: &Path,
        blocks_directory: &Path,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
    ) -> Result<Self, BootstrapError> {
        Self::load_evidence_component(
            helper,
            engine_genesis,
            blocks_directory,
            expected_engine_sha256,
            expected_config_hash,
            artifacts,
            trusted,
            ObserverProfile::B03AuthorityContinuity,
        )
    }

    /// Same closed current-authority chain, independently pinned read-only
    /// diagnostic executable. This does not enable live ABCI or network admission.
    pub fn load_participation_history(
        helper: &Path,
        engine_genesis: &Path,
        blocks_directory: &Path,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
    ) -> Result<Self, BootstrapError> {
        Self::load_evidence_component(
            helper,
            engine_genesis,
            blocks_directory,
            expected_engine_sha256,
            expected_config_hash,
            artifacts,
            trusted,
            ObserverProfile::B09Participation,
        )
    }
    /// The B08 public observer accepts history only through its exact keyed pin.
    /// It cannot construct the live ABCI application.
    pub fn load_dpos_b08_component(
        helper: &Path,
        engine_genesis: &Path,
        blocks_directory: &Path,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
    ) -> Result<Self, BootstrapError> {
        Self::load_evidence_component(
            helper,
            engine_genesis,
            blocks_directory,
            expected_engine_sha256,
            expected_config_hash,
            artifacts,
            trusted,
            ObserverProfile::B08Local,
        )
    }

    pub fn load_nam_with_cancel(
        helper: &Path,
        engine_genesis: &Path,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<Self, BootstrapError> {
        Self::load_nam_with_observer(
            helper,
            engine_genesis,
            expected_engine_sha256,
            expected_config_hash,
            artifacts,
            trusted,
            cancel,
            deadline,
            ObserverProfile::Original,
        )
    }

    /// Read-only disposable signed Swaps fixture loader. This retains the normal
    /// native observer/genesis validators and independently pinned initialization.
    /// It accepts only the exact closed freshness descriptor with network admission
    /// disabled and carries no local effect grant. Exposing public history loading
    /// does not authorize application, wallet or financial service effects.
    #[allow(clippy::too_many_arguments)]
    pub fn load_swaps_freshness_component(
        helper: &Path,
        engine_genesis: &Path,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<Self, BootstrapError> {
        let genesis = Self::load_nam_with_observer(
            helper,
            engine_genesis,
            expected_engine_sha256,
            expected_config_hash,
            artifacts,
            trusted,
            cancel,
            deadline,
            ObserverProfile::SwapsS08,
        )?;
        let descriptor = genesis.ledger().descriptor();
        if !descriptor.swaps_freshness_component() || descriptor.network_admission_allowed() {
            return Err(BootstrapError::Contract);
        }
        Ok(genesis)
    }

    fn load_nam_with_observer(
        helper: &Path,
        engine_genesis: &Path,
        expected_engine_sha256: Id,
        expected_config_hash: Id,
        artifacts: Arc<Artifacts>,
        trusted: &InitializationTrust,
        cancel: Arc<AtomicBool>,
        deadline: Instant,
        observer: ObserverProfile,
    ) -> Result<Self, BootstrapError> {
        check_control(&cancel, deadline)?;
        if artifacts.identity() != trusted.genesis.proof {
            return Err(BootstrapError::Contract);
        }
        // NAM verification uses the supplied independently pinned artifacts.
        let crypto = Arc::new(NativeCrypto::new());
        check_control(&cancel, deadline)?;
        let hash = hex::encode(expected_engine_sha256);
        let native_executable = Arc::new(match observer {
            ObserverProfile::Original => {
                NativeExecutable::pin_controlled(helper, cancel.clone(), deadline)?
            }
            ObserverProfile::S06 => {
                NativeExecutable::pin_s06_controlled(helper, cancel.clone(), deadline)?
            }
            ObserverProfile::SwapsS04 => {
                NativeExecutable::pin_swaps_s04_controlled(helper, cancel.clone(), deadline)?
            }
            ObserverProfile::SwapsS08 => {
                NativeExecutable::pin_swaps_s08_controlled(helper, cancel.clone(), deadline)?
            }
            ObserverProfile::SwapsS18 => {
                NativeExecutable::pin_swaps_s18_controlled(helper, cancel.clone(), deadline)?
            }
            ObserverProfile::SwapsS09 => {
                NativeExecutable::pin_swaps_s09_controlled(helper, cancel.clone(), deadline)?
            }
            ObserverProfile::SwapsS07 => {
                NativeExecutable::pin_swaps_s07_controlled(helper, cancel.clone(), deadline)?
            }
            ObserverProfile::S07 => {
                NativeExecutable::pin_s07_controlled(helper, cancel.clone(), deadline)?
            }
            ObserverProfile::S08 => {
                NativeExecutable::pin_s08_controlled(helper, cancel.clone(), deadline)?
            }
            ObserverProfile::S08Rotation => {
                NativeExecutable::pin_rotation_controlled(helper, cancel.clone(), deadline)?
            }
            ObserverProfile::S08RotationRemoval => {
                NativeExecutable::pin_rotation_removal_controlled(helper, cancel.clone(), deadline)?
            }
            ObserverProfile::S08OperationalEntry => {
                NativeExecutable::pin_operational_entry_controlled(
                    helper,
                    cancel.clone(),
                    deadline,
                )?
            }
            ObserverProfile::B01NativeLifecycle => {
                NativeExecutable::pin_native_lifecycle_controlled(helper, cancel.clone(), deadline)?
            }
            ObserverProfile::B04Local => {
                NativeExecutable::pin_b04_local_controlled(helper, cancel.clone(), deadline)?
            }
            ObserverProfile::B10ConditionalLocal => {
                NativeExecutable::pin_b10_conditional_local_controlled(
                    helper,
                    cancel.clone(),
                    deadline,
                )?
            }
            ObserverProfile::B10IntegratedLocal => {
                NativeExecutable::pin_b10_integrated_local_controlled(
                    helper,
                    cancel.clone(),
                    deadline,
                )?
            }
            ObserverProfile::B10RetainedLocal => {
                NativeExecutable::pin_b10_retained_local_controlled(
                    helper,
                    cancel.clone(),
                    deadline,
                )?
            }
            ObserverProfile::B10RetainedFrontierLocal => {
                NativeExecutable::pin_b10_retained_frontier_local_controlled(
                    helper,
                    cancel.clone(),
                    deadline,
                )?
            }
            ObserverProfile::B10A7LiveLocal => NativeExecutable::pin_b10_a7_live_local_controlled(
                helper,
                cancel.clone(),
                deadline,
            )?,
            ObserverProfile::B10A8LiveLocal => NativeExecutable::pin_b10_a8_live_local_controlled(
                helper,
                cancel.clone(),
                deadline,
            )?,
            ObserverProfile::DposS02Candidate => {
                NativeExecutable::pin_dpos_s02_candidate_controlled(
                    helper,
                    cancel.clone(),
                    deadline,
                )?
            }
            ObserverProfile::DposS01Candidate => {
                NativeExecutable::pin_dpos_s01_candidate_controlled(
                    helper,
                    cancel.clone(),
                    deadline,
                )?
            }
            ObserverProfile::B10LifetimeLocal => {
                NativeExecutable::pin_b10_lifetime_local_controlled(
                    helper,
                    cancel.clone(),
                    deadline,
                )?
            }
            ObserverProfile::B10SwapLocal => {
                NativeExecutable::pin_b10_swap_local_controlled(helper, cancel.clone(), deadline)?
            }
            ObserverProfile::B10SupplyVestingF1Local => {
                NativeExecutable::pin_b10_supply_vesting_f1_local_controlled(
                    helper,
                    cancel.clone(),
                    deadline,
                )?
            }
            ObserverProfile::B10SupplyVestingLocal => {
                NativeExecutable::pin_b10_supply_vesting_local_controlled(
                    helper,
                    cancel.clone(),
                    deadline,
                )?
            }
            ObserverProfile::B10OwnerLocal => {
                NativeExecutable::pin_b10_owner_local_controlled(helper, cancel.clone(), deadline)?
            }
            ObserverProfile::B10Local => {
                NativeExecutable::pin_b10_local_controlled(helper, cancel.clone(), deadline)?
            }
            ObserverProfile::B08Local => {
                NativeExecutable::pin_b08_local_controlled(helper, cancel.clone(), deadline)?
            }
            ObserverProfile::B07Local => {
                NativeExecutable::pin_b07_local_controlled(helper, cancel.clone(), deadline)?
            }
            ObserverProfile::B06Local => {
                NativeExecutable::pin_b06_local_controlled(helper, cancel.clone(), deadline)?
            }
            ObserverProfile::B09Participation => {
                NativeExecutable::pin_participation_controlled(helper, cancel.clone(), deadline)?
            }
            ObserverProfile::B03AuthorityContinuity => {
                NativeExecutable::pin_authority_continuity_controlled(
                    helper,
                    cancel.clone(),
                    deadline,
                )?
            }
            ObserverProfile::S08EmergencyRemoval => {
                NativeExecutable::pin_emergency_removal_controlled(
                    helper,
                    cancel.clone(),
                    deadline,
                )?
            }
        });
        let mut process = NativeProcess::spawn_pinned(
            &native_executable,
            &[
                OsStr::new("--inspect-genesis"),
                OsStr::new("--genesis"),
                engine_genesis.as_os_str(),
                OsStr::new("--genesis-sha256"),
                OsStr::new(&hash),
            ],
            None,
            cancel.clone(),
            deadline,
        )?;
        let contract: NativeGenesisContract = process.line()?;
        process.finish()?;
        check_control(&cancel, deadline)?;
        if contract.schema != "cec-native-genesis-contract-v0" || contract.genesis_sha256 != hash {
            return Err(BootstrapError::Contract);
        }
        let native = decode_hex(
            &contract.request_init_chain_proto_hex,
            MAX_APPLICATION_FRAME_BYTES,
        )?;
        let expected =
            RequestInitChain::decode(native.as_slice()).map_err(|_| BootstrapError::Contract)?;
        let limits = Self::wrapper_limits();
        let app_state = EngineAppState::decode(&expected.app_state_bytes, limits)?;
        check_control(&cancel, deadline)?;
        let mut ledger = if matches!(
            observer,
            ObserverProfile::B10RetainedLocal
                | ObserverProfile::B10RetainedFrontierLocal
                | ObserverProfile::B10A7LiveLocal
                | ObserverProfile::B10A8LiveLocal
                | ObserverProfile::DposS01Candidate
                | ObserverProfile::DposS02Candidate
        ) {
            Ledger::initialize_nam_retained(
                &crypto,
                artifacts,
                &app_state.network_descriptor,
                &app_state.nam_genesis,
                trusted,
                &retained_staking_directory(engine_genesis)?,
            )?
        } else {
            Ledger::initialize_nam(
                &crypto,
                artifacts,
                &app_state.network_descriptor,
                &app_state.nam_genesis,
                trusted,
            )?
        };
        check_control(&cancel, deadline)?;
        if matches!(
            observer,
            ObserverProfile::SwapsS04
                | ObserverProfile::SwapsS07
                | ObserverProfile::SwapsS08
                | ObserverProfile::SwapsS18
                | ObserverProfile::SwapsS09
        ) != ledger.descriptor().swaps_local()
            || matches!(observer, ObserverProfile::SwapsS08)
                != ledger.descriptor().swaps_s08_local()
            || matches!(observer, ObserverProfile::SwapsS18)
                != ledger.descriptor().swaps_s18_local()
            || matches!(observer, ObserverProfile::SwapsS09)
                != ledger.descriptor().swaps_s09_local()
            || matches!(observer, ObserverProfile::SwapsS07)
                != ledger.descriptor().swaps_s07_local()
            || matches!(
                observer,
                ObserverProfile::S07
                    | ObserverProfile::S08
                    | ObserverProfile::S08Rotation
                    | ObserverProfile::S08EmergencyRemoval
                    | ObserverProfile::S08RotationRemoval
                    | ObserverProfile::S08OperationalEntry
                    | ObserverProfile::B01NativeLifecycle
                    | ObserverProfile::B03AuthorityContinuity
                    | ObserverProfile::B09Participation
                    | ObserverProfile::B10OwnerLocal
                    | ObserverProfile::B10SupplyVestingLocal
                    | ObserverProfile::B10SupplyVestingF1Local
                    | ObserverProfile::B10ConditionalLocal
                    | ObserverProfile::B10SwapLocal
                    | ObserverProfile::B10IntegratedLocal
                    | ObserverProfile::B10LifetimeLocal
                    | ObserverProfile::B10RetainedLocal
                    | ObserverProfile::B10RetainedFrontierLocal
                    | ObserverProfile::B10A7LiveLocal
                    | ObserverProfile::B10A8LiveLocal
                    | ObserverProfile::DposS01Candidate
                    | ObserverProfile::DposS02Candidate
                    | ObserverProfile::B10Local
                    | ObserverProfile::B08Local
                    | ObserverProfile::B07Local
                    | ObserverProfile::B06Local
                    | ObserverProfile::B04Local
            ) != ledger.descriptor().dpos_s07_core()
            || matches!(observer, ObserverProfile::S08)
                != ledger
                    .descriptor()
                    .staking_config()
                    .is_some_and(|c| c.retirement() && !c.native_lifecycle())
        {
            return Err(BootstrapError::Contract);
        }
        if matches!(observer, ObserverProfile::S08Rotation)
            != ledger
                .descriptor()
                .staking_config()
                .is_some_and(|c| c.rotation())
        {
            return Err(BootstrapError::Contract);
        }
        if matches!(observer, ObserverProfile::S08EmergencyRemoval)
            != ledger
                .descriptor()
                .staking_config()
                .is_some_and(|c| c.emergency_removal() && !c.native_lifecycle())
        {
            return Err(BootstrapError::Contract);
        }
        if matches!(observer, ObserverProfile::S08RotationRemoval)
            != ledger
                .descriptor()
                .staking_config()
                .is_some_and(|c| c.rotation_removal() && !c.native_lifecycle())
        {
            return Err(BootstrapError::Contract);
        }
        if matches!(observer, ObserverProfile::S08OperationalEntry)
            != ledger.descriptor().dpos_operational_entry()
        {
            return Err(BootstrapError::Contract);
        }
        if matches!(observer, ObserverProfile::B01NativeLifecycle)
            != ledger.descriptor().dpos_native_lifecycle()
        {
            return Err(BootstrapError::Contract);
        }
        if matches!(
            observer,
            ObserverProfile::B03AuthorityContinuity
                | ObserverProfile::B09Participation
                | ObserverProfile::B10OwnerLocal
                | ObserverProfile::B10SupplyVestingLocal
                | ObserverProfile::B10SupplyVestingF1Local
                | ObserverProfile::B10ConditionalLocal
                | ObserverProfile::B10SwapLocal
                | ObserverProfile::B10IntegratedLocal
                | ObserverProfile::B10LifetimeLocal
                | ObserverProfile::B10RetainedLocal
                | ObserverProfile::B10RetainedFrontierLocal
                | ObserverProfile::B10A7LiveLocal
                | ObserverProfile::B10A8LiveLocal
                | ObserverProfile::DposS01Candidate
                | ObserverProfile::DposS02Candidate
                | ObserverProfile::B10Local
                | ObserverProfile::B08Local
                | ObserverProfile::B07Local
                | ObserverProfile::B06Local
                | ObserverProfile::B04Local
        ) != ledger.descriptor().dpos_authority_continuity()
            || (matches!(observer, ObserverProfile::B10Local)
                != ledger.descriptor().dpos_b10_local()
                || matches!(observer, ObserverProfile::B10OwnerLocal)
                    != ledger.descriptor().dpos_b10_owner_local()
                || matches!(observer, ObserverProfile::B10ConditionalLocal)
                    != ledger.descriptor().dpos_b10_conditional_local()
                || matches!(observer, ObserverProfile::B10SwapLocal)
                    != ledger.descriptor().dpos_b10_swap_local()
                || matches!(observer, ObserverProfile::B10IntegratedLocal)
                    != ledger.descriptor().dpos_b10_integrated_local()
                || matches!(observer, ObserverProfile::B10LifetimeLocal)
                    != ledger.descriptor().dpos_b10_lifetime_local()
                || matches!(
                    observer,
                    ObserverProfile::B10RetainedLocal
                        | ObserverProfile::B10RetainedFrontierLocal
                        | ObserverProfile::B10A7LiveLocal
                        | ObserverProfile::B10A8LiveLocal
                        | ObserverProfile::DposS01Candidate
                        | ObserverProfile::DposS02Candidate
                ) != ledger.descriptor().dpos_b10_retained_local()
                || matches!(
                    observer,
                    ObserverProfile::B10RetainedFrontierLocal
                        | ObserverProfile::B10A7LiveLocal
                        | ObserverProfile::B10A8LiveLocal
                        | ObserverProfile::DposS01Candidate
                        | ObserverProfile::DposS02Candidate
                ) != ledger.descriptor().dpos_b10_retained_frontier_local()
                || matches!(observer, ObserverProfile::B10A7LiveLocal)
                    != ledger.descriptor().dpos_b10_a7_live_local()
                || matches!(observer, ObserverProfile::B10A8LiveLocal)
                    != ledger.descriptor().dpos_b10_a8_live_local()
                || matches!(observer, ObserverProfile::DposS01Candidate)
                    != ledger.descriptor().dpos_s01_candidate()
                || matches!(observer, ObserverProfile::DposS02Candidate)
                    != ledger.descriptor().dpos_s02_candidate()
                || matches!(
                    observer,
                    ObserverProfile::B10SupplyVestingLocal
                        | ObserverProfile::B10SupplyVestingF1Local
                ) != ledger.descriptor().dpos_b10_supply_vesting_local()
                || matches!(observer, ObserverProfile::B10SupplyVestingF1Local)
                    != ledger.descriptor().dpos_b10_supply_vesting_f1_local())
            || matches!(observer, ObserverProfile::B08Local) != ledger.descriptor().dpos_b08_local()
            || matches!(observer, ObserverProfile::B07Local) != ledger.descriptor().dpos_b07_local()
            || matches!(observer, ObserverProfile::B06Local) != ledger.descriptor().dpos_b06_local()
            || matches!(observer, ObserverProfile::B04Local) != ledger.descriptor().dpos_b04_local()
        {
            return Err(BootstrapError::Contract);
        }
        if ledger.context().config != expected_config_hash
            || app_state.config_hash != expected_config_hash
            || expected.chain_id != ledger.chain_id()
            || expected.initial_height != 1
            || expected.time.is_none()
        {
            return Err(BootstrapError::Contract);
        }
        let validators = native_validators(&expected)?;
        if validators.keys().copied().collect::<Vec<_>>()
            != ledger
                .descriptor()
                .members()
                .iter()
                .map(|member| member.comet_public_key)
                .collect::<std::collections::BTreeSet<_>>()
                .into_iter()
                .collect::<Vec<_>>()
        {
            return Err(BootstrapError::Contract);
        }
        if let Some(staking) = ledger.staking() {
            let profile = staking.config().local_profile;
            let fixed_four = ledger.descriptor().swaps_enabled()
                || profile == cec_core::pndr_s28_capacity::DposS06Local::identity()
                || profile == cec_core::pndr_s28_capacity::NamS12Local::identity()
                || profile == cec_core::pndr_s28_capacity::NamS10Local::identity()
                || profile == cec_core::pndr_s28_capacity::DposP3Local::identity()
                || profile == cec_core::pndr_s28_capacity::DposP5Local::identity()
                || profile == cec_core::pndr_s28_capacity::DposP6Local::identity()
                || profile == cec_core::pndr_s28_capacity::DposP7Local::identity()
                || profile == cec_core::pndr_s28_capacity::DposP9Local::identity()
                || profile == cec_core::pndr_s28_capacity::DposP10Local::identity()
                || profile == cec_core::pndr_s28_capacity::DposP11Local::identity();
            let s07_component = ledger.descriptor().dpos_s07_core();
            if !fixed_four
                && !s07_component
                && profile != cec_core::pndr_s28_capacity::DposI5Local::identity()
            {
                return Err(BootstrapError::Contract);
            }
            let powers = staking
                .authority_at(1)
                .map_err(|_| BootstrapError::Contract)?;
            // Economic vectors use pool order; native vectors use consensus
            // keys. Authenticate every association before comparing powers.
            if (!fixed_four && !s07_component && powers.len() != 1)
                || powers.len() != validators.len()
                || powers
                    .iter()
                    .map(|p| p.consensus)
                    .collect::<std::collections::BTreeSet<_>>()
                    .len()
                    != powers.len()
                || powers.iter().any(|power| {
                    validators.get(&power.consensus).copied() != i64::try_from(power.power).ok()
                })
            {
                return Err(BootstrapError::Contract);
            }
        } else if validators
            .values()
            .any(|power| Some(power) != validators.values().next())
        {
            return Err(BootstrapError::Contract);
        }
        let params = expected
            .consensus_params
            .as_ref()
            .ok_or(BootstrapError::Contract)?;
        if params
            .abci
            .as_ref()
            .is_none_or(|p| p.vote_extensions_enable_height != 0)
            || params.version.as_ref().is_none_or(|p| p.app != 0)
            || params
                .block
                .as_ref()
                .is_none_or(|p| p.max_bytes <= 0 || p.max_gas != -1)
            || params
                .validator
                .as_ref()
                .is_none_or(|p| p.pub_key_types != ["ed25519"])
        {
            return Err(BootstrapError::Contract);
        }
        let cec_limits = ledger.descriptor().limits();
        let needed = cec_limits
            .max_checkpoint_transactions
            .checked_mul(6)
            .and_then(|overhead| cec_limits.max_checkpoint_bytes.checked_add(overhead))
            .ok_or(BootstrapError::Contract)?;
        if needed as u64 > contract.max_data_bytes {
            return Err(BootstrapError::Contract);
        }
        let native_data_bytes =
            usize::try_from(contract.max_data_bytes).map_err(|_| BootstrapError::Contract)?;
        let native_block_bytes = params
            .block
            .as_ref()
            .ok_or(BootstrapError::Contract)?
            .max_bytes;
        if native_data_bytes == 0 || contract.max_data_bytes > native_block_bytes as u64 {
            return Err(BootstrapError::Contract);
        }
        let transport_frame_bytes = application_frame_bytes(native.len(), native_data_bytes)?;
        let raw_genesis = std::fs::read(engine_genesis).map_err(|_| BootstrapError::Contract)?;
        let binding = cec_ledger::native_context::NativeGenesisBinding::verify_bytes(
            &raw_genesis,
            expected_engine_sha256,
            &ledger,
        )?;
        ledger.bind_native_genesis(binding)?;
        check_control(&cancel, deadline)?;
        Ok(Self {
            ledger,
            crypto,
            expected,
            app_state,
            engine_sha256: expected_engine_sha256,
            transport_frame_bytes,
            initialization_trust: *trusted,
            native_executable: Some(native_executable),
        })
    }

    fn wrapper_limits() -> GenesisLimits {
        GenesisLimits {
            app_state_bytes: MAX_APPLICATION_FRAME_BYTES,
            descriptor_bytes: cec_ledger::descriptor::MAX_DESCRIPTOR_BYTES,
            genesis_bytes: cec_ledger::MAX_BOOTSTRAP_BYTES,
        }
    }

    /// Pinned genesis time is the advisory lower bound before the first block.
    pub(crate) fn initial_time(&self) -> Option<cec_core::block_context::ConsensusTime> {
        let time = self.expected.time.as_ref()?;
        cec_core::block_context::ConsensusTime {
            seconds: time.seconds,
            nanos: u32::try_from(time.nanos).ok()?,
        }
        .validate()
        .ok()
    }

    pub fn validate_request(&self, incoming: &RequestInitChain) -> Result<(), BootstrapError> {
        if incoming.chain_id != self.expected.chain_id
            || incoming.initial_height != 1
            || incoming.time != self.expected.time
            || incoming.consensus_params != self.expected.consensus_params
            || native_validators(incoming)? != native_validators(&self.expected)?
            || EngineAppState::decode(&incoming.app_state_bytes, Self::wrapper_limits())?
                != self.app_state
        {
            return Err(BootstrapError::Contract);
        }
        Ok(())
    }
    /// Separately checked operational DATA. Attaching it does not change any
    /// original descriptor, genesis ledger, profile or native authorization byte.
    pub fn with_operational_extension(
        mut self,
        extension: cec_core::pndr_swaps_s08_extension::VerifiedOperationalExtension,
    ) -> Result<Self, BootstrapError> {
        let context = self.ledger.context();
        if self
            .operational_extension()
            .is_some_and(|prior| prior != &extension)
            || !self.ledger.descriptor().swaps_s08_local()
            || !extension.matches_context(
                context.network,
                context.config,
                context.profile,
                self.ledger.genesis_hash(),
            )
            || extension.engine_genesis_sha256() != self.engine_sha256
        {
            return Err(BootstrapError::Contract);
        }
        self.ledger = self.ledger.with_operational_extension(extension)?;
        Ok(self)
    }
    /// Replace only the live tail reader after validating the enrolled original
    /// genesis. No descriptor, authorization or initialization bytes change.
    pub fn with_swaps_s08_tail_observer(
        mut self,
        helper: &Path,
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<Self, BootstrapError> {
        if !self.ledger.descriptor().swaps_s08_local()
            || !self
                .operational_extension()
                .is_some_and(|extension| extension.is_tail_successor())
            || self.native_executable.is_none()
        {
            return Err(BootstrapError::Contract);
        }
        self.native_executable = Some(Arc::new(NativeExecutable::pin_swaps_s08_tail_controlled(
            helper, cancel, deadline,
        )?));
        Ok(self)
    }
    pub fn operational_extension(
        &self,
    ) -> Option<&cec_core::pndr_swaps_s08_extension::VerifiedOperationalExtension> {
        self.ledger.operational_extension()
    }
    pub fn ledger(&self) -> &Ledger {
        &self.ledger
    }
    pub fn crypto(&self) -> Arc<NativeCrypto> {
        Arc::clone(&self.crypto)
    }
    /// Original external pins survive replay/reopen; received page metadata
    /// cannot appoint either the genesis or its finality roster/limits.
    pub fn initialization_trust(&self) -> &InitializationTrust {
        &self.initialization_trust
    }
    pub(crate) fn native_executable(&self) -> Option<Arc<NativeExecutable>> {
        self.native_executable.clone()
    }
    pub(crate) fn native_power_mode(&self) -> NativePowerMode {
        match self.native_executable.as_ref() {
            Some(executable)
                if (executable.rotation()
                    || (executable.operational_entry()
                        && self.ledger.descriptor().dpos_operational_entry())
                    || (executable.native_lifecycle()
                        && self.ledger.descriptor().dpos_native_lifecycle())
                    || (executable.authority_continuity()
                        && self.ledger.descriptor().dpos_authority_continuity()))
                    && self
                        .ledger
                        .descriptor()
                        .staking_config()
                        .is_some_and(|c| c.rotation_history() || c.authority_continuity()) =>
            {
                NativePowerMode::S08Rotation
            }
            Some(executable)
                if executable.s07_evidence() && self.ledger.descriptor().dpos_s07_core() =>
            {
                NativePowerMode::S07Evidence
            }
            Some(executable)
                if executable.s06_subset() && self.ledger.descriptor().dpos_s06_local() =>
            {
                NativePowerMode::S06Subset
            }
            _ => NativePowerMode::Fixed,
        }
    }
    pub fn engine_sha256(&self) -> Id {
        self.engine_sha256
    }
    pub fn transport_frame_bytes(&self) -> usize {
        self.transport_frame_bytes
    }
    pub fn native_block_bytes(&self) -> usize {
        // load checked the positive block bound and native transport envelope.
        self.expected
            .consensus_params
            .as_ref()
            .unwrap()
            .block
            .as_ref()
            .unwrap()
            .max_bytes as usize
    }
}

pub use cec_ledger::native_context::EngineAppState;
pub(crate) use cec_ledger::native_context::decode_hex;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retained_storage_uses_canonical_configured_engine_without_granting_authority() {
        let parent = std::env::temp_dir().canonicalize().unwrap();
        let root = parent.join(format!(
            "cec-retained-loader-data-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(root.join("engine/config")).unwrap();
        let engine = root.join("engine/config/genesis.json");
        std::fs::write(&engine, b"public DATA path fixture only").unwrap();
        assert_eq!(
            retained_staking_directory(&engine).unwrap(),
            root.join("public/staking")
        );
        assert!(retained_staking_directory(&root.join("elsewhere/genesis.json")).is_err());
        assert!(
            retained_staking_directory(Path::new("relative/engine/config/genesis.json")).is_err()
        );
        let alias = root.join("engine/config/alias.json");
        std::os::unix::fs::symlink(&engine, &alias).unwrap();
        assert!(retained_staking_directory(&alias).is_err());
        // Only disposable DATA created in this test is removed; no signer or
        // retained historical primary is opened by path-resolution evidence.
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    #[cfg(feature = "pndr-local-network-candidate")]
    #[ignore = "read-only fresh B04 public fixture and CEC_B04_HELPER required; no custody or services"]
    fn b04_checked_admission_refuses_crossed_permits_and_bare_component() {
        use cec_core::{cj, pndr_dpos_b04_binding as binding, pndr_dpos_b06_binding as old};
        let native = Path::new(binding::RUN_ROOT).join("native");
        let permit = std::fs::read(native.join("pndr-local-authorization.json")).unwrap();
        let value = cj::parse(&permit, cec_ledger::descriptor::MAX_DESCRIPTOR_BYTES).unwrap();
        let selected_id = |field: &str| -> Id {
            hex::decode(value[field].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap()
        };
        let helper = std::path::PathBuf::from(
            std::env::var_os("CEC_B04_HELPER").expect("exact B04 observer"),
        );
        let profile = crate::cli::NamProfileFiles::load(&native.join("profile")).unwrap();
        let engine = selected_id("engine_genesis_sha256_hex");
        let genesis = ApplicationGenesis::load_dpos_b04_local(
            &helper,
            &native.join("engine-genesis.json"),
            engine,
            selected_id("config_hash_hex"),
            profile.artifacts(),
            profile.trust(),
            &permit,
        )
        .unwrap();
        let ledger = genesis.ledger();
        assert!(ledger.descriptor().dpos_b04_local());
        assert!(!ledger.descriptor().dpos_b06_local());
        assert!(ledger.descriptor().network_admission_allowed());
        let bare = cec_ledger::NetworkDescriptor::parse_nam(
            ledger.descriptor().bytes(),
            ledger.descriptor().nam_genesis(),
            ledger.descriptor().nam_artifacts(),
            genesis.initialization_trust().descriptor,
        )
        .unwrap();
        assert!(bare.dpos_b04_local());
        assert!(!bare.network_admission_allowed());
        assert!(bare.b04_local_capacity_extension_pin().is_none());
        assert!(
            ledger
                .descriptor()
                .b04_local_capacity_extension_pin()
                .is_none()
        );
        let mut supplemented = value.clone();
        supplemented["local_capacity_extension_sha256_hex"] =
            serde_json::json!(hex::encode([7; 32]));
        let mut selected = ledger.clone();
        selected
            .authorize_dpos_b04_local(&cj::encode(&supplemented).unwrap(), engine)
            .unwrap();
        assert_eq!(
            selected.descriptor().b04_local_capacity_extension_pin(),
            Some([7; 32])
        );
        assert_eq!(selected.state_hash(), ledger.state_hash());
        assert_eq!(selected.context(), ledger.context());
        assert_eq!(selected.descriptor().bytes(), ledger.descriptor().bytes());
        for invalid in [
            serde_json::Value::Null,
            serde_json::json!(hex::encode([0; 32])),
            serde_json::json!("AA".repeat(32)),
        ] {
            let mut wrong = supplemented.clone();
            wrong["local_capacity_extension_sha256_hex"] = invalid;
            assert!(
                ledger
                    .clone()
                    .authorize_dpos_b04_local(&cj::encode(&wrong).unwrap(), engine)
                    .is_err()
            );
        }
        assert!(
            ledger
                .clone()
                .authorize_dpos_b06_local(&permit, engine)
                .is_err()
        );
        assert!(
            ledger
                .clone()
                .authorize_dpos_s06_local(&permit, engine)
                .is_err()
        );
        assert!(
            ledger
                .clone()
                .authorize_dpos_b04_local(&permit, engine)
                .is_ok()
        );
        for (pointer, replacement) in [
            (
                "/schema_version",
                serde_json::json!(old::AUTHORIZATION_SCHEMA),
            ),
            ("/genesis_hash_hex", serde_json::json!(hex::encode([0; 32]))),
            (
                "/descriptor_id_hex",
                serde_json::json!(hex::encode([0; 32])),
            ),
            (
                "/pndr_binding/schema_version",
                serde_json::json!(old::SCHEMA),
            ),
            (
                "/pndr_binding/restored_owner_root",
                serde_json::json!(old::RESTORED_OWNER_ROOT),
            ),
            (
                "/pndr_binding/owners/1/owner_root",
                serde_json::json!(binding::OWNER_ROOT),
            ),
            (
                "/native_artifacts/observer_sha256_hex",
                serde_json::json!(hex::encode([0; 32])),
            ),
        ] {
            let mut wrong = value.clone();
            *wrong.pointer_mut(pointer).unwrap() = replacement;
            assert!(
                ledger
                    .clone()
                    .authorize_dpos_b04_local(&cj::encode(&wrong).unwrap(), engine)
                    .is_err(),
                "{pointer}"
            );
        }
    }

    #[test]
    fn native_validator_parser_checks_every_key_power_and_exact_total_limit() {
        use tendermint_proto::v0_38::{abci::ValidatorUpdate, crypto::PublicKey};
        let mut request = RequestInitChain {
            validators: (1..=4)
                .map(|key| ValidatorUpdate {
                    pub_key: Some(PublicKey {
                        sum: Some(Sum::Ed25519(vec![key; 32])),
                    }),
                    power: i64::from(5 - key) * 10,
                })
                .collect(),
            ..Default::default()
        };
        let expected = native_validators(&request).unwrap();
        assert_eq!(expected.len(), 4);
        request.validators.reverse();
        assert_eq!(native_validators(&request).unwrap(), expected);
        let original = request.clone();
        request.validators[2].power = 0;
        assert!(native_validators(&request).is_err());
        request = original.clone();
        request.validators[2].pub_key = request.validators[1].pub_key.clone();
        assert!(native_validators(&request).is_err());
        request = original;
        for validator in &mut request.validators {
            validator.power = 1;
        }
        request.validators[2].power = i64::MAX / 8 - 3;
        assert!(native_validators(&request).is_ok());
        request.validators[2].power += 1;
        assert!(native_validators(&request).is_err());
    }

    fn limits() -> GenesisLimits {
        GenesisLimits {
            app_state_bytes: 4096,
            descriptor_bytes: 256,
            genesis_bytes: 128,
        }
    }
    fn state() -> EngineAppState {
        EngineAppState {
            network_descriptor: br#"{"network":"public-encoding-test-only"}"#.to_vec(),
            nam_genesis: b"NAMI1-encoding-test-only".to_vec(),
            config_hash: [0xab; 32],
        }
    }

    #[test]
    fn application_envelope_uses_native_data_and_checks_ceiling_and_overflow() {
        let native_data = 32 * 1024 * 1024;
        assert_eq!(
            application_frame_bytes(4096, native_data).unwrap(),
            native_data + APPLICATION_FRAME_OVERHEAD_BYTES
        );
        let maximum_body = MAX_APPLICATION_FRAME_BYTES - APPLICATION_FRAME_OVERHEAD_BYTES;
        assert_eq!(
            application_frame_bytes(maximum_body, 0).unwrap(),
            MAX_APPLICATION_FRAME_BYTES
        );
        assert!(application_frame_bytes(maximum_body + 1, 0).is_err());
        assert!(application_frame_bytes(0, usize::MAX).is_err());
    }

    #[test]
    fn native_proposal_and_response_serializers_fit_full_offered_data_and_large_headers() {
        use tendermint_proto::v0_38::abci::{
            self, CommitInfo, ExtendedCommitInfo, ExtendedVoteInfo, Misbehavior, Request,
            RequestFinalizeBlock, RequestPrepareProposal, RequestProcessProposal, Response,
            ResponseFinalizeBlock, ResponsePrepareProposal, Validator, VoteInfo,
        };
        // Exact serializers at the transport boundary. These payloads are
        // synthetic bytes, not accepted payments or native throughput evidence.
        let native_data = 32 * 1024 * 1024;
        let bound = application_frame_bytes(4096, native_data).unwrap();
        let txs: Vec<prost::bytes::Bytes> = vec![vec![0; 8188].into(); 4096];
        let validator = Validator {
            address: vec![1; 20].into(),
            power: i64::MAX,
        };
        let commit = CommitInfo {
            round: i32::MAX,
            votes: vec![
                VoteInfo {
                    validator: Some(validator.clone()),
                    block_id_flag: 2
                };
                2048
            ],
        };
        let extended = ExtendedCommitInfo {
            round: i32::MAX,
            votes: vec![
                ExtendedVoteInfo {
                    validator: Some(validator.clone()),
                    block_id_flag: 2,
                    ..Default::default()
                };
                2048
            ],
        };
        let misbehavior = vec![
            Misbehavior {
                validator: Some(validator),
                height: i64::MAX,
                total_voting_power: i64::MAX,
                ..Default::default()
            };
            2048
        ];
        let prepare = RequestPrepareProposal {
            txs: txs.clone(),
            max_tx_bytes: native_data as i64,
            local_last_commit: Some(extended),
            misbehavior: misbehavior.clone(),
            height: i64::MAX,
            next_validators_hash: vec![0; 32].into(),
            proposer_address: vec![0; 20].into(),
            ..Default::default()
        };
        let process = RequestProcessProposal {
            txs: txs.clone(),
            proposed_last_commit: Some(commit.clone()),
            misbehavior: misbehavior.clone(),
            height: i64::MAX,
            hash: vec![0; 32].into(),
            next_validators_hash: vec![0; 32].into(),
            proposer_address: vec![0; 20].into(),
            ..Default::default()
        };
        let finalize = RequestFinalizeBlock {
            txs,
            decided_last_commit: Some(commit),
            misbehavior,
            height: i64::MAX,
            hash: vec![0; 32].into(),
            next_validators_hash: vec![0; 32].into(),
            proposer_address: vec![0; 20].into(),
            ..Default::default()
        };
        for value in [
            abci::request::Value::PrepareProposal(prepare),
            abci::request::Value::ProcessProposal(process),
            abci::request::Value::FinalizeBlock(finalize),
        ] {
            let request = Request { value: Some(value) };
            let encoded = request.encode_length_delimited_to_vec();
            assert!(encoded.len() > 16 * 1024 * 1024);
            assert!(encoded.len() <= bound);
            assert_eq!(
                Request::decode_length_delimited(encoded.as_slice()).unwrap(),
                request
            );
        }
        let selected = vec![vec![0; 16384].into(); 1024];
        let responses = [
            abci::response::Value::PrepareProposal(ResponsePrepareProposal { txs: selected }),
            abci::response::Value::FinalizeBlock(ResponseFinalizeBlock {
                tx_results: vec![abci::ExecTxResult::default(); 1024],
                app_hash: vec![0; 32].into(),
                ..Default::default()
            }),
        ];
        for value in responses {
            let response = Response { value: Some(value) };
            let encoded = response.encode_length_delimited_to_vec();
            assert!(encoded.len() <= bound);
            assert_eq!(
                Response::decode_length_delimited(encoded.as_slice()).unwrap(),
                response
            );
        }
        let init = RequestInitChain {
            app_state_bytes: vec![0; 32 * 1024 * 1024].into(),
            chain_id: "cec0-".to_owned() + &"ab".repeat(20),
            ..Default::default()
        };
        let bound = application_frame_bytes(init.encoded_len(), native_data).unwrap();
        let request = Request {
            value: Some(abci::request::Value::InitChain(init)),
        };
        assert!(request.encode_length_delimited_to_vec().len() <= bound);
    }

    #[test]
    fn native_wrapper_remarshalling_preserves_exact_identity_bytes() {
        let state = state();
        let encoded = state.encode().unwrap();
        let generic: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
        let pretty = serde_json::to_vec_pretty(&generic).unwrap();
        assert_ne!(encoded, pretty);
        assert_eq!(EngineAppState::decode(&encoded, limits()).unwrap(), state);
        assert_eq!(EngineAppState::decode(&pretty, limits()).unwrap(), state);
        assert_eq!(
            state.chain_id(),
            "cec0-abababababababababababababababababababab"
        );
    }

    #[test]
    fn rejects_ambiguous_wrapper_noncanonical_inner_bytes_and_predecessor_schema() {
        let state = state();
        let encoded = state.encode().unwrap();
        let mut duplicate = encoded[..encoded.len() - 1].to_vec();
        duplicate.extend_from_slice(br#", "schema_version":"cec-engine-app-state-v0"}"#);
        assert_eq!(
            EngineAppState::decode(&duplicate, limits()),
            Err(GenesisError::Encoding)
        );
        let generic: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
        for (key, value) in [
            ("unknown", "x".to_owned()),
            ("config_hash_hex", "AB".repeat(32)),
            ("config_hash_hex", "ab".repeat(31)),
            ("nam_genesis_hex", "001".to_owned()),
            ("schema_version", "cec-engine-app-state-v0".to_owned()),
            (
                "network_descriptor_hex",
                hex::encode(br#"{ "network":"x"}"#),
            ),
            (
                "genesis_metadata_hex",
                hex::encode(br#"{"entries":[],"entries":[]}"#),
            ),
        ] {
            let mut bad = generic.clone();
            bad[key] = value.into();
            assert!(EngineAppState::decode(&serde_json::to_vec(&bad).unwrap(), limits()).is_err());
        }
    }

    #[test]
    fn size_caps_apply_before_outer_parse_and_hex_allocation() {
        let encoded = state().encode().unwrap();
        let mut bounded = limits();
        bounded.app_state_bytes = encoded.len() - 1;
        assert_eq!(
            EngineAppState::decode(&encoded, bounded),
            Err(GenesisError::Limit)
        );
        bounded = limits();
        bounded.genesis_bytes = 3;
        assert_eq!(
            EngineAppState::decode(&encoded, bounded),
            Err(GenesisError::Limit)
        );
    }
}
