//! Genuine local experiment construction. Plan/resource limits are operational
//! choices; the exact CEC descriptor and genesis remain ledger-validated bytes.
pub mod dpos_p5;
use cec_abci::{cli::NamProfileFiles, genesis::ApplicationGenesis, observer::VerifiedReplay};
use cec_core::{Id, cj};
use cec_nam::{genesis, proof::Artifacts};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
// Operational construction bounds: 1,000 independent sender/recipient pairs
// plus finite setup inventory. They do not enter deterministic block validity.
const MAX_INPUT: u64 = 4 * 1024 * 1024;
const MAX_WALLETS: usize = 2048;
const MAX_ALLOCATIONS: usize = 2048;
const MAX_AGGREGATE_WORKERS: usize = 256;
pub const DEFAULT_NATIVE_BLOCK_MAX_BYTES: usize = 32 * 1024 * 1024;
fn default_native_block_max_bytes() -> usize {
    DEFAULT_NATIVE_BLOCK_MAX_BYTES
}
fn default_aggregate_worker_budget() -> usize {
    128
}
fn default_initializer_proof_threads() -> usize {
    8
}
fn require_initializer_pool_threads(requested: usize, actual: usize) -> Result<()> {
    if !(1..=32).contains(&requested) || requested != actual {
        return Err("LAB_INITIALIZER_PROOF_POOL_MISMATCH".into());
    }
    Ok(())
}
pub const REFERENCE_PROFILE_NAME: &str = "CEC-NAM";
pub const REFERENCE_DRIVER: &[u8] = include_bytes!("../../../scripts/cec-lab");

/// Exact current compiled NAM material, queried before provisioning identities.
pub fn profile_identity() -> Result<Value> {
    let artifacts = Artifacts::derive()?;
    Ok(json!({
        "schema": "cec-lab-profile-identity-v1",
        "profile_name": REFERENCE_PROFILE_NAME,
        "profile_id_hex": hex::encode(artifacts.identity()),
        "dpos_i5_local_profile_hex": hex::encode(cec_core::pndr_s28_capacity::DposI5Local::identity()),
        "dpos_p3_local_profile_hex": hex::encode(cec_core::pndr_s28_capacity::DposP3Local::identity()),
        "dpos_p5_local_profile_hex": hex::encode(cec_core::pndr_s28_capacity::DposP5Local::identity()),
        "dpos_p6_local_profile_hex": hex::encode(cec_core::pndr_s28_capacity::DposP6Local::identity()),
        "dpos_p7_local_profile_hex": hex::encode(cec_core::pndr_s28_capacity::DposP7Local::identity()),
        "dpos_p9_local_profile_hex": hex::encode(cec_core::pndr_s28_capacity::DposP9Local::identity()),
        "dpos_p10_local_profile_hex": hex::encode(cec_core::pndr_s28_capacity::DposP10Local::identity()),
        "dpos_p11_local_profile_hex": hex::encode(cec_core::pndr_s28_capacity::DposP11Local::identity()),
        "swaps_s08_local_profile_hex": hex::encode(cec_core::pndr_s28_capacity::SwapsS08Local::identity()),
        "swaps_s18_local_profile_hex": hex::encode(cec_core::pndr_s28_capacity::SwapsS18Local::identity()),
        "swaps_s09_local_profile_hex": hex::encode(cec_core::pndr_s28_capacity::SwapsS09Local::identity()),
        "swaps_s07_local_profile_hex": hex::encode(cec_core::pndr_s28_capacity::SwapsS07Local::identity()),
        "swaps_s06_local_profile_hex": hex::encode(cec_core::pndr_s28_capacity::SwapsS06Local::identity()),
        "swaps_s05_local_profile_hex": hex::encode(cec_core::pndr_s28_capacity::SwapsS05Local::identity()),
        "swaps_s04_local_profile_hex": hex::encode(cec_core::pndr_s28_capacity::SwapsS04Local::identity()),
        "dpos_s06_local_profile_hex": hex::encode(cec_core::pndr_s28_capacity::DposS06Local::identity()),
        "nam_s12_local_profile_hex": hex::encode(cec_core::pndr_s28_capacity::NamS12Local::identity()),
        "nam_s12_service_capacity_hex": hex::encode(cec_core::pndr_publication::Capacity::DposI5LocalV1.identity()),
        "nam_s10_local_profile_hex": hex::encode(cec_core::pndr_s28_capacity::NamS10Local::identity()),
        "artifact_sha256": {
            "nam-parameters.bin": hex::encode(Sha256::digest(artifacts.parameter_bytes())),
            "nam-verifier.bin": hex::encode(Sha256::digest(artifacts.verifier_bytes())),
            "Cargo.lock": hex::encode(Sha256::digest(include_bytes!("../../../Cargo.lock"))),
        },
        "driver_sha256": hex::encode(Sha256::digest(REFERENCE_DRIVER))
    }))
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsensusLimits {
    pub max_transaction_bytes: usize,
    pub max_frame_bytes: usize,
    pub max_checkpoint_bytes: usize,
    pub max_checkpoint_transactions: usize,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalPlan {
    pub checkpoint_interval_ms: u64,
    pub proof_workers: usize,
    /// Setup-only inner-proof pool; generation ends before runtime timing.
    #[serde(default = "default_initializer_proof_threads")]
    pub initializer_proof_threads: usize,
    pub verification_workers: usize,
    pub node_proof_threads: usize,
    pub collector_workers: usize,
    pub max_pending: usize,
    pub max_per_peer: usize,
    pub request_timeout_ms: u64,
    pub engine_workers: usize,
    /// Native block envelope, separate from exact CEC transaction payload bytes.
    #[serde(default = "default_native_block_max_bytes")]
    pub native_block_max_bytes: usize,
    /// Declared finite aggregate execution budget, checked before fresh keys.
    #[serde(default = "default_aggregate_worker_budget")]
    pub aggregate_worker_budget: usize,
    /// S10 optional proposer traffic only; binding completion keeps full limits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub optional_selection: Option<SelectionBudget>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    pub schema: String,
    pub mode: String,
    pub validator_count: usize,
    pub wallets: Vec<String>,
    /// Public owner commitments from already-created ordinary owner wallets.
    #[serde(default)]
    pub nam_owners: BTreeMap<String, String>,
    /// Independently selected public admission signer, fixed before genesis.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nam_admission_key_hex: Option<String>,
    pub consensus_limits: ConsensusLimits,
    pub local: LocalPlan,
    /// Explicit local-only selection; compiling the feature never selects it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pndr_local_authorization: Option<bool>,
    /// Separate finite native DPoS profile, never selected by a NAM permit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dpos_i5: Option<DposI5Plan>,
    /// Fixed four-member reward-only native profile.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dpos_p3: Option<DposI5Plan>,
    /// Fixed four-member native financial handover profile.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dpos_p5: Option<DposI5Plan>,
    /// Independent fixed-four owner/delivery profile.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dpos_p6: Option<DposI5Plan>,
    /// Public precreated owner and immutable worker bindings; never a retained permit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dpos_p6_binding: Option<Value>,
    /// Protected finalized-prefix commission SHARE materialization only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dpos_p7: Option<DposI5Plan>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dpos_p7_binding: Option<Value>,
    /// Protected no-output Reserve capture and exact delayed realization only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dpos_p9: Option<DposI5Plan>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dpos_p9_binding: Option<Value>,
    /// Earlier-kit pending Reserve recovery with the original provider pair.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dpos_p10: Option<DposI5Plan>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dpos_p10_binding: Option<Value>,
    /// Existing private SHARE recovery under original-pair authority.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dpos_p11: Option<DposI5Plan>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dpos_p11_binding: Option<Value>,
    /// Fresh fixed-four shared fees; never selected by an older development permit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nam_s10: Option<DposI5Plan>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nam_s10_binding: Option<Value>,
    /// Fresh current NAM with original-pair recovery; independently authorized.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nam_s12: Option<DposI5Plan>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nam_s12_binding: Option<Value>,
    /// Fresh S06 funded entry, direct moves, exit and original-pair recovery.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dpos_s06: Option<DposI5Plan>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dpos_s06_binding: Option<Value>,
    /// Exact fresh fixed-four S09 offer/bootstrap selection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swaps_s09: Option<DposI5Plan>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swaps_s18: Option<DposI5Plan>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swaps_s07: Option<DposI5Plan>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swaps_s08: Option<DposI5Plan>,
    /// Exact fixed-four S06 native-ETH/current-NAM selection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swaps_s06: Option<DposI5Plan>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swaps_s09_binding: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swaps_s18_binding: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swaps_s07_binding: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swaps_s08_binding: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swaps_s06_binding: Option<Value>,
    /// Exact fixed-four S05 current-NAM/local-EVM selection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swaps_s05: Option<DposI5Plan>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swaps_s05_binding: Option<Value>,
    /// Exact fixed-four S04 original services and wallet recovery.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swaps_s04: Option<DposI5Plan>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swaps_s04_binding: Option<Value>,
    /// Measured immutable consensus work policy, required before S10 identities.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_policy: Option<MeasuredPolicy>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelectionBudget {
    pub max_public_bytes: u64,
    pub max_work: String,
}
impl SelectionBudget {
    fn validate(&self, policy: &cec_nam::fees::ResourcePolicy) -> Result<()> {
        let work: u128 = self.max_work.parse().map_err(|_| "LAB_OPTIONAL_WORK")?;
        if self.max_public_bytes == 0
            || self.max_public_bytes > policy.max_public_bytes
            || work == 0
            || work > policy.max_work
            || work.to_string() != self.max_work
        {
            return Err("LAB_OPTIONAL_SELECTION".into());
        }
        Ok(())
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeasuredPolicy {
    pub weights: [u64; 7],
    pub max_public_bytes: u64,
    pub max_work: String,
}
impl MeasuredPolicy {
    pub fn policy(&self) -> Result<cec_nam::fees::ResourcePolicy> {
        let work: u128 = self.max_work.parse().map_err(|_| "LAB_MEASURED_WORK")?;
        if work.to_string() != self.max_work {
            return Err("LAB_MEASURED_WORK".into());
        }
        let policy = cec_nam::fees::ResourcePolicy {
            weights: cec_nam::fees::ResourceUsage::from_terms(self.weights),
            max_public_bytes: self.max_public_bytes,
            max_work: work,
        };
        policy.validate()?;
        Ok(policy)
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DposI5Plan {
    pub initial_height: u64,
    pub protocol_minimum: u64,
    pub trust_seconds: u64,
    pub evidence_seconds: u64,
    pub unbonding_seconds: u64,
    pub local_profile_hex: String,
}
impl DposI5Plan {
    fn validate(&self) -> Result<()> {
        self.validate_profile(cec_core::pndr_s28_capacity::DposI5Local::identity())
    }
    fn validate_profile(&self, profile: Id) -> Result<()> {
        if self.initial_height != 1
            || self.protocol_minimum == 0
            || self.trust_seconds == 0
            || u128::from(self.trust_seconds) * 6 != u128::from(self.evidence_seconds) * 5
            || u128::from(self.trust_seconds) * 7 != u128::from(self.unbonding_seconds) * 5
            || self.unbonding_seconds > 604800
            || id(&self.local_profile_hex)? != profile
        {
            return Err("LAB_DPOS_I5_PROFILE".into());
        }
        Ok(())
    }
}

/// Public signed genesis inputs emitted by the maintained owner initializer.
/// Construction is rechecked through the same current genesis authenticator.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DposGenesisBundle {
    schema: String,
    bootstrap_hex: String,
    registry_hex: String,
    allocations_hex: String,
    partition_hex: String,
    genesis_artifact_hex: String,
}
fn identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}
pub fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T> {
    if fs::metadata(path)?.len() > MAX_INPUT {
        return Err("LAB_INPUT_LIMIT".into());
    }
    Ok(serde_json::from_slice(&fs::read(path)?)?)
}
impl Plan {
    pub fn read(path: &Path) -> Result<Self> {
        let plan: Self = read_json(path)?;
        plan.validate()?;
        if plan.pndr_local_authorization != Some(true) {
            return Err("LAB_CURRENT_NAM_LOCAL_SELECTION_REQUIRED".into());
        }
        Ok(plan)
    }
    pub fn validate(&self) -> Result<()> {
        let limits = &self.consensus_limits;
        let local = &self.local;
        if [
            self.dpos_i5.is_some(),
            self.dpos_p3.is_some(),
            self.dpos_p5.is_some(),
            self.dpos_p6.is_some(),
            self.dpos_p7.is_some(),
            self.dpos_p9.is_some(),
            self.dpos_p10.is_some(),
            self.dpos_p11.is_some(),
            self.nam_s10.is_some(),
            self.nam_s12.is_some(),
            self.dpos_s06.is_some(),
            self.swaps_s04.is_some(),
            self.swaps_s05.is_some(),
            self.swaps_s08.is_some(),
            self.swaps_s18.is_some(),
            self.swaps_s09.is_some(),
            self.swaps_s07.is_some(),
            self.swaps_s06.is_some(),
        ]
        .into_iter()
        .filter(|selected| *selected)
        .count()
            > 1
        {
            return Err("LAB_DPOS_PROFILE_SELECTION".into());
        }
        let nam_fee = self.nam_s10.is_some()
            || self.nam_s12.is_some()
            || self.dpos_s06.is_some()
            || self.swaps_s04.is_some()
            || self.swaps_s05.is_some()
            || self.swaps_s08.is_some()
            || self.swaps_s18.is_some()
            || self.swaps_s09.is_some()
            || self.swaps_s07.is_some()
            || self.swaps_s06.is_some();
        if self.nam_s10.is_some() != self.nam_s10_binding.is_some()
            || self.nam_s12.is_some() != self.nam_s12_binding.is_some()
            || self.dpos_s06.is_some() != self.dpos_s06_binding.is_some()
            || self.swaps_s04.is_some() != self.swaps_s04_binding.is_some()
            || self.swaps_s05.is_some() != self.swaps_s05_binding.is_some()
            || self.swaps_s08.is_some() != self.swaps_s08_binding.is_some()
            || self.swaps_s18.is_some() != self.swaps_s18_binding.is_some()
            || self.swaps_s09.is_some() != self.swaps_s09_binding.is_some()
            || self.swaps_s07.is_some() != self.swaps_s07_binding.is_some()
            || self.swaps_s06.is_some() != self.swaps_s06_binding.is_some()
            || nam_fee != self.resource_policy.is_some()
            || nam_fee != self.local.optional_selection.is_some()
        {
            return Err("LAB_NAM_S10_BINDING_POLICY_SELECTION".into());
        }
        if let Some(config) = self
            .swaps_s18
            .as_ref()
            .or(self.swaps_s09.as_ref())
            .or(self.swaps_s08.as_ref())
            .or(self.swaps_s07.as_ref())
            .or(self.swaps_s06.as_ref())
            .or(self.swaps_s05.as_ref())
            .or(self.swaps_s04.as_ref())
            .or(self.dpos_s06.as_ref())
            .or(self.nam_s12.as_ref())
            .or(self.nam_s10.as_ref())
        {
            let binding = if self.swaps_s08.is_some() {
                if self.local.checkpoint_interval_ms
                    != cec_core::pndr_s28_capacity::SwapsS08Local::BLOCK_INTERVAL_MS
                {
                    return Err("LAB_SWAPS_S08_BLOCK_INTERVAL".into());
                }
                config.validate_profile(cec_core::pndr_s28_capacity::SwapsS08Local::identity())?;
                cec_core::pndr_swaps_s08_binding::verify(
                    self.swaps_s08_binding
                        .as_ref()
                        .ok_or("LAB_SWAPS_S08_BINDING")?,
                )?
            } else if self.swaps_s18.is_some() {
                if self.local.checkpoint_interval_ms
                    != cec_core::pndr_s28_capacity::SwapsS18Local::BLOCK_INTERVAL_MS
                {
                    return Err("LAB_SWAPS_S18_BLOCK_INTERVAL".into());
                }
                config.validate_profile(cec_core::pndr_s28_capacity::SwapsS18Local::identity())?;
                cec_core::pndr_swaps_s18_binding::verify(
                    self.swaps_s18_binding
                        .as_ref()
                        .ok_or("LAB_SWAPS_S18_BINDING")?,
                )?
            } else if self.swaps_s09.is_some() {
                if self.local.checkpoint_interval_ms
                    != cec_core::pndr_s28_capacity::SwapsS09Local::BLOCK_INTERVAL_MS
                {
                    return Err("LAB_SWAPS_S09_BLOCK_INTERVAL".into());
                }
                config.validate_profile(cec_core::pndr_s28_capacity::SwapsS09Local::identity())?;
                cec_core::pndr_swaps_s09_binding::verify(
                    self.swaps_s09_binding
                        .as_ref()
                        .ok_or("LAB_SWAPS_S09_BINDING")?,
                )?
            } else if self.swaps_s07.is_some() {
                if self.local.checkpoint_interval_ms
                    != cec_core::pndr_s28_capacity::SwapsS07Local::BLOCK_INTERVAL_MS
                {
                    return Err("LAB_SWAPS_S07_BLOCK_INTERVAL".into());
                }
                config.validate_profile(cec_core::pndr_s28_capacity::SwapsS07Local::identity())?;
                cec_core::pndr_swaps_s07_binding::verify(
                    self.swaps_s07_binding
                        .as_ref()
                        .ok_or("LAB_SWAPS_S07_BINDING")?,
                )?
            } else if self.swaps_s06.is_some() {
                if self.local.checkpoint_interval_ms
                    != cec_core::pndr_s28_capacity::SwapsS06Local::BLOCK_INTERVAL_MS
                {
                    return Err("LAB_SWAPS_S06_BLOCK_INTERVAL".into());
                }
                config.validate_profile(cec_core::pndr_s28_capacity::SwapsS06Local::identity())?;
                cec_core::pndr_swaps_s06_binding::verify(
                    self.swaps_s06_binding
                        .as_ref()
                        .ok_or("LAB_SWAPS_S06_BINDING")?,
                )?
            } else if self.swaps_s05.is_some() {
                if self.local.checkpoint_interval_ms
                    != cec_core::pndr_s28_capacity::SwapsS05Local::BLOCK_INTERVAL_MS
                {
                    return Err("LAB_SWAPS_S05_BLOCK_INTERVAL".into());
                }
                config.validate_profile(cec_core::pndr_s28_capacity::SwapsS05Local::identity())?;
                cec_core::pndr_swaps_s05_binding::verify(
                    self.swaps_s05_binding
                        .as_ref()
                        .ok_or("LAB_SWAPS_S05_BINDING")?,
                )?
            } else if self.swaps_s04.is_some() {
                if self.local.checkpoint_interval_ms
                    != cec_core::pndr_s28_capacity::SwapsS04Local::BLOCK_INTERVAL_MS
                {
                    return Err("LAB_SWAPS_S04_BLOCK_INTERVAL".into());
                }
                config.validate_profile(cec_core::pndr_s28_capacity::SwapsS04Local::identity())?;
                cec_core::pndr_swaps_s04_binding::verify(
                    self.swaps_s04_binding
                        .as_ref()
                        .ok_or("LAB_SWAPS_S04_BINDING")?,
                )?
            } else if self.dpos_s06.is_some() {
                if self.local.checkpoint_interval_ms
                    != cec_core::pndr_s28_capacity::DposS06Local::BLOCK_INTERVAL_MS
                {
                    return Err("LAB_S06_BLOCK_INTERVAL".into());
                }
                config.validate_profile(cec_core::pndr_s28_capacity::DposS06Local::identity())?;
                cec_core::pndr_s28_capacity::S06TimingProfile::from_seconds(
                    config.trust_seconds,
                    config.evidence_seconds,
                    config.unbonding_seconds,
                )
                .ok_or("LAB_S06_CLOCK")?;
                cec_core::pndr_dpos_s06_binding::verify(
                    self.dpos_s06_binding.as_ref().ok_or("LAB_S06_BINDING")?,
                )?
            } else if self.nam_s12.is_some() {
                config.validate_profile(cec_core::pndr_s28_capacity::NamS12Local::identity())?;
                cec_core::pndr_nam_s12_binding::verify(
                    self.nam_s12_binding.as_ref().ok_or("LAB_NAM_S12_BINDING")?,
                )?
            } else {
                config.validate_profile(cec_core::pndr_s28_capacity::NamS10Local::identity())?;
                cec_core::pndr_nam_s10_binding::verify(
                    self.nam_s10_binding.as_ref().ok_or("LAB_NAM_S10_BINDING")?,
                )?
            };
            if let Some(raw) = &self.swaps_s18_binding {
                let validators = cec_core::pndr_swaps_s18_binding::validator_keys(raw)?;
                let expected = ["validator0", "validator1", "validator2", "validator3"]
                    .map(|name| -> Result<_> {
                        id(self
                            .nam_owners
                            .get(name)
                            .ok_or("LAB_SWAPS_S18_VALIDATOR_BENEFICIARY")?)
                    })
                    .into_iter()
                    .collect::<Result<Vec<_>>>()?;
                if validators.as_slice() != expected.as_slice() {
                    return Err("LAB_SWAPS_S18_VALIDATOR_BENEFICIARY".into());
                }
            }
            if let Some(raw) = &self.swaps_s09_binding {
                let validators = cec_core::pndr_swaps_s09_binding::validator_keys(raw)?;
                let expected = ["validator0", "validator1", "validator2", "validator3"]
                    .map(|name| -> Result<_> {
                        id(self
                            .nam_owners
                            .get(name)
                            .ok_or("LAB_SWAPS_S09_VALIDATOR_BENEFICIARY")?)
                    })
                    .into_iter()
                    .collect::<Result<Vec<_>>>()?;
                if validators.as_slice() != expected.as_slice() {
                    return Err("LAB_SWAPS_S09_VALIDATOR_BENEFICIARY".into());
                }
            }
            let policy = self
                .resource_policy
                .as_ref()
                .ok_or("LAB_NAM_S10_POLICY")?
                .policy()?;
            self.local
                .optional_selection
                .as_ref()
                .ok_or("LAB_NAM_S10_SELECTION")?
                .validate(&policy)?;
            let installed_setup_issuer = self.dpos_s06_binding.as_ref().is_some_and(|value| {
                value["schema_version"] == cec_core::pndr_dpos_s06_binding::GUI_S18_R1_BINDING_SCHEMA
                    || value["schema_version"] == cec_core::pndr_wallet_gui_s25_binding::SCHEMA
                    || value["schema_version"] == cec_core::pndr_wallet_installed_binding::BINDING_SCHEMA
            });
            if self.validator_count != 4
                || self.pndr_local_authorization != Some(true)
                || self.nam_admission_key_hex.is_none()
                || policy.max_public_bytes > limits.max_checkpoint_bytes as u64
                || !(if self.swaps_s18.is_some() || self.swaps_s09.is_some() {
                    &[
                        "alice",
                        "bob",
                        "carol",
                        "reserve",
                        "validator0",
                        "validator1",
                        "validator2",
                        "validator3",
                    ][..]
                } else {
                    &["alice", "bob", "carol", "dave", "reserve"][..]
                })
                .iter()
                .all(|name| self.nam_owners.contains_key(*name))
                || binding.owners.iter().any(|owner| {
                    if installed_setup_issuer && owner.owner == "bob" {
                        // The independently selected installer issuer names
                        // the unopened q role. It owns no genesis notes.
                        self.nam_owners
                            .values()
                            .any(|key| id(key).ok() == Some(owner.owner_key))
                    } else {
                        self.nam_owners
                            .get(&owner.owner)
                            .is_none_or(|key| id(key).ok() != Some(owner.owner_key))
                    }
                })
            {
                return Err("LAB_NAM_S10_SELECTION".into());
            }
        }
        if self.dpos_p11.is_some() != self.dpos_p11_binding.is_some() {
            return Err("LAB_DPOS_P11_BINDING_SELECTION".into());
        }
        if let Some(binding) = &self.dpos_p11_binding {
            let binding = cec_core::pndr_p11_binding::verify(binding)?;
            if binding.owners.len() != 1
                || self
                    .nam_owners
                    .get("operator")
                    .is_none_or(|key| id(key).ok() != Some(binding.owners[0].owner_key))
            {
                return Err("LAB_DPOS_P11_OWNER_BINDING".into());
            }
        }
        if let Some(config) = &self.dpos_p11 {
            config.validate_profile(cec_core::pndr_s28_capacity::DposP11Local::identity())?;
            if self.dpos_i5.is_some()
                || self.dpos_p3.is_some()
                || self.dpos_p5.is_some()
                || self.dpos_p6.is_some()
                || self.pndr_local_authorization != Some(true)
                || self.validator_count != 4
                || self.nam_admission_key_hex.is_none()
                || !["carol", "dave", "operator"]
                    .iter()
                    .all(|name| self.nam_owners.contains_key(*name))
            {
                return Err("LAB_DPOS_P11_SELECTION".into());
            }
        }
        if self.dpos_p10.is_some() != self.dpos_p10_binding.is_some() {
            return Err("LAB_DPOS_P10_BINDING_SELECTION".into());
        }
        if let Some(binding) = &self.dpos_p10_binding {
            let binding = cec_core::pndr_p10_binding::verify(binding)?;
            if binding.owners.len() != 1
                || self
                    .nam_owners
                    .get("operator")
                    .is_none_or(|key| id(key).ok() != Some(binding.owners[0].owner_key))
            {
                return Err("LAB_DPOS_P10_OWNER_BINDING".into());
            }
        }
        if let Some(config) = &self.dpos_p10 {
            config.validate_profile(cec_core::pndr_s28_capacity::DposP10Local::identity())?;
            if self.dpos_i5.is_some()
                || self.dpos_p3.is_some()
                || self.dpos_p5.is_some()
                || self.dpos_p6.is_some()
                || self.pndr_local_authorization != Some(true)
                || self.validator_count != 4
                || self.nam_admission_key_hex.is_none()
                || !["carol", "dave", "operator"]
                    .iter()
                    .all(|name| self.nam_owners.contains_key(*name))
            {
                return Err("LAB_DPOS_P10_SELECTION".into());
            }
        }
        if self.dpos_p9.is_some() != self.dpos_p9_binding.is_some() {
            return Err("LAB_DPOS_P9_BINDING_SELECTION".into());
        }
        if let Some(binding) = &self.dpos_p9_binding {
            let binding = cec_core::pndr_p9_binding::verify(binding)?;
            if binding.owners.len() != 1
                || self
                    .nam_owners
                    .get("operator")
                    .is_none_or(|key| id(key).ok() != Some(binding.owners[0].owner_key))
            {
                return Err("LAB_DPOS_P9_OWNER_BINDING".into());
            }
        }
        if let Some(config) = &self.dpos_p9 {
            config.validate_profile(cec_core::pndr_s28_capacity::DposP9Local::identity())?;
            if self.dpos_i5.is_some()
                || self.dpos_p3.is_some()
                || self.dpos_p5.is_some()
                || self.dpos_p6.is_some()
                || self.pndr_local_authorization != Some(true)
                || self.validator_count != 4
                || self.nam_admission_key_hex.is_none()
                || !["carol", "dave", "operator"]
                    .iter()
                    .all(|name| self.nam_owners.contains_key(*name))
            {
                return Err("LAB_DPOS_P9_SELECTION".into());
            }
        }
        if self.dpos_p7.is_some() != self.dpos_p7_binding.is_some() {
            return Err("LAB_DPOS_P7_BINDING_SELECTION".into());
        }
        if let Some(binding) = &self.dpos_p7_binding {
            let binding = cec_core::pndr_p7_binding::verify(binding)?;
            if binding.owners.len() != 1
                || self
                    .nam_owners
                    .get("operator")
                    .is_none_or(|key| id(key).ok() != Some(binding.owners[0].owner_key))
            {
                return Err("LAB_DPOS_P7_OWNER_BINDING".into());
            }
        }
        if let Some(config) = &self.dpos_p7 {
            config.validate_profile(cec_core::pndr_s28_capacity::DposP7Local::identity())?;
            if self.dpos_i5.is_some()
                || self.dpos_p3.is_some()
                || self.dpos_p5.is_some()
                || self.dpos_p6.is_some()
                || self.pndr_local_authorization != Some(true)
                || self.validator_count != 4
                || self.nam_admission_key_hex.is_none()
                || !["carol", "dave", "operator"]
                    .iter()
                    .all(|name| self.nam_owners.contains_key(*name))
            {
                return Err("LAB_DPOS_P7_SELECTION".into());
            }
        }
        if self.dpos_p6.is_some() != self.dpos_p6_binding.is_some() {
            return Err("LAB_DPOS_P6_BINDING_SELECTION".into());
        }
        if let Some(binding) = &self.dpos_p6_binding {
            let binding = cec_core::pndr_p6_binding::verify(binding)?;
            for (owner, label) in binding.owners.iter().zip(["sender", "recipient", "onward"]) {
                if self
                    .nam_owners
                    .get(label)
                    .is_none_or(|key| id(key).ok() != Some(owner.owner_key))
                {
                    return Err("LAB_DPOS_P6_OWNER_BINDING".into());
                }
            }
        }
        if let Some(config) = &self.dpos_p6 {
            config.validate_profile(cec_core::pndr_s28_capacity::DposP6Local::identity())?;
            if self.dpos_i5.is_some()
                || self.dpos_p3.is_some()
                || self.dpos_p5.is_some()
                || self.pndr_local_authorization != Some(true)
                || self.validator_count != 4
                || self.nam_admission_key_hex.is_none()
                || !["carol", "dave"]
                    .iter()
                    .all(|name| self.nam_owners.contains_key(*name))
            {
                return Err("LAB_DPOS_P6_SELECTION".into());
            }
        }
        if let Some(config) = &self.dpos_p5 {
            config.validate_profile(cec_core::pndr_s28_capacity::DposP5Local::identity())?;
            if self.dpos_i5.is_some()
                || self.dpos_p3.is_some()
                || self.pndr_local_authorization != Some(true)
                || self.validator_count != 4
                || self.nam_admission_key_hex.is_none()
                || !["carol", "dave"]
                    .iter()
                    .all(|name| self.nam_owners.contains_key(*name))
            {
                return Err("LAB_DPOS_P5_SELECTION".into());
            }
        }
        if let Some(config) = &self.dpos_p3 {
            config.validate_profile(cec_core::pndr_s28_capacity::DposP3Local::identity())?;
            if self.dpos_i5.is_some()
                || self.pndr_local_authorization != Some(true)
                || self.validator_count != 4
                || self.nam_admission_key_hex.is_none()
                || !["carol", "dave"]
                    .iter()
                    .all(|name| self.nam_owners.contains_key(*name))
            {
                return Err("LAB_DPOS_P3_SELECTION".into());
            }
        }
        if let Some(config) = &self.dpos_i5 {
            config.validate()?;
            if self.pndr_local_authorization != Some(true)
                || self.validator_count != 1
                || self.nam_admission_key_hex.is_none()
                || !self.nam_owners.contains_key("carol")
            {
                return Err("LAB_DPOS_I5_SELECTION".into());
            }
        }
        if let Some(value) = &self.nam_admission_key_hex {
            if self.pndr_local_authorization != Some(true)
                || id(value)
                    .ok()
                    .and_then(|key| cec_nam::supply::key(key).ok())
                    .is_none()
            {
                return Err("LAB_NAM_ADMISSION_KEY".into());
            }
        }
        if let Some(selected) = self.pndr_local_authorization {
            if !selected
                || !cfg!(feature = "pndr-local-network-candidate")
                || self.mode != "cec"
                || !(matches!(self.validator_count, 4 | 9) && self.dpos_i5.is_none()
                    || self.validator_count == 1 && self.dpos_i5.is_some())
                || !["alice", "bob", "reserve"]
                    .into_iter()
                    .all(|name| self.nam_owners.contains_key(name))
                || self.nam_owners.keys().any(|name| {
                    !["alice", "bob", "carol", "reserve"].contains(&name.as_str())
                        && !((self.dpos_p3.is_some()
                            || self.dpos_p5.is_some()
                            || self.dpos_p6.is_some()
                            || self.dpos_p7.is_some()
                            || self.dpos_p9.is_some()
                            || self.dpos_p10.is_some()
                            || self.dpos_p11.is_some()
                            || self.nam_s10.is_some()
                            || self.nam_s12.is_some()
                            || self.dpos_s06.is_some()
                            || self.swaps_s04.is_some()
                            || self.swaps_s05.is_some()
                            || self.swaps_s08.is_some()
                            || self.swaps_s18.is_some()
                            || self.swaps_s09.is_some()
                            || self.swaps_s07.is_some()
                            || self.swaps_s06.is_some())
                            && name == "dave")
                        && !((self.swaps_s18.is_some() || self.swaps_s09.is_some())
                            && ["validator0", "validator1", "validator2", "validator3"]
                                .contains(&name.as_str()))
                        && !(self.dpos_p6.is_some()
                            && ["sender", "recipient", "onward"].contains(&name.as_str()))
                        && !((self.dpos_p7.is_some()
                            || self.dpos_p9.is_some()
                            || self.dpos_p10.is_some()
                            || self.dpos_p11.is_some())
                            && name == "operator")
                })
                || self.nam_owners.values().any(|value| {
                    id(value)
                        .ok()
                        .and_then(|bytes| cec_nam::note::FieldBytes::new(bytes).ok())
                        .is_none_or(|owner| owner.is_zero())
                })
                || self.nam_owners.values().collect::<BTreeSet<_>>().len() != self.nam_owners.len()
                || self.wallets.len() < 2
                || !["alice", "bob"]
                    .iter()
                    .all(|name| self.wallets.iter().any(|wallet| wallet == name))
            {
                return Err("LAB_PNDR_LOCAL_SELECTION".into());
            }
            #[cfg(feature = "pndr-local-network-candidate")]
            if limits.max_transaction_bytes != cec_nam::operation::MAX_CANDIDATE
                || limits.max_frame_bytes < 131072
            {
                return Err("LAB_PNDR_LOCAL_CAPACITY".into());
            }
        }
        if self.schema != "cec-lab-plan-v0"
            || self.mode != "cec"
            || !(1..=16).contains(&self.validator_count)
            || self.wallets.len() > MAX_WALLETS
            || !(1..=1_048_576).contains(&limits.max_transaction_bytes)
            || !(1..=1_048_576).contains(&limits.max_frame_bytes)
            || !(1..=16_777_216).contains(&limits.max_checkpoint_bytes)
            || !(1..=1024).contains(&limits.max_checkpoint_transactions)
            || !(100..=60_000).contains(&local.checkpoint_interval_ms)
            || !(1..=4).contains(&local.proof_workers)
            || !(1..=32).contains(&local.initializer_proof_threads)
            || !(1..=4).contains(&local.verification_workers)
            || !(1..=4).contains(&local.node_proof_threads)
            || !(1..=4).contains(&local.collector_workers)
            || !(1..=1024).contains(&local.max_pending)
            || local.max_per_peer == 0
            || local.max_per_peer > local.max_pending
            || !(100..=120_000).contains(&local.request_timeout_ms)
            || !(1..=4).contains(&local.engine_workers)
            || !(262_144..=DEFAULT_NATIVE_BLOCK_MAX_BYTES).contains(&local.native_block_max_bytes)
            || !(1..=MAX_AGGREGATE_WORKERS).contains(&local.aggregate_worker_budget)
        {
            return Err("LAB_PLAN_OR_RESOURCE_LIMIT".into());
        }
        let workers = local
            .node_proof_threads
            .checked_add(local.engine_workers)
            .and_then(|n| n.checked_add(local.verification_workers))
            .and_then(|n| n.checked_add(local.collector_workers))
            .and_then(|n| n.checked_mul(self.validator_count))
            .and_then(|n| n.checked_add(local.proof_workers))
            .ok_or("LAB_PLAN_OR_RESOURCE_LIMIT")?;
        // Fresh generation and native runtime are non-overlapping phases.
        if workers.max(local.initializer_proof_threads) > local.aggregate_worker_budget {
            return Err("LAB_PLAN_OR_RESOURCE_LIMIT".into());
        }
        let needed = limits
            .max_checkpoint_transactions
            .checked_mul(6)
            .and_then(|n| n.checked_add(limits.max_checkpoint_bytes))
            // Conservative preliminary header/commit/evidence reserve. Native
            // genesis inspection validates the exact max_data_bytes before start.
            .and_then(|n| n.checked_add(131_072 + 1024 * self.validator_count + 8192))
            .ok_or("LAB_NATIVE_CAPACITY")?;
        if needed > local.native_block_max_bytes {
            return Err("LAB_NATIVE_CAPACITY".into());
        }
        let mut names = BTreeSet::new();
        for wallet in &self.wallets {
            if !identifier(wallet) || !names.insert(wallet) {
                return Err("LAB_WALLET_IDENTITY".into());
            }
        }
        // Canonical ASCII and exact integer rules also apply to local generated
        // inputs; this prevents float/string coercion or hidden Unicode labels.
        cj::encode(&serde_json::to_value(self)?)?;
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeValidator {
    pub operator_id: String,
    pub comet_public_key_hex: String,
    pub engine_node_id: String,
    pub listen_multiaddress: String,
    pub abci_listen_address: String,
    pub api_listen_address: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GenerationRequest {
    pub schema: String,
    pub run_directory: PathBuf,
    pub plan: Plan,
    pub validators: Vec<NativeValidator>,
}
pub fn id(encoded: &str) -> Result<Id> {
    if encoded.len() != 64
        || !encoded
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("LAB_ID_ENCODING".into());
    }
    Ok(hex::decode(encoded)?
        .try_into()
        .map_err(|_| "LAB_ID_LENGTH")?)
}
pub fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    #[cfg(feature = "local-fault-tests")]
    let _measurement =
        cec_wallet::runtime_client::retention_measurement::PathMutation::begin(&[path])?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    File::open(path.parent().ok_or("LAB_PATH")?)?.sync_all()?;
    Ok(())
}
fn check_run(run: &Path) -> Result<()> {
    if !run.is_absolute()
        || run.canonicalize()? != run
        || fs::symlink_metadata(run)?.file_type().is_symlink()
        || fs::metadata(run)?.permissions().mode() & 0o077 != 0
    {
        return Err("LAB_PRIVATE_RUN_REQUIRED".into());
    }
    let sentinel: Value = read_json(&run.join("RUN-SENTINEL.json"))?;
    if sentinel["schema"] != "cec-lab-run-v0" || sentinel["canonical_path"].as_str() != run.to_str()
    {
        return Err("LAB_RUN_SENTINEL".into());
    }
    Ok(())
}
/// Fresh current NAM initialization for the selected isolated development plan.
/// Owner commitments come from already-enrolled owner wallets; no wallet credit
/// or private witness is inserted by this generator.
pub fn generate(request: GenerationRequest) -> Result<Value> {
    use cec_abci::genesis::EngineAppState;
    use cec_crypto::NativeCrypto;
    use cec_ledger::{InitializationTrust, Ledger};
    use cec_nam::{
        fees::{ResourcePolicy, ResourceUsage},
        note::{FieldBytes, NATIVE},
        registry::GenesisConfig,
        supply::{self, Allocation, Bootstrap, NativeSupply, SupplyPolicy, TokenRecord},
    };
    use cec_store::{DurableWriter, ProvisionedIdentity, WriterConfig};
    use libp2p_identity::Keypair;
    use rand_core::{OsRng, RngCore};
    let run = &request.run_directory;
    check_run(run)?;
    request.plan.validate()?;
    let plan = &request.plan;
    if plan.swaps_s08.is_some() {
        let binding = cec_core::pndr_swaps_s08_binding::verify(
            plan.swaps_s08_binding
                .as_ref()
                .ok_or("LAB_SWAPS_S08_BINDING")?,
        )?;
        let root = run.parent().ok_or("LAB_SWAPS_S08_ROOT")?;
        if !cec_core::pndr_swaps_s08_binding::is_fixture_root(root)
            || binding
                .owners
                .iter()
                .any(|owner| !owner.owner_root.starts_with(root))
        {
            return Err("LAB_SWAPS_S08_ROOT".into());
        }
    } else if plan.swaps_s18.is_some() {
        let binding = cec_core::pndr_swaps_s18_binding::verify(
            plan.swaps_s18_binding
                .as_ref()
                .ok_or("LAB_SWAPS_S18_BINDING")?,
        )?;
        let root = run.parent().ok_or("LAB_SWAPS_S18_ROOT")?;
        if !cec_core::pndr_swaps_s18_binding::is_fixture_root(root)
            || binding
                .owners
                .iter()
                .any(|owner| !owner.owner_root.starts_with(root))
        {
            return Err("LAB_SWAPS_S18_ROOT".into());
        }
    } else if plan.swaps_s09.is_some() {
        let binding = cec_core::pndr_swaps_s09_binding::verify(
            plan.swaps_s09_binding
                .as_ref()
                .ok_or("LAB_SWAPS_S09_BINDING")?,
        )?;
        let root = run.parent().ok_or("LAB_SWAPS_S09_ROOT")?;
        if !cec_core::pndr_swaps_s09_binding::is_fixture_root(root)
            || binding
                .owners
                .iter()
                .any(|owner| !owner.owner_root.starts_with(root))
        {
            return Err("LAB_SWAPS_S09_ROOT".into());
        }
    } else if plan.swaps_s07.is_some() {
        let binding = cec_core::pndr_swaps_s07_binding::verify(
            plan.swaps_s07_binding
                .as_ref()
                .ok_or("LAB_SWAPS_S07_BINDING")?,
        )?;
        let root = run.parent().ok_or("LAB_SWAPS_S07_ROOT")?;
        if !cec_core::pndr_swaps_s07_binding::is_fixture_root(root)
            || binding
                .owners
                .iter()
                .any(|owner| !owner.owner_root.starts_with(root))
        {
            return Err("LAB_SWAPS_S07_ROOT".into());
        }
    } else if plan.swaps_s06.is_some() {
        let binding = cec_core::pndr_swaps_s06_binding::verify(
            plan.swaps_s06_binding
                .as_ref()
                .ok_or("LAB_SWAPS_S06_BINDING")?,
        )?;
        let root = run.parent().ok_or("LAB_SWAPS_S06_ROOT")?;
        if !cec_core::pndr_swaps_s06_binding::is_fixture_root(root)
            || binding
                .owners
                .iter()
                .any(|owner| !owner.owner_root.starts_with(root))
        {
            return Err("LAB_SWAPS_S06_ROOT".into());
        }
    } else if plan.swaps_s05.is_some() {
        let binding = cec_core::pndr_swaps_s05_binding::verify(
            plan.swaps_s05_binding
                .as_ref()
                .ok_or("LAB_SWAPS_S05_BINDING")?,
        )?;
        let root = run.parent().ok_or("LAB_SWAPS_S05_ROOT")?;
        if !cec_core::pndr_swaps_s05_binding::is_fixture_root(root)
            || binding
                .owners
                .iter()
                .any(|owner| !owner.owner_root.starts_with(root))
        {
            return Err("LAB_SWAPS_S05_ROOT".into());
        }
    }
    if plan.swaps_s04.is_some() {
        let binding = cec_core::pndr_swaps_s04_binding::verify(
            plan.swaps_s04_binding
                .as_ref()
                .ok_or("LAB_SWAPS_S04_BINDING")?,
        )?;
        let root = run.parent().ok_or("LAB_SWAPS_S04_ROOT")?;
        if !cec_core::pndr_swaps_s04_binding::is_fixture_root(root)
            || binding
                .owners
                .iter()
                .any(|owner| !owner.owner_root.starts_with(root))
        {
            return Err("LAB_SWAPS_S04_ROOT".into());
        }
    }
    if plan.dpos_s06.is_some() {
        let binding = cec_core::pndr_dpos_s06_binding::verify(
            plan.dpos_s06_binding.as_ref().ok_or("LAB_S06_BINDING")?,
        )?;
        let root = run.parent().ok_or("LAB_S06_ROOT")?;
        if !cec_core::pndr_dpos_s06_binding::is_fixture_root(root)
            || binding
                .owners
                .iter()
                .any(|owner| !owner.owner_root.starts_with(root))
        {
            return Err("LAB_S06_ROOT".into());
        }
    }
    if request.schema != "cec-lab-generation-request-v0"
        || request.validators.len() != plan.validator_count
        || plan.pndr_local_authorization != Some(true)
    {
        return Err("LAB_CURRENT_NAM_LOCAL_SELECTION_REQUIRED".into());
    }
    let initializer_threads = cec_wallet::current_proof_pool_threads();
    require_initializer_pool_threads(plan.local.initializer_proof_threads, initializer_threads)?;
    let artifacts = Arc::new(Artifacts::derive()?);
    let dpos_bundle = if plan.dpos_i5.is_some()
        || plan.dpos_p3.is_some()
        || plan.dpos_p5.is_some()
        || plan.dpos_p6.is_some()
        || plan.dpos_p7.is_some()
        || plan.dpos_p9.is_some()
        || plan.dpos_p10.is_some()
        || plan.dpos_p11.is_some()
        || plan.nam_s10.is_some()
        || plan.nam_s12.is_some()
        || plan.dpos_s06.is_some()
        || plan.swaps_s04.is_some()
        || plan.swaps_s05.is_some()
        || plan.swaps_s08.is_some()
        || plan.swaps_s18.is_some()
        || plan.swaps_s09.is_some()
        || plan.swaps_s07.is_some()
        || plan.swaps_s06.is_some()
    {
        let bundle: DposGenesisBundle = read_json(&run.join("dpos-genesis-output.json"))?;
        if bundle.schema
            != if plan.swaps_s08.is_some() {
                "cec-swaps-s08-genesis-bundle-v1"
            } else if plan.swaps_s18.is_some() {
                "cec-swaps-s18-genesis-bundle-v1"
            } else if plan.swaps_s09.is_some() {
                "cec-swaps-s09-genesis-bundle-v1"
            } else if plan.swaps_s07.is_some() {
                "cec-swaps-s07-genesis-bundle-v1"
            } else if plan.swaps_s06.is_some() {
                "cec-swaps-s06-genesis-bundle-v1"
            } else if plan.swaps_s05.is_some() {
                "cec-swaps-s05-genesis-bundle-v1"
            } else if plan.swaps_s04.is_some() {
                "cec-swaps-s04-genesis-bundle-v1"
            } else if plan.dpos_s06.is_some() {
                "cec-dpos-s06-genesis-bundle-v1"
            } else if plan.nam_s12.is_some() {
                "cec-nam-s12-genesis-bundle-v1"
            } else if plan.nam_s10.is_some() {
                "cec-nam-s10-genesis-bundle-v1"
            } else if plan.dpos_p11.is_some() {
                "cec-dpos-s05-p11-genesis-bundle-v1"
            } else if plan.dpos_p10.is_some() {
                "cec-dpos-s05-p10-genesis-bundle-v1"
            } else if plan.dpos_p9.is_some() {
                "cec-dpos-s05-p9-genesis-bundle-v1"
            } else if plan.dpos_p7.is_some() {
                "cec-dpos-s05-p7-genesis-bundle-v1"
            } else if plan.dpos_p6.is_some() {
                "cec-dpos-s05-p6-genesis-bundle-v1"
            } else if plan.dpos_p5.is_some() {
                "cec-dpos-s05-p5-genesis-bundle-v1"
            } else if plan.dpos_p3.is_some() {
                "cec-dpos-s05-p3-genesis-bundle-v1"
            } else {
                "cec-dpos-i5-genesis-bundle-v1"
            }
        {
            return Err("LAB_DPOS_I5_GENESIS_BUNDLE".into());
        }
        Some(bundle)
    } else {
        None
    };
    let mut operators = BTreeSet::new();
    let mut endpoints = BTreeSet::new();
    let mut identities = Vec::new();
    let mut members = Vec::new();
    let mut resolved_validators = Vec::new();
    let mut native_node_ids = BTreeSet::new();
    let mut network = [0; 32];
    OsRng
        .try_fill_bytes(&mut network)
        .map_err(|_| "LAB_ENTROPY")?;
    if let Some(bundle) = &dpos_bundle {
        let bootstrap = cec_nam::supply::Bootstrap::decode(&hex::decode(&bundle.bootstrap_hex)?)?;
        network = bootstrap.network;
        if bootstrap.admission_key
            != id(plan
                .nam_admission_key_hex
                .as_deref()
                .ok_or("LAB_DPOS_I5_ADMISSION")?)?
        {
            return Err("LAB_DPOS_I5_ADMISSION".into());
        }
    }
    let mut possession = Vec::new();
    for validator in &request.validators {
        if !identifier(&validator.operator_id)
            || !operators.insert(validator.operator_id.clone())
            || validator.engine_node_id.len() != 40
            || !validator
                .engine_node_id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            || !native_node_ids.insert(validator.engine_node_id.clone())
        {
            return Err("LAB_VALIDATOR_IDENTITY".into());
        }
        for address in [
            &validator.abci_listen_address,
            &validator.api_listen_address,
        ] {
            let socket: std::net::SocketAddr = address.parse()?;
            if !socket.ip().is_loopback() || socket.port() == 0 || !endpoints.insert(socket) {
                return Err("LAB_LOOPBACK_ENDPOINT".into());
            }
        }
        let port = validator
            .listen_multiaddress
            .strip_prefix("/ip4/127.0.0.1/tcp/")
            .ok_or("LAB_LOOPBACK_TRANSPORT")?
            .parse::<u16>()?;
        if port == 0 || !endpoints.insert(([127, 0, 0, 1], port).into()) {
            return Err("LAB_LOOPBACK_TRANSPORT".into());
        }
        let directory = run.join("validators").join(&validator.operator_id);
        let identity = ProvisionedIdentity::provision(&directory.join("identity"))?;
        let transport = Keypair::generate_ed25519();
        write_new(
            &directory.join("transport-key.bin"),
            &transport.to_protobuf_encoding()?,
        )?;
        let peer = transport.public().to_peer_id().to_string();
        let mut token = [0; 32];
        OsRng
            .try_fill_bytes(&mut token)
            .map_err(|_| "LAB_ENTROPY")?;
        write_new(
            &directory.join("metrics-token"),
            hex::encode(token).as_bytes(),
        )?;
        let comet = id(&validator.comet_public_key_hex)?;
        members.push(
            json!({"cec_public_key_hex":hex::encode(identity.public_key()),
            "comet_public_key_hex":hex::encode(comet),"transport_peer_id":peer}),
        );
        resolved_validators.push(json!({"operator_id":validator.operator_id,
            "cec_public_key_hex":hex::encode(identity.public_key()),"comet_public_key_hex":validator.comet_public_key_hex,
            "libp2p_peer_id":peer,"listen_multiaddress":validator.listen_multiaddress,
            "abci_listen_address":validator.abci_listen_address,"api_listen_address":validator.api_listen_address}));
        possession.push(identity.prove_possession(network)?);
        identities.push(identity);
    }
    // Same bounded S05 synthetic policy and precision0 full issuance. No runtime
    // supply operation or new issuance is used to fund the two-payment journey.
    let fixture_policy = ResourcePolicy {
        weights: ResourceUsage {
            public_bytes: 1,
            decode_items: 1,
            monetary_proofs: 1,
            auth_signatures: 1,
            state_queries: 1,
            nullifier_writes: 1,
            output_appends: 1,
        },
        max_public_bytes: plan.consensus_limits.max_checkpoint_bytes as u64,
        max_work: 2_000_000,
    };
    let policy = match &plan.resource_policy {
        Some(measured) => measured.policy()?,
        None => fixture_policy,
    };
    let authority = match &plan.nam_admission_key_hex {
        Some(public) => id(public)?,
        None => Keypair::generate_ed25519()
            .public()
            .try_into_ed25519()?
            .to_bytes(),
    };
    let bootstrap = Bootstrap {
        network,
        native_precision: 0,
        admission_key: authority,
    }
    .encode()?;
    let native = NativeSupply {
        precision: 0,
        genesis_issued: supply::GENESIS_CEC,
        future_issued: 0,
        burned: 0,
        eligible_rewards: 0,
    };
    let tokens = [
        TokenRecord {
            asset: [1; 32],
            precision: 0,
            issuer: authority,
            policy: SupplyPolicy::LifetimeCap(2000),
            lifetime_issued: 1400,
            burned: 0,
            authority_nonce: 0,
        },
        TokenRecord {
            asset: [2; 32],
            precision: 0,
            issuer: authority,
            policy: SupplyPolicy::IssuerManaged,
            lifetime_issued: 1800,
            burned: 0,
            authority_nonce: 0,
        },
    ];
    let alice = FieldBytes::new(id(&plan.nam_owners["alice"])?)?;
    let reserve = FieldBytes::new(id(&plan.nam_owners["reserve"])?)?;
    let allocations = [
        (NATIVE, 0, 1000, alice),
        (NATIVE, 1, 100, reserve),
        (
            NATIVE,
            2,
            u64::try_from(supply::GENESIS_CEC)? - 1100,
            reserve,
        ),
        ([1; 32], 0, 700, alice),
        ([1; 32], 1, 300, reserve),
        ([1; 32], 2, 400, reserve),
        ([2; 32], 0, 900, alice),
        ([2; 32], 1, 900, reserve),
    ]
    .map(|(asset, ordinal, amount, owner)| Allocation {
        asset,
        ordinal,
        amount,
        owner,
    });
    let registry = supply::encode_registry(&native, &tokens)?;
    let allocations = supply::encode_allocations(&allocations)?;
    let genesis_bytes = if let Some(bundle) = &dpos_bundle {
        let bytes = genesis::build_partitioned(
            &GenesisConfig {
                bootstrap: &hex::decode(&bundle.bootstrap_hex)?,
                registry: &hex::decode(&bundle.registry_hex)?,
                allocations: &hex::decode(&bundle.allocations_hex)?,
            },
            artifacts.identity(),
            policy.id()?,
            &hex::decode(&bundle.partition_hex)?,
        )?;
        if genesis::artifact_identity(&bytes) != id(&bundle.genesis_artifact_hex)? {
            return Err("LAB_DPOS_I5_GENESIS_PIN".into());
        }
        bytes
    } else {
        genesis::build(
            &GenesisConfig {
                bootstrap: &bootstrap,
                registry: &registry,
                allocations: &allocations,
            },
            artifacts.identity(),
            policy.id()?,
        )?
    };
    let genesis_trust = genesis::Trust {
        artifact: genesis::artifact_identity(&genesis_bytes),
        proof: artifacts.identity(),
        policy: policy.id()?,
    };
    let mut descriptor_value = json!({"schema_version":"cec-network-nam-v1", "genesis_artifact":hex::encode(genesis_trust.artifact),
        "profile_id":hex::encode(artifacts.identity()), "roster":members,"consensus_limits":plan.consensus_limits,
        "resource_policy":{"weights":policy.weights.terms(),"max_public_bytes":policy.max_public_bytes,"max_work":policy.max_work.to_string()}});
    if let Some(config) = &plan.dpos_i5 {
        descriptor_value["schema_version"] = json!("cec-network-dpos-i5-local-v1");
        descriptor_value["staking"] = serde_json::to_value(config)?;
    }
    if let Some(config) = &plan.dpos_p3 {
        descriptor_value["schema_version"] = json!("cec-network-dpos-s05-p3-local-v1");
        descriptor_value["staking"] = serde_json::to_value(config)?;
    }
    if let Some(config) = &plan.dpos_p5 {
        descriptor_value["schema_version"] = json!("cec-network-dpos-s05-p5-local-v1");
        descriptor_value["staking"] = serde_json::to_value(config)?;
    }
    if let Some(config) = &plan.dpos_p6 {
        descriptor_value["schema_version"] = json!("cec-network-dpos-s05-p6-local-v1");
        descriptor_value["staking"] = serde_json::to_value(config)?;
    }
    if let Some(config) = &plan.dpos_p7 {
        descriptor_value["schema_version"] = json!("cec-network-dpos-s05-p7-local-v1");
        descriptor_value["staking"] = serde_json::to_value(config)?;
    }
    if let Some(config) = &plan.dpos_p9 {
        descriptor_value["schema_version"] = json!("cec-network-dpos-s05-p9-local-v1");
        descriptor_value["staking"] = serde_json::to_value(config)?;
    }
    if let Some(config) = &plan.dpos_p11 {
        descriptor_value["schema_version"] = json!("cec-network-dpos-s05-p11-local-v1");
        descriptor_value["staking"] = serde_json::to_value(config)?;
    }
    if let Some(config) = &plan.dpos_p10 {
        descriptor_value["schema_version"] = json!("cec-network-dpos-s05-p10-local-v1");
        descriptor_value["staking"] = serde_json::to_value(config)?;
    }
    if let Some(config) = &plan.swaps_s08 {
        descriptor_value["schema_version"] = json!("cec-network-swaps-s08-local-v1");
        descriptor_value["staking"] = serde_json::to_value(config)?;
    } else if let Some(config) = &plan.swaps_s18 {
        descriptor_value["schema_version"] = json!("cec-network-swaps-s18-local-v1");
        descriptor_value["staking"] = serde_json::to_value(config)?;
    } else if let Some(config) = &plan.swaps_s09 {
        descriptor_value["schema_version"] = json!("cec-network-swaps-s09-local-v1");
        descriptor_value["staking"] = serde_json::to_value(config)?;
    } else if let Some(config) = &plan.swaps_s07 {
        descriptor_value["schema_version"] = json!("cec-network-swaps-s07-local-v1");
        descriptor_value["staking"] = serde_json::to_value(config)?;
    }
    if let Some(config) = &plan.swaps_s06 {
        descriptor_value["schema_version"] = json!("cec-network-swaps-s06-local-v1");
        descriptor_value["staking"] = serde_json::to_value(config)?;
    }
    if let Some(config) = &plan.swaps_s05 {
        descriptor_value["schema_version"] = json!("cec-network-swaps-s05-local-v1");
        descriptor_value["staking"] = serde_json::to_value(config)?;
    }
    if let Some(config) = &plan.swaps_s04 {
        descriptor_value["schema_version"] = json!("cec-network-swaps-s04-local-v1");
        descriptor_value["staking"] = serde_json::to_value(config)?;
    }
    if let Some(config) = &plan.dpos_s06 {
        descriptor_value["schema_version"] = json!("cec-network-dpos-s06-local-v3");
        descriptor_value["staking"] = serde_json::to_value(config)?;
    }
    if let Some(config) = &plan.nam_s12 {
        descriptor_value["schema_version"] = json!("cec-network-nam-s12-local-v1");
        descriptor_value["staking"] = serde_json::to_value(config)?;
    }
    if let Some(config) = &plan.nam_s10 {
        descriptor_value["schema_version"] = json!("cec-network-nam-s10-local-v1");
        descriptor_value["staking"] = serde_json::to_value(config)?;
    }
    let descriptor = cj::encode(&descriptor_value)?;
    let trust = InitializationTrust {
        genesis: genesis_trust,
        descriptor: cec_ledger::descriptor_digest(&descriptor),
    };
    let ledger = Ledger::initialize_nam(
        &NativeCrypto::new(),
        artifacts.clone(),
        &descriptor,
        &genesis_bytes,
        &trust,
    )?;
    if plan.dpos_i5.is_some() {
        let partition = ledger.descriptor().nam_genesis().partition();
        let pools = partition.pools();
        let selected = plan.dpos_i5.as_ref().ok_or("LAB_DPOS_I5_PROFILE")?;
        let delegator = FieldBytes::new(id(&plan.nam_owners["carol"])?)?;
        if partition.totals().liquid != 151_000_000_000_000
            || partition.totals().bonded != 4_000_000_000_000
            || partition.totals().locked != 45_000_000_000_000
            || partition.protocol_self_bond_minimum() != Some(selected.protocol_minimum)
            || pools.len() != 1
            || !pools[0].selected
            || pools[0].self_bond != 3_000_000_000_000
            || pools[0].delegation != 1_000_000_000_000
            || pools[0].registration.consensus != id(&request.validators[0].comet_public_key_hex)?
            || pools[0].registration.financial_owner != alice
            || partition.entitlements().iter().any(|e| {
                e.owner
                    != if e.role == cec_nam::genesis_partition::Role::SelfBond {
                        alice
                    } else {
                        delegator
                    }
            })
        {
            return Err("LAB_DPOS_I5_GENESIS_PARTITION".into());
        }
    }
    if let Some(selected) = plan
        .dpos_p3
        .as_ref()
        .or(plan.dpos_p5.as_ref())
        .or(plan.dpos_p6.as_ref())
        .or(plan.dpos_p7.as_ref())
        .or(plan.dpos_p9.as_ref())
        .or(plan.dpos_p10.as_ref())
        .or(plan.dpos_p11.as_ref())
        .or(plan.nam_s10.as_ref())
        .or(plan.nam_s12.as_ref())
        .or(plan.dpos_s06.as_ref())
        .or(plan.swaps_s04.as_ref())
        .or(plan.swaps_s05.as_ref())
        .or(plan.swaps_s08.as_ref())
        .or(plan.swaps_s18.as_ref())
        .or(plan.swaps_s09.as_ref())
        .or(plan.swaps_s07.as_ref())
        .or(plan.swaps_s06.as_ref())
    {
        let partition = ledger.descriptor().nam_genesis().partition();
        let pools = partition.pools();
        let mut amounts = pools
            .iter()
            .map(|p| p.self_bond + p.delegation)
            .collect::<Vec<_>>();
        amounts.sort_unstable();
        let mut rates = pools
            .iter()
            .map(|p| p.registration.commission)
            .collect::<Vec<_>>();
        rates.sort_unstable();
        let consensus = request
            .validators
            .iter()
            .map(|v| id(&v.comet_public_key_hex))
            .collect::<Result<BTreeSet<_>>>()?;
        if !(ledger.descriptor().dpos_reward_only() || ledger.descriptor().dpos_native_financial())
            || if plan.dpos_p9.is_some()
                || plan.dpos_p10.is_some()
                || plan.dpos_s06.is_some()
                || plan.swaps_s04.is_some()
                || plan.swaps_s05.is_some()
                || plan.swaps_s08.is_some()
                || plan.swaps_s18.is_some()
                || plan.swaps_s09.is_some()
                || plan.swaps_s07.is_some()
                || plan.swaps_s06.is_some()
            {
                partition.totals().liquid + partition.totals().bonded != 155_000_000_000_000
                    || partition.totals().bonded == 0
                    || pools
                        .iter()
                        .any(|p| p.self_bond < u128::from(selected.protocol_minimum))
            } else {
                partition.totals().liquid != 151_000_000_000_000
                    || partition.totals().bonded != 4_000_000_000_000
            }
            || partition.totals().locked != 45_000_000_000_000
            || partition.protocol_self_bond_minimum() != Some(selected.protocol_minimum)
            || pools.len() != 4
            || consensus.len() != 4
            || pools.iter().any(|p| !p.selected || p.power == 0)
            || pools
                .iter()
                .map(|p| p.registration.consensus)
                .collect::<BTreeSet<_>>()
                != consensus
            || pools
                .iter()
                .map(|p| p.registration.financial_owner.bytes())
                .collect::<BTreeSet<_>>()
                .len()
                != 4
            || (!(plan.dpos_p9.is_some()
                || plan.dpos_p10.is_some()
                || plan.dpos_s06.is_some()
                || plan.swaps_s04.is_some()
                || plan.swaps_s05.is_some()
                || plan.swaps_s08.is_some()
                || plan.swaps_s18.is_some()
                || plan.swaps_s09.is_some()
                || plan.swaps_s07.is_some()
                || plan.swaps_s06.is_some())
                && amounts
                    != if plan.dpos_p5.is_some() {
                        [
                            400_000_000_000,
                            400_000_000_000,
                            400_000_000_000,
                            2_800_000_000_000,
                        ]
                    } else {
                        [
                            400_000_000_000,
                            800_000_000_000,
                            1_200_000_000_000,
                            1_600_000_000_000,
                        ]
                    })
            || (!(plan.dpos_p9.is_some()
                || plan.dpos_p10.is_some()
                || plan.dpos_s06.is_some()
                || plan.swaps_s04.is_some()
                || plan.swaps_s05.is_some()
                || plan.swaps_s08.is_some()
                || plan.swaps_s18.is_some()
                || plan.swaps_s09.is_some()
                || plan.swaps_s07.is_some()
                || plan.swaps_s06.is_some())
                && rates != [0, 250_000, 500_000, 1_000_000])
        {
            return Err("LAB_DPOS_P3_GENESIS_PARTITION".into());
        }
    }
    if let Some(raw) = &plan.swaps_s18_binding {
        let expected = cec_core::pndr_swaps_s18_binding::validator_keys(raw)?
            .into_iter()
            .collect::<BTreeSet<_>>();
        let partition = ledger.descriptor().nam_genesis().partition();
        if partition
            .pools()
            .iter()
            .map(|pool| pool.registration.financial_owner.bytes())
            .collect::<BTreeSet<_>>()
            != expected
        {
            return Err("LAB_SWAPS_S18_VALIDATOR_BENEFICIARY".into());
        }
    }
    if let Some(raw) = &plan.swaps_s09_binding {
        let expected = cec_core::pndr_swaps_s09_binding::validator_keys(raw)?
            .into_iter()
            .collect::<BTreeSet<_>>();
        let partition = ledger.descriptor().nam_genesis().partition();
        if partition
            .pools()
            .iter()
            .map(|pool| pool.registration.financial_owner.bytes())
            .collect::<BTreeSet<_>>()
            != expected
        {
            return Err("LAB_SWAPS_S09_VALIDATOR_BENEFICIARY".into());
        }
    }
    ledger
        .descriptor()
        .roster()
        .verify_possession(network, &possession)?;
    fs::DirBuilder::new()
        .mode(0o700)
        .create(run.join("profile"))?;
    for (name, bytes) in [
        ("nam-parameters.bin", artifacts.parameter_bytes()),
        ("nam-verifier.bin", artifacts.verifier_bytes()),
        (
            "Cargo.lock",
            include_bytes!("../../../Cargo.lock").as_slice(),
        ),
    ] {
        write_new(&run.join("profile").join(name), bytes)?;
    }
    write_new(
        &run.join("profile/initialization-trust.json"),
        &serde_json::to_vec(&json!({"schema":"cec-nam-initialization-trust-v1",
        "genesis_artifact":hex::encode(trust.genesis.artifact), "proof":hex::encode(trust.genesis.proof),
        "policy":hex::encode(trust.genesis.policy), "descriptor":hex::encode(trust.descriptor)}))?,
    )?;
    write_new(&run.join("network-descriptor.json"), &descriptor)?;
    write_new(&run.join("nam-genesis.bin"), &genesis_bytes)?;
    write_new(
        &run.join("key-possession.json"),
        &serde_json::to_vec(
            &json!({"challenge_hex":hex::encode(network),"signatures_hex":possession.iter().map(hex::encode).collect::<Vec<_>>()}),
        )?,
    )?;
    let app_state = EngineAppState {
        network_descriptor: descriptor,
        nam_genesis: genesis_bytes,
        config_hash: ledger.context().config,
    }
    .encode()?;
    write_new(&run.join("app-state.json"), &app_state)?;
    // Swap writer initialization binds the canonical native genesis hash. That
    // hash exists only after the launcher finishes engine-genesis.json.
    if plan.swaps_s04.is_none()
        && plan.swaps_s05.is_none()
        && plan.swaps_s08.is_none()
        && plan.swaps_s18.is_none()
        && plan.swaps_s09.is_none()
        && plan.swaps_s07.is_none()
        && plan.swaps_s06.is_none()
    {
        for (validator, identity) in request.validators.iter().zip(identities) {
            let directory = run.join("validators").join(&validator.operator_id);
            let writer = DurableWriter::create_nam_with_limits(
                WriterConfig {
                    database: directory.join("cec-data"),
                    identity: directory.join("identity"),
                },
                identity,
                ledger.clone(),
                cec_store::WriterResourceLimits {
                    max_journal_bytes: if plan.dpos_p5.is_some()
                        || plan.dpos_p6.is_some()
                        || plan.dpos_p7.is_some()
                        || plan.dpos_p9.is_some()
                        || plan.dpos_p10.is_some()
                        || plan.dpos_p11.is_some()
                        || plan.nam_s10.is_some()
                        || plan.nam_s12.is_some()
                        || plan.dpos_s06.is_some()
                        || plan.swaps_s04.is_some()
                        || plan.swaps_s05.is_some()
                        || plan.swaps_s08.is_some()
                        || plan.swaps_s18.is_some()
                        || plan.swaps_s09.is_some()
                        || plan.swaps_s07.is_some()
                        || plan.swaps_s06.is_some()
                    {
                        64 * 1024 * 1024 * 1024
                    } else {
                        cec_store::WriterResourceLimits::default().max_journal_bytes
                    },
                    ..Default::default()
                },
            )?;
            if writer.committed_head()?.state_hash != ledger.state_hash()
                || writer.status()?.reserve_count != 0
            {
                return Err("LAB_INITIAL_DURABLE_STATE".into());
            }
        }
    }
    for directory in ["wallets", "keyrings", "wallet-configs", "public-history"] {
        let path = run.join(directory);
        if !path.exists() {
            fs::DirBuilder::new().mode(0o700).create(path)?;
        }
    }
    write_new(
        &run.join("resolved-network-input.json"),
        &cj::encode(&serde_json::to_value(plan)?)?,
    )?;
    let allocation_count = ledger
        .descriptor()
        .nam_genesis()
        .allocations()
        .allocations()
        .len();
    let mut public = json!({"schema":"cec-lab-generated-v0","mode":plan.mode,"network_id_hex":hex::encode(ledger.context().network),
        "config_hash_hex":hex::encode(ledger.context().config),"profile_id_hex":hex::encode(ledger.context().profile),
        "genesis_hash_hex":hex::encode(ledger.genesis_hash()),"genesis_state_hash_hex":hex::encode(ledger.state_hash()),
        "genesis_root_hex":hex::encode(ledger.root()),"issued_atomic":ledger.issued().to_string(),
        "validators":resolved_validators,"wallet_names":plan.wallets,
        "chain_id":ledger.chain_id(),"tree_size":ledger.tree_size(),"pndr_local_authorization":true,
        "dpos_i5":plan.dpos_i5.is_some(),"dpos_p3":plan.dpos_p3.is_some(),"dpos_p5":plan.dpos_p5.is_some(),"dpos_p6":plan.dpos_p6.is_some(),"dpos_p7":plan.dpos_p7.is_some(),"dpos_p9":plan.dpos_p9.is_some(),"dpos_p10":plan.dpos_p10.is_some(),"dpos_p11":plan.dpos_p11.is_some(),"nam_s10":plan.nam_s10.is_some(),"nam_s12":plan.nam_s12.is_some(),
        "native_genesis_pools":ledger.descriptor().nam_genesis().partition().pools().iter().map(|p|json!({"pool_id_hex":hex::encode(p.registration.pool),"operator_public_key_hex":hex::encode(p.registration.operator),"consensus_hex":hex::encode(p.registration.consensus),"initial_power":p.power,"commission":p.registration.commission,"financial_owner_hex":hex::encode(p.registration.financial_owner.bytes())})).collect::<Vec<_>>(),
        "native_genesis_powers":ledger.descriptor().nam_genesis().partition().pools().iter().filter(|p|p.selected).map(|p|json!({"consensus_hex":hex::encode(p.registration.consensus),"power":p.power.to_string()})).collect::<Vec<_>>(),
        "genesis_entitlements":ledger.descriptor().nam_genesis().partition().entitlements().iter().map(|e|json!({"identity_hex":hex::encode(e.identity),"owner_hex":hex::encode(e.owner.bytes()),"role":if e.role==cec_nam::genesis_partition::Role::SelfBond {"self_bond"} else {"delegation"},"amount":e.amount})).collect::<Vec<_>>(),
        "genesis_artifact_hex":hex::encode(trust.genesis.artifact),"resource_policy_id_hex":hex::encode(trust.genesis.policy),"descriptor_id_hex":hex::encode(trust.descriptor),
        "capacity":{"initializer_proof_threads_requested":plan.local.initializer_proof_threads, "initializer_proof_threads_actual":initializer_threads, "certificate_max_bytes":cec_core::certificate::Certificate::max_size(ledger.descriptor().roster())?,
            "payment_bytes":cec_nam::operation::MAX_CANDIDATE,"quorum":ledger.descriptor().roster().quorum(),
            "app_state_bytes":app_state.len(),"genesis_allocation_count":allocation_count,"wallet_count":plan.wallets.len(),"max_wallets":MAX_WALLETS,"max_allocations":MAX_ALLOCATIONS}});
    public["swaps_s08"] = json!(plan.swaps_s08.is_some());
    public["swaps_s18"] = json!(plan.swaps_s18.is_some());
    public["swaps_s09"] = json!(plan.swaps_s09.is_some());
    public["swaps_s07"] = json!(plan.swaps_s07.is_some());
    public["swaps_s06"] = json!(plan.swaps_s06.is_some());
    public["swaps_s05"] = json!(plan.swaps_s05.is_some());
    public["swaps_s04"] = json!(plan.swaps_s04.is_some());
    public["dpos_s06"] = json!(plan.dpos_s06.is_some());
    write_new(
        &run.join("generated-public.json"),
        &serde_json::to_vec_pretty(&public)?,
    )?;
    Ok(public)
}

/// Public-only validation; it neither opens a validator DB nor reconstructs
/// private signing history. The orchestrator separately pins the manifest.
pub fn load_genesis(run: &Path) -> Result<ApplicationGenesis> {
    check_run(run)?;
    let manifest: Value = read_json(&run.join("manifest.json"))?;
    let generated: Value = read_json(&run.join("generated-public.json"))?;
    let profile = NamProfileFiles::load(&run.join("profile"))?;
    if let Some(relative) = manifest.get("pndr_local_authorization") {
        if relative.as_str() != Some("pndr-local-authorization.json")
            || generated.get("pndr_local_authorization") != Some(&json!(true))
        {
            return Err("LAB_PNDR_LOCAL_MANIFEST".into());
        }
        let authorization_path = run.join("pndr-local-authorization.json");
        if fs::symlink_metadata(&authorization_path)?
            .file_type()
            .is_symlink()
            || fs::metadata(&authorization_path)?.len() > MAX_INPUT
            || manifest["immutable_files_sha256"]["pndr-local-authorization.json"].as_str()
                != Some(sha256(&authorization_path)?.as_str())
        {
            return Err("LAB_PNDR_LOCAL_AUTHORIZATION_PIN".into());
        }
        #[cfg(feature = "pndr-local-network-candidate")]
        if generated.get("swaps_s08") == Some(&json!(true)) {
            return Ok(ApplicationGenesis::load_swaps_s08_local(
                &run.join("bin/cec-engine-observer"),
                &run.join("engine-genesis.json"),
                id(manifest["engine_genesis_sha256"]
                    .as_str()
                    .ok_or("LAB_MANIFEST")?)?,
                id(generated["config_hash_hex"]
                    .as_str()
                    .ok_or("LAB_MANIFEST")?)?,
                profile.artifacts(),
                profile.trust(),
                &fs::read(&authorization_path)?,
            )?);
        } else if generated.get("swaps_s18") == Some(&json!(true)) {
            return Ok(ApplicationGenesis::load_swaps_s18_local(
                &run.join("bin/cec-engine-observer"),
                &run.join("engine-genesis.json"),
                id(manifest["engine_genesis_sha256"]
                    .as_str()
                    .ok_or("LAB_MANIFEST")?)?,
                id(generated["config_hash_hex"]
                    .as_str()
                    .ok_or("LAB_MANIFEST")?)?,
                profile.artifacts(),
                profile.trust(),
                &fs::read(&authorization_path)?,
            )?);
        } else if generated.get("swaps_s09") == Some(&json!(true)) {
            return Ok(ApplicationGenesis::load_swaps_s09_local(
                &run.join("bin/cec-engine-observer"),
                &run.join("engine-genesis.json"),
                id(manifest["engine_genesis_sha256"]
                    .as_str()
                    .ok_or("LAB_MANIFEST")?)?,
                id(generated["config_hash_hex"]
                    .as_str()
                    .ok_or("LAB_MANIFEST")?)?,
                profile.artifacts(),
                profile.trust(),
                &fs::read(&authorization_path)?,
            )?);
        } else if generated.get("swaps_s07") == Some(&json!(true)) {
            return Ok(ApplicationGenesis::load_swaps_s07_local(
                &run.join("bin/cec-engine-observer"),
                &run.join("engine-genesis.json"),
                id(manifest["engine_genesis_sha256"]
                    .as_str()
                    .ok_or("LAB_MANIFEST")?)?,
                id(generated["config_hash_hex"]
                    .as_str()
                    .ok_or("LAB_MANIFEST")?)?,
                profile.artifacts(),
                profile.trust(),
                &fs::read(&authorization_path)?,
            )?);
        } else if generated.get("swaps_s06") == Some(&json!(true)) {
            return Ok(ApplicationGenesis::load_swaps_s06_local(
                &run.join("bin/cec-engine-observer"),
                &run.join("engine-genesis.json"),
                id(manifest["engine_genesis_sha256"]
                    .as_str()
                    .ok_or("LAB_MANIFEST")?)?,
                id(generated["config_hash_hex"]
                    .as_str()
                    .ok_or("LAB_MANIFEST")?)?,
                profile.artifacts(),
                profile.trust(),
                &fs::read(&authorization_path)?,
            )?);
        }
        if generated.get("swaps_s05") == Some(&json!(true)) {
            return Ok(ApplicationGenesis::load_swaps_s05_local(
                &run.join("bin/cec-engine-observer"),
                &run.join("engine-genesis.json"),
                id(manifest["engine_genesis_sha256"]
                    .as_str()
                    .ok_or("LAB_MANIFEST")?)?,
                id(generated["config_hash_hex"]
                    .as_str()
                    .ok_or("LAB_MANIFEST")?)?,
                profile.artifacts(),
                profile.trust(),
                &fs::read(&authorization_path)?,
            )?);
        }
        #[cfg(feature = "pndr-local-network-candidate")]
        if generated.get("swaps_s04") == Some(&json!(true)) {
            return Ok(ApplicationGenesis::load_swaps_s04_local(
                &run.join("bin/cec-engine-observer"),
                &run.join("engine-genesis.json"),
                id(manifest["engine_genesis_sha256"]
                    .as_str()
                    .ok_or("LAB_MANIFEST")?)?,
                id(generated["config_hash_hex"]
                    .as_str()
                    .ok_or("LAB_MANIFEST")?)?,
                profile.artifacts(),
                profile.trust(),
                &fs::read(&authorization_path)?,
            )?);
        }
        #[cfg(feature = "pndr-local-network-candidate")]
        if generated.get("dpos_s06") == Some(&json!(true)) {
            return Ok(ApplicationGenesis::load_dpos_s06_local(
                &run.join("bin/cec-engine-observer"),
                &run.join("engine-genesis.json"),
                id(manifest["engine_genesis_sha256"]
                    .as_str()
                    .ok_or("LAB_MANIFEST")?)?,
                id(generated["config_hash_hex"]
                    .as_str()
                    .ok_or("LAB_MANIFEST")?)?,
                profile.artifacts(),
                profile.trust(),
                &fs::read(&authorization_path)?,
            )?);
        }
        #[cfg(feature = "pndr-local-network-candidate")]
        if generated.get("nam_s12") == Some(&json!(true)) {
            return Ok(ApplicationGenesis::load_nam_s12_local(
                &run.join("bin/cec-engine-observer"),
                &run.join("engine-genesis.json"),
                id(manifest["engine_genesis_sha256"]
                    .as_str()
                    .ok_or("LAB_MANIFEST")?)?,
                id(generated["config_hash_hex"]
                    .as_str()
                    .ok_or("LAB_MANIFEST")?)?,
                profile.artifacts(),
                profile.trust(),
                &fs::read(&authorization_path)?,
            )?);
        }
        #[cfg(feature = "pndr-local-network-candidate")]
        if generated.get("nam_s10") == Some(&json!(true)) {
            return Ok(ApplicationGenesis::load_nam_s10_local(
                &run.join("bin/cec-engine-observer"),
                &run.join("engine-genesis.json"),
                id(manifest["engine_genesis_sha256"]
                    .as_str()
                    .ok_or("LAB_MANIFEST")?)?,
                id(generated["config_hash_hex"]
                    .as_str()
                    .ok_or("LAB_MANIFEST")?)?,
                profile.artifacts(),
                profile.trust(),
                &fs::read(&authorization_path)?,
            )?);
        }
        #[cfg(feature = "pndr-local-network-candidate")]
        if generated.get("dpos_p11") == Some(&json!(true)) {
            return Ok(ApplicationGenesis::load_dpos_p11_local(
                &run.join("bin/cec-engine-observer"),
                &run.join("engine-genesis.json"),
                id(manifest["engine_genesis_sha256"]
                    .as_str()
                    .ok_or("LAB_MANIFEST")?)?,
                id(generated["config_hash_hex"]
                    .as_str()
                    .ok_or("LAB_MANIFEST")?)?,
                profile.artifacts(),
                profile.trust(),
                &fs::read(&authorization_path)?,
            )?);
        }
        #[cfg(feature = "pndr-local-network-candidate")]
        if generated.get("dpos_p10") == Some(&json!(true)) {
            return Ok(ApplicationGenesis::load_dpos_p10_local(
                &run.join("bin/cec-engine-observer"),
                &run.join("engine-genesis.json"),
                id(manifest["engine_genesis_sha256"]
                    .as_str()
                    .ok_or("LAB_MANIFEST")?)?,
                id(generated["config_hash_hex"]
                    .as_str()
                    .ok_or("LAB_MANIFEST")?)?,
                profile.artifacts(),
                profile.trust(),
                &fs::read(&authorization_path)?,
            )?);
        }
        #[cfg(feature = "pndr-local-network-candidate")]
        if generated.get("dpos_p9") == Some(&json!(true)) {
            return Ok(ApplicationGenesis::load_dpos_p9_local(
                &run.join("bin/cec-engine-observer"),
                &run.join("engine-genesis.json"),
                id(manifest["engine_genesis_sha256"]
                    .as_str()
                    .ok_or("LAB_MANIFEST")?)?,
                id(generated["config_hash_hex"]
                    .as_str()
                    .ok_or("LAB_MANIFEST")?)?,
                profile.artifacts(),
                profile.trust(),
                &fs::read(&authorization_path)?,
            )?);
        }
        #[cfg(feature = "pndr-local-network-candidate")]
        if generated.get("dpos_p7") == Some(&json!(true)) {
            return Ok(ApplicationGenesis::load_dpos_p7_local(
                &run.join("bin/cec-engine-observer"),
                &run.join("engine-genesis.json"),
                id(manifest["engine_genesis_sha256"]
                    .as_str()
                    .ok_or("LAB_MANIFEST")?)?,
                id(generated["config_hash_hex"]
                    .as_str()
                    .ok_or("LAB_MANIFEST")?)?,
                profile.artifacts(),
                profile.trust(),
                &fs::read(&authorization_path)?,
            )?);
        }
        #[cfg(feature = "pndr-local-network-candidate")]
        if generated.get("dpos_p6") == Some(&json!(true)) {
            return Ok(ApplicationGenesis::load_dpos_p6_local(
                &run.join("bin/cec-engine-observer"),
                &run.join("engine-genesis.json"),
                id(manifest["engine_genesis_sha256"]
                    .as_str()
                    .ok_or("LAB_MANIFEST")?)?,
                id(generated["config_hash_hex"]
                    .as_str()
                    .ok_or("LAB_MANIFEST")?)?,
                profile.artifacts(),
                profile.trust(),
                &fs::read(&authorization_path)?,
            )?);
        }
        #[cfg(feature = "pndr-local-network-candidate")]
        if generated.get("dpos_p5") == Some(&json!(true)) {
            return Ok(ApplicationGenesis::load_dpos_p5_local(
                &run.join("bin/cec-engine-observer"),
                &run.join("engine-genesis.json"),
                id(manifest["engine_genesis_sha256"]
                    .as_str()
                    .ok_or("LAB_MANIFEST")?)?,
                id(generated["config_hash_hex"]
                    .as_str()
                    .ok_or("LAB_MANIFEST")?)?,
                profile.artifacts(),
                profile.trust(),
                &fs::read(&authorization_path)?,
            )?);
        }
        #[cfg(feature = "pndr-local-network-candidate")]
        if generated.get("dpos_p3") == Some(&json!(true)) {
            return Ok(ApplicationGenesis::load_dpos_p3_local(
                &run.join("bin/cec-engine-observer"),
                &run.join("engine-genesis.json"),
                id(manifest["engine_genesis_sha256"]
                    .as_str()
                    .ok_or("LAB_MANIFEST")?)?,
                id(generated["config_hash_hex"]
                    .as_str()
                    .ok_or("LAB_MANIFEST")?)?,
                profile.artifacts(),
                profile.trust(),
                &fs::read(&authorization_path)?,
            )?);
        }
        #[cfg(feature = "pndr-local-network-candidate")]
        if generated.get("dpos_i5") == Some(&json!(true)) {
            return Ok(ApplicationGenesis::load_dpos_i5_local(
                &run.join("bin/cec-engine-observer"),
                &run.join("engine-genesis.json"),
                id(manifest["engine_genesis_sha256"]
                    .as_str()
                    .ok_or("LAB_MANIFEST")?)?,
                id(generated["config_hash_hex"]
                    .as_str()
                    .ok_or("LAB_MANIFEST")?)?,
                profile.artifacts(),
                profile.trust(),
                &fs::read(&authorization_path)?,
            )?);
        }
        #[cfg(feature = "pndr-local-network-candidate")]
        return Ok(ApplicationGenesis::load_nam_local(
            &run.join("bin/cec-engine-observer"),
            &run.join("engine-genesis.json"),
            id(manifest["engine_genesis_sha256"]
                .as_str()
                .ok_or("LAB_MANIFEST")?)?,
            id(generated["config_hash_hex"]
                .as_str()
                .ok_or("LAB_MANIFEST")?)?,
            profile.artifacts(),
            profile.trust(),
            &fs::read(&authorization_path)?,
        )?);
        #[cfg(not(feature = "pndr-local-network-candidate"))]
        return Err("LAB_PNDR_LOCAL_FEATURE_REQUIRED".into());
    }
    Ok(ApplicationGenesis::load_nam(
        &run.join("bin/cec-engine-observer"),
        &run.join("engine-genesis.json"),
        id(manifest["engine_genesis_sha256"]
            .as_str()
            .ok_or("LAB_MANIFEST")?)?,
        id(generated["config_hash_hex"]
            .as_str()
            .ok_or("LAB_MANIFEST")?)?,
        profile.artifacts(),
        profile.trust(),
    )?)
}
/// S04-only finalization after canonical native genesis, permit and manifest
/// are complete. Reuse the original pristine identities; never provision keys
/// or reopen a used/partially initialized writer through this entry point.
pub fn initialize_swaps_s04_writers(run: &Path) -> Result<Value> {
    initialize_swaps_writers(run, 4)
}
pub fn initialize_swaps_s05_writers(run: &Path) -> Result<Value> {
    initialize_swaps_writers(run, 5)
}
pub fn initialize_swaps_s08_writers(run: &Path) -> Result<Value> {
    initialize_swaps_writers(run, 8)
}
pub fn initialize_swaps_s18_writers(run: &Path) -> Result<Value> {
    initialize_swaps_writers(run, 18)
}
pub fn initialize_swaps_s09_writers(run: &Path) -> Result<Value> {
    initialize_swaps_writers(run, 9)
}
pub fn initialize_swaps_s07_writers(run: &Path) -> Result<Value> {
    initialize_swaps_writers(run, 7)
}
pub fn initialize_swaps_s06_writers(run: &Path) -> Result<Value> {
    initialize_swaps_writers(run, 6)
}
fn initialize_swaps_writers(run: &Path, slice: u8) -> Result<Value> {
    use cec_store::{DurableWriter, ProvisionedIdentity, WriterConfig, WriterResourceLimits};
    check_run(run)?;
    let root = run.parent().ok_or("LAB_SWAPS_S04_ROOT")?;
    let plan = Plan::read(&run.join("normalized-plan.json"))?;
    if !(if slice == 18 {
        cec_core::pndr_swaps_s18_binding::is_fixture_root(root) && plan.swaps_s18.is_some()
    } else if slice == 9 {
        cec_core::pndr_swaps_s09_binding::is_fixture_root(root) && plan.swaps_s09.is_some()
    } else if slice == 8 {
        cec_core::pndr_swaps_s08_binding::is_fixture_root(root) && plan.swaps_s08.is_some()
    } else if slice == 7 {
        cec_core::pndr_swaps_s07_binding::is_fixture_root(root) && plan.swaps_s07.is_some()
    } else if slice == 6 {
        cec_core::pndr_swaps_s06_binding::is_fixture_root(root) && plan.swaps_s06.is_some()
    } else if slice == 5 {
        cec_core::pndr_swaps_s05_binding::is_fixture_root(root) && plan.swaps_s05.is_some()
    } else {
        cec_core::pndr_swaps_s04_binding::is_fixture_root(root) && plan.swaps_s04.is_some()
    }) {
        return Err("LAB_SWAPS_S04_WRITER_SCOPE".into());
    }
    let genesis = load_genesis(run)?;
    let ledger = genesis.ledger();
    if slice == 8
        && ledger.staking().is_none_or(|staking| {
            staking.config().epoch_blocks()
                != cec_core::pndr_s28_capacity::SwapsS08Local::EPOCH_BLOCKS
        })
    {
        return Err("LAB_SWAPS_S08_EPOCH_BLOCKS".into());
    }
    if slice == 18
        && ledger.staking().is_none_or(|staking| {
            staking.config().epoch_blocks()
                != cec_core::pndr_s28_capacity::SwapsS18Local::EPOCH_BLOCKS
        })
    {
        return Err("LAB_SWAPS_S18_EPOCH_BLOCKS".into());
    }
    if slice == 9
        && ledger.staking().is_none_or(|staking| {
            staking.config().epoch_blocks()
                != cec_core::pndr_s28_capacity::SwapsS09Local::EPOCH_BLOCKS
        })
    {
        return Err("LAB_SWAPS_S09_EPOCH_BLOCKS".into());
    }
    if slice == 7
        && ledger.staking().is_none_or(|staking| {
            staking.config().epoch_blocks()
                != cec_core::pndr_s28_capacity::SwapsS07Local::EPOCH_BLOCKS
        })
    {
        return Err("LAB_SWAPS_S07_EPOCH_BLOCKS".into());
    }
    if slice == 6
        && ledger.staking().is_none_or(|staking| {
            staking.config().epoch_blocks()
                != cec_core::pndr_s28_capacity::SwapsS06Local::EPOCH_BLOCKS
        })
    {
        return Err("LAB_SWAPS_S06_EPOCH_BLOCKS".into());
    }
    if !(if slice == 18 {
        ledger.descriptor().swaps_s18_local()
    } else if slice == 9 {
        ledger.descriptor().swaps_s09_local()
    } else if slice == 8 {
        ledger.descriptor().swaps_s08_local()
    } else if slice == 7 {
        ledger.descriptor().swaps_s07_local()
    } else if slice == 6 {
        ledger.descriptor().swaps_s06_local()
    } else if slice == 5 {
        ledger.descriptor().swaps_s05_local()
    } else {
        ledger.descriptor().swaps_s04_local()
    }) || ledger.height() != 0
        || ledger.descriptor().native_genesis_sha() != Some(genesis.engine_sha256())
    {
        return Err("LAB_SWAPS_S04_NATIVE_BINDING".into());
    }
    let generated: Value = read_json(&run.join("generated-public.json"))?;
    let validators = generated["validators"].as_array().ok_or("LAB_MANIFEST")?;
    if validators.len() != 4 || ledger.descriptor().members().len() != 4 {
        return Err("LAB_SWAPS_S04_WRITER_MEMBERS".into());
    }
    let mut names = BTreeSet::new();
    let mut keys = BTreeSet::new();
    let mut originals = Vec::new();
    // Check all four are original and pristine before the first durable bind.
    for validator in validators {
        let name = validator["operator_id"].as_str().ok_or("LAB_MANIFEST")?;
        if !identifier(name) || !names.insert(name) {
            return Err("LAB_SWAPS_S04_WRITER_MEMBERS".into());
        }
        let directory = run.join("validators").join(name);
        let database = directory.join("cec-data");
        match fs::symlink_metadata(&database) {
            Ok(_) => return Err("LAB_SWAPS_S04_WRITER_EXISTS".into()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        let original = ProvisionedIdentity::open_unbound(&directory.join("identity"))?;
        let key = original.public_key();
        let comet = id(validator["comet_public_key_hex"]
            .as_str()
            .ok_or("LAB_MANIFEST")?)?;
        if id(validator["cec_public_key_hex"]
            .as_str()
            .ok_or("LAB_MANIFEST")?)?
            != key
            || !keys.insert(key)
            || !ledger
                .descriptor()
                .members()
                .iter()
                .any(|member| member.cec_public_key == key && member.comet_public_key == comet)
        {
            return Err("LAB_SWAPS_S04_WRITER_IDENTITY".into());
        }
        originals.push((database, directory.join("identity"), original));
    }
    for (database, identity, original) in originals {
        let writer = DurableWriter::create_nam_with_limits(
            WriterConfig { database, identity },
            original,
            ledger.clone(),
            WriterResourceLimits {
                max_journal_bytes: 64 * 1024 * 1024 * 1024,
                ..Default::default()
            },
        )?;
        if writer.committed_head()?.state_hash != ledger.state_hash()
            || writer.status()?.reserve_count != 0
        {
            return Err("LAB_INITIAL_DURABLE_STATE".into());
        }
    }
    Ok(
        json!({"status":if slice == 18 { "SWAPS_S18_WRITERS_INITIALIZED" } else if slice == 9 { "SWAPS_S09_WRITERS_INITIALIZED" } else if slice == 8 { "SWAPS_S08_WRITERS_INITIALIZED" } else if slice == 7 { "SWAPS_S07_WRITERS_INITIALIZED" } else if slice == 6 { "SWAPS_S06_WRITERS_INITIALIZED" } else if slice == 5 { "SWAPS_S05_WRITERS_INITIALIZED" } else { "SWAPS_S04_WRITERS_INITIALIZED" }, "validators":4,
        "engine_genesis_sha256":hex::encode(genesis.engine_sha256())}),
    )
}
pub fn validate_run(run: &Path) -> Result<Value> {
    let genesis = load_genesis(run)?;
    let generated: Value = read_json(&run.join("generated-public.json"))?;
    let mut node_count = 0;
    for validator in generated["validators"].as_array().ok_or("LAB_MANIFEST")? {
        let name = validator["operator_id"].as_str().ok_or("LAB_MANIFEST")?;
        if !identifier(name) {
            return Err("LAB_MANIFEST".into());
        }
        let config =
            cec_node::runtime::read_config(&run.join("validators").join(name).join("node.json"))?;
        if config.config_hash_hex != hex::encode(genesis.ledger().context().config)
            || config.engine_genesis_sha256_hex != hex::encode(genesis.engine_sha256())
        {
            return Err("LAB_NODE_CONFIGURATION".into());
        }
        node_count += 1;
    }
    Ok(
        json!({"status":"VALIDATED","validators":node_count,"config_hash_hex":hex::encode(genesis.ledger().context().config),
        "genesis_state_hash_hex":hex::encode(genesis.ledger().state_hash())}),
    )
}
fn power_vector(powers: Vec<cec_ledger::staking::Power>) -> Value {
    json!(
        powers
            .into_iter()
            .map(|p| json!({"pool_id_hex":hex::encode(p.pool),
        "consensus_hex":hex::encode(p.consensus),"power":p.power}))
            .collect::<Vec<_>>()
    )
}
fn replay_summary(history: &VerifiedReplay) -> Result<Value> {
    let ledger = history.ledger();
    let staking = ledger.staking().map(|s| -> Result<Value> {
        let d = s.diagnostics();
        let mut gross = BTreeMap::<Id,u128>::new();
        let mut commission = BTreeMap::<Id,u128>::new();
        let mut records = Vec::new();
        for height in s.config().initial_height..=s.height() {
            let r = s.funding_record(height)?;
            for (pool, allocation) in &r.allocations {
                *gross.entry(*pool).or_default() += u128::from(allocation.allocation_atoms);
                *commission.entry(*pool).or_default() += u128::from(allocation.commission.get());
            }
            if ledger.descriptor().dpos_native_financial() || (239..=243).contains(&height) || height == s.height() {
                records.push(json!({"height":height,"reward_atoms":r.reward_atoms,"fee_atoms":r.fee_atoms,
                    "authority_hex":hex::encode(r.authority),
                    "effective":power_vector(s.historical(height)?),
                    "next":power_vector(s.authority_at(height+1)?),
                    "last_commit":if height>s.config().initial_height {power_vector(s.historical(height-1)?)} else {json!([])},
                    "allocations":r.allocations.iter().map(|(id,a)|json!({"pool_id_hex":hex::encode(id),
                        "allocation_atoms":a.allocation_atoms,"quote_backing_quanta":a.quote_backing.get(),
                        "quote_supply_units":a.quote_supply.get(),"reserve_before_quanta":a.reserve_before.get(),
                        "commission_quanta":a.commission.get(),"minted_units":a.minted.get(),
                        "cost_quanta":a.cost.get(),"rate_carry":a.rate_carry})).collect::<Vec<_>>()}));
            }
        }
        let mut pools = Vec::new();
        let mut supply_units = 0u128;
        for id in s.pool_ids() {
            let p = s.pool_for(id)?;
            let d = s.diagnostics_for(id)?;
            supply_units += u128::from(p.supply.get());
            let mut credits = s.commission_credit_records(id)?;
            let credit_limit = if s.config().retained_frontier() { 64 } else { usize::MAX };
            let credit_rows = credits.by_ref().take(credit_limit).collect::<std::result::Result<Vec<_>, _>>()?;
            let credits_complete = credits.next().transpose()?.is_none();
            let mut reserve = s.reserve_result_records(id)?;
            let reserve_rows = reserve.by_ref().take(credit_limit).collect::<std::result::Result<Vec<_>, _>>()?;
            let reserve_complete = reserve.next().transpose()?.is_none();
            pools.push(json!({"pool_id_hex":hex::encode(id),"financial_owner_hex":hex::encode(s.financial_owner(id)?.bytes()),
                "commission_rate":s.commission_rate(id)?,"backing_quanta":d.backing.get(),"supply_units":p.supply.get(),
                "held_reserve_quanta":d.held_reserve.get(),"paid_native_quanta":d.paid_native.to_string(),
                "operator_units":d.operator_units.get(),"delegator_units":d.delegator_units.get(),
                "commission_units":d.commission_units.get(),"commission_reserve_quanta":d.commission_reserve.get(),
                "commission_materialized_units":d.commission_materialized_units.get(),
                "commission_materialized_reserve_quanta":d.commission_materialized_reserve.get(),
                "commission_pending_reserve_quanta":d.commission_pending_reserve.get(),
                "reserve_source_hex":hex::encode(s.reserve_source(id)?),
                "reserve_results":reserve_rows.iter().map(|r|json!({
                    "identity_hex":hex::encode(r.identity),"source_hex":hex::encode(r.source),
                    "statement_hex":hex::encode(r.statement),"pool_id_hex":hex::encode(r.pool),
                    "predecessor":r.predecessor,"applied_height":r.applied_height,
                    "applied_seconds":r.applied_seconds,"applied_nanos":r.applied_nanos,
                    "block_hex":hex::encode(r.block),"origin_hex":hex::encode(r.origin),
                    "origin_height":r.origin_height,"amount_quanta":r.amount.get(),
                    "realized_height":r.realized_height
                })).collect::<Vec<_>>(),
                "reserve_results_complete":reserve_complete,
                "commission_credits":credit_rows.iter().map(|c|json!({
                    "identity_hex":hex::encode(c.identity),
                    "kind":if c.kind==cec_ledger::staking::CommissionKind::Shares {"shares"} else {"reserve"},
                    "from_height":c.from_height,"through_height":c.through_height,
                    "applied_height":c.applied_height,"after_reward":c.after_reward,"units":c.metadata.units.get()
                })).collect::<Vec<_>>(),
                "commission_credits_complete":credits_complete,
                "commission_rate_carry":d.commission_rate_carry,"funded_rewards_quanta":d.funded_rewards.to_string(),
                "cumulative_gross_atoms":gross.get(&id).copied().unwrap_or(0).to_string(),
                "cumulative_commission_quanta":commission.get(&id).copied().unwrap_or(0).to_string()}));
        }
        let authority_snapshots = [s.height(), s.height() + 1, s.height() + 2]
            .into_iter()
            .map(|height| -> Result<Value> {
                let snapshot = s.authority_snapshot(height)?;
                Ok(json!({"height":height,"effective_height":snapshot.effective_height,
                    "identity_hex":hex::encode(snapshot.identity),"powers":power_vector(snapshot.powers)}))
            })
            .collect::<Result<Vec<_>>>()?;
        let claim_count = s.claim_count();
        let claim_limit = if s.config().retained_frontier() { claim_count.min(64) } else { claim_count };
        let claim_rows = (0..claim_limit).map(|position| -> Result<String> {
            Ok(hex::encode(s.claim_commitment(position)?.bytes()))
        }).collect::<Result<Vec<_>>>()?;
        Ok(json!({"backing_quanta":d.backing.get(),"reserve_quanta":d.held_reserve.get(),
            "paid_native_quanta":d.paid_native.to_string(),"funded_rewards_quanta":d.funded_rewards.to_string(),
            "operator_units":d.operator_units.get(),"delegator_units":d.delegator_units.get(),"supply_units":supply_units,
            "seconds":s.seconds(),"nanos":s.nanos(),"evidence_complete":matches!(d.evidence,cec_ledger::staking::EvidenceStatus::Complete),
            "effective":power_vector(s.current()),"next":power_vector(s.next()),
            "scheduled":power_vector(s.authority_at(s.height()+2)?),
            "authority_snapshots":authority_snapshots,
            "last_commit":if s.height()>s.config().initial_height {power_vector(s.historical(s.height()-1)?)} else {json!([])},
            "funded_subsidy_atoms":s.funded_subsidy_atoms().to_string(),"funded_fee_atoms":s.funded_fee_atoms().to_string(),
            "pools":pools,"funding_records":records,
            "claim_commitments_hex":claim_rows,
            "claim_commitment_count":claim_count,
            "claim_commitments_complete":claim_limit==claim_count }))
    }).transpose()?;
    let native = ledger.registry().native();
    let totals = ledger.descriptor().nam_genesis().partition().totals();
    let history_limit = if ledger.native_history_directory().is_some() {
        64
    } else {
        u64::MAX
    };
    let mut monetary_records = Vec::new();
    for index in 0..ledger.payment_count().min(history_limit) {
        let row = ledger.public_payment(index)?;
        let candidate = cec_nam::operation::Candidate::decode(&row.payment)?;
        monetary_records.push(json!({"transaction":hex::encode(row.tx),"height":row.height,"index":row.index,
            "fee":candidate.body.fee,"nullifiers":row.nullifiers.iter().map(hex::encode).collect::<Vec<_>>(),
            "outputs":candidate.body.outputs.iter().map(|cm|hex::encode(cm.bytes())).collect::<Vec<_>>()}));
    }
    let mut applied_transactions = Vec::new();
    let mut commitments = Vec::new();
    let mut nullifiers = Vec::new();
    let mut outstanding_fees = 0u128;
    ledger.visit_public_history(&mut |row| {
        use cec_ledger::PublicHistoryRecord;
        match row {
            PublicHistoryRecord::Fee(holding) => {
                outstanding_fees = outstanding_fees
                    .checked_add(holding.amount)
                    .ok_or(cec_ledger::LedgerError::PublicStateCorrupt)?;
            }
            PublicHistoryRecord::Commitment(_, cm)
                if (commitments.len() as u64) < history_limit =>
            {
                commitments.push(hex::encode(cm))
            }
            PublicHistoryRecord::Spend(nf, _) if (nullifiers.len() as u64) < history_limit => {
                nullifiers.push(hex::encode(nf))
            }
            PublicHistoryRecord::Applied(tx, height, index)
                if (applied_transactions.len() as u64) < history_limit =>
            {
                applied_transactions
                    .push(json!({"transaction":hex::encode(tx),"height":height,"index":index}));
            }
            _ => (),
        }
        Ok(())
    })?;
    Ok(
        json!({"status":"VERIFIED_SIGNED_FULL_REPLAY","height":ledger.height(),"state_hash_hex":hex::encode(ledger.state_hash()),
        "root_hex":hex::encode(ledger.root()),"tree_size":ledger.tree_size(),"spent_count":ledger.spent_count(),
        "issued_atomic":ledger.issued().to_string(),"collected_fees_atomic":ledger.collected_fees().to_string(),
        "native_supply":{"precision":native.precision,"genesis_issued":native.genesis_issued.to_string(),
            "future_issued":native.future_issued.to_string(),"burned":native.burned.to_string(),"eligible_rewards":native.eligible_rewards},
        "genesis_partition":{"liquid":totals.liquid.to_string(),"bonded":totals.bonded.to_string(),"locked":totals.locked.to_string(),
            "issued":totals.issued.to_string(),"future_unissued":totals.future_unissued.to_string()},
        "operation_count":ledger.payment_count(),"monetary_records":monetary_records,
        "monetary_records_complete":ledger.payment_count()<=history_limit,
        "applied_transactions":applied_transactions,"applied_transactions_complete":ledger.payment_count()<=history_limit,
        "commitments_hex":commitments,"commitments_complete":ledger.tree_size()<=history_limit,
        "nullifiers_hex":nullifiers,"nullifiers_complete":ledger.spent_count()<=history_limit,
        "registry_records_sha256_hex":hex::encode(Sha256::digest(ledger.registry().encode_records()?)),
        "registry_digest_hex":hex::encode(ledger.registry().digest()?),
        "native_tip_hex":hex::encode(history.native_tip()),"verified_blocks":history.blocks().len(),
        "engine_genesis_sha256":hex::encode(history.engine_genesis_sha256()),"staking":staking,
        "outstanding_fee_holdings_atomic":outstanding_fees.to_string()}),
    )
}
/// Verify separate extension DATA against the unchanged enrolled genesis.
/// This path opens no writer, clock, signer or listener and grants no effects.
/// Publish only immutable approved DATA. O_EXCL preserves every earlier permit;
/// no clock, journal, native process or signing identity is opened.
pub fn prepare_s08_operational_extension(run: &Path, permit: &Path) -> Result<Value> {
    let root = run.parent().ok_or("LAB_EXTENSION_ROOT")?;
    if !cec_core::pndr_swaps_s08_binding::is_fixture_root(root)
        || run != root.join("native")
        || (permit != root.join("s08-operational-extension-permit.json")
            && permit != root.join("s08-operational-extension-run5-permit.json")
            && permit != root.join("s08-operational-extension-tail-permit.json"))
        || root.canonicalize()? != root
    {
        return Err("LAB_EXTENSION_ROOT".into());
    }
    let decision = root.join("protected-claim-operational-extension-owner-decision.json");
    if sha256(&decision)? != cec_core::pndr_swaps_s08_extension::DECISION_SHA256 {
        return Err("LAB_EXTENSION_OWNER_DECISION".into());
    }
    let raw = if permit.ends_with("s08-operational-extension-tail-permit.json") {
        cec_core::pndr_swaps_s08_extension::approved_tail_successor_permit_bytes()?
    } else if permit.ends_with("s08-operational-extension-run5-permit.json") {
        cec_core::pndr_swaps_s08_extension::approved_successor_permit_bytes()?
    } else {
        cec_core::pndr_swaps_s08_extension::approved_permit_bytes()?
    };
    let checked = cec_core::pndr_swaps_s08_extension::VerifiedOperationalExtension::verify(&raw)?;
    // Full original descriptor/NAM/native-genesis validation precedes creation.
    load_genesis(run)?.with_operational_extension(checked)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(permit)?;
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    file.write_all(&raw)?;
    file.sync_all()?;
    File::open(root)?.sync_all()?;
    verify_s08_operational_extension(run, permit)
}
pub fn verify_s08_operational_extension(run: &Path, permit: &Path) -> Result<Value> {
    let genesis = selected_s08_genesis(run, permit)?;
    let extension = genesis
        .operational_extension()
        .ok_or("LAB_EXTENSION_REQUIRED")?;
    let base = extension.predecessor().map(|mut ancestor| {
        while let Some(prior) = ancestor.predecessor() {
            ancestor = prior;
        }
        ancestor
    });
    Ok(
        json!({"schema":"cec-swaps-s08-operational-extension-verified-v1",
        "status":"VERIFIED_OPERATIONAL_EXTENSION_DATA",
        "permit_digest_hex":hex::encode(extension.identity()),
        "base_permit_sha256":base.map(|p|hex::encode(p.permit_sha256())),
        "base_permit_digest_hex":base.map(|p|hex::encode(p.identity())),
        "immediate_parent_permit_sha256":extension.predecessor().map(|p|hex::encode(p.permit_sha256())),
        "immediate_parent_permit_digest_hex":extension.predecessor().map(|p|hex::encode(p.identity())),
        "permit_file_sha256":sha256(permit)?,
        "native_directory":run,
        "descriptor_sha256":hex::encode(Sha256::digest(genesis.ledger().descriptor().bytes())),
        "config_hash_hex":hex::encode(genesis.ledger().context().config),
        "genesis_hash_hex":hex::encode(genesis.ledger().genesis_hash()),
        "engine_genesis_sha256":hex::encode(genesis.engine_sha256()),
        "anchor_height":extension.anchor().height,
        "anchor_block_hash_hex":hex::encode(extension.anchor().block_hash),
        "anchor_header_app_hash_hex":hex::encode(extension.anchor().header_app_hash),
        "anchor_state_hash_hex":hex::encode(extension.anchor().state_hash),
        "max_handovers":extension.max_handovers(),
        "max_native_height":extension.max_native_height(),
        "monitor_max_height":extension.monitor_max_height(),
        "clock_started":false,"writer_opened":false,"financial_authority":false}),
    )
}
fn selected_s08_genesis(run: &Path, permit: &Path) -> Result<ApplicationGenesis> {
    use std::os::unix::fs::MetadataExt;
    let root = run.parent().ok_or("LAB_EXTENSION_ROOT")?;
    if !cec_core::pndr_swaps_s08_binding::is_fixture_root(root)
        || run != root.join("native")
        || permit.parent() != Some(root)
        || permit.canonicalize()? != permit
    {
        return Err("LAB_EXTENSION_ROOT".into());
    }
    let metadata = fs::symlink_metadata(permit)?;
    let status = fs::read_to_string("/proc/self/status")?;
    let uid = status
        .lines()
        .find(|line| line.starts_with("Uid:"))
        .and_then(|line| line.split_whitespace().nth(2))
        .and_then(|value| value.parse::<u32>().ok())
        .ok_or("LAB_EXTENSION_OWNER")?;
    if !metadata.is_file()
        || metadata.file_type().is_symlink()
        || metadata.len() > 131072
        || metadata.mode() & 0o077 != 0
        || metadata.uid() != uid
    {
        return Err("LAB_EXTENSION_FILE".into());
    }
    let extension = cec_core::pndr_swaps_s08_extension::VerifiedOperationalExtension::verify(
        &fs::read(permit)?,
    )?;
    Ok(load_genesis(run)?.with_operational_extension(extension)?)
}
fn replay_genesis(run: &Path) -> Result<ApplicationGenesis> {
    match std::env::var_os("CEC_SWAPS_S08_OPERATIONAL_EXTENSION") {
        Some(path) => selected_s08_genesis(run, Path::new(&path)),
        None => load_genesis(run),
    }
}
pub fn replay(run: &Path, blocks: &Path, height: u64) -> Result<Value> {
    let genesis = replay_genesis(run)?;
    // One finite parent allowance is shared by the bounded streamed batches and
    // the signed follow-on header; no per-batch renewal or native launch.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30 * 60);
    let helper = run.join("bin/cec-engine-observer");
    let engine = run.join("engine-genesis.json");
    let history =
        VerifiedReplay::replay_until(&genesis, &helper, &engine, blocks, height, deadline)?;
    let mut result = replay_summary(&history)?;
    if let Some(extension) = genesis.operational_extension() {
        result["selected_operational_extension_digest_hex"] =
            json!(hex::encode(extension.identity()));
        let activated = history.ledger().height() > extension.anchor().height
            && history
                .ledger()
                .staking()
                .and_then(|staking| staking.operational_extension())
                .is_some_and(|active| active.identity() == extension.identity());
        result["operational_extension_activated"] = json!(activated);
        if activated {
            result["effective_max_native_height"] = json!(extension.max_native_height());
        }
    }
    if genesis.ledger().descriptor().dpos_reward_only()
        || genesis.ledger().descriptor().dpos_native_financial()
    {
        let follow_on =
            history.verify_follow_on_until(&genesis, &helper, &engine, blocks, deadline)?;
        result["signed_state_checkpoint"] = json!({"height":height,
            "state_hash_hex":hex::encode(history.ledger().state_hash()),
            "signed_follow_on_height":follow_on.height,"signed_follow_on_block_hash_hex":hex::encode(follow_on.block_hash),
            "block_file_sha256":hex::encode(follow_on.block_file_sha256),
            "commit_file_sha256":hex::encode(follow_on.commit_file_sha256)});
    }
    Ok(result)
}
// RPC capture identity is extracted only from bytes independently authenticated
// by the pinned native helper and common CEC replay. This parser is not a
// signature verifier. Unlike CJ descriptors, RPC presentation may be pretty
// printed, so retain duplicate-key refusal without requiring canonical encoding.
struct UniqueRpc(Value);
impl<'de> Deserialize<'de> for UniqueRpc {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = UniqueRpc;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("bounded RPC JSON")
            }
            fn visit_unit<E: serde::de::Error>(self) -> std::result::Result<Self::Value, E> {
                Ok(UniqueRpc(Value::Null))
            }
            fn visit_bool<E: serde::de::Error>(
                self,
                v: bool,
            ) -> std::result::Result<Self::Value, E> {
                Ok(UniqueRpc(Value::Bool(v)))
            }
            fn visit_i64<E: serde::de::Error>(self, v: i64) -> std::result::Result<Self::Value, E> {
                Ok(UniqueRpc(Value::Number(v.into())))
            }
            fn visit_u64<E: serde::de::Error>(self, v: u64) -> std::result::Result<Self::Value, E> {
                Ok(UniqueRpc(Value::Number(v.into())))
            }
            fn visit_str<E: serde::de::Error>(
                self,
                v: &str,
            ) -> std::result::Result<Self::Value, E> {
                Ok(UniqueRpc(Value::String(v.into())))
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut a: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut values = Vec::new();
                while let Some(UniqueRpc(v)) = a.next_element()? {
                    values.push(v);
                }
                Ok(UniqueRpc(Value::Array(values)))
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut a: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut values = serde_json::Map::new();
                while let Some((key, UniqueRpc(value))) = a.next_entry::<String, UniqueRpc>()? {
                    if values.insert(key, value).is_some() {
                        return Err(serde::de::Error::custom("duplicate RPC field"));
                    }
                }
                Ok(UniqueRpc(Value::Object(values)))
            }
        }
        d.deserialize_any(Visitor)
    }
}
const MAX_PREFIX_HEIGHT: u64 = 4096;
const MAX_CAPTURE_FILE: u64 = 64 * 1024 * 1024;
fn checked_capture_bytes(path: &Path, authenticated_hash: Id) -> Result<Vec<u8>> {
    use std::io::Read;
    let metadata = fs::symlink_metadata(path).map_err(|_| "LAB_PREFIX_INPUT")?;
    if !metadata.is_file() || metadata.len() > MAX_CAPTURE_FILE {
        return Err("LAB_PREFIX_INPUT".into());
    }
    let mut raw = Vec::new();
    // O_NOFOLLOW prevents a final-component symlink substitution; digest
    // equality binds even a different inode to the verifier's exact bytes.
    OpenOptions::new()
        .read(true)
        .custom_flags(0x20000)
        .open(path)
        .map_err(|_| "LAB_PREFIX_INPUT")?
        .take(MAX_CAPTURE_FILE + 1)
        .read_to_end(&mut raw)
        .map_err(|_| "LAB_PREFIX_INPUT")?;
    if raw.len() as u64 > MAX_CAPTURE_FILE || Sha256::digest(&raw).as_slice() != authenticated_hash
    {
        return Err("LAB_PREFIX_INPUT_CHANGED".into());
    }
    Ok(raw)
}
fn commit_identity(raw: &[u8], height: u64, block_hash: Id) -> Result<(u64, String, u64)> {
    if raw.len() as u64 > MAX_CAPTURE_FILE {
        return Err("LAB_PREFIX_INPUT".into());
    }
    let UniqueRpc(root) =
        serde_json::from_slice::<UniqueRpc>(raw).map_err(|_| "LAB_PREFIX_INPUT")?;
    let signed = if let Some(result) = root.get("result") {
        cj::exact_fields(
            &root,
            if root.get("error").is_some() {
                &["jsonrpc", "id", "result", "error"]
            } else {
                &["jsonrpc", "id", "result"]
            },
        )
        .map_err(|_| "LAB_PREFIX_INPUT")?;
        if root.get("error").is_some_and(|v| !v.is_null()) {
            return Err("LAB_PREFIX_INPUT".into());
        }
        result
    } else {
        &root
    };
    cj::exact_fields(signed, &["signed_header", "canonical"]).map_err(|_| "LAB_PREFIX_INPUT")?;
    if !signed["canonical"].is_boolean() {
        return Err("LAB_PREFIX_INPUT".into());
    }
    cj::exact_fields(&signed["signed_header"], &["header", "commit"])
        .map_err(|_| "LAB_PREFIX_INPUT")?;
    let commit = &signed["signed_header"]["commit"];
    cj::exact_fields(commit, &["height", "round", "block_id", "signatures"])
        .map_err(|_| "LAB_PREFIX_INPUT")?;
    let commit_height = commit["height"]
        .as_str()
        .and_then(|s| cj::decimal_amount(s, height).ok())
        .ok_or("LAB_PREFIX_INPUT")?;
    let round = commit["round"]
        .as_u64()
        .filter(|v| *v <= i32::MAX as u64)
        .ok_or("LAB_PREFIX_INPUT")?;
    let id = &commit["block_id"];
    cj::exact_fields(id, &["hash", "parts"]).map_err(|_| "LAB_PREFIX_INPUT")?;
    cj::exact_fields(&id["parts"], &["total", "hash"]).map_err(|_| "LAB_PREFIX_INPUT")?;
    let hash = id["hash"]
        .as_str()
        .and_then(|s| hex::decode(s).ok())
        .ok_or("LAB_PREFIX_INPUT")?;
    let total = id["parts"]["total"]
        .as_u64()
        .filter(|v| *v > 0 && *v <= u32::MAX as u64)
        .ok_or("LAB_PREFIX_INPUT")?;
    let parts = id["parts"]["hash"]
        .as_str()
        .and_then(|s| hex::decode(s).ok())
        .filter(|v| v.len() == 32)
        .ok_or("LAB_PREFIX_INPUT")?;
    if commit_height != height || hash.as_slice() != block_hash {
        return Err("LAB_PREFIX_IDENTITY".into());
    }
    Ok((total, hex::encode(parts), round))
}
/// Additive, finite public-only identity surface. Never changes stored replay
/// evidence, snapshots, selected heads, or the historical __replay summary.
pub fn replay_identity(run: &Path, blocks: &Path, height: u64) -> Result<Value> {
    let genesis = replay_genesis(run).map_err(|_| "LAB_PREFIX_CONTEXT")?;
    let maximum = genesis
        .operational_extension()
        .map_or(MAX_PREFIX_HEIGHT, |extension| extension.max_native_height());
    if height == 0 || height > maximum {
        return Err("LAB_PREFIX_COVERAGE".into());
    }
    let history = VerifiedReplay::replay(
        &genesis,
        &run.join("bin/cec-engine-observer"),
        &run.join("engine-genesis.json"),
        blocks,
        height,
    )
    .map_err(|_| "LAB_PREFIX_AUTHENTICATION")?;
    if history.blocks().len() as u64 != height {
        return Err("LAB_PREFIX_COVERAGE".into());
    }
    let mut identities = Vec::with_capacity(history.blocks().len());
    for (index, evidence) in history.blocks().iter().enumerate() {
        if evidence.height != index as u64 + 1 {
            return Err("LAB_PREFIX_COVERAGE".into());
        }
        let _block = checked_capture_bytes(
            &blocks.join(format!("block-{}.json", evidence.height)),
            evidence.block_file_sha256,
        )?;
        let commit = checked_capture_bytes(
            &blocks.join(format!("commit-{}.json", evidence.height)),
            evidence.commit_file_sha256,
        )?;
        let (part_set_total, part_set_hash_hex, commit_round) =
            commit_identity(&commit, evidence.height, evidence.block_hash)?;
        identities.push(json!({"height":evidence.height,"block_hash_hex":hex::encode(evidence.block_hash),
            "part_set_total":part_set_total,"part_set_hash_hex":part_set_hash_hex,"commit_round":commit_round,
            "state_hash_hex":hex::encode(evidence.state_hash),"data_hash_hex":hex::encode(evidence.data_hash),
            "validator_hash_hex":hex::encode(evidence.validator_hash),"result_hash_hex":hex::encode(evidence.result_hash),
            "block_file_sha256":hex::encode(evidence.block_file_sha256),"commit_file_sha256":hex::encode(evidence.commit_file_sha256)}));
    }
    let ledger = history.ledger();
    let result = json!({"schema":"cec-authenticated-prefix-v1","summary":replay_summary(&history)?,"blocks":identities,
        "context":{"engine_genesis_sha256":hex::encode(history.engine_genesis_sha256()),"chain_id":ledger.chain_id(),
        "network_id_hex":hex::encode(ledger.context().network),"config_hash_hex":hex::encode(ledger.context().config),
        "profile_id_hex":hex::encode(ledger.context().profile),"genesis_hash_hex":hex::encode(ledger.genesis_hash())}});
    #[cfg(feature = "pndr-local-network-candidate")]
    let result = {
        let mut result = result;
        // Stream the exact checked selected rows once. Preserve the prior
        // transaction-key ordering in both presentation arrays.
        let mut applied = Vec::new();
        ledger.visit_public_history(&mut |row| {
            if let cec_ledger::PublicHistoryRecord::Applied(tx, height, index) = row {
                applied.push((tx, height, index));
            }
            Ok(())
        })?;
        applied.sort_unstable_by_key(|row| row.0);
        result["accepted_ordinary_tx_ids"] = json!(
            applied
                .iter()
                .map(|(tx, _, _)| hex::encode(tx))
                .collect::<Vec<_>>()
        );
        // Positions come from the same authenticated deterministic replay as
        // the accepted IDs. Consumers must still distinguish a finalized H
        // from an effect present only in its consumed follow-on block H+1.
        result["accepted_ordinary_effects"] =
            json!(applied.iter().map(|(transaction, height, index)| {
            json!({"transaction":hex::encode(transaction),"height":height,"index":index})
        }).collect::<Vec<_>>());
        result
    };
    Ok(result)
}
pub fn sha256(path: &Path) -> Result<String> {
    Ok(hex::encode(Sha256::digest(fs::read(path)?)))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Parsing controls only. Genuine signature/quorum controls are exercised
    // separately through the native fixture and common CEC replay.
    fn prefix_parser_fixture() -> Value {
        json!({"signed_header":{"header":{},"commit":{"height":"1","round":0,
            "block_id":{"hash":"11".repeat(32),"parts":{"total":1,"hash":"22".repeat(32)}},"signatures":[]}},"canonical":false})
    }
    #[test]
    fn prefix_identity_parser_accepts_presentation_without_claiming_authentication() {
        let capture = prefix_parser_fixture();
        for bytes in [
            serde_json::to_vec(&capture).unwrap(),
            serde_json::to_vec_pretty(&capture).unwrap(),
            serde_json::to_vec(&json!({"jsonrpc":"2.0","id":8,"result":capture})).unwrap(),
        ] {
            assert_eq!(
                commit_identity(&bytes, 1, [0x11; 32]).unwrap(),
                (1, "22".repeat(32), 0)
            );
        }
    }
    #[test]
    fn prefix_identity_parser_refuses_ambiguous_typed_identity() {
        let capture = prefix_parser_fixture();
        let mut invalid = Vec::new();
        for (field, value) in [
            ("round", json!("0")),
            ("round", json!(-1)),
            ("height", json!(1)),
            ("height", json!("01")),
        ] {
            let mut changed = capture.clone();
            changed["signed_header"]["commit"][field] = value;
            invalid.push(serde_json::to_vec(&changed).unwrap());
        }
        let raw = serde_json::to_string(&capture).unwrap();
        invalid.push(
            raw.replace("\"round\":0", "\"round\":0,\"round\":1")
                .into_bytes(),
        );
        invalid.push(
            serde_json::to_vec(
                &json!({"jsonrpc":"2.0","id":8,"result":capture,"error":{"code":1}}),
            )
            .unwrap(),
        );
        for raw in invalid {
            assert!(commit_identity(&raw, 1, [0x11; 32]).is_err());
        }
        assert!(commit_identity(&serde_json::to_vec(&capture).unwrap(), 2, [0x11; 32]).is_err());
        assert!(commit_identity(&serde_json::to_vec(&capture).unwrap(), 1, [0x33; 32]).is_err());
    }
    #[test]
    fn prefix_identity_checked_bytes_refuses_substitution_and_symlinks() {
        let root = std::env::temp_dir().join(format!(
            "cec-prefix-bytes-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&root).unwrap();
        let file = root.join("capture.json");
        fs::write(&file, b"first").unwrap();
        let pinned: Id = Sha256::digest(b"first").into();
        assert_eq!(checked_capture_bytes(&file, pinned).unwrap(), b"first");
        fs::write(&file, b"second").unwrap();
        assert!(checked_capture_bytes(&file, pinned).is_err());
        let alias = root.join("alias.json");
        std::os::unix::fs::symlink(&file, &alias).unwrap();
        assert!(checked_capture_bytes(&alias, Sha256::digest(b"second").into()).is_err());
        fs::remove_file(alias).unwrap();
        fs::remove_file(file).unwrap();
        fs::remove_dir(root).unwrap();
    }

    fn benchmark_plan() -> Plan {
        let mut plan: Plan =
            serde_json::from_str(include_str!("../examples/local-plan.json")).unwrap();
        plan.wallets = (1..=100)
            .map(|index| format!("S{index:03}"))
            .chain((1..=100).map(|index| format!("R{index:03}")))
            .collect();
        plan
    }

    #[test]
    fn dpos_i5_plan_keeps_separate_topology_profile_and_real_time_windows() {
        let mut plan = benchmark_plan();
        plan.pndr_local_authorization = Some(true);
        plan.validator_count = 1;
        plan.wallets = ["alice", "bob", "carol"].map(String::from).to_vec();
        plan.nam_owners = [("alice", 1u8), ("bob", 2), ("carol", 3), ("reserve", 4)]
            .into_iter()
            .map(|(name, byte)| (name.into(), hex::encode([byte; 32])))
            .collect();
        plan.nam_admission_key_hex = Some(hex::encode(
            libp2p_identity::Keypair::generate_ed25519()
                .public()
                .try_into_ed25519()
                .unwrap()
                .to_bytes(),
        ));
        plan.consensus_limits.max_transaction_bytes = cec_nam::operation::MAX_CANDIDATE;
        plan.consensus_limits.max_frame_bytes = 131072;
        plan.dpos_i5 = Some(DposI5Plan {
            initial_height: 1,
            protocol_minimum: 1_000_000,
            trust_seconds: 3000,
            evidence_seconds: 3600,
            unbonding_seconds: 4200,
            local_profile_hex: hex::encode(cec_core::pndr_s28_capacity::DposI5Local::identity()),
        });
        #[cfg(feature = "pndr-local-network-candidate")]
        assert!(plan.validate().is_ok());
        let config = plan.dpos_i5.clone().unwrap();
        plan.dpos_i5 = None;
        assert!(plan.validate().is_err());
        plan.dpos_i5 = Some(config);
        plan.validator_count = 4;
        assert!(plan.validate().is_err());
        plan.validator_count = 1;
        plan.dpos_i5.as_mut().unwrap().evidence_seconds += 1;
        assert!(plan.validate().is_err());
        plan.dpos_i5.as_mut().unwrap().evidence_seconds -= 1;
        plan.dpos_i5.as_mut().unwrap().local_profile_hex = hex::encode([0; 32]);
        assert!(plan.validate().is_err());
    }

    #[test]
    fn nam_s10_selected_measured_policy_uses_the_shared_identity() {
        let measured = MeasuredPolicy {
            weights: [1, 63, 884499, 812, 1349, 84929, 134442],
            max_public_bytes: 131072,
            max_work: "40000000".into(),
        };
        assert_eq!(
            hex::encode(measured.policy().unwrap().id().unwrap()),
            "fd5d41eadb2214e341ccb2cbfcc66427490d53b2aabb7f13453e546b83cdef49"
        );
    }

    fn nam_fee_plan(s12: bool) -> Plan {
        let mut value: Value =
            serde_json::from_str(include_str!("../examples/local-plan.json")).unwrap();
        value["pndr_local_authorization"] = json!(true);
        value["wallets"] = json!(["alice", "bob", "carol"]);
        value["nam_owners"] = json!({"alice":hex::encode([1;32]),"bob":hex::encode([2;32]),
            "carol":hex::encode([3;32]),"dave":hex::encode([4;32]),"reserve":hex::encode([5;32])});
        value["nam_admission_key_hex"] =
            json!("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        value["consensus_limits"]["max_transaction_bytes"] =
            json!(cec_nam::operation::MAX_CANDIDATE);
        value["consensus_limits"]["max_frame_bytes"] = json!(131072);
        value["nam_s10"] = json!({"initial_height":1,"protocol_minimum":1000000,"trust_seconds":86400,
            "evidence_seconds":103680,"unbonding_seconds":120960,
            "local_profile_hex":hex::encode(cec_core::pndr_s28_capacity::NamS10Local::identity())});
        value["resource_policy"] =
            json!({"weights":[1,2,3,4,5,6,7],"max_public_bytes":1000000,"max_work":"20000000"});
        value["local"]["optional_selection"] =
            json!({"max_public_bytes":1000000,"max_work":"10000000"});
        let root = Path::new(cec_core::pndr_nam_s10_binding::RUN_ROOT);
        value["nam_s10_binding"] = json!({
            "capacity_id_hex":hex::encode(cec_core::pndr_publication::Capacity::DposI5LocalV1.identity()),
            "owners":([("alice","p",1u8),("bob","q",2),("carol","r",3)]).into_iter().map(|(owner,role,key)|
                json!({"owner":owner,"owner_key_hex":hex::encode([key;32]),"owner_root":root.join("w").join(role),"endpoint_root":root.join(role)})).collect::<Vec<_>>(),
            "workers":cec_core::pndr_nam_s10_binding::ROLES.into_iter().enumerate().map(|(i,role)|
                (role.to_owned(),json!({"path":format!("/immutable/{role}"),"sha256_hex":hex::encode([10+i as u8;32]),
                    "abi":cec_core::pndr_nam_s10_binding::abi(role)}))).collect::<serde_json::Map<_,_>>()});
        if s12 {
            value["nam_s12"] = value.as_object_mut().unwrap().remove("nam_s10").unwrap();
            value["nam_s12"]["local_profile_hex"] = json!(hex::encode(
                cec_core::pndr_s28_capacity::NamS12Local::identity()
            ));
            value["nam_s12_binding"] = value
                .as_object_mut()
                .unwrap()
                .remove("nam_s10_binding")
                .unwrap();
            let root = Path::new(cec_core::pndr_nam_s12_binding::RUN_ROOT);
            for (i, role) in ["p", "q", "r"].into_iter().enumerate() {
                value["nam_s12_binding"]["owners"][i]["owner_root"] =
                    json!(root.join("w").join(role));
                value["nam_s12_binding"]["owners"][i]["endpoint_root"] = json!(root.join(role));
            }
            value["nam_s12_binding"]["restored_owner_root"] = json!(root.join("restored/bob"));
        }
        serde_json::from_value(value).unwrap()
    }
    #[test]
    fn swaps_s04_plan_requires_distinct_profile_root_clock_and_committee() {
        let mut value = serde_json::to_value(nam_fee_plan(true)).unwrap();
        value["swaps_s04"] = value.as_object_mut().unwrap().remove("nam_s12").unwrap();
        value["swaps_s04"]["local_profile_hex"] = json!(hex::encode(
            cec_core::pndr_s28_capacity::SwapsS04Local::identity()
        ));
        let binding = value
            .as_object_mut()
            .unwrap()
            .remove("nam_s12_binding")
            .unwrap();
        let base_binding = binding;
        for selected in cec_core::pndr_swaps_s04_binding::ROOTS {
            let mut value = value.clone();
            let mut binding = base_binding.clone();
            let root = Path::new(selected);
            for (i, role) in ["p", "q", "r"].into_iter().enumerate() {
                binding["owners"][i]["owner_root"] = json!(root.join("w").join(role));
                binding["owners"][i]["endpoint_root"] = json!(root.join(role));
            }
            binding["workers"]["escrow"] = json!({"path":"/immutable/escrow", "sha256_hex":hex::encode([99;32]), "abi":cec_core::pndr_swaps_s04_binding::abi("escrow")});
            binding["restored_owner_root"] = json!(root.join("restored/bob"));
            value["swaps_s04_binding"] = binding;
            value["local"]["checkpoint_interval_ms"] =
                json!(cec_core::pndr_s28_capacity::SwapsS04Local::BLOCK_INTERVAL_MS);
            let plan: Plan = serde_json::from_value(value).unwrap();
            #[cfg(feature = "pndr-local-network-candidate")]
            assert!(plan.validate().is_ok());
            for interval in [100, 1_000, 11_999, 12_001, 15_000] {
                let mut bad = plan.clone();
                bad.local.checkpoint_interval_ms = interval;
                assert!(bad.validate().is_err());
            }
            let mut bad = plan.clone();
            bad.swaps_s04.as_mut().unwrap().evidence_seconds += 1;
            assert!(bad.validate().is_err());
            let mut bad = plan.clone();
            bad.swaps_s04.as_mut().unwrap().local_profile_hex =
                hex::encode(cec_core::pndr_s28_capacity::NamS12Local::identity());
            assert!(bad.validate().is_err());
            let mut bad = plan.clone();
            bad.swaps_s04_binding.as_mut().unwrap()["restored_owner_root"] =
                json!(cec_core::pndr_nam_s12_binding::RESTORED_OWNER_ROOT);
            assert!(bad.validate().is_err());
            for count in [1, 3, 5, 9] {
                let mut bad = plan.clone();
                bad.validator_count = count;
                assert!(bad.validate().is_err());
            }
            let mut bad = plan;
            bad.local.optional_selection = None;
            assert!(bad.validate().is_err());
        }
    }
    #[test]
    fn swaps_s08_plan_requires_distinct_profile_root_clock_and_committee() {
        let mut value = serde_json::to_value(nam_fee_plan(true)).unwrap();
        value["swaps_s08"] = value.as_object_mut().unwrap().remove("nam_s12").unwrap();
        value["swaps_s08"]["local_profile_hex"] = json!(hex::encode(
            cec_core::pndr_s28_capacity::SwapsS08Local::identity()
        ));
        let binding = value
            .as_object_mut()
            .unwrap()
            .remove("nam_s12_binding")
            .unwrap();
        let base_binding = binding;
        for selected in cec_core::pndr_swaps_s08_binding::ROOTS {
            let mut value = value.clone();
            let mut binding = base_binding.clone();
            let root = Path::new(selected);
            for (i, role) in ["p", "q", "r"].into_iter().enumerate() {
                binding["owners"][i]["owner_root"] = json!(root.join("w").join(role));
                binding["owners"][i]["endpoint_root"] = json!(root.join(role));
            }
            binding["workers"]["escrow"] = json!({"path":"/immutable/escrow", "sha256_hex":hex::encode([99;32]), "abi":cec_core::pndr_swaps_s08_binding::abi("escrow")});
            binding["restored_owner_root"] = json!(root.join("restored/bob"));
            value["swaps_s08_binding"] = binding;
            value["local"]["checkpoint_interval_ms"] =
                json!(cec_core::pndr_s28_capacity::SwapsS08Local::BLOCK_INTERVAL_MS);
            let plan: Plan = serde_json::from_value(value).unwrap();
            #[cfg(feature = "pndr-local-network-candidate")]
            assert!(plan.validate().is_ok());
            for interval in [100, 1_000, 11_999, 12_001, 15_000] {
                let mut bad = plan.clone();
                bad.local.checkpoint_interval_ms = interval;
                assert!(bad.validate().is_err());
            }
            let mut bad = plan.clone();
            bad.swaps_s08.as_mut().unwrap().evidence_seconds += 1;
            assert!(bad.validate().is_err());
            let mut bad = plan.clone();
            bad.swaps_s08.as_mut().unwrap().local_profile_hex =
                hex::encode(cec_core::pndr_s28_capacity::SwapsS04Local::identity());
            assert!(bad.validate().is_err());
            let mut bad = plan.clone();
            bad.swaps_s08.as_mut().unwrap().local_profile_hex =
                "9a5fd3d60c65f13e1ed8e4eff30ac0f462492d0ae2d978fb857f1b7f5c5fcda1".into();
            assert!(bad.validate().is_err());
            let mut bad = plan.clone();
            bad.swaps_s08_binding.as_mut().unwrap()["restored_owner_root"] =
                json!(cec_core::pndr_nam_s12_binding::RESTORED_OWNER_ROOT);
            assert!(bad.validate().is_err());
            for count in [1, 3, 5, 9] {
                let mut bad = plan.clone();
                bad.validator_count = count;
                assert!(bad.validate().is_err());
            }
            let mut bad = plan;
            bad.local.optional_selection = None;
            assert!(bad.validate().is_err());
        }
    }
    #[test]
    fn swaps_s18_plan_requires_distinct_profile_root_clock_and_committee() {
        let mut value = serde_json::to_value(nam_fee_plan(true)).unwrap();
        value["swaps_s18"] = value.as_object_mut().unwrap().remove("nam_s12").unwrap();
        value["swaps_s18"]["local_profile_hex"] = json!(hex::encode(
            cec_core::pndr_s28_capacity::SwapsS18Local::identity()
        ));
        let binding = value
            .as_object_mut()
            .unwrap()
            .remove("nam_s12_binding")
            .unwrap();
        let base_binding = binding;
        for selected in cec_core::pndr_swaps_s18_binding::ROOTS {
            let mut value = value.clone();
            let mut binding = base_binding.clone();
            let root = Path::new(selected);
            for (i, role) in ["p", "q", "r"].into_iter().enumerate() {
                binding["owners"][i]["owner_root"] =
                    json!(root.join("w").join(role).join("account"));
                binding["owners"][i]["endpoint_root"] = json!(root.join(role));
            }
            binding["workers"]["escrow"] = json!({"path":"/immutable/escrow", "sha256_hex":hex::encode([99;32]), "abi":cec_core::pndr_swaps_s18_binding::abi("escrow")});
            value["nam_owners"].as_object_mut().unwrap().remove("dave");
            for i in 0..4 {
                value["nam_owners"][format!("validator{i}")] =
                    json!(hex::encode([9 + i as u8; 32]));
            }
            binding
                .as_object_mut()
                .unwrap()
                .remove("restored_owner_root");
            binding["owners"].as_array_mut().unwrap().push(json!({"owner":"validator3",
                "owner_key_hex":value["nam_owners"]["validator3"],"owner_root":root.join("w/validator3/account"),
                "endpoint_root":root.join("validator3")}));
            binding["validator_keys_hex"] = json!(
                ["validator0", "validator1", "validator2", "validator3"]
                    .map(|name| value["nam_owners"][name].clone())
            );
            value["swaps_s18_binding"] = binding;
            value["local"]["checkpoint_interval_ms"] =
                json!(cec_core::pndr_s28_capacity::SwapsS18Local::BLOCK_INTERVAL_MS);
            let plan: Plan = serde_json::from_value(value).unwrap();
            #[cfg(feature = "pndr-local-network-candidate")]
            assert!(plan.validate().is_ok());
            for interval in [100, 1_000, 11_999, 12_001, 15_000] {
                let mut bad = plan.clone();
                bad.local.checkpoint_interval_ms = interval;
                assert!(bad.validate().is_err());
            }
            for other in cec_core::pndr_swaps_s18_binding::ROOTS
                .into_iter()
                .filter(|other| *other != selected)
            {
                let mut crossed = plan.clone();
                crossed.swaps_s18_binding.as_mut().unwrap()["owners"][1]["owner_root"] =
                    json!(Path::new(other).join("w/q/account"));
                assert!(crossed.validate().is_err());
            }
            let mut bad = plan.clone();
            bad.swaps_s18.as_mut().unwrap().evidence_seconds += 1;
            assert!(bad.validate().is_err());
            let mut bad = plan.clone();
            bad.swaps_s18.as_mut().unwrap().local_profile_hex =
                hex::encode(cec_core::pndr_s28_capacity::SwapsS04Local::identity());
            assert!(bad.validate().is_err());
            let mut bad = plan.clone();
            bad.swaps_s18.as_mut().unwrap().local_profile_hex =
                "9a5fd3d60c65f13e1ed8e4eff30ac0f462492d0ae2d978fb857f1b7f5c5fcda1".into();
            assert!(bad.validate().is_err());
            let mut bad = plan.clone();
            bad.swaps_s18_binding.as_mut().unwrap()["validator_keys_hex"][1] =
                json!(bad.nam_owners["bob"]);
            assert!(bad.validate().is_err());
            for count in [1, 3, 5, 9] {
                let mut bad = plan.clone();
                bad.validator_count = count;
                assert!(bad.validate().is_err());
            }
            let mut bad = plan;
            bad.local.optional_selection = None;
            assert!(bad.validate().is_err());
        }
    }
    #[test]
    fn swaps_s09_plan_requires_distinct_profile_root_clock_and_committee() {
        let mut value = serde_json::to_value(nam_fee_plan(true)).unwrap();
        value["swaps_s09"] = value.as_object_mut().unwrap().remove("nam_s12").unwrap();
        value["swaps_s09"]["local_profile_hex"] = json!(hex::encode(
            cec_core::pndr_s28_capacity::SwapsS09Local::identity()
        ));
        let binding = value
            .as_object_mut()
            .unwrap()
            .remove("nam_s12_binding")
            .unwrap();
        let base_binding = binding;
        for selected in cec_core::pndr_swaps_s09_binding::ROOTS {
            let mut value = value.clone();
            let mut binding = base_binding.clone();
            let root = Path::new(selected);
            for (i, role) in ["p", "q", "r"].into_iter().enumerate() {
                binding["owners"][i]["owner_root"] =
                    json!(root.join("w").join(role).join("account"));
                binding["owners"][i]["endpoint_root"] = json!(root.join(role));
            }
            binding["workers"]["escrow"] = json!({"path":"/immutable/escrow", "sha256_hex":hex::encode([99;32]), "abi":cec_core::pndr_swaps_s09_binding::abi("escrow")});
            value["nam_owners"].as_object_mut().unwrap().remove("dave");
            for i in 0..4 {
                value["nam_owners"][format!("validator{i}")] =
                    json!(hex::encode([9 + i as u8; 32]));
            }
            binding
                .as_object_mut()
                .unwrap()
                .remove("restored_owner_root");
            binding["validator_keys_hex"] = json!(
                ["validator0", "validator1", "validator2", "validator3"]
                    .map(|name| value["nam_owners"][name].clone())
            );
            value["swaps_s09_binding"] = binding;
            value["local"]["checkpoint_interval_ms"] =
                json!(cec_core::pndr_s28_capacity::SwapsS09Local::BLOCK_INTERVAL_MS);
            let plan: Plan = serde_json::from_value(value).unwrap();
            #[cfg(feature = "pndr-local-network-candidate")]
            assert!(plan.validate().is_ok());
            for interval in [100, 1_000, 11_999, 12_001, 15_000] {
                let mut bad = plan.clone();
                bad.local.checkpoint_interval_ms = interval;
                assert!(bad.validate().is_err());
            }
            let mut bad = plan.clone();
            bad.swaps_s09.as_mut().unwrap().evidence_seconds += 1;
            assert!(bad.validate().is_err());
            let mut bad = plan.clone();
            bad.swaps_s09.as_mut().unwrap().local_profile_hex =
                hex::encode(cec_core::pndr_s28_capacity::SwapsS04Local::identity());
            assert!(bad.validate().is_err());
            let mut bad = plan.clone();
            bad.swaps_s09.as_mut().unwrap().local_profile_hex =
                "9a5fd3d60c65f13e1ed8e4eff30ac0f462492d0ae2d978fb857f1b7f5c5fcda1".into();
            assert!(bad.validate().is_err());
            let mut bad = plan.clone();
            bad.swaps_s09_binding.as_mut().unwrap()["validator_keys_hex"][1] =
                json!(bad.nam_owners["bob"]);
            assert!(bad.validate().is_err());
            for count in [1, 3, 5, 9] {
                let mut bad = plan.clone();
                bad.validator_count = count;
                assert!(bad.validate().is_err());
            }
            let mut bad = plan;
            bad.local.optional_selection = None;
            assert!(bad.validate().is_err());
        }
    }
    #[test]
    fn swaps_s07_plan_requires_distinct_profile_root_clock_and_committee() {
        let mut value = serde_json::to_value(nam_fee_plan(true)).unwrap();
        value["swaps_s07"] = value.as_object_mut().unwrap().remove("nam_s12").unwrap();
        value["swaps_s07"]["local_profile_hex"] = json!(hex::encode(
            cec_core::pndr_s28_capacity::SwapsS07Local::identity()
        ));
        let binding = value
            .as_object_mut()
            .unwrap()
            .remove("nam_s12_binding")
            .unwrap();
        let base_binding = binding;
        for selected in cec_core::pndr_swaps_s07_binding::ROOTS {
            let mut value = value.clone();
            let mut binding = base_binding.clone();
            let root = Path::new(selected);
            for (i, role) in ["p", "q", "r"].into_iter().enumerate() {
                binding["owners"][i]["owner_root"] = json!(root.join("w").join(role));
                binding["owners"][i]["endpoint_root"] = json!(root.join(role));
            }
            binding["workers"]["escrow"] = json!({"path":"/immutable/escrow", "sha256_hex":hex::encode([99;32]), "abi":cec_core::pndr_swaps_s07_binding::abi("escrow")});
            binding["restored_owner_root"] = json!(root.join("restored/bob"));
            value["swaps_s07_binding"] = binding;
            value["local"]["checkpoint_interval_ms"] =
                json!(cec_core::pndr_s28_capacity::SwapsS07Local::BLOCK_INTERVAL_MS);
            let plan: Plan = serde_json::from_value(value).unwrap();
            #[cfg(feature = "pndr-local-network-candidate")]
            assert!(plan.validate().is_ok());
            for interval in [100, 1_000, 11_999, 12_001, 15_000] {
                let mut bad = plan.clone();
                bad.local.checkpoint_interval_ms = interval;
                assert!(bad.validate().is_err());
            }
            let mut bad = plan.clone();
            bad.swaps_s07.as_mut().unwrap().evidence_seconds += 1;
            assert!(bad.validate().is_err());
            let mut bad = plan.clone();
            bad.swaps_s07.as_mut().unwrap().local_profile_hex =
                hex::encode(cec_core::pndr_s28_capacity::SwapsS04Local::identity());
            assert!(bad.validate().is_err());
            let mut bad = plan.clone();
            bad.swaps_s07.as_mut().unwrap().local_profile_hex =
                "9a5fd3d60c65f13e1ed8e4eff30ac0f462492d0ae2d978fb857f1b7f5c5fcda1".into();
            assert!(bad.validate().is_err());
            let mut bad = plan.clone();
            bad.swaps_s07_binding.as_mut().unwrap()["restored_owner_root"] =
                json!(cec_core::pndr_nam_s12_binding::RESTORED_OWNER_ROOT);
            assert!(bad.validate().is_err());
            for count in [1, 3, 5, 9] {
                let mut bad = plan.clone();
                bad.validator_count = count;
                assert!(bad.validate().is_err());
            }
            let mut bad = plan;
            bad.local.optional_selection = None;
            assert!(bad.validate().is_err());
        }
    }
    #[test]
    fn swaps_s06_plan_requires_distinct_profile_root_clock_and_committee() {
        let mut value = serde_json::to_value(nam_fee_plan(true)).unwrap();
        value["swaps_s06"] = value.as_object_mut().unwrap().remove("nam_s12").unwrap();
        value["swaps_s06"]["local_profile_hex"] = json!(hex::encode(
            cec_core::pndr_s28_capacity::SwapsS06Local::identity()
        ));
        let binding = value
            .as_object_mut()
            .unwrap()
            .remove("nam_s12_binding")
            .unwrap();
        let base_binding = binding;
        for selected in cec_core::pndr_swaps_s06_binding::ROOTS {
            let mut value = value.clone();
            let mut binding = base_binding.clone();
            let root = Path::new(selected);
            for (i, role) in ["p", "q", "r"].into_iter().enumerate() {
                binding["owners"][i]["owner_root"] = json!(root.join("w").join(role));
                binding["owners"][i]["endpoint_root"] = json!(root.join(role));
            }
            binding["workers"]["escrow"] = json!({"path":"/immutable/escrow", "sha256_hex":hex::encode([99;32]), "abi":cec_core::pndr_swaps_s06_binding::abi("escrow")});
            binding["restored_owner_root"] = json!(root.join("restored/bob"));
            value["swaps_s06_binding"] = binding;
            value["local"]["checkpoint_interval_ms"] =
                json!(cec_core::pndr_s28_capacity::SwapsS06Local::BLOCK_INTERVAL_MS);
            let plan: Plan = serde_json::from_value(value).unwrap();
            #[cfg(feature = "pndr-local-network-candidate")]
            assert!(plan.validate().is_ok());
            for interval in [100, 1_000, 11_999, 12_001, 15_000] {
                let mut bad = plan.clone();
                bad.local.checkpoint_interval_ms = interval;
                assert!(bad.validate().is_err());
            }
            let mut bad = plan.clone();
            bad.swaps_s06.as_mut().unwrap().evidence_seconds += 1;
            assert!(bad.validate().is_err());
            let mut bad = plan.clone();
            bad.swaps_s06.as_mut().unwrap().local_profile_hex =
                hex::encode(cec_core::pndr_s28_capacity::SwapsS04Local::identity());
            assert!(bad.validate().is_err());
            let mut bad = plan.clone();
            bad.swaps_s06.as_mut().unwrap().local_profile_hex =
                "9a5fd3d60c65f13e1ed8e4eff30ac0f462492d0ae2d978fb857f1b7f5c5fcda1".into();
            assert!(bad.validate().is_err());
            let mut bad = plan.clone();
            bad.swaps_s06_binding.as_mut().unwrap()["restored_owner_root"] =
                json!(cec_core::pndr_nam_s12_binding::RESTORED_OWNER_ROOT);
            assert!(bad.validate().is_err());
            for count in [1, 3, 5, 9] {
                let mut bad = plan.clone();
                bad.validator_count = count;
                assert!(bad.validate().is_err());
            }
            let mut bad = plan;
            bad.local.optional_selection = None;
            assert!(bad.validate().is_err());
        }
    }
    #[test]
    fn swaps_s05_plan_requires_distinct_profile_root_clock_and_committee() {
        let mut value = serde_json::to_value(nam_fee_plan(true)).unwrap();
        value["swaps_s05"] = value.as_object_mut().unwrap().remove("nam_s12").unwrap();
        value["swaps_s05"]["local_profile_hex"] = json!(hex::encode(
            cec_core::pndr_s28_capacity::SwapsS05Local::identity()
        ));
        let binding = value
            .as_object_mut()
            .unwrap()
            .remove("nam_s12_binding")
            .unwrap();
        let base_binding = binding;
        for selected in cec_core::pndr_swaps_s05_binding::ROOTS {
            let mut value = value.clone();
            let mut binding = base_binding.clone();
            let root = Path::new(selected);
            for (i, role) in ["p", "q", "r"].into_iter().enumerate() {
                binding["owners"][i]["owner_root"] = json!(root.join("w").join(role));
                binding["owners"][i]["endpoint_root"] = json!(root.join(role));
            }
            binding["workers"]["escrow"] = json!({"path":"/immutable/escrow", "sha256_hex":hex::encode([99;32]), "abi":cec_core::pndr_swaps_s05_binding::abi("escrow")});
            binding["restored_owner_root"] = json!(root.join("restored/bob"));
            value["swaps_s05_binding"] = binding;
            value["local"]["checkpoint_interval_ms"] =
                json!(cec_core::pndr_s28_capacity::SwapsS05Local::BLOCK_INTERVAL_MS);
            let plan: Plan = serde_json::from_value(value).unwrap();
            #[cfg(feature = "pndr-local-network-candidate")]
            assert!(plan.validate().is_ok());
            for interval in [100, 1_000, 11_999, 12_001, 15_000] {
                let mut bad = plan.clone();
                bad.local.checkpoint_interval_ms = interval;
                assert!(bad.validate().is_err());
            }
            let mut bad = plan.clone();
            bad.swaps_s05.as_mut().unwrap().evidence_seconds += 1;
            assert!(bad.validate().is_err());
            let mut bad = plan.clone();
            bad.swaps_s05.as_mut().unwrap().local_profile_hex =
                hex::encode(cec_core::pndr_s28_capacity::SwapsS04Local::identity());
            assert!(bad.validate().is_err());
            let mut bad = plan.clone();
            bad.swaps_s05_binding.as_mut().unwrap()["restored_owner_root"] =
                json!(cec_core::pndr_nam_s12_binding::RESTORED_OWNER_ROOT);
            assert!(bad.validate().is_err());
            for count in [1, 3, 5, 9] {
                let mut bad = plan.clone();
                bad.validator_count = count;
                assert!(bad.validate().is_err());
            }
            let mut bad = plan;
            bad.local.optional_selection = None;
            assert!(bad.validate().is_err());
        }
    }
    #[test]
    fn s06_plan_requires_distinct_profile_root_and_prospective_clock() {
        let mut value = serde_json::to_value(nam_fee_plan(true)).unwrap();
        value["dpos_s06"] = value.as_object_mut().unwrap().remove("nam_s12").unwrap();
        value["dpos_s06"]["local_profile_hex"] = json!(hex::encode(
            cec_core::pndr_s28_capacity::DposS06Local::identity()
        ));
        let mut binding = value
            .as_object_mut()
            .unwrap()
            .remove("nam_s12_binding")
            .unwrap();
        let root = Path::new(cec_core::pndr_dpos_s06_binding::RUN_ROOT);
        for (i, role) in ["p", "q", "r"].into_iter().enumerate() {
            binding["owners"][i]["owner_root"] = json!(root.join("w").join(role));
            binding["owners"][i]["endpoint_root"] = json!(root.join(role));
        }
        binding["restored_owner_root"] = json!(root.join("restored/bob"));
        value["dpos_s06_binding"] = binding;
        value["local"]["checkpoint_interval_ms"] =
            json!(cec_core::pndr_s28_capacity::DposS06Local::BLOCK_INTERVAL_MS);
        let plan: Plan = serde_json::from_value(value).unwrap();
        #[cfg(feature = "pndr-local-network-candidate")]
        assert!(plan.validate().is_ok());
        for interval in [100, 1_000, 11_999, 12_001, 15_000] {
            let mut bad = plan.clone();
            bad.local.checkpoint_interval_ms = interval;
            assert!(bad.validate().is_err());
        }
        let mut bad = plan.clone();
        bad.dpos_s06.as_mut().unwrap().evidence_seconds += 1;
        assert!(bad.validate().is_err());
        let mut bad = plan.clone();
        bad.dpos_s06.as_mut().unwrap().local_profile_hex =
            hex::encode(cec_core::pndr_s28_capacity::NamS12Local::identity());
        assert!(bad.validate().is_err());
        let mut bad = plan.clone();
        bad.dpos_s06_binding.as_mut().unwrap()["restored_owner_root"] =
            json!(cec_core::pndr_nam_s12_binding::RESTORED_OWNER_ROOT);
        assert!(bad.validate().is_err());
        let mut bad = plan;
        bad.local.optional_selection = None;
        assert!(bad.validate().is_err());
    }
    #[test]
    fn nam_fee_profiles_require_exact_fresh_binding_and_explicit_policy() {
        for s12 in [false, true] {
            let plan = nam_fee_plan(s12);
            #[cfg(feature = "pndr-local-network-candidate")]
            assert!(plan.validate().is_ok());
            for changed in [
                "missing",
                "zero",
                "overflow",
                "capacity",
                "profile",
                "topology",
                "binding",
                "combined",
                "missing_selection",
                "selection_work",
                "selection_bytes",
                "history_ratio",
            ] {
                let mut bad = plan.clone();
                match changed {
                    "missing" => bad.resource_policy = None,
                    "history_ratio" => {
                        (if s12 {
                            bad.nam_s12.as_mut().unwrap()
                        } else {
                            bad.nam_s10.as_mut().unwrap()
                        })
                        .evidence_seconds += 1
                    }
                    "missing_selection" => bad.local.optional_selection = None,
                    "selection_work" => {
                        bad.local.optional_selection.as_mut().unwrap().max_work = "20000001".into()
                    }
                    "selection_bytes" => {
                        bad.local
                            .optional_selection
                            .as_mut()
                            .unwrap()
                            .max_public_bytes = 1000001
                    }
                    "zero" => bad.resource_policy.as_mut().unwrap().weights[2] = 0,
                    "overflow" => {
                        bad.resource_policy.as_mut().unwrap().max_work = format!("{}0", u128::MAX)
                    }
                    "capacity" => bad.resource_policy.as_mut().unwrap().max_public_bytes = u64::MAX,
                    "profile" => {
                        (if s12 {
                            bad.nam_s12.as_mut().unwrap()
                        } else {
                            bad.nam_s10.as_mut().unwrap()
                        })
                        .local_profile_hex =
                            hex::encode(cec_core::pndr_s28_capacity::DposP5Local::identity())
                    }
                    "topology" => bad.validator_count = 9,
                    "binding" => {
                        (if s12 {
                            bad.nam_s12_binding.as_mut().unwrap()
                        } else {
                            bad.nam_s10_binding.as_mut().unwrap()
                        })["owners"][1]["owner_key_hex"] = json!(hex::encode([1; 32]))
                    }
                    "combined" => {
                        bad.dpos_p5 = if s12 {
                            bad.nam_s12.clone()
                        } else {
                            bad.nam_s10.clone()
                        }
                    }
                    _ => unreachable!(),
                }
                assert!(bad.validate().is_err(), "{changed}");
            }
        }
    }

    #[test]
    fn dpos_p3_canonical_plan_has_exact_independent_four_member_selection() {
        let mut value: Value =
            serde_json::from_str(include_str!("../examples/local-plan.json")).unwrap();
        value["pndr_local_authorization"] = json!(true);
        value["wallets"] = json!(["alice", "bob", "carol", "dave"]);
        value["nam_owners"] = json!({"alice":hex::encode([1;32]),"bob":hex::encode([2;32]),
            "carol":hex::encode([3;32]),"dave":hex::encode([4;32]),"reserve":hex::encode([5;32])});
        value["nam_admission_key_hex"] =
            json!("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        value["consensus_limits"]["max_transaction_bytes"] =
            json!(cec_nam::operation::MAX_CANDIDATE);
        value["consensus_limits"]["max_frame_bytes"] = json!(131072);
        value["dpos_p3"] = json!({"initial_height":1,"protocol_minimum":1000000,"trust_seconds":3000,
            "evidence_seconds":3600,"unbonding_seconds":4200,
            "local_profile_hex":hex::encode(cec_core::pndr_s28_capacity::DposP3Local::identity())});
        let raw = cj::encode(&value).unwrap();
        assert_eq!(cj::parse(&raw, MAX_INPUT as usize).unwrap(), value);
        let plan: Plan = serde_json::from_slice(&raw).unwrap();
        #[cfg(feature = "pndr-local-network-candidate")]
        assert!(plan.validate().is_ok());
        for count in [1, 3, 9] {
            let mut bad = plan.clone();
            bad.validator_count = count;
            assert!(bad.validate().is_err());
        }
        let mut bad = plan.clone();
        bad.dpos_i5 = bad.dpos_p3.clone();
        assert!(bad.validate().is_err());
        let mut bad = plan.clone();
        bad.dpos_p3.as_mut().unwrap().local_profile_hex =
            hex::encode(cec_core::pndr_s28_capacity::DposI5Local::identity());
        assert!(bad.validate().is_err());
        let mut bad = plan;
        bad.nam_owners.remove("dave");
        assert!(bad.validate().is_err());
    }

    #[test]
    fn dpos_p6_selects_only_its_independent_fixed_four_profile() {
        let mut value: Value =
            serde_json::from_str(include_str!("../examples/local-plan.json")).unwrap();
        value["pndr_local_authorization"] = json!(true);
        value["wallets"] = json!(["alice", "bob", "carol", "dave"]);
        value["nam_owners"] = json!({"alice":hex::encode([1;32]),"bob":hex::encode([2;32]),
            "carol":hex::encode([3;32]),"dave":hex::encode([4;32]),"reserve":hex::encode([5;32])});
        value["nam_admission_key_hex"] =
            json!("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        value["consensus_limits"]["max_transaction_bytes"] =
            json!(cec_nam::operation::MAX_CANDIDATE);
        value["consensus_limits"]["max_frame_bytes"] = json!(131072);
        value["dpos_p6"] = json!({"initial_height":1,"protocol_minimum":1000000,"trust_seconds":3000,
            "evidence_seconds":3600,"unbonding_seconds":4200,
            "local_profile_hex":hex::encode(cec_core::pndr_s28_capacity::DposP6Local::identity())});
        value["nam_owners"]["sender"] = json!(hex::encode([8; 32]));
        value["nam_owners"]["recipient"] = json!(hex::encode([6; 32]));
        value["nam_owners"]["onward"] = json!(hex::encode([7; 32]));
        let root = Path::new(cec_core::pndr_p6_binding::RUN_ROOT);
        value["dpos_p6_binding"] = json!({
            "capacity_id_hex":hex::encode(cec_core::pndr_s28_capacity::DposI5Local::identity()),
            "owners":([("s","sender","p",8u8),("r","recipient","q",6),("q","onward","r",7)]
                .into_iter().map(|(owner,private,endpoint,key)|json!({"owner":owner,"owner_key_hex":hex::encode([key;32]),
                    "owner_root":root.join("w").join(private),"endpoint_root":root.join(endpoint)})).collect::<Vec<_>>()),
            "workers":cec_core::pndr_p6_binding::ROLES.into_iter().enumerate().map(|(i,role)|
                (role.to_owned(),json!({"path":format!("/immutable/{role}"),"sha256_hex":hex::encode([10+i as u8;32]),
                    "abi":cec_core::pndr_p6_binding::abi(role)}))).collect::<serde_json::Map<_,_>>()
        });
        let plan: Plan = serde_json::from_value(value).unwrap();
        #[cfg(feature = "pndr-local-network-candidate")]
        assert!(plan.validate().is_ok());
        for foreign in [
            cec_core::pndr_s28_capacity::DposP3Local::identity(),
            cec_core::pndr_s28_capacity::DposP5Local::identity(),
        ] {
            let mut bad = plan.clone();
            bad.dpos_p6.as_mut().unwrap().local_profile_hex = hex::encode(foreign);
            assert!(bad.validate().is_err());
        }
        for count in [1, 3, 9] {
            let mut bad = plan.clone();
            bad.validator_count = count;
            assert!(bad.validate().is_err());
        }
        let mut bad = plan.clone();
        bad.dpos_p5 = bad.dpos_p6.clone();
        assert!(bad.validate().is_err());
        let mut bad = plan;
        bad.nam_owners.remove("dave");
        assert!(bad.validate().is_err());
    }

    #[test]
    fn dpos_p7_selects_only_its_original_commission_owner() {
        let mut value: Value =
            serde_json::from_str(include_str!("../examples/local-plan.json")).unwrap();
        value["pndr_local_authorization"] = json!(true);
        value["wallets"] = json!(["alice", "bob", "carol", "dave"]);
        value["nam_owners"] = json!({"alice":hex::encode([1;32]),"bob":hex::encode([2;32]),
            "carol":hex::encode([3;32]),"dave":hex::encode([4;32]),"reserve":hex::encode([5;32]),
            "operator":hex::encode([6;32])});
        value["nam_admission_key_hex"] =
            json!("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        value["consensus_limits"]["max_transaction_bytes"] =
            json!(cec_nam::operation::MAX_CANDIDATE);
        value["consensus_limits"]["max_frame_bytes"] = json!(131072);
        value["dpos_p7"] = json!({"initial_height":1,"protocol_minimum":1000000,"trust_seconds":3000,
            "evidence_seconds":3600,"unbonding_seconds":4200,
            "local_profile_hex":hex::encode(cec_core::pndr_s28_capacity::DposP7Local::identity())});
        let root = Path::new(cec_core::pndr_p7_binding::RUN_ROOT);
        value["dpos_p7_binding"] = json!({
            "capacity_id_hex":hex::encode(cec_core::pndr_s28_capacity::DposI5Local::identity()),
            "owners":[{"owner":"o","owner_key_hex":hex::encode([6;32]),"owner_root":root.join("w/operator"),"endpoint_root":root.join("p")}],
            "workers":cec_core::pndr_p7_binding::ROLES.into_iter().enumerate().map(|(i,role)|
                (role.to_owned(),json!({"path":format!("/immutable/{role}"),"sha256_hex":hex::encode([10+i as u8;32]),
                    "abi":cec_core::pndr_p7_binding::abi(role)}))).collect::<serde_json::Map<_,_>>()
        });
        let plan: Plan = serde_json::from_value(value).unwrap();
        #[cfg(feature = "pndr-local-network-candidate")]
        assert!(plan.validate().is_ok());
        for foreign in [
            cec_core::pndr_s28_capacity::DposP3Local::identity(),
            cec_core::pndr_s28_capacity::DposP5Local::identity(),
            cec_core::pndr_s28_capacity::DposP6Local::identity(),
        ] {
            let mut bad = plan.clone();
            bad.dpos_p7.as_mut().unwrap().local_profile_hex = hex::encode(foreign);
            assert!(bad.validate().is_err());
        }
        let mut bad = plan.clone();
        bad.dpos_p6 = bad.dpos_p7.clone();
        assert!(bad.validate().is_err());
        let mut bad = plan.clone();
        bad.nam_owners
            .insert("operator".into(), hex::encode([7; 32]));
        assert!(bad.validate().is_err());
        let mut bad = plan.clone();
        bad.dpos_p7_binding = None;
        assert!(bad.validate().is_err());
        let mut bad = plan;
        bad.validator_count = 9;
        assert!(bad.validate().is_err());
    }

    #[test]
    fn dpos_p11_selects_only_its_original_commission_owner() {
        let mut value: Value =
            serde_json::from_str(include_str!("../examples/local-plan.json")).unwrap();
        value["pndr_local_authorization"] = json!(true);
        value["wallets"] = json!(["alice", "bob", "carol", "dave"]);
        value["nam_owners"] = json!({"alice":hex::encode([1;32]),"bob":hex::encode([2;32]),
            "carol":hex::encode([3;32]),"dave":hex::encode([4;32]),"reserve":hex::encode([5;32]),
            "operator":hex::encode([6;32])});
        value["nam_admission_key_hex"] =
            json!("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        value["consensus_limits"]["max_transaction_bytes"] =
            json!(cec_nam::operation::MAX_CANDIDATE);
        value["consensus_limits"]["max_frame_bytes"] = json!(131072);
        value["dpos_p11"] = json!({"initial_height":1,"protocol_minimum":1000000,"trust_seconds":3000,
            "evidence_seconds":3600,"unbonding_seconds":4200,
            "local_profile_hex":hex::encode(cec_core::pndr_s28_capacity::DposP11Local::identity())});
        let root = Path::new(cec_core::pndr_p11_binding::RUN_ROOT);
        value["dpos_p11_binding"] = json!({
            "capacity_id_hex":hex::encode(cec_core::pndr_s28_capacity::DposI5Local::identity()),
            "owners":[{"owner":"o","owner_key_hex":hex::encode([6;32]),"owner_root":root.join("w/operator"),"endpoint_root":root.join("p")}],
            "restored_owner_root":cec_core::pndr_p11_binding::RESTORED_OWNER_ROOT,
            "workers":cec_core::pndr_p11_binding::ROLES.into_iter().enumerate().map(|(i,role)|
                (role.to_owned(),json!({"path":format!("/immutable/{role}"),"sha256_hex":hex::encode([10+i as u8;32]),
                    "abi":cec_core::pndr_p11_binding::abi(role)}))).collect::<serde_json::Map<_,_>>()
        });
        let plan: Plan = serde_json::from_value(value).unwrap();
        #[cfg(feature = "pndr-local-network-candidate")]
        assert!(plan.validate().is_ok());
        for foreign in [
            cec_core::pndr_s28_capacity::DposP3Local::identity(),
            cec_core::pndr_s28_capacity::DposP5Local::identity(),
            cec_core::pndr_s28_capacity::DposP6Local::identity(),
        ] {
            let mut bad = plan.clone();
            bad.dpos_p11.as_mut().unwrap().local_profile_hex = hex::encode(foreign);
            assert!(bad.validate().is_err());
        }
        let mut bad = plan.clone();
        bad.dpos_p6 = bad.dpos_p11.clone();
        assert!(bad.validate().is_err());
        let mut bad = plan.clone();
        bad.nam_owners
            .insert("operator".into(), hex::encode([7; 32]));
        assert!(bad.validate().is_err());
        let mut bad = plan.clone();
        bad.dpos_p11_binding = None;
        assert!(bad.validate().is_err());
        let mut bad = plan;
        bad.validator_count = 9;
        assert!(bad.validate().is_err());
    }

    #[test]
    fn dpos_p10_selects_only_its_original_commission_owner() {
        let mut value: Value =
            serde_json::from_str(include_str!("../examples/local-plan.json")).unwrap();
        value["pndr_local_authorization"] = json!(true);
        value["wallets"] = json!(["alice", "bob", "carol", "dave"]);
        value["nam_owners"] = json!({"alice":hex::encode([1;32]),"bob":hex::encode([2;32]),
            "carol":hex::encode([3;32]),"dave":hex::encode([4;32]),"reserve":hex::encode([5;32]),
            "operator":hex::encode([6;32])});
        value["nam_admission_key_hex"] =
            json!("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        value["consensus_limits"]["max_transaction_bytes"] =
            json!(cec_nam::operation::MAX_CANDIDATE);
        value["consensus_limits"]["max_frame_bytes"] = json!(131072);
        value["dpos_p10"] = json!({"initial_height":1,"protocol_minimum":1000000,"trust_seconds":3000,
            "evidence_seconds":3600,"unbonding_seconds":4200,
            "local_profile_hex":hex::encode(cec_core::pndr_s28_capacity::DposP10Local::identity())});
        let root = Path::new(cec_core::pndr_p10_binding::RUN_ROOT);
        value["dpos_p10_binding"] = json!({
            "capacity_id_hex":hex::encode(cec_core::pndr_s28_capacity::DposI5Local::identity()),
            "owners":[{"owner":"o","owner_key_hex":hex::encode([6;32]),"owner_root":root.join("w/operator"),"endpoint_root":root.join("p")}],
            "restored_owner_root":cec_core::pndr_p10_binding::RESTORED_OWNER_ROOT,
            "workers":cec_core::pndr_p10_binding::ROLES.into_iter().enumerate().map(|(i,role)|
                (role.to_owned(),json!({"path":format!("/immutable/{role}"),"sha256_hex":hex::encode([10+i as u8;32]),
                    "abi":cec_core::pndr_p10_binding::abi(role)}))).collect::<serde_json::Map<_,_>>()
        });
        let plan: Plan = serde_json::from_value(value).unwrap();
        #[cfg(feature = "pndr-local-network-candidate")]
        assert!(plan.validate().is_ok());
        for foreign in [
            cec_core::pndr_s28_capacity::DposP3Local::identity(),
            cec_core::pndr_s28_capacity::DposP5Local::identity(),
            cec_core::pndr_s28_capacity::DposP6Local::identity(),
        ] {
            let mut bad = plan.clone();
            bad.dpos_p10.as_mut().unwrap().local_profile_hex = hex::encode(foreign);
            assert!(bad.validate().is_err());
        }
        let mut bad = plan.clone();
        bad.dpos_p6 = bad.dpos_p10.clone();
        assert!(bad.validate().is_err());
        let mut bad = plan.clone();
        bad.nam_owners
            .insert("operator".into(), hex::encode([7; 32]));
        assert!(bad.validate().is_err());
        let mut bad = plan.clone();
        bad.dpos_p10_binding = None;
        assert!(bad.validate().is_err());
        let mut bad = plan;
        bad.validator_count = 9;
        assert!(bad.validate().is_err());
    }

    #[test]
    fn dpos_p9_selects_only_its_original_commission_owner() {
        let mut value: Value =
            serde_json::from_str(include_str!("../examples/local-plan.json")).unwrap();
        value["pndr_local_authorization"] = json!(true);
        value["wallets"] = json!(["alice", "bob", "carol", "dave"]);
        value["nam_owners"] = json!({"alice":hex::encode([1;32]),"bob":hex::encode([2;32]),
            "carol":hex::encode([3;32]),"dave":hex::encode([4;32]),"reserve":hex::encode([5;32]),
            "operator":hex::encode([6;32])});
        value["nam_admission_key_hex"] =
            json!("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        value["consensus_limits"]["max_transaction_bytes"] =
            json!(cec_nam::operation::MAX_CANDIDATE);
        value["consensus_limits"]["max_frame_bytes"] = json!(131072);
        value["dpos_p9"] = json!({"initial_height":1,"protocol_minimum":1000000,"trust_seconds":3000,
            "evidence_seconds":3600,"unbonding_seconds":4200,
            "local_profile_hex":hex::encode(cec_core::pndr_s28_capacity::DposP9Local::identity())});
        let root = Path::new(cec_core::pndr_p9_binding::RUN_ROOT);
        value["dpos_p9_binding"] = json!({
            "capacity_id_hex":hex::encode(cec_core::pndr_s28_capacity::DposI5Local::identity()),
            "owners":[{"owner":"o","owner_key_hex":hex::encode([6;32]),"owner_root":root.join("w/operator"),"endpoint_root":root.join("p")}],
            "workers":cec_core::pndr_p9_binding::ROLES.into_iter().enumerate().map(|(i,role)|
                (role.to_owned(),json!({"path":format!("/immutable/{role}"),"sha256_hex":hex::encode([10+i as u8;32]),
                    "abi":cec_core::pndr_p9_binding::abi(role)}))).collect::<serde_json::Map<_,_>>()
        });
        let plan: Plan = serde_json::from_value(value).unwrap();
        #[cfg(feature = "pndr-local-network-candidate")]
        assert!(plan.validate().is_ok());
        for foreign in [
            cec_core::pndr_s28_capacity::DposP3Local::identity(),
            cec_core::pndr_s28_capacity::DposP5Local::identity(),
            cec_core::pndr_s28_capacity::DposP6Local::identity(),
        ] {
            let mut bad = plan.clone();
            bad.dpos_p9.as_mut().unwrap().local_profile_hex = hex::encode(foreign);
            assert!(bad.validate().is_err());
        }
        let mut bad = plan.clone();
        bad.dpos_p6 = bad.dpos_p9.clone();
        assert!(bad.validate().is_err());
        let mut bad = plan.clone();
        bad.nam_owners
            .insert("operator".into(), hex::encode([7; 32]));
        assert!(bad.validate().is_err());
        let mut bad = plan.clone();
        bad.dpos_p9_binding = None;
        assert!(bad.validate().is_err());
        let mut bad = plan;
        bad.validator_count = 9;
        assert!(bad.validate().is_err());
    }

    #[test]
    fn selected_admission_anchor_is_public_strict_and_prospectively_bound() {
        let mut plan = benchmark_plan();
        plan.pndr_local_authorization = Some(true);
        plan.validator_count = 4;
        plan.wallets = ["alice", "bob", "carol"].map(String::from).to_vec();
        plan.nam_owners = [("alice", 1u8), ("bob", 2), ("carol", 3), ("reserve", 4)]
            .into_iter()
            .map(|(name, byte)| (name.into(), hex::encode([byte; 32])))
            .collect();
        plan.consensus_limits.max_transaction_bytes = cec_nam::operation::MAX_CANDIDATE;
        plan.consensus_limits.max_frame_bytes = 131072;
        plan.nam_admission_key_hex = Some(hex::encode(
            libp2p_identity::Keypair::generate_ed25519()
                .public()
                .try_into_ed25519()
                .unwrap()
                .to_bytes(),
        ));
        #[cfg(feature = "pndr-local-network-candidate")]
        assert!(plan.validate().is_ok());
        let encoded = serde_json::to_vec(&plan).unwrap();
        let restored: Plan = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(restored.nam_admission_key_hex, plan.nam_admission_key_hex);
        plan.nam_admission_key_hex = Some(hex::encode([0; 32]));
        assert!(plan.validate().is_err());
        plan.nam_admission_key_hex = Some("not-a-public-key".into());
        assert!(plan.validate().is_err());
        plan.nam_admission_key_hex = restored.nam_admission_key_hex.clone();
        plan.pndr_local_authorization = None;
        assert!(plan.validate().is_err());
        let mut private_input = serde_json::to_value(restored).unwrap();
        private_input["nam_admission_secret"] = json!("forbidden");
        assert!(serde_json::from_value::<Plan>(private_input).is_err());
    }

    #[test]
    fn current_local_plan_requires_explicit_feature_exact_owner_context_and_topology() {
        let mut plan = benchmark_plan();
        plan.pndr_local_authorization = Some(true);
        plan.wallets = ["alice", "bob", "carol"].map(String::from).to_vec();
        plan.nam_owners = [("alice", 1u8), ("bob", 2), ("carol", 3), ("reserve", 4)]
            .into_iter()
            .map(|(name, byte)| (name.into(), hex::encode([byte; 32])))
            .collect();
        plan.consensus_limits.max_transaction_bytes = cec_nam::operation::MAX_CANDIDATE;
        plan.consensus_limits.max_frame_bytes = 131072;
        #[cfg(feature = "pndr-local-network-candidate")]
        for count in 1..=16 {
            plan.validator_count = count;
            assert_eq!(plan.validate().is_ok(), matches!(count, 4 | 9), "{count}");
        }
        #[cfg(not(feature = "pndr-local-network-candidate"))]
        assert!(plan.validate().is_err());
        plan.validator_count = 4;
        let original = plan.clone();
        plan.nam_owners.remove("bob");
        assert!(plan.validate().is_err());
        let mut plan = original.clone();
        plan.nam_owners
            .insert("bob".into(), plan.nam_owners["alice"].clone());
        assert!(plan.validate().is_err());
        for invalid in ["00".repeat(32), "ff".repeat(32)] {
            let mut invalid_plan = original.clone();
            invalid_plan.nam_owners.insert("bob".into(), invalid);
            assert!(invalid_plan.validate().is_err());
        }
        let mut plan = original;
        plan.pndr_local_authorization = Some(false);
        assert!(plan.validate().is_err());
    }

    #[test]
    fn retired_recovery_and_swap_plan_fields_refuse_before_initialization() {
        let mut obsolete_mode = benchmark_plan();
        obsolete_mode.mode = "bft-control".into();
        assert!(obsolete_mode.validate().is_err());
        let current = serde_json::to_value(benchmark_plan()).unwrap();
        for field in [
            "recovery_contract",
            "swap_contract",
            "swap_fee_policy_id_hex",
        ] {
            let mut old = current.clone();
            old[field] = serde_json::json!("unsupported");
            assert!(serde_json::from_value::<Plan>(old).is_err());
        }
    }

    #[test]
    fn current_plan_preserves_finite_unique_wallet_names_and_refuses_old_monetary_fields() {
        let mut plan = benchmark_plan();
        assert!(plan.validate().is_ok());
        plan.wallets = (0..MAX_WALLETS)
            .map(|index| format!("W{index:04}"))
            .collect();
        assert!(plan.validate().is_ok());
        plan.wallets.push("one-over".into());
        assert!(plan.validate().is_err());
        let mut plan = benchmark_plan();
        plan.wallets[1] = plan.wallets[0].clone();
        assert!(plan.validate().is_err());
        plan.wallets[1] = "../escape".into();
        assert!(plan.validate().is_err());
        let value = serde_json::to_value(benchmark_plan()).unwrap();
        let mut old_fee = value.clone();
        old_fee["fixed_fee_atomic"] = json!("1");
        assert!(serde_json::from_value::<Plan>(old_fee).is_err());
        let mut old_wallet = value;
        old_wallet["wallets"][0] = json!({"name":"alice","allocations_atomic":["1000"]});
        assert!(serde_json::from_value::<Plan>(old_wallet).is_err());
    }

    #[test]
    fn plan_200_wallets_preserves_aggregate_worker_and_queue_limits() {
        let mut plan = benchmark_plan();
        plan.validator_count = 15;
        plan.local.proof_workers = 2;
        plan.local.aggregate_worker_budget = 62;
        assert!(plan.validate().is_ok()); // 15 * (1 + 1 + 1 + 1) + 2 = 62.
        plan.local.proof_workers = 3;
        assert_eq!(
            plan.validate().unwrap_err().to_string(),
            "LAB_PLAN_OR_RESOURCE_LIMIT"
        );
        plan.local.proof_workers = 2;
        plan.local.max_per_peer = plan.local.max_pending + 1;
        assert_eq!(
            plan.validate().unwrap_err().to_string(),
            "LAB_PLAN_OR_RESOURCE_LIMIT"
        );
    }

    #[test]
    fn initializer_pool_readback_must_match_before_fresh_keys() {
        for threads in [1, 2, 4, 8, 16, 32] {
            assert!(require_initializer_pool_threads(threads, threads).is_ok());
        }
        for (requested, actual) in [(8, 2), (2, 8), (0, 0), (33, 33)] {
            assert_eq!(
                require_initializer_pool_threads(requested, actual)
                    .unwrap_err()
                    .to_string(),
                "LAB_INITIALIZER_PROOF_POOL_MISMATCH"
            );
        }
    }

    #[test]
    fn initializer_proof_threads_are_bounded_separately_from_runtime() {
        let value: Value =
            serde_json::from_str(include_str!("../examples/local-plan.json")).unwrap();
        let mut legacy = value.clone();
        legacy["local"]
            .as_object_mut()
            .unwrap()
            .remove("initializer_proof_threads");
        let plan: Plan = serde_json::from_value(legacy).unwrap();
        assert_eq!(plan.local.initializer_proof_threads, 8);
        assert_eq!(plan.local.proof_workers, 2);
        for threads in [1, 2, 4, 8, 16, 32] {
            let mut plan = plan.clone();
            plan.local.initializer_proof_threads = threads;
            assert!(plan.validate().is_ok());
        }
        for threads in [0, 33, usize::MAX] {
            let mut plan = plan.clone();
            plan.local.initializer_proof_threads = threads;
            assert!(plan.validate().is_err());
        }
        for threads in [json!(true), json!(-1), json!(1.5), json!("8")] {
            let mut malformed = value.clone();
            malformed["local"]["initializer_proof_threads"] = threads;
            assert!(serde_json::from_value::<Plan>(malformed).is_err());
        }
        let mut bounded = plan;
        bounded.validator_count = 1;
        bounded.local.aggregate_worker_budget = 7;
        assert!(bounded.validate().is_err());
        bounded.local.aggregate_worker_budget = 8;
        assert!(bounded.validate().is_ok());
    }

    #[test]
    fn exact_capacity_and_operational_boundaries() {
        let mut plan = benchmark_plan();
        plan.validator_count = 9;
        plan.local.max_pending = 1024;
        plan.local.max_per_peer = 1024;
        assert!(plan.validate().is_ok());
        plan.local.max_pending = 1025;
        assert!(plan.validate().is_err());
        plan.local.max_pending = 1024;
        plan.consensus_limits.max_checkpoint_bytes += 1;
        assert!(plan.validate().is_err());
        plan.consensus_limits.max_checkpoint_bytes -= 1;
        plan.consensus_limits.max_checkpoint_transactions += 1;
        assert!(plan.validate().is_err());
        plan.consensus_limits.max_checkpoint_transactions -= 1;
        plan.local.native_block_max_bytes = 262_144;
        assert_eq!(
            plan.validate().unwrap_err().to_string(),
            "LAB_NATIVE_CAPACITY"
        );
        plan.local.native_block_max_bytes = DEFAULT_NATIVE_BLOCK_MAX_BYTES + 1;
        assert!(plan.validate().is_err());
        plan.local.native_block_max_bytes = DEFAULT_NATIVE_BLOCK_MAX_BYTES;
        plan.local.node_proof_threads = usize::MAX;
        assert!(plan.validate().is_err());
    }

    #[test]
    fn explicit_small_resource_limits_remain_bounded() {
        let mut value: Value =
            serde_json::from_str(include_str!("../examples/local-plan.json")).unwrap();
        value["consensus_limits"]["max_checkpoint_bytes"] = json!(65_536);
        value["consensus_limits"]["max_checkpoint_transactions"] = json!(16);
        value["local"]
            .as_object_mut()
            .unwrap()
            .remove("native_block_max_bytes");
        value["local"]
            .as_object_mut()
            .unwrap()
            .remove("aggregate_worker_budget");
        let mut plan: Plan = serde_json::from_value(value).unwrap();
        assert_eq!(
            plan.local.native_block_max_bytes,
            DEFAULT_NATIVE_BLOCK_MAX_BYTES
        );
        plan.local.native_block_max_bytes = 262_144;
        assert!(plan.validate().is_ok());
    }
}
