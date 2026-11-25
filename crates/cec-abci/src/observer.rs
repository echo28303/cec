//! Independently authenticated full and bounded suffix checkpoint replay.
//! Native continuation data has no public constructor or snapshot authority.
use crate::{
    genesis::{ApplicationGenesis, NativePowerMode, decode_hex},
    native::{DEFAULT_NATIVE_WAIT, NativeError, NativeProcess, VerifierPinWork},
};
use cec_core::{Id, block_context::BlockContext};
// Constituent DATA types returned by the authenticated native views.
use crate::participation::CanonicalParticipation;
pub use cec_core::block_context::ConsensusTime;
use cec_ledger::{Ledger, NativeBlockInput, NativePower, staking::ObservedEvidence};
pub use cec_ledger::{descriptor::NetworkDescriptor, paged_state::PublicPaymentRow};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsStr,
    path::Path,
    sync::{Arc, atomic::AtomicBool},
    time::Instant,
};

pub(crate) const MAX_REPLAY_BATCH: u64 = 2048;

/// Select the existing keyed record format, independently of live admission.
/// The only additional scope is the original read-only B03 descriptor; later
/// authority-continuity profiles retain their own operational admission gates.
pub(crate) fn retains_keyed_native_prefix(descriptor: &NetworkDescriptor) -> bool {
    ((descriptor.dpos_b06_local()
        || descriptor.dpos_b04_local()
        || descriptor.dpos_b10_owner_local()
        || descriptor.dpos_b10_supply_vesting_local()
        || descriptor.dpos_b10_conditional_local()
        || descriptor.dpos_b10_swap_local()
        || descriptor.dpos_b10_unified_local())
        && descriptor.network_admission_allowed())
        || (descriptor.dpos_authority_continuity()
            && !descriptor.network_admission_allowed()
            && serde_json::from_slice::<serde_json::Value>(descriptor.bytes()).is_ok_and(|value| {
                value["schema_version"] == "cec-network-dpos-b03-authority-continuity-local-v1"
            }))
}

#[derive(Debug, thiserror::Error)]
pub enum ReplayError {
    #[error(transparent)]
    Native(#[from] NativeError),
    #[error(transparent)]
    Ledger(#[from] cec_ledger::LedgerError),
    #[error("SIGNED_CHECKPOINT_EVIDENCE_MISMATCH")]
    Evidence,
    #[error("PROTECTED_REPLAY_STATE_UNAVAILABLE")]
    ProtectedState,
    #[error("HALTED_NO_ELIGIBLE_VALIDATORS")]
    Halted,
    #[error("PAGED_CHECKPOINT_PREPARATION_FAILED")]
    PagedAttempt {
        #[source]
        source: cec_ledger::LedgerError,
        candidate_tree_work: TreeWorkSummary,
        selected_tree_work: Option<cec_crypto::tree_pages::TreePageWork>,
        selected_tree_work_unknown_attempts: u64,
    },
    #[error("SIGNED_CHECKPOINT_REPLAY_FAILED")]
    Observed {
        #[source]
        source: Box<ReplayError>,
        work: ReplayWork,
    },
}
impl ReplayError {
    pub fn observed_work(&self) -> Option<&ReplayWork> {
        match self {
            Self::Observed { work, .. } => Some(work),
            _ => None,
        }
    }
    pub fn candidate_tree_work(&self) -> Option<&TreeWorkSummary> {
        match self {
            Self::PagedAttempt {
                candidate_tree_work,
                ..
            } => Some(candidate_tree_work),
            Self::Observed { source, .. } => source.candidate_tree_work(),
            _ => None,
        }
    }
}

// Existing CLI/test callers retain the v0 surface; continuation stays private.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlockEvidence {
    pub height: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consensus_time: Option<ConsensusTime>,
    pub block_hash: Id,
    pub block_file_sha256: Id,
    pub commit_file_sha256: Id,
    pub data_hash: Id,
    pub validator_hash: Id,
    pub result_hash: Id,
    pub state_hash: Id,
    pub resource_usage: [u64; 7],
    pub fee_rates: Vec<[u128; 2]>,
}

/// Counters from genuine paged tree operations. None from a failed candidate
/// open means unmeasured partial IO, never zero work. Known totals stay separate.
#[derive(Clone, Copy, Debug, Default)]
pub struct TreeWorkSummary {
    pub known: cec_crypto::tree_pages::TreePageWork,
    pub attempts: u64,
    pub unknown_attempts: u64,
}
impl TreeWorkSummary {
    pub(crate) fn record(
        &mut self,
        work: Option<cec_crypto::tree_pages::TreePageWork>,
    ) -> Result<(), ReplayError> {
        let mut next = *self;
        next.attempts = next.attempts.checked_add(1).ok_or(ReplayError::Evidence)?;
        if let Some(work) = work {
            macro_rules! add { ($($field:ident),*)=> { $(next.known.$field=next.known.$field.checked_add(work.$field).ok_or(ReplayError::Evidence)?;)* }; }
            add!(
                pages_read,
                bytes_read,
                pages_written,
                publication_reuses,
                bytes_written,
                object_hash_calls,
                orchard_hash_calls,
                cache_hits,
                cache_misses,
                cache_evictions,
                synchronous_flushes,
                file_flush_attempts,
                file_flushes,
                directory_flush_attempts,
                directory_flushes,
                witnesses
            );
        } else {
            next.unknown_attempts = next
                .unknown_attempts
                .checked_add(1)
                .ok_or(ReplayError::Evidence)?;
        }
        *self = next;
        Ok(())
    }
    pub(crate) fn add(&mut self, other: &Self) -> Result<(), ReplayError> {
        let mut next = *self;
        macro_rules! add { ($($field:ident),*)=> { $(next.known.$field=next.known.$field.checked_add(other.known.$field).ok_or(ReplayError::Evidence)?;)* }; }
        add!(
            pages_read,
            bytes_read,
            pages_written,
            publication_reuses,
            bytes_written,
            object_hash_calls,
            orchard_hash_calls,
            cache_hits,
            cache_misses,
            cache_evictions,
            synchronous_flushes,
            file_flush_attempts,
            file_flushes,
            directory_flush_attempts,
            directory_flushes,
            witnesses
        );
        next.attempts = next
            .attempts
            .checked_add(other.attempts)
            .ok_or(ReplayError::Evidence)?;
        next.unknown_attempts = next
            .unknown_attempts
            .checked_add(other.unknown_attempts)
            .ok_or(ReplayError::Evidence)?;
        *self = next;
        Ok(())
    }
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CryptoCounterScope {
    #[default]
    SharedInstanceInterval,
}

/// Public-data work counts, never validity or root-authority assertions.
#[derive(Clone, Debug, Default)]
pub struct ReplayWork {
    /// Rust reads/hashes the actual executable once per native invocation.
    pub verifier_pin_files: u64,
    pub verifier_pin_bytes: u64,
    pub verifier_pin_ns: u64,
    /// Go public-history reads, separate from executable pin work.
    pub native_files: u64,
    pub native_bytes: u64,
    pub native_commits: u64,
    pub checkpoints: u64,
    pub entry_bytes: u64,
    /// False on failed native turns with unreported partial history IO.
    pub history_counters_complete: bool,
    /// Actual shared-instance interval deltas, including concurrent users/cache.
    /// Isolated qualification may make these worker-specific; code never assumes it.
    pub crypto_counter_scope: CryptoCounterScope,
    /// Deltas from actual upstream crypto counters (including cache behavior).
    pub proof_checks: u64,
    pub authorization_checks: u64,
}
impl ReplayWork {
    pub(crate) fn add(&mut self, other: &Self) -> Result<(), ReplayError> {
        macro_rules! add { ($($field:ident),*) => { $(self.$field = self.$field.checked_add(other.$field).ok_or(ReplayError::Evidence)?;)* }; }
        add!(
            verifier_pin_files,
            verifier_pin_bytes,
            verifier_pin_ns,
            native_files,
            native_bytes,
            native_commits,
            checkpoints,
            entry_bytes,
            proof_checks,
            authorization_checks
        );
        self.history_counters_complete &= other.history_counters_complete;
        Ok(())
    }
    fn from_pin(pin: VerifierPinWork) -> Self {
        Self {
            verifier_pin_files: pin.files,
            verifier_pin_bytes: pin.bytes,
            verifier_pin_ns: pin.elapsed_ns,
            ..Default::default()
        }
    }
}

/// Wire data only. Values originate from the pinned helper or protected record;
/// neither Deserialize nor possession of a copied value restores replay authority.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyedPower {
    consensus_key_hex: String,
    power: u64,
}
fn keyed_native(rows: &[KeyedPower], maximum: usize) -> Result<Vec<NativePower>, ReplayError> {
    if rows.is_empty() || rows.len() > maximum {
        return Err(ReplayError::Evidence);
    }
    let mut previous = None;
    let mut total = 0u64;
    let mut powers = Vec::new();
    for row in rows {
        let consensus = id(&row.consensus_key_hex)?;
        if consensus == [0; 32] || row.power == 0 || previous.is_some_and(|p| p >= consensus) {
            return Err(ReplayError::Evidence);
        }
        previous = Some(consensus);
        total = total.checked_add(row.power).ok_or(ReplayError::Evidence)?;
        powers.push(NativePower {
            consensus,
            power: row.power,
        });
    }
    if total > i64::MAX as u64 / 8 {
        return Err(ReplayError::Evidence);
    }
    Ok(powers)
}
fn null_powers<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<u64>, D::Error> {
    Ok(Option::<Vec<u64>>::deserialize(d)?.unwrap_or_default())
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NativePrefix {
    schema: String,
    height: u64,
    genesis_sha256: String,
    chain_id: String,
    validators_hash_hex: String,
    #[serde(deserialize_with = "null_powers")]
    current_powers: Vec<u64>,
    #[serde(deserialize_with = "null_powers")]
    next_powers: Vec<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    current_validators: Vec<KeyedPower>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    next_validators: Vec<KeyedPower>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    previous_validators: Vec<KeyedPower>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    rotation_used_keys_hex: Vec<String>,
    next_validators_hash_hex: String,
    consensus_hash_hex: String,
    block_version: u64,
    app_version: u64,
    block_hash_hex: String,
    part_set_total: u32,
    part_set_hash_hex: String,
    time_seconds: i64,
    time_nanos: u32,
    results_hash_hex: String,
}
impl NativePrefix {
    pub(crate) fn consensus_time(&self) -> ConsensusTime {
        ConsensusTime {
            seconds: self.time_seconds,
            nanos: self.time_nanos,
        }
    }
    fn validate(&self, genesis: &ApplicationGenesis) -> Result<(), ReplayError> {
        let rotation = genesis.native_power_mode() == NativePowerMode::S08Rotation;
        if self.schema
            != if rotation {
                "cec-native-rotation-prefix-v1"
            } else {
                "cec-native-prefix-v2"
            }
            || self.height > i64::MAX as u64
            || self.genesis_sha256 != hex::encode(genesis.engine_sha256())
            || self.chain_id != genesis.ledger().chain_id()
            || self.time_nanos >= 1_000_000_000
            || !(-62_135_596_800..=253_402_300_799).contains(&self.time_seconds)
        {
            return Err(ReplayError::Evidence);
        }
        let mode = genesis.native_power_mode();
        let width = genesis.ledger().descriptor().members().len();
        if rotation {
            if !self.current_powers.is_empty() || !self.next_powers.is_empty() {
                return Err(ReplayError::Evidence);
            }
            let current = keyed_native(
                &self.current_validators,
                if genesis.ledger().descriptor().dpos_authority_continuity() {
                    32
                } else {
                    4
                },
            )?;
            let next = keyed_native(
                &self.next_validators,
                if genesis.ledger().descriptor().dpos_authority_continuity() {
                    32
                } else {
                    4
                },
            )?;
            let previous = keyed_native(
                &self.previous_validators,
                if genesis.ledger().descriptor().dpos_authority_continuity() {
                    32
                } else {
                    4
                },
            )?;
            let used = self
                .rotation_used_keys_hex
                .iter()
                .map(|k| id(k))
                .collect::<Result<Vec<_>, _>>()?;
            if !(4..=if genesis.ledger().descriptor().dpos_authority_continuity() {
                192
            } else {
                5
            })
                .contains(&used.len())
                || used.windows(2).any(|w| w[0] >= w[1])
                || genesis
                    .ledger()
                    .descriptor()
                    .members()
                    .iter()
                    .any(|m| !used.contains(&m.comet_public_key))
                || current
                    .iter()
                    .chain(&next)
                    .chain(&previous)
                    .any(|p| !used.contains(&p.consensus))
            {
                return Err(ReplayError::Evidence);
            }
            if self.height == 0 {
                let wanted = staking_native_powers(
                    genesis.ledger().staking().ok_or(ReplayError::Evidence)?,
                    1,
                )?;
                if used.len() != 4 || current != wanted || next != wanted || previous != wanted {
                    return Err(ReplayError::Evidence);
                }
            }
        } else {
            if !self.current_validators.is_empty()
                || !self.next_validators.is_empty()
                || !self.previous_validators.is_empty()
                || !self.rotation_used_keys_hex.is_empty()
            {
                return Err(ReplayError::Evidence);
            }
            check_power_transition(
                &self.current_powers,
                &self.next_powers,
                width,
                mode,
                self.height == 0,
            )?;
        }
        id(&self.next_validators_hash_hex)?;
        id(&self.validators_hash_hex)?;
        id(&self.consensus_hash_hex)?;
        id(&self.results_hash_hex)?;
        if self.height == 0 {
            if !self.block_hash_hex.is_empty()
                || self.part_set_total != 0
                || !self.part_set_hash_hex.is_empty()
            {
                return Err(ReplayError::Evidence);
            }
        } else {
            id(&self.block_hash_hex)?;
            id(&self.part_set_hash_hex)?;
            if self.part_set_total == 0 {
                return Err(ReplayError::Evidence);
            }
        }
        Ok(())
    }
    fn same_context(&self, other: &Self) -> bool {
        self.schema == other.schema
            && self.genesis_sha256 == other.genesis_sha256
            && self.chain_id == other.chain_id
            && self.consensus_hash_hex == other.consensus_hash_hex
            && self.block_version == other.block_version
            && self.app_version == other.app_version
    }
    pub(crate) fn genesis(
        genesis: &ApplicationGenesis,
        helper: &Path,
        engine_genesis_file: &Path,
    ) -> Result<(Self, ReplayWork), ReplayError> {
        Self::genesis_controlled(
            genesis,
            helper,
            engine_genesis_file,
            Arc::new(AtomicBool::new(false)),
            Instant::now() + DEFAULT_NATIVE_WAIT,
        )
    }
    pub(crate) fn genesis_controlled(
        genesis: &ApplicationGenesis,
        helper: &Path,
        engine_genesis_file: &Path,
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<(Self, ReplayWork), ReplayError> {
        let mut work = ReplayWork::default();
        let result = (|| {
            let sha = hex::encode(genesis.engine_sha256());
            let mut pin = VerifierPinWork::default();
            let arguments = [
                OsStr::new("--genesis"),
                engine_genesis_file.as_os_str(),
                OsStr::new("--genesis-sha256"),
                OsStr::new(&sha),
                OsStr::new("--inspect-prefix"),
            ];
            let spawned = if let Some(executable) = genesis.native_executable() {
                NativeProcess::spawn_pinned(&executable, &arguments, None, cancel.clone(), deadline)
            } else {
                NativeProcess::spawn_controlled(
                    helper,
                    &[
                        OsStr::new("--genesis"),
                        engine_genesis_file.as_os_str(),
                        OsStr::new("--genesis-sha256"),
                        OsStr::new(&sha),
                        OsStr::new("--inspect-prefix"),
                    ],
                    None,
                    &mut pin,
                    cancel.clone(),
                    deadline,
                )
            };
            work = ReplayWork::from_pin(pin);
            let mut child = spawned?;
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Inspection {
                schema: String,
                prefix: NativePrefix,
                genesis_bytes: u64,
            }
            let inspection: Inspection = child.line()?;
            if inspection.schema != "cec-native-prefix-inspection-v1"
                || inspection.genesis_bytes == 0
                || inspection.genesis_bytes > 64 * 1024 * 1024
            {
                return Err(ReplayError::Evidence);
            }
            let pin = child.pin_work();
            let prefix = inspection.prefix;
            prefix.validate(genesis)?;
            if prefix.height != 0 {
                return Err(ReplayError::Evidence);
            }
            child.finish()?;
            work = ReplayWork {
                native_files: 1,
                native_bytes: inspection.genesis_bytes,
                history_counters_complete: true,
                ..ReplayWork::from_pin(pin)
            };
            Ok((prefix, work.clone()))
        })();
        result.map_err(|source| ReplayError::Observed {
            source: Box::new(source),
            work,
        })
    }
    pub(crate) fn height(&self) -> u64 {
        self.height
    }
    pub(crate) fn block_hash(&self) -> Result<Id, ReplayError> {
        if self.height == 0 {
            Ok([0; 32])
        } else {
            id(&self.block_hash_hex)
        }
    }
    pub(crate) fn part_set_total(&self) -> u32 {
        self.part_set_total
    }
    pub(crate) fn part_set_hash(&self) -> Result<Id, ReplayError> {
        if self.height == 0 {
            Ok([0; 32])
        } else {
            id(&self.part_set_hash_hex)
        }
    }
    pub(crate) fn time_seconds(&self) -> i64 {
        self.time_seconds
    }
    pub(crate) fn time_nanos(&self) -> u32 {
        self.time_nanos
    }
    pub(crate) fn result_hash(&self) -> Result<Id, ReplayError> {
        id(&self.results_hash_hex)
    }
    pub(crate) fn engine_genesis_sha(&self) -> Result<Id, ReplayError> {
        id(&self.genesis_sha256)
    }
    pub(crate) fn chain_id(&self) -> &str {
        &self.chain_id
    }
    pub(crate) fn validators_hash(&self) -> Result<Id, ReplayError> {
        id(&self.validators_hash_hex)
    }
    pub(crate) fn current_powers(&self) -> &[u64] {
        &self.current_powers
    }
    pub(crate) fn next_powers(&self) -> &[u64] {
        &self.next_powers
    }
    pub(crate) fn next_validators_hash(&self) -> Result<Id, ReplayError> {
        id(&self.next_validators_hash_hex)
    }
    pub(crate) fn consensus_hash(&self) -> Result<Id, ReplayError> {
        id(&self.consensus_hash_hex)
    }
    pub(crate) fn block_version(&self) -> u64 {
        self.block_version
    }
    pub(crate) fn app_version(&self) -> u64 {
        self.app_version
    }
    /// Bounded canonical prefix DATA joined to its immutable replay record.
    /// Only the protected selector and the genesis-aware restore below can
    /// authorize its use; archived DATA alone never constructs a replay seal.
    pub(crate) fn validate_b06_retained_data(
        &self,
        data: &crate::joint_head::RetainedReplay,
    ) -> Result<(), ReplayError> {
        if self.schema != "cec-native-rotation-prefix-v1"
            || !self.current_powers.is_empty()
            || !self.next_powers.is_empty()
            || self.current_powers != data.current_powers
            || self.next_powers != data.next_powers
            || (self.height == 0
                && (!self.block_hash_hex.is_empty()
                    || self.part_set_total != 0
                    || !self.part_set_hash_hex.is_empty()))
            || self.height != data.height
            || self.height > i64::MAX as u64
            || self.engine_genesis_sha()? != data.engine_genesis_sha
            || self.chain_id != data.chain_id
            || self.chain_id.is_empty()
            || self.chain_id.len() > 128
            || self.validators_hash()? != data.validators_hash
            || self.next_validators_hash()? != data.next_validators_hash
            || self.consensus_hash()? != data.consensus_hash
            || self.block_version != data.block_version
            || self.app_version != data.app_version
            || self.block_hash()? != data.block_hash
            || self.part_set_total != data.part_set_total
            || self.part_set_hash()? != data.part_set_hash
            || self.time_seconds != data.time_seconds
            || self.time_nanos != data.time_nanos
            || self.time_nanos >= 1_000_000_000
            || !(-62_135_596_800..=253_402_300_799).contains(&self.time_seconds)
            || self.result_hash()? != data.result_hash
        {
            return Err(ReplayError::Evidence);
        }
        let current = keyed_native(&self.current_validators, 32)?;
        let next = keyed_native(&self.next_validators, 32)?;
        let previous = keyed_native(&self.previous_validators, 32)?;
        let used = self
            .rotation_used_keys_hex
            .iter()
            .map(|key| id(key))
            .collect::<Result<Vec<_>, _>>()?;
        if !(4..=192).contains(&used.len())
            || used.windows(2).any(|w| w[0] >= w[1])
            || current
                .iter()
                .chain(&next)
                .chain(&previous)
                .any(|p| !used.contains(&p.consensus))
        {
            return Err(ReplayError::Evidence);
        }
        Ok(())
    }
    pub(crate) fn from_protected(
        head: &crate::joint_head::OpenedJointHead,
        genesis: &ApplicationGenesis,
    ) -> Result<Self, ReplayError> {
        let data = head
            .continuation()
            .map_err(|_| ReplayError::ProtectedState)?;
        Self::from_retained(&data, genesis)
    }
    pub(crate) fn from_retained(
        data: &crate::joint_head::RetainedReplay,
        genesis: &ApplicationGenesis,
    ) -> Result<Self, ReplayError> {
        let descriptor = genesis.ledger().descriptor();
        if retains_keyed_native_prefix(descriptor)
            // Preserve the historical B07/B08 restore-only routes.
            || ((descriptor.dpos_b08_local() || descriptor.dpos_b07_local())
                && descriptor.network_admission_allowed())
        {
            if genesis.native_power_mode() != NativePowerMode::S08Rotation
                || data.context.network != genesis.ledger().context().network
                || data.context.config != genesis.ledger().context().config
                || data.context.profile != genesis.ledger().context().profile
                || data.context.genesis != genesis.ledger().genesis_hash()
            {
                return Err(ReplayError::Evidence);
            }
            let prefix = data
                .b06_keyed_prefix
                .as_ref()
                .ok_or(ReplayError::Evidence)?;
            prefix.validate_b06_retained_data(data)?;
            prefix.validate(genesis)?;
            return Ok(prefix.clone());
        }
        if data.b06_keyed_prefix.is_some()
            || genesis.native_power_mode() == NativePowerMode::S08Rotation
            || genesis
                .ledger()
                .descriptor()
                .staking_config()
                .is_some_and(|c| c.emergency_removal())
        {
            return Err(ReplayError::Evidence);
        }
        let prefix = Self {
            current_validators: vec![],
            next_validators: vec![],
            previous_validators: vec![],
            rotation_used_keys_hex: vec![],
            schema: "cec-native-prefix-v2".into(),
            current_powers: data.current_powers.clone(),
            next_powers: data.next_powers.clone(),
            next_validators_hash_hex: hex::encode(data.next_validators_hash),
            height: data.height,
            genesis_sha256: hex::encode(data.engine_genesis_sha),
            chain_id: data.chain_id.clone(),
            validators_hash_hex: hex::encode(data.validators_hash),
            consensus_hash_hex: hex::encode(data.consensus_hash),
            block_version: data.block_version,
            app_version: data.app_version,
            block_hash_hex: if data.height == 0 {
                String::new()
            } else {
                hex::encode(data.block_hash)
            },
            part_set_total: data.part_set_total,
            part_set_hash_hex: if data.height == 0 {
                String::new()
            } else {
                hex::encode(data.part_set_hash)
            },
            time_seconds: data.time_seconds,
            time_nanos: data.time_nanos,
            results_hash_hex: hex::encode(data.result_hash),
        };
        prefix.validate(genesis)?;
        Ok(prefix)
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Start {
    schema: String,
    genesis_sha256: String,
    chain_id: String,
    engine_public_keys_hex: Vec<String>,
    equal_power: u64,
    end_height: u64,
    prefix: NativePrefix,
    genesis_bytes: u64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Block {
    schema: String,
    height: u64,
    block_hash_hex: String,
    header_app_hash_hex: String,
    block_file_sha256: String,
    commit_file_sha256: String,
    native_data_hash_hex: String,
    native_validators_hash_hex: String,
    native_post_results_hash_hex: String,
    native_evidence_hash_hex: String,
    native_evidence: Vec<NativeEvidence>,
    validator_bytes: u64,
    prefix: NativePrefix,
    block_bytes: u64,
    commit_bytes: u64,
    commits_verified: u64,
    #[serde(default)]
    canonical_participation: Option<CanonicalParticipation>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NativeEvidence {
    identity_hex: String,
    validator_hex: Option<String>,
    offense_height: u64,
    offense_seconds: u64,
    offense_nanos: u32,
    finalized_height: u64,
    finalized_seconds: u64,
    finalized_nanos: u32,
    kind: u32,
    // DATA only. Preparation obtains its own sealed verdict from the exact
    // retained closure; neither a full-stream nor suffix JSON verdict is trusted.
    #[serde(default)]
    verification: Option<serde_json::Value>,
}
impl NativeEvidence {
    fn checked(
        self,
        context: BlockContext,
        s07_component: bool,
    ) -> Result<ObservedEvidence, ReplayError> {
        let seconds = u64::try_from(context.time.ok_or(ReplayError::Evidence)?.seconds)
            .map_err(|_| ReplayError::Evidence)?;
        if self.finalized_height != context.height
            || self.finalized_seconds != seconds
            || self.offense_height == 0
            || self.offense_height > context.height
            || self.finalized_nanos != context.time.ok_or(ReplayError::Evidence)?.nanos
            || self.offense_nanos >= 1_000_000_000
            || (self.offense_seconds, self.offense_nanos) > (seconds, self.finalized_nanos)
            || self.kind != 0
            || self.validator_hex.is_some()
            || self.verification.as_ref().is_some_and(|value| {
                !s07_component || value["schema"] != "cec-native-evidence-verdict-v1"
            })
        {
            return Err(ReplayError::Evidence);
        }
        Ok(ObservedEvidence {
            identity: id(&self.identity_hex)?,
            validator: None,
            offense_height: self.offense_height,
            offense_seconds: self.offense_seconds,
            offense_nanos: self.offense_nanos,
            finalized_height: self.finalized_height,
            finalized_seconds: self.finalized_seconds,
            finalized_nanos: self.finalized_nanos,
            kind: self.kind,
        })
    }
}
fn check_power_vector(
    powers: &[u64],
    width: usize,
    mode: NativePowerMode,
) -> Result<(), ReplayError> {
    let active = powers.iter().filter(|power| **power != 0).count();
    if powers.len() != width
        || width == 0
        || match mode {
            NativePowerMode::S08Rotation => true, // keyed lane only; no original-slot arrays
            NativePowerMode::S07Evidence => width != 4 || !(1..=4).contains(&active),
            NativePowerMode::S06Subset => width != 4 || !(3..=4).contains(&active),
            NativePowerMode::Fixed => active != width,
        }
        || powers
            .iter()
            .try_fold(0u64, |sum, power| sum.checked_add(*power))
            .is_none_or(|sum| sum > i64::MAX as u64 / 8)
    {
        return Err(ReplayError::Evidence);
    }
    Ok(())
}
fn check_power_transition(
    current: &[u64],
    next: &[u64],
    width: usize,
    mode: NativePowerMode,
    initial: bool,
) -> Result<(), ReplayError> {
    check_power_vector(current, width, mode)?;
    check_power_vector(next, width, mode)?;
    if mode != NativePowerMode::Fixed
        && (current
            .iter()
            .zip(next)
            .any(|(old, next)| *old == 0 && *next != 0)
            || (initial && current.iter().chain(next).any(|p| *p == 0)))
    {
        return Err(ReplayError::Evidence);
    }
    Ok(())
}
fn native_powers(
    keys: &BTreeSet<Id>,
    powers: &[u64],
    mode: NativePowerMode,
) -> Result<Vec<NativePower>, ReplayError> {
    check_power_vector(powers, keys.len(), mode)?;
    Ok(keys
        .iter()
        .zip(powers)
        .filter(|(_, power)| **power != 0)
        .map(|(consensus, power)| NativePower {
            consensus: *consensus,
            power: *power,
        })
        .collect())
}
/// Project by authenticated consensus key, never by compacted vector position.
fn full_width_powers(
    keys: &BTreeSet<Id>,
    active: &[NativePower],
    mode: NativePowerMode,
) -> Result<Vec<u64>, ReplayError> {
    let mut indexed = BTreeMap::new();
    for power in active {
        if power.power == 0
            || !keys.contains(&power.consensus)
            || indexed.insert(power.consensus, power.power).is_some()
        {
            return Err(ReplayError::Evidence);
        }
    }
    let powers = keys
        .iter()
        .map(|key| indexed.get(key).copied().unwrap_or(0))
        .collect::<Vec<_>>();
    check_power_vector(&powers, keys.len(), mode)?;
    Ok(powers)
}
// Economic authority comes from the authenticated staking scheduler, never an
// otherwise correctly signed RPC-supplied voting-power vector.
pub(crate) fn supported_native_staking(staking: &cec_ledger::staking::State) -> bool {
    let profile = staking.config().local_profile;
    profile == cec_core::pndr_dpos_b08_binding::profile()
        || profile == cec_core::pndr_dpos_b10_binding::profile()
        || profile == cec_core::pndr_dpos_b10_p2_binding::profile()
        || profile == cec_core::pndr_dpos_b10_p3_binding::profile()
        || profile == cec_core::pndr_dpos_b10_p3_f1_binding::profile()
        || profile == cec_core::pndr_dpos_b10_p6_binding::profile()
        || profile == cec_core::pndr_dpos_b10_p7_binding::profile()
        || staking.config().retained_history()
        || profile == cec_core::pndr_dpos_b10_p5_binding::profile()
        || profile == cec_core::pndr_dpos_b10_p4_binding::profile()
        || profile == cec_ledger::staking::authority_continuity_profile()
        || cec_ledger::staking::pr01_h_profile(profile)
        || profile == cec_ledger::native_context::swap_core_profile()
        || profile == cec_core::pndr_s28_capacity::SwapsS05Local::identity()
        || profile == cec_core::pndr_s28_capacity::SwapsS18Local::identity()
        || profile == cec_core::pndr_s28_capacity::SwapsS09Local::identity()
        || profile == cec_core::pndr_s28_capacity::SwapsS08Local::identity()
        || profile == cec_core::pndr_s28_capacity::SwapsS07Local::identity()
        || profile == cec_core::pndr_s28_capacity::SwapsS06Local::identity()
        || profile == cec_core::pndr_s28_capacity::SwapsS04Local::identity()
        || profile == cec_core::pndr_s28_capacity::DposS06Local::identity()
        || profile == cec_core::pndr_s28_capacity::NamS12Local::identity()
        || profile == cec_core::pndr_s28_capacity::NamS10Local::identity()
        || profile == cec_core::pndr_s28_capacity::DposI5Local::identity()
        || profile == cec_core::pndr_s28_capacity::DposP3Local::identity()
        || profile == cec_core::pndr_s28_capacity::DposP5Local::identity()
        || profile == cec_core::pndr_s28_capacity::DposP6Local::identity()
        || profile == cec_core::pndr_s28_capacity::DposP7Local::identity()
        || profile == cec_core::pndr_s28_capacity::DposP9Local::identity()
        || profile == cec_core::pndr_s28_capacity::DposP10Local::identity()
        || profile == cec_core::pndr_s28_capacity::DposP11Local::identity()
}
pub(crate) fn staking_native_powers(
    staking: &cec_ledger::staking::State,
    height: u64,
) -> Result<Vec<NativePower>, ReplayError> {
    if !supported_native_staking(staking) {
        return Err(ReplayError::Evidence);
    }
    let mut powers = staking
        .authority_at(height)
        .map_err(|_| ReplayError::Evidence)?
        .into_iter()
        .map(|power| NativePower {
            consensus: power.consensus,
            power: power.power,
        })
        .collect::<Vec<_>>();
    powers.sort_by_key(|power| power.consensus);
    if powers.is_empty()
        || (staking.config().local_profile == cec_core::pndr_s28_capacity::DposI5Local::identity()
            && powers.len() != 1)
        || powers
            .windows(2)
            .any(|pair| pair[0].consensus == pair[1].consensus)
        || powers
            .iter()
            .any(|power| power.consensus == [0; 32] || power.power == 0)
        || powers
            .iter()
            .try_fold(0u64, |sum, power| sum.checked_add(power.power))
            .is_none_or(|total| total > i64::MAX as u64 / 8)
    {
        return Err(ReplayError::Evidence);
    }
    Ok(powers)
}
pub(crate) fn check_staking_authority(
    staking: Option<&cec_ledger::staking::State>,
    height: u64,
    native: &NativeBlockInput,
) -> Result<(), ReplayError> {
    if let Some(staking) = staking {
        for (at, observed) in [
            (height, &native.current),
            (
                height.checked_add(1).ok_or(ReplayError::Evidence)?,
                &native.next,
            ),
        ] {
            if *observed != staking_native_powers(staking, at)? {
                return Err(ReplayError::Evidence);
            }
        }
    }
    Ok(())
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Complete {
    schema: String,
    verified_height: u64,
}
fn id(encoded: &str) -> Result<Id, ReplayError> {
    decode_hex(encoded, 32)
        .map_err(|_| ReplayError::Evidence)?
        .try_into()
        .map_err(|_| ReplayError::Evidence)
}

/// Native RPC transports bytes; only an actual ABCI finalization hash/time/height
/// grants this bounded inspection authority. No snapshot or RPC height does so.
// S09's original H1 may already be signed in Comet's stopped block store
// while the application remains at genesis. During restart handshake RPC is
// not listening yet. The fixed public files are transport only: inspection
// still checks the actual callback hash/time/app-hash and scheduled powers.
fn initial_s09_handshake_blocks(
    selected: bool,
    engine_genesis: &Path,
    height: u64,
) -> Result<Option<std::path::PathBuf>, ReplayError> {
    if selected && height == 1 {
        let root = engine_genesis
            .parent()
            .and_then(Path::parent)
            .ok_or(ReplayError::Evidence)?;
        if [cec_core::pndr_swaps_s09_binding::W21_S09_ROOT,
            cec_core::pndr_swaps_s09_binding::GUI_S09_ROOT]
            .iter().any(|selected| root.as_os_str() == Path::new(selected).as_os_str())
            && engine_genesis.as_os_str() == root.join("native/engine-genesis.json").as_os_str()
        {
            // Only the stopped legacy attempt uses its retained handshake
            // capture. The new wallet fixture obtains H1 from the normal RPC.
            return Ok(None);
        }
    }
    initial_handshake_blocks(
        selected,
        engine_genesis,
        height,
        cec_core::pndr_swaps_s09_binding::RUN_ROOT,
        "s09-initial-handshake-blocks",
    )
}
fn s18_initial_native_path(
    route: cec_core::pndr_swaps_s18_binding::Route,
    engine_genesis: &Path,
) -> Result<std::path::PathBuf, ReplayError> {
    if cec_core::pndr_swaps_s18_binding::for_root(Path::new(route.root)) != Some(route) {
        return Err(ReplayError::Evidence);
    }
    let native = Path::new(route.root).join("native");
    if engine_genesis.as_os_str() != native.join("engine-genesis.json").as_os_str() {
        return Err(ReplayError::Evidence);
    }
    Ok(native)
}
fn s18_initial_route_for_engine(
    engine_genesis: &Path,
) -> Result<cec_core::pndr_swaps_s18_binding::Route, ReplayError> {
    let root = engine_genesis
        .parent()
        .and_then(Path::parent)
        .ok_or(ReplayError::Evidence)?;
    let route = cec_core::pndr_swaps_s18_binding::for_root(root).ok_or(ReplayError::Evidence)?;
    s18_initial_native_path(route, engine_genesis)?;
    Ok(route)
}
fn initial_s18_handshake_blocks(
    route: Option<cec_core::pndr_swaps_s18_binding::Route>,
    engine_genesis: &Path,
    height: u64,
) -> Result<Option<std::path::PathBuf>, ReplayError> {
    let Some(route) = route else {
        return Ok(None);
    };
    s18_initial_native_path(route, engine_genesis)?;
    initial_handshake_blocks(
        true,
        engine_genesis,
        height,
        route.root,
        "s18-initial-handshake-blocks",
    )
}
fn initial_handshake_blocks(
    selected: bool,
    engine_genesis: &Path,
    height: u64,
    run_root: &str,
    directory: &str,
) -> Result<Option<std::path::PathBuf>, ReplayError> {
    if !selected || height != 1 {
        return Ok(None);
    }
    let native = Path::new(run_root).join("native");
    if engine_genesis.as_os_str() != native.join("engine-genesis.json").as_os_str() {
        return Err(ReplayError::Evidence);
    }
    let blocks = native.join(directory);
    match std::fs::symlink_metadata(&blocks) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Ok(metadata)
            if metadata.is_dir()
                && !metadata.file_type().is_symlink()
                && blocks
                    .canonicalize()
                    .is_ok_and(|canonical| canonical.as_os_str() == blocks.as_os_str()) =>
        {
            Ok(Some(blocks))
        }
        _ => Err(ReplayError::Evidence),
    }
}

// Only the first typed tail block can be pending in Comet's application
// handshake before its RPC listener exists. These files are untrusted public
// transport; the same native verifier checks hash/time/app-hash and powers.
fn finalized_tail_blocks(
    extension: Option<&cec_core::pndr_swaps_s08_extension::VerifiedOperationalExtension>,
    engine_genesis: &Path,
    height: u64,
) -> Result<Option<std::path::PathBuf>, ReplayError> {
    let Some(extension) = extension.filter(|extension| extension.is_tail_successor()) else {
        return Ok(None);
    };
    if height
        != extension
            .anchor()
            .height
            .checked_add(1)
            .ok_or(ReplayError::Evidence)?
    {
        return Ok(None);
    }
    let native = Path::new(cec_core::pndr_swaps_s08_extension::RUN_ROOT).join("native");
    if engine_genesis != native.join("engine-genesis.json") {
        return Err(ReplayError::Evidence);
    }
    Ok(Some(native.join("s08-tail-handshake-blocks")))
}

#[cfg(test)]
#[test]
fn tail_handshake_transport_is_only_the_typed_first_tail_block() {
    use cec_core::pndr_swaps_s08_extension::{
        RUN_ROOT, VerifiedOperationalExtension, approved_successor_permit_bytes,
        approved_tail_successor_permit_bytes,
    };
    let tail =
        VerifiedOperationalExtension::verify(&approved_tail_successor_permit_bytes().unwrap())
            .unwrap();
    let old =
        VerifiedOperationalExtension::verify(&approved_successor_permit_bytes().unwrap()).unwrap();
    let native = Path::new(RUN_ROOT).join("native");
    let genesis = native.join("engine-genesis.json");
    assert_eq!(
        finalized_tail_blocks(Some(&tail), &genesis, 4962).unwrap(),
        Some(native.join("s08-tail-handshake-blocks"))
    );
    for height in [4961, 4963] {
        assert!(
            finalized_tail_blocks(Some(&tail), &genesis, height)
                .unwrap()
                .is_none()
        );
    }
    assert!(
        finalized_tail_blocks(None, &genesis, 4962)
            .unwrap()
            .is_none()
    );
    assert!(
        finalized_tail_blocks(Some(&old), &genesis, 4962)
            .unwrap()
            .is_none()
    );
    assert!(
        finalized_tail_blocks(
            Some(&tail),
            Path::new("/tmp/other-engine-genesis.json"),
            4962
        )
        .is_err()
    );
}

pub(crate) fn inspect_finalized_native(
    genesis: &ApplicationGenesis,
    helper: &crate::native::NativeExecutable,
    engine_genesis: &Path,
    rpc: &str,
    context: BlockContext,
    previous_app_hash: Id,
    entries: &[Vec<u8>],
    staking: &cec_ledger::staking::State,
) -> Result<NativeBlockInput, ReplayError> {
    if !supported_native_staking(staking)
        || helper.swaps_s18()
            != (staking.config().local_profile
                == cec_core::pndr_s28_capacity::SwapsS18Local::identity())
    {
        return Err(ReplayError::Evidence);
    }
    let time = context.time.ok_or(ReplayError::Evidence)?;
    let current = staking_native_powers(staking, context.height)?;
    let next = staking_native_powers(
        staking,
        context.height.checked_add(1).ok_or(ReplayError::Evidence)?,
    )?;
    // H+2 uses the newly emitted authority, but its last commit is still H+1.
    // H+3 is the first block whose last commit uses that new authority.
    let last = if context.height == 1 {
        Vec::new()
    } else {
        staking_native_powers(
            staking,
            context.height.checked_sub(1).ok_or(ReplayError::Evidence)?,
        )?
    };
    let input = if staking.config().operational_native() {
        if !((helper.operational_entry() && staking.config().operational_entry())
            || (helper.native_lifecycle() && staking.config().native_lifecycle())
            || (helper.authority_continuity() && staking.config().authority_continuity()))
            || genesis.native_power_mode() != NativePowerMode::S08Rotation
        {
            return Err(ReplayError::Evidence);
        }
        let wire = |rows: &[NativePower]| {
            rows.iter()
                .map(|row| {
                    serde_json::json!({
                        "consensus_key_hex": hex::encode(row.consensus),
                        "power": row.power,
                    })
                })
                .collect::<Vec<_>>()
        };
        serde_json::json!({
            "current_validators": wire(&current),
            "next_validators": wire(&next),
            "last_commit_validators": wire(&last),
            "app_hash_hex": hex::encode(previous_app_hash),
        })
    } else {
        let keys = genesis
            .ledger()
            .descriptor()
            .members()
            .iter()
            .map(|member| member.comet_public_key)
            .collect::<BTreeSet<_>>();
        let mode = genesis.native_power_mode();
        let current_full = full_width_powers(&keys, &current, mode)?;
        let next_full = full_width_powers(&keys, &next, mode)?;
        check_power_transition(
            &current_full,
            &next_full,
            keys.len(),
            mode,
            context.height == 1,
        )?;
        let last_full = if last.is_empty() {
            Vec::new()
        } else {
            full_width_powers(&keys, &last, mode)?
        };
        serde_json::json!({
            "current_powers": current_full,
            "next_powers": next_full,
            "last_commit_powers": last_full,
            "app_hash_hex": hex::encode(previous_app_hash)
        })
    };
    let input = serde_json::to_vec(&input).map_err(|_| ReplayError::Evidence)?;
    let sha = hex::encode(genesis.engine_sha256());
    let block_hash = hex::encode(context.engine_hash.ok_or(ReplayError::Evidence)?);
    let height = context.height.to_string();
    let seconds = time.seconds.to_string();
    let nanos = time.nanos.to_string();
    let initial_s09_blocks = initial_s09_handshake_blocks(
        genesis.ledger().descriptor().swaps_s09_local(),
        engine_genesis,
        context.height,
    )?;
    let s18_route = if genesis.ledger().descriptor().swaps_s18_local() && context.height == 1 {
        // Public observer genesis has no network permit. Its independently
        // pinned engine file must still select one exact known route. A live
        // permit, when installed, must fully validate and name the SAME route.
        let route = s18_initial_route_for_engine(engine_genesis)?;
        #[cfg(feature = "pndr-local-network-candidate")]
        if let Some(permit) = genesis.ledger().descriptor().local_pndr_authorization() {
            if cec_core::pndr_swaps_s18_binding::route_for_binding(
                &permit.manifest()["pndr_binding"],
            )
            .map_err(|_| ReplayError::Evidence)?
                != route
            {
                return Err(ReplayError::Evidence);
            }
        }
        Some(route)
    } else {
        None
    };
    let initial_s18_blocks =
        initial_s18_handshake_blocks(s18_route, engine_genesis, context.height)?;
    let use_initial_s09_helper = initial_s09_blocks.is_some();
    let use_initial_s18_helper = initial_s18_blocks.is_some();
    let blocks = match initial_s09_blocks.or(initial_s18_blocks) {
        Some(blocks) => Some(blocks),
        None => finalized_tail_blocks(
            genesis.operational_extension(),
            engine_genesis,
            context.height,
        )?,
    };
    let cancel = Arc::new(AtomicBool::new(false));
    let deadline = Instant::now() + std::time::Duration::from_secs(5);
    let initial_s09_helper = if use_initial_s09_helper {
        Some(
            crate::native::NativeExecutable::pin_swaps_s09_initial_handshake_controlled(
                &Path::new(cec_core::pndr_swaps_s09_binding::RUN_ROOT)
                    .join("native/s09-initial-handshake-helper"),
                cancel.clone(),
                deadline,
            )?,
        )
    } else if use_initial_s18_helper {
        Some(
            crate::native::NativeExecutable::pin_swaps_s18_initial_handshake_controlled(
                &s18_initial_native_path(s18_route.ok_or(ReplayError::Evidence)?, engine_genesis)?
                    .join("s18-initial-handshake-helper"),
                cancel.clone(),
                deadline,
            )?,
        )
    } else {
        None
    };
    let helper = initial_s09_helper.as_ref().unwrap_or(helper);
    let (transport, endpoint) = match &blocks {
        Some(directory) => (OsStr::new("--blocks"), directory.as_os_str()),
        None => (OsStr::new("--rpc-url"), OsStr::new(rpc)),
    };
    let mut child = NativeProcess::spawn_pinned(
        helper,
        &[
            OsStr::new("--inspect-finalized-block"),
            OsStr::new("--genesis"),
            engine_genesis.as_os_str(),
            OsStr::new("--genesis-sha256"),
            OsStr::new(&sha),
            transport,
            endpoint,
            OsStr::new("--expected-block-hash"),
            OsStr::new(&block_hash),
            OsStr::new("--height"),
            OsStr::new(&height),
            OsStr::new("--time-seconds"),
            OsStr::new(&seconds),
            OsStr::new("--time-nanos"),
            OsStr::new(&nanos),
        ],
        Some(&input),
        cancel,
        deadline,
    )?;
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Inspection {
        schema: String,
        height: u64,
        block_hash_hex: String,
        time_seconds: i64,
        time_nanos: u32,
        native_evidence_hash_hex: String,
        native_evidence: Vec<NativeEvidence>,
    }
    let mut frame = child.frame(2)?;
    let inspected: Inspection = frame.metadata()?;
    if inspected.schema != "cec-native-finalized-block-v1"
        || inspected.height != context.height
        || inspected.block_hash_hex != block_hash
        || inspected.time_seconds != time.seconds
        || inspected.time_nanos != time.nanos
        || inspected.native_evidence.len() > cec_ledger::staking::MAX_CLAIMS
    {
        return Err(ReplayError::Evidence);
    }
    let limits = genesis.ledger().descriptor().limits();
    let (actual, _) = frame.entries(
        limits.max_checkpoint_transactions,
        limits.max_checkpoint_bytes,
    )?;
    if actual != entries {
        return Err(ReplayError::Evidence);
    }
    child.finish()?;
    let input = NativeBlockInput {
        current,
        next,
        evidence_hash: id(&inspected.native_evidence_hash_hex)?,
        evidence: inspected
            .native_evidence
            .into_iter()
            .map(|item| item.checked(context, genesis.ledger().descriptor().dpos_s07_core()))
            .collect::<Result<Vec<_>, _>>()?,
    };
    check_staking_authority(Some(staking), context.height, &input)?;
    Ok(input)
}

/// Created only after the native child's completion record, EOF and zero exit.
/// The caller is crate-private observer code, never a serialized-snapshot API.
pub(crate) struct CompletedBatch {
    pub(crate) prefix: NativePrefix,
    pub(crate) evidence: Vec<BlockEvidence>,
    pub(crate) work: ReplayWork,
    pub(crate) last_header_app_hash: Id,
    canonical_participation: Option<Vec<CanonicalParticipation>>,
}
/// Single native loop adapter used by the full oracle and the paged observer.
/// `apply` must call the actual common CEC evaluator and check the prior app hash.
pub(crate) fn replay_batch_controlled(
    genesis: &ApplicationGenesis,
    helper: &Path,
    engine_genesis_file: &Path,
    blocks_directory: &Path,
    previous: Option<&NativePrefix>,
    end_height: u64,
    cancel: Arc<AtomicBool>,
    deadline: Instant,
    apply: impl FnMut(
        BlockContext,
        Id,
        &[Vec<u8>],
        &NativeBlockInput,
    ) -> Result<(Id, cec_nam::fees::ResourceUsage, Vec<[u128; 2]>), ReplayError>,
) -> Result<CompletedBatch, ReplayError> {
    replay_batch_participation_controlled(
        genesis,
        helper,
        engine_genesis_file,
        blocks_directory,
        previous,
        end_height,
        cancel,
        deadline,
        false,
        apply,
    )
}
fn replay_batch_participation_controlled(
    genesis: &ApplicationGenesis,
    helper: &Path,
    engine_genesis_file: &Path,
    blocks_directory: &Path,
    previous: Option<&NativePrefix>,
    end_height: u64,
    cancel: Arc<AtomicBool>,
    deadline: Instant,
    participation: bool,
    mut apply: impl FnMut(
        BlockContext,
        Id,
        &[Vec<u8>],
        &NativeBlockInput,
    )
        -> Result<(Id, cec_nam::fees::ResourceUsage, Vec<[u128; 2]>), ReplayError>,
) -> Result<CompletedBatch, ReplayError> {
    let mut work = ReplayWork::default();
    let result = (|| {
        let s07_component = genesis.ledger().descriptor().dpos_s07_core();
        if s07_component && !genesis.ledger().evidence_history_matches(blocks_directory) {
            return Err(ReplayError::Evidence);
        }
        if genesis
            .ledger()
            .staking()
            .is_some_and(|staking| !supported_native_staking(staking))
        {
            return Err(ReplayError::Evidence);
        }
        let initial_height = previous.map_or(0, |prefix| prefix.height);
        if end_height > i64::MAX as u64
            || end_height <= initial_height
            || end_height - initial_height > MAX_REPLAY_BATCH
        {
            return Err(ReplayError::Evidence);
        }
        if let Some(prefix) = previous {
            prefix.validate(genesis)?;
        }
        let sha = hex::encode(genesis.engine_sha256());
        let height = end_height.to_string();
        let mut arguments = vec![
            OsStr::new("--genesis"),
            engine_genesis_file.as_os_str(),
            OsStr::new("--genesis-sha256"),
            OsStr::new(&sha),
            OsStr::new("--blocks"),
            blocks_directory.as_os_str(),
            OsStr::new("--height"),
            OsStr::new(&height),
            OsStr::new("--stream-v2"),
        ];
        if participation {
            arguments.push(OsStr::new("--participation-v1"));
        }
        // Height zero is reconstructed from independently verified genesis in Go.
        let input = if let Some(prefix) = previous.filter(|prefix| prefix.height > 0) {
            arguments.push(OsStr::new("--suffix"));
            Some(serde_json::to_vec(prefix).map_err(|_| ReplayError::Evidence)?)
        } else {
            None
        };
        let mut pin = VerifierPinWork::default();
        let spawned = if let Some(executable) = genesis.native_executable() {
            NativeProcess::spawn_pinned(
                &executable,
                &arguments,
                input.as_deref(),
                cancel.clone(),
                deadline,
            )
        } else {
            NativeProcess::spawn_controlled(
                helper,
                &arguments,
                input.as_deref(),
                &mut pin,
                cancel.clone(),
                deadline,
            )
        };
        work = ReplayWork::from_pin(pin);
        let mut child = spawned?;
        let start: Start = child.frame_json(1)?;
        let supplied = start
            .engine_public_keys_hex
            .iter()
            .map(|key| id(key))
            .collect::<Result<BTreeSet<_>, _>>()?;
        let wanted = genesis
            .ledger()
            .descriptor()
            .members()
            .iter()
            .map(|member| member.comet_public_key)
            .collect::<BTreeSet<_>>();
        if start.schema != "cec-native-observer-start-v2"
            || start.genesis_sha256 != sha
            || start.chain_id != genesis.ledger().chain_id()
            || start.end_height != end_height
            || start.equal_power == 0
            || supplied != wanted
            || supplied.len() != start.engine_public_keys_hex.len()
            || start.prefix.height != initial_height
            || start.genesis_bytes == 0
            || start.genesis_bytes > 64 * 1024 * 1024
        {
            return Err(ReplayError::Evidence);
        }
        start.prefix.validate(genesis)?;
        if previous.is_some_and(|prefix| prefix != &start.prefix) {
            return Err(ReplayError::Evidence);
        }
        let mut prefix = start.prefix;
        let mut evidence = Vec::new();
        let mut observations = participation.then(Vec::new);
        work.native_files = 1;
        work.native_bytes = start.genesis_bytes;
        let mut last_header_app_hash = [0; 32];
        for height in initial_height + 1..=end_height {
            let mut frame = child.frame(2)?;
            let block: Block = frame.metadata()?;
            block.prefix.validate(genesis)?;
            if block.schema != "cec-native-observer-block-v2"
                || block.height != height
                || block.prefix.height != height
                || !block.prefix.same_context(&prefix)
                || block.prefix.block_hash_hex != block.block_hash_hex
                || block.prefix.results_hash_hex != block.native_post_results_hash_hex
                || block.prefix.validators_hash_hex != block.native_validators_hash_hex
                || block.prefix.current_powers != prefix.next_powers
                || (genesis.native_power_mode() == NativePowerMode::S08Rotation
                    && (block.prefix.current_validators != prefix.next_validators
                        || block.prefix.previous_validators != prefix.current_validators))
                || block.prefix.validators_hash_hex != prefix.next_validators_hash_hex
                || block.validator_bytes > 64 * 1024 * 1024
                || block.native_evidence.len() > cec_ledger::staking::MAX_CLAIMS
                || (!s07_component
                    && block
                        .native_evidence
                        .iter()
                        .any(|item| item.verification.is_some()))
                || (genesis.ledger().staking().is_none()
                    && (block
                        .prefix
                        .current_powers
                        .iter()
                        .chain(&block.prefix.next_powers)
                        .any(|power| *power != start.equal_power)))
                || block.block_bytes == 0
                || block.block_bytes > 64 * 1024 * 1024
                || block.commit_bytes == 0
                || block.commit_bytes > 64 * 1024 * 1024
                || block.commits_verified != if height == 1 { 1 } else { 2 }
            {
                return Err(ReplayError::Evidence);
            }
            match (participation, height, block.canonical_participation) {
                (true, 2.., Some(facts)) if facts.duty_height == height - 1 => {
                    observations
                        .as_mut()
                        .ok_or(ReplayError::Evidence)?
                        .push(facts);
                }
                (true, 1, None) | (false, _, None) => {}
                _ => return Err(ReplayError::Evidence),
            }
            let limits = genesis.ledger().descriptor().limits();
            let (entries, bytes) = frame
                .entries(
                    limits.max_checkpoint_transactions,
                    limits.max_checkpoint_bytes,
                )
                .map_err(|error| match error {
                    NativeError::Limit => ReplayError::Evidence,
                    other => ReplayError::from(other),
                })?;
            last_header_app_hash = id(&block.header_app_hash_hex)?;
            let consensus_time = if genesis.ledger().staking().is_some() {
                if block.prefix.time_seconds < 0 {
                    return Err(ReplayError::Evidence);
                }
                Some(ConsensusTime {
                    seconds: block.prefix.time_seconds,
                    nanos: block.prefix.time_nanos,
                })
            } else {
                None
            };
            let context = BlockContext {
                engine_hash: Some(id(&block.block_hash_hex)?),
                height,
                time: consensus_time,
            };
            // Evidence is explicit at every height. The helper recomputes the
            // block's EvidenceHash before emitting this authenticated summary.
            let native = NativeBlockInput {
                current: if genesis.native_power_mode() == NativePowerMode::S08Rotation {
                    keyed_native(
                        &block.prefix.current_validators,
                        if genesis.ledger().descriptor().dpos_authority_continuity() {
                            32
                        } else {
                            4
                        },
                    )?
                } else {
                    native_powers(
                        &wanted,
                        &block.prefix.current_powers,
                        genesis.native_power_mode(),
                    )?
                },
                next: if genesis.native_power_mode() == NativePowerMode::S08Rotation {
                    keyed_native(
                        &block.prefix.next_validators,
                        if genesis.ledger().descriptor().dpos_authority_continuity() {
                            32
                        } else {
                            4
                        },
                    )?
                } else {
                    native_powers(
                        &wanted,
                        &block.prefix.next_powers,
                        genesis.native_power_mode(),
                    )?
                },
                evidence_hash: id(&block.native_evidence_hash_hex)?,
                evidence: if genesis.ledger().staking().is_some() {
                    block
                        .native_evidence
                        .into_iter()
                        .map(|item| item.checked(context, s07_component))
                        .collect::<Result<Vec<_>, _>>()?
                } else {
                    Vec::new()
                },
            };
            let (state_hash, resource_usage, fee_rates) =
                apply(context, last_header_app_hash, &entries, &native)?;
            let item = BlockEvidence {
                height,
                consensus_time,
                block_hash: id(&block.block_hash_hex)?,
                block_file_sha256: id(&block.block_file_sha256)?,
                commit_file_sha256: id(&block.commit_file_sha256)?,
                data_hash: id(&block.native_data_hash_hex)?,
                validator_hash: id(&block.native_validators_hash_hex)?,
                result_hash: id(&block.native_post_results_hash_hex)?,
                state_hash,
                resource_usage: resource_usage.terms(),
                fee_rates,
            };
            work.add(&ReplayWork {
                native_files: 2 + u64::from(block.validator_bytes > 0),
                native_bytes: block
                    .block_bytes
                    .checked_add(block.commit_bytes)
                    .and_then(|bytes| bytes.checked_add(block.validator_bytes))
                    .ok_or(ReplayError::Evidence)?,
                native_commits: block.commits_verified,
                checkpoints: 1,
                history_counters_complete: true,
                entry_bytes: bytes as u64,
                ..Default::default()
            })?;
            evidence.push(item);
            prefix = block.prefix;
        }
        let complete: Complete = child.frame_json(3)?;
        if complete.schema != "cec-native-observer-complete-v2"
            || complete.verified_height != end_height
        {
            return Err(ReplayError::Evidence);
        }
        child.finish()?;
        work.history_counters_complete = true;
        Ok(CompletedBatch {
            prefix,
            evidence,
            work: work.clone(),
            last_header_app_hash,
            canonical_participation: observations,
        })
    })();
    result.map_err(|source| ReplayError::Observed {
        source: Box::new(source),
        work,
    })
}

fn retain_replay_headers(rows: &mut Vec<BlockEvidence>, batch: Vec<BlockEvidence>, bounded: bool) {
    if bounded {
        for row in batch {
            if rows.len() == 2 {
                rows.remove(0);
            }
            rows.push(row);
        }
    } else {
        rows.extend(batch);
    }
}

pub struct VerifiedReplay {
    // Current V2 authority retains two header DATA rows; older exact facts are
    // point-read from its genesis-rederived native selection.
    bounded_current: bool,
    canonical_participation: Option<Vec<CanonicalParticipation>>,
    ledger: Ledger,
    native_tip: Id,
    engine_genesis_sha256: Id,
    blocks: Vec<BlockEvidence>,
    genesis_state_hash: Id,
    prefix: NativePrefix,
    work: ReplayWork,
}

/// A live ABCI genesis may supply the same independently pinned signed history
/// to every retained V2 replay mode without replacing its RPC evidence source. An
/// already selected, different offline source is never a fallback candidate.
fn retained_history_genesis(
    genesis: &ApplicationGenesis,
    engine: &Path,
    blocks: &Path,
) -> Result<Option<ApplicationGenesis>, ReplayError> {
    let expected = crate::genesis::retained_native_history_path(genesis, engine)
        .map_err(|_| ReplayError::Evidence)?;
    if !genesis
        .ledger()
        .descriptor()
        .dpos_b10_retained_frontier_local()
        || blocks != expected
    {
        return Err(ReplayError::Evidence);
    }
    if genesis.ledger().evidence_history_matches(blocks) {
        return Ok(None);
    }
    // This opaque derivation requires this exact ledger's authenticated live
    // verifier. In particular it refuses a crossed offline history binding.
    let replay = genesis.ledger().replay_history_verifier(blocks)?;
    genesis.ledger().check_replay_history_verifier(&replay)?;
    let (history, _) = genesis
        .for_component_history(engine, blocks)
        .map_err(|_| ReplayError::Evidence)?;
    Ok(Some(history))
}

/// A signed terminal block and the application result derived by complete
/// verified execution. H's header authenticates the ordinary H-1 application
/// state. The terminal H result has no H+1 header and is never described as an
/// ordinary follow-on-authenticated checkpoint.
///
/// There is no decoded-record or RPC-root constructor. The only constructor
/// borrows an independently verified full replay whose final execution records
/// the exact terminal block in authenticated application state.
pub struct VerifiedTerminalReplay<'a> {
    replay: &'a VerifiedReplay,
    halt: cec_ledger::staking::TerminalHalt,
    last_ordinary_height: u64,
    last_ordinary_state_hash: Id,
}
impl VerifiedTerminalReplay<'_> {
    pub fn halt(&self) -> cec_ledger::staking::TerminalHalt {
        self.halt
    }
    /// State authenticated by the signed terminal header, separately from H's
    /// derived result. At terminal H=1 this is the independently checked genesis.
    pub fn last_ordinary_state(&self) -> (u64, Id) {
        (self.last_ordinary_height, self.last_ordinary_state_hash)
    }
    /// The pinned native verifier authenticated this exact block and commit.
    pub fn signed_terminal_block(&self) -> &BlockEvidence {
        // The constructor requires the final signed block to exist.
        self.replay.blocks.last().unwrap()
    }
    pub fn derived_ledger(&self) -> &Ledger {
        &self.replay.ledger
    }
    pub fn blocks(&self) -> &[BlockEvidence] {
        self.replay.blocks()
    }
    pub fn engine_genesis_sha256(&self) -> Id {
        self.replay.engine_genesis_sha256
    }
    pub fn work(&self) -> &ReplayWork {
        &self.replay.work
    }
}
impl VerifiedReplay {
    /// Full oracle: genuine genesis and every native/CEC checkpoint. Each child
    /// performs a finite streamed turn; there is no arbitrary lifetime cap.
    pub fn replay(
        genesis: &ApplicationGenesis,
        helper: &Path,
        engine_genesis_file: &Path,
        blocks_directory: &Path,
        end_height: u64,
    ) -> Result<Self, ReplayError> {
        Self::replay_until(
            genesis,
            helper,
            engine_genesis_file,
            blocks_directory,
            end_height,
            Instant::now() + DEFAULT_NATIVE_WAIT,
        )
    }
    /// Replay with one absolute observer deadline shared by every streamed
    /// batch, executable inspection and owned-child wait. Callers can include
    /// prior download/poll time without renewing the observer allowance.
    pub fn replay_until(
        genesis: &ApplicationGenesis,
        helper: &Path,
        engine_genesis_file: &Path,
        blocks_directory: &Path,
        end_height: u64,
        deadline: Instant,
    ) -> Result<Self, ReplayError> {
        Self::replay_until_mode(
            genesis,
            helper,
            engine_genesis_file,
            blocks_directory,
            end_height,
            deadline,
            false,
            false,
        )
    }
    /// A read-only full replay carrying opt-in canonical LastCommit facts from
    /// the same verified native frames. No public decoded-facts constructor.
    pub(crate) fn replay_participation_until(
        genesis: &ApplicationGenesis,
        helper: &Path,
        engine_genesis_file: &Path,
        blocks_directory: &Path,
        end_height: u64,
        deadline: Instant,
    ) -> Result<Self, ReplayError> {
        if end_height > crate::participation::MAX_OBSERVATION_DUTIES {
            return Err(ReplayError::Evidence);
        }
        Self::replay_until_mode(
            genesis,
            helper,
            engine_genesis_file,
            blocks_directory,
            end_height,
            deadline,
            true,
            false,
        )
    }
    /// Full genuine genesis verification with bounded current V2 resident DATA.
    /// No selected root is loaded from disk; immutable objects may be reused.
    pub(crate) fn replay_current_until(
        genesis: &ApplicationGenesis,
        helper: &Path,
        engine: &Path,
        blocks: &Path,
        end_height: u64,
        deadline: Instant,
    ) -> Result<Self, ReplayError> {
        if !genesis
            .ledger()
            .descriptor()
            .dpos_b10_retained_frontier_local()
        {
            return Err(ReplayError::Evidence);
        }
        Self::replay_until_mode(
            genesis, helper, engine, blocks, end_height, deadline, false, true,
        )
    }
    fn replay_until_mode(
        genesis: &ApplicationGenesis,
        helper: &Path,
        engine_genesis_file: &Path,
        blocks_directory: &Path,
        end_height: u64,
        deadline: Instant,
        participation: bool,
        bounded_current: bool,
    ) -> Result<Self, ReplayError> {
        if end_height == 0 || end_height > i64::MAX as u64 {
            return Err(ReplayError::Evidence);
        }
        let history = if genesis
            .ledger()
            .descriptor()
            .dpos_b10_retained_frontier_local()
        {
            retained_history_genesis(genesis, engine_genesis_file, blocks_directory)?
        } else {
            None
        };
        let genesis = history.as_ref().unwrap_or(genesis);
        let crypto = genesis.crypto();
        let before = crypto.verification_stats();
        let cancel = Arc::new(AtomicBool::new(false));
        let mut ledger = genesis.ledger().clone();
        if bounded_current {
            if participation || !ledger.descriptor().dpos_b10_retained_frontier_local() {
                return Err(ReplayError::Evidence);
            }
            let root = crate::genesis::retained_configured_root(engine_genesis_file)
                .map_err(|_| ReplayError::Evidence)?;
            let expected =
                crate::genesis::retained_native_history_path(genesis, engine_genesis_file)
                    .map_err(|_| ReplayError::Evidence)?;
            if blocks_directory != expected || !ledger.evidence_history_matches(blocks_directory) {
                return Err(ReplayError::Evidence);
            }
            let directory = root.join("public/staking/native-current-reader-v2");
            let budget = cec_store::native_history_reconstruction_budget(
                &ledger,
                &directory,
                crate::cli::operational_entry_writer_limits(),
            )
            .map_err(|_| ReplayError::ProtectedState)?;
            ledger.enable_native_history(&directory, Some(budget))?;
        }
        let mut blocks = Vec::new();
        let mut observations = participation.then(Vec::new);
        let mut prefix: Option<NativePrefix> = None;
        let mut work = ReplayWork {
            history_counters_complete: true,
            ..Default::default()
        };
        while ledger.height() < end_height {
            let target = ledger
                .height()
                .checked_add(MAX_REPLAY_BATCH)
                .unwrap_or(end_height)
                .min(end_height);
            let batch = replay_batch_participation_controlled(
                genesis,
                helper,
                engine_genesis_file,
                blocks_directory,
                prefix.as_ref(),
                target,
                cancel.clone(),
                deadline,
                participation,
                |context, app_hash, entries, native| {
                    if app_hash != ledger.state_hash() {
                        return Err(ReplayError::Evidence);
                    }
                    // The original signed prefix uses the original encoded
                    // ledger. Only its exact retained anchor can arm successor
                    // operational state; attaching DATA never changes H3826.
                    if let Some(extension) = genesis
                        .operational_extension()
                        .and_then(|e| e.for_activation_height(context.height))
                    {
                        let anchor = extension.anchor();
                        if context.height == anchor.height
                            && (context.engine_hash != Some(anchor.block_hash)
                                || app_hash != anchor.header_app_hash)
                        {
                            return Err(ReplayError::Evidence);
                        }
                    }
                    check_staking_authority(ledger.staking(), context.height, native)?;
                    let prepared = if ledger.staking().is_some() {
                        ledger.prepare_with_native_context(&crypto, context, entries, native)?
                    } else {
                        ledger.prepare_with_context(&crypto, context, entries)?
                    };
                    ledger.activate(&prepared)?;
                    if let Some(extension) = genesis
                        .operational_extension()
                        .and_then(|e| e.for_activation_height(ledger.height()))
                    {
                        ledger.arm_operational_extension(extension)?;
                    }
                    Ok((
                        ledger.state_hash(),
                        prepared.resource_usage(),
                        prepared.fee_rates().to_vec(),
                    ))
                },
            )?;
            work.add(&batch.work)?;
            if let Some(rows) = &mut observations {
                rows.extend(batch.canonical_participation.ok_or(ReplayError::Evidence)?);
            }
            retain_replay_headers(&mut blocks, batch.evidence, bounded_current);
            prefix = Some(batch.prefix);
        }
        let after = crypto.verification_stats();
        work.proof_checks = after
            .proof_checks
            .checked_sub(before.proof_checks)
            .ok_or(ReplayError::Evidence)?;
        work.authorization_checks = after
            .authorization_checks
            .checked_sub(before.authorization_checks)
            .ok_or(ReplayError::Evidence)?;
        let prefix = prefix.ok_or(ReplayError::Evidence)?;
        Ok(Self {
            bounded_current,
            canonical_participation: observations,
            native_tip: prefix.block_hash()?,
            ledger,
            engine_genesis_sha256: genesis.engine_sha256(),
            blocks,
            genesis_state_hash: genesis.ledger().state_hash(),
            prefix,
            work,
        })
    }
    pub(crate) fn checkpoint(
        &self,
        height: u64,
    ) -> Result<(Id, Option<ConsensusTime>, Id), ReplayError> {
        if self.bounded_current {
            return Ok(self.ledger.native_checkpoint_checked(height)?);
        }
        let block = self
            .blocks
            .iter()
            .find(|b| b.height == height)
            .ok_or(ReplayError::Evidence)?;
        Ok((block.block_hash, block.consensus_time, block.state_hash))
    }
    pub(crate) fn current_header_rows(&self) -> usize {
        self.blocks.len()
    }
    pub fn ledger(&self) -> &Ledger {
        &self.ledger
    }
    /// Classify a completed full replay as terminal without another verifier
    /// execution or an invented H+1 block. The halt record is authoritative only
    /// because this replay reconstructed it from independently signed history.
    pub fn terminal_history(&self) -> Result<VerifiedTerminalReplay<'_>, ReplayError> {
        let halt = self
            .ledger
            .staking()
            .and_then(|staking| staking.terminal_halt())
            .ok_or(ReplayError::Evidence)?;
        let signed = self.blocks.last().ok_or(ReplayError::Evidence)?;
        if halt.height != self.ledger.height()
            || halt.height != signed.height
            || halt.block != signed.block_hash
            || halt.block != self.native_tip
            || self.ledger.block_context().engine_hash != Some(halt.block)
            || signed.state_hash != self.ledger.state_hash()
            || self.prefix.height != halt.height
            || self.prefix.block_hash()? != halt.block
        {
            return Err(ReplayError::Evidence);
        }
        let last_ordinary_height = halt.height.checked_sub(1).ok_or(ReplayError::Evidence)?;
        let last_ordinary_state_hash = if last_ordinary_height == 0 {
            self.genesis_state_hash
        } else {
            let ordinary = self
                .blocks
                .iter()
                .rev()
                .nth(1)
                .ok_or(ReplayError::Evidence)?;
            if ordinary.height != last_ordinary_height {
                return Err(ReplayError::Evidence);
            }
            ordinary.state_hash
        };
        Ok(VerifiedTerminalReplay {
            replay: self,
            halt,
            last_ordinary_height,
            last_ordinary_state_hash,
        })
    }
    /// Local qualification continuation from an already authenticated immutable
    /// prefix. The same native signature, identity, time and CEC evaluator gates
    /// apply to every new height; a caller supplies no ledger or prefix bytes.
    #[cfg(any(test, feature = "local-fault-tests"))]
    pub fn qualification_extend_until(
        &self,
        genesis: &ApplicationGenesis,
        helper: &Path,
        engine_genesis_file: &Path,
        blocks_directory: &Path,
        end_height: u64,
        deadline: Instant,
    ) -> Result<Self, ReplayError> {
        self.extend_until(
            genesis,
            helper,
            engine_genesis_file,
            blocks_directory,
            end_height,
            deadline,
        )
    }
    /// Authenticate exactly the next signed native header and its CEC input.
    /// The returned F+1 block binds this replay's immutable F application hash;
    /// the accounting snapshot exposed by `self` remains at F.
    pub fn verify_follow_on_until(
        &self,
        genesis: &ApplicationGenesis,
        helper: &Path,
        engine_genesis_file: &Path,
        blocks_directory: &Path,
        deadline: Instant,
    ) -> Result<BlockEvidence, ReplayError> {
        let extended = self.verified_follow_on(
            genesis,
            helper,
            engine_genesis_file,
            blocks_directory,
            deadline,
        )?;
        extended.blocks.last().cloned().ok_or(ReplayError::Evidence)
    }

    /// The S01 host may serve at the signed successor of the finalized cut.
    /// Reuse that one-block execution to check the reviewed registry inputs.
    pub(crate) fn verify_operator_follow_on_until(
        &self,
        genesis: &ApplicationGenesis,
        helper: &Path,
        engine_genesis_file: &Path,
        blocks_directory: &Path,
        deadline: Instant,
    ) -> Result<(BlockEvidence, bool), ReplayError> {
        if !self.ledger.descriptor().dpos_s01_candidate() {
            return Err(ReplayError::Evidence);
        }
        let extended = self.verified_follow_on(
            genesis,
            helper,
            engine_genesis_file,
            blocks_directory,
            deadline,
        )?;
        fn admin_rows(
            state: &cec_ledger::staking::State,
        ) -> impl Iterator<Item = (&Id, u64, &Id, &str)> {
            state.candidates().map(|(pool, row)| {
                (
                    pool,
                    row.sequence,
                    &row.origin.operator,
                    row.metadata.as_str(),
                )
            })
        }
        let previous = self.ledger.staking().ok_or(ReplayError::Evidence)?;
        let successor = extended.ledger.staking().ok_or(ReplayError::Evidence)?;
        let unchanged = admin_rows(previous).eq(admin_rows(successor));
        let block = extended
            .blocks
            .last()
            .cloned()
            .ok_or(ReplayError::Evidence)?;
        Ok((block, unchanged))
    }

    fn verified_follow_on(
        &self,
        genesis: &ApplicationGenesis,
        helper: &Path,
        engine_genesis_file: &Path,
        blocks_directory: &Path,
        deadline: Instant,
    ) -> Result<Self, ReplayError> {
        if self
            .ledger
            .staking()
            .is_some_and(|staking| staking.terminal_halt().is_some())
        {
            return Err(ReplayError::Halted);
        }
        let target = self
            .ledger
            .height()
            .checked_add(1)
            .ok_or(ReplayError::Evidence)?;
        let extended = self.extend_until(
            genesis,
            helper,
            engine_genesis_file,
            blocks_directory,
            target,
            deadline,
        )?;
        let block = extended.blocks.last().ok_or(ReplayError::Evidence)?;
        if block.height != target {
            return Err(ReplayError::Evidence);
        }
        Ok(extended)
    }

    /// Opt in only to the single F+1 frame of an already verified S01 replay.
    /// The caller checks the F+1 block against its independently selected anchor.
    pub(crate) fn operator_participation_until(
        &self,
        genesis: &ApplicationGenesis,
        helper: &Path,
        engine_genesis_file: &Path,
        blocks_directory: &Path,
        deadline: Instant,
    ) -> Result<(BlockEvidence, CanonicalParticipation), ReplayError> {
        if !self.ledger.descriptor().dpos_s01_candidate() || genesis.native_executable().is_none() {
            return Err(ReplayError::Evidence);
        }
        let target = self
            .ledger
            .height()
            .checked_add(1)
            .ok_or(ReplayError::Evidence)?;
        let extended = self.extend_until_mode(
            genesis,
            helper,
            engine_genesis_file,
            blocks_directory,
            target,
            deadline,
            true,
        )?;
        let block = extended
            .tip_evidence()
            .ok_or(ReplayError::Evidence)?
            .clone();
        let mut facts = extended
            .canonical_participation
            .ok_or(ReplayError::Evidence)?;
        if block.height != target || facts.len() != 1 {
            return Err(ReplayError::Evidence);
        }
        Ok((block, facts.pop().ok_or(ReplayError::Evidence)?))
    }
    /// NAM current-client trust uses the authenticated native timestamp without
    /// injecting a consensus/economic clock into the nonstaking ledger. Existing
    /// full/suffix replay already enforces genesis keys and equal voting power
    /// for every nonstaking current/next authority set; reuse that verification.
    #[cfg(feature = "pndr-local-network-candidate")]
    pub(crate) fn verify_nam_follow_on_until(
        &self,
        genesis: &ApplicationGenesis,
        helper: &Path,
        engine_genesis_file: &Path,
        blocks_directory: &Path,
        deadline: Instant,
    ) -> Result<BlockEvidence, ReplayError> {
        if genesis.ledger().staking().is_some()
            || genesis.native_power_mode() != NativePowerMode::Fixed
        {
            return Err(ReplayError::Evidence);
        }
        let target = self
            .ledger
            .height()
            .checked_add(1)
            .ok_or(ReplayError::Evidence)?;
        let extended = self.extend_until(
            genesis,
            helper,
            engine_genesis_file,
            blocks_directory,
            target,
            deadline,
        )?;
        let mut block = extended.blocks.last().ok_or(ReplayError::Evidence)?.clone();
        if block.height != target {
            return Err(ReplayError::Evidence);
        }
        let time = extended.prefix.consensus_time();
        time.validate().map_err(|_| ReplayError::Evidence)?;
        block.consensus_time = Some(time);
        Ok(block)
    }
    pub(crate) fn extend_until(
        &self,
        genesis: &ApplicationGenesis,
        helper: &Path,
        engine_genesis_file: &Path,
        blocks_directory: &Path,
        end_height: u64,
        deadline: Instant,
    ) -> Result<Self, ReplayError> {
        self.extend_until_mode(
            genesis,
            helper,
            engine_genesis_file,
            blocks_directory,
            end_height,
            deadline,
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn extend_until_mode(
        &self,
        genesis: &ApplicationGenesis,
        helper: &Path,
        engine_genesis_file: &Path,
        blocks_directory: &Path,
        end_height: u64,
        deadline: Instant,
        one_duty: bool,
    ) -> Result<Self, ReplayError> {
        if end_height > self.ledger.height()
            && self
                .ledger
                .staking()
                .is_some_and(|staking| staking.terminal_halt().is_some())
        {
            return Err(ReplayError::Halted);
        }
        if self.engine_genesis_sha256 != genesis.engine_sha256()
            || self.genesis_state_hash != genesis.ledger().state_hash()
            || self.ledger.context() != genesis.ledger().context()
            || self.ledger.genesis_hash() != genesis.ledger().genesis_hash()
            || self.prefix.height() != self.ledger.height()
            || self.prefix.block_hash()? != self.native_tip
            || end_height < self.ledger.height()
            || end_height > i64::MAX as u64
            || Instant::now() >= deadline
        {
            return Err(ReplayError::Evidence);
        }
        let history = if self.ledger.descriptor().dpos_b10_retained_frontier_local() {
            retained_history_genesis(genesis, engine_genesis_file, blocks_directory)?
        } else {
            None
        };
        let genesis = history.as_ref().unwrap_or(genesis);
        let crypto = genesis.crypto();
        let before = crypto.verification_stats();
        let cancel = Arc::new(AtomicBool::new(false));
        let mut ledger = self.ledger.clone();
        if let Some(extension) = genesis.operational_extension() {
            ledger = ledger.with_operational_extension(extension.clone())?;
            if let Some(extension) = extension.for_activation_height(ledger.height()) {
                let anchor = extension.anchor();
                if self.prefix.block_hash()? != anchor.block_hash
                    || ledger.state_hash() != anchor.state_hash
                {
                    return Err(ReplayError::Evidence);
                }
                ledger.arm_operational_extension(extension)?;
            }
        } else if ledger.operational_extension().is_some() {
            return Err(ReplayError::Evidence);
        }
        let mut blocks = self.blocks.clone();
        let mut observations = if one_duty {
            Some(Vec::new())
        } else {
            self.canonical_participation.clone()
        };
        let participation = observations.is_some();
        if participation
            && !one_duty
            && end_height > crate::participation::MAX_OBSERVATION_DUTIES + 1
        {
            return Err(ReplayError::Evidence);
        }
        let mut prefix = self.prefix.clone();
        let mut work = ReplayWork {
            history_counters_complete: true,
            ..Default::default()
        };
        while ledger.height() < end_height {
            let target = ledger
                .height()
                .checked_add(MAX_REPLAY_BATCH)
                .unwrap_or(end_height)
                .min(end_height);
            let batch = replay_batch_participation_controlled(
                genesis,
                helper,
                engine_genesis_file,
                blocks_directory,
                Some(&prefix),
                target,
                cancel.clone(),
                deadline,
                participation,
                |context, app_hash, entries, native| {
                    if app_hash != ledger.state_hash() {
                        return Err(ReplayError::Evidence);
                    }
                    // The original signed prefix uses the original encoded
                    // ledger. Only its exact retained anchor can arm successor
                    // operational state; attaching DATA never changes H3826.
                    if let Some(extension) = genesis
                        .operational_extension()
                        .and_then(|e| e.for_activation_height(context.height))
                    {
                        let anchor = extension.anchor();
                        if context.height == anchor.height
                            && (context.engine_hash != Some(anchor.block_hash)
                                || app_hash != anchor.header_app_hash)
                        {
                            return Err(ReplayError::Evidence);
                        }
                    }
                    check_staking_authority(ledger.staking(), context.height, native)?;
                    let prepared = if ledger.staking().is_some() {
                        ledger.prepare_with_native_context(&crypto, context, entries, native)?
                    } else {
                        ledger.prepare_with_context(&crypto, context, entries)?
                    };
                    ledger.activate(&prepared)?;
                    if let Some(extension) = genesis
                        .operational_extension()
                        .and_then(|e| e.for_activation_height(ledger.height()))
                    {
                        ledger.arm_operational_extension(extension)?;
                    }
                    Ok((
                        ledger.state_hash(),
                        prepared.resource_usage(),
                        prepared.fee_rates().to_vec(),
                    ))
                },
            )?;
            work.add(&batch.work)?;
            if let Some(rows) = &mut observations {
                rows.extend(batch.canonical_participation.ok_or(ReplayError::Evidence)?);
            }
            retain_replay_headers(&mut blocks, batch.evidence, self.bounded_current);
            prefix = batch.prefix;
        }
        let after = crypto.verification_stats();
        work.proof_checks = after
            .proof_checks
            .checked_sub(before.proof_checks)
            .ok_or(ReplayError::Evidence)?;
        work.authorization_checks = after
            .authorization_checks
            .checked_sub(before.authorization_checks)
            .ok_or(ReplayError::Evidence)?;
        Ok(Self {
            bounded_current: self.bounded_current,
            canonical_participation: observations,
            native_tip: prefix.block_hash()?,
            ledger,
            engine_genesis_sha256: self.engine_genesis_sha256,
            blocks,
            genesis_state_hash: self.genesis_state_hash,
            prefix,
            work,
        })
    }
    pub(crate) fn into_full_ledger(self) -> Ledger {
        self.ledger
    }
    /// Staking timestamp from the independently signed native header.
    pub fn consensus_time(&self) -> Option<ConsensusTime> {
        self.ledger
            .staking()
            .is_some()
            .then(|| self.prefix.consensus_time())
    }
    pub fn native_tip(&self) -> Id {
        self.native_tip
    }
    /// The authenticated evidence for this replay's own tip. Works for both
    /// full replay and compact current replay, which retain the tip row.
    pub fn tip_evidence(&self) -> Option<&BlockEvidence> {
        self.blocks
            .last()
            .filter(|row| row.height == self.ledger.height() && row.block_hash == self.native_tip)
    }
    pub fn engine_genesis_sha256(&self) -> Id {
        self.engine_genesis_sha256
    }
    pub fn blocks(&self) -> &[BlockEvidence] {
        assert!(
            !self.bounded_current,
            "current authority uses checked checkpoint points; full history requires explicit full replay"
        );
        &self.blocks
    }
    pub fn genesis_state_hash(&self) -> Id {
        self.genesis_state_hash
    }
    pub fn work(&self) -> &ReplayWork {
        &self.work
    }
    pub(crate) fn canonical_participation(&self) -> Option<&[CanonicalParticipation]> {
        self.canonical_participation.as_deref()
    }
    pub(crate) fn prefix(&self) -> &NativePrefix {
        &self.prefix
    }
}

#[cfg(test)]
mod accounting_tests {
    use super::*;
    #[test]
    fn bounded_current_headers_keep_two_and_full_oracle_keeps_complete_order() {
        let row = |height| BlockEvidence {
            height,
            consensus_time: None,
            block_hash: [0; 32],
            block_file_sha256: [0; 32],
            commit_file_sha256: [0; 32],
            data_hash: [0; 32],
            validator_hash: [0; 32],
            result_hash: [0; 32],
            state_hash: [0; 32],
            resource_usage: [0; 7],
            fee_rates: vec![],
        };
        let mut current = Vec::new();
        let mut full = Vec::new();
        for chunk in 0..6 {
            let first = chunk * MAX_REPLAY_BATCH + 1;
            let last = (chunk + 1) * MAX_REPLAY_BATCH;
            retain_replay_headers(&mut current, (first..=last).map(row).collect(), true);
            retain_replay_headers(&mut full, (first..=last).map(row).collect(), false);
            assert_eq!(current.len(), 2);
            assert_eq!((current[0].height, current[1].height), (last - 1, last));
            assert_eq!(full.len() as u64, last);
        }
        assert_eq!(full.first().unwrap().height, 1);
    }
    #[test]
    fn candidate_unknown_io_stays_separate_from_known_work() {
        let mut summary = TreeWorkSummary::default();
        summary
            .record(Some(cec_crypto::tree_pages::TreePageWork {
                pages_read: 3,
                bytes_read: 123,
                ..Default::default()
            }))
            .unwrap();
        summary.record(None).unwrap();
        summary
            .record(Some(cec_crypto::tree_pages::TreePageWork {
                pages_written: 2,
                bytes_written: 80,
                ..Default::default()
            }))
            .unwrap();
        assert_eq!((summary.attempts, summary.unknown_attempts), (3, 1));
        assert_eq!(
            (summary.known.pages_read, summary.known.bytes_read),
            (3, 123)
        );
        assert_eq!(
            (summary.known.pages_written, summary.known.bytes_written),
            (2, 80)
        );
    }
    #[test]
    fn accounting_overflow_refuses_without_partial_counter_update() {
        let mut summary = TreeWorkSummary {
            known: cec_crypto::tree_pages::TreePageWork {
                bytes_read: u64::MAX,
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(
            summary
                .record(Some(cec_crypto::tree_pages::TreePageWork {
                    bytes_read: 1,
                    ..Default::default()
                }))
                .is_err()
        );
        assert_eq!(summary.known.bytes_read, u64::MAX);
        assert_eq!(summary.attempts, 0);
    }
    #[test]
    fn executable_reads_are_not_relabelled_as_history_or_proofs() {
        let mut work = ReplayWork {
            history_counters_complete: true,
            ..Default::default()
        };
        work.add(&ReplayWork {
            verifier_pin_files: 1,
            verifier_pin_bytes: 17,
            verifier_pin_ns: 200,
            history_counters_complete: true,
            ..Default::default()
        })
        .unwrap();
        assert_eq!((work.verifier_pin_files, work.verifier_pin_bytes), (1, 17));
        assert_eq!(
            (work.native_files, work.native_bytes, work.proof_checks),
            (0, 0, 0)
        );
        assert_eq!(
            work.crypto_counter_scope,
            CryptoCounterScope::SharedInstanceInterval
        );
        work.add(&ReplayWork::default()).unwrap();
        assert!(!work.history_counters_complete);
    }
}

#[cfg(test)]
#[path = "s07_p12_observer_tests.rs"]
mod s07_p12_observer_tests;

#[cfg(test)]
mod dpos_native_input_tests {
    use super::*;
    #[test]
    fn s06_keyed_full_width_vectors_preserve_inactive_slot_and_refuse_reentry() {
        let keys = (1..=4).map(|n| [n; 32]).collect::<BTreeSet<_>>();
        // Deliberately unsorted economic input. Position is always assigned by
        // the authenticated original consensus key, including a middle removal.
        let active = vec![
            NativePower {
                consensus: [4; 32],
                power: 40,
            },
            NativePower {
                consensus: [1; 32],
                power: 10,
            },
            NativePower {
                consensus: [3; 32],
                power: 30,
            },
        ];
        let full = full_width_powers(&keys, &active, NativePowerMode::S06Subset).unwrap();
        assert_eq!(full, vec![10, 0, 30, 40]);
        let mapped = native_powers(&keys, &full, NativePowerMode::S06Subset).unwrap();
        assert_eq!(
            mapped
                .iter()
                .map(|p| (p.consensus, p.power))
                .collect::<Vec<_>>(),
            vec![([1; 32], 10), ([3; 32], 30), ([4; 32], 40)]
        );
        assert!(full_width_powers(&keys, &active, NativePowerMode::Fixed).is_err());
        assert!(native_powers(&keys, &full, NativePowerMode::Fixed).is_err());
        assert!(
            check_power_transition(
                &[10, 20, 30, 40],
                &full,
                4,
                NativePowerMode::S06Subset,
                false
            )
            .is_ok()
        );
        assert!(check_power_transition(&full, &full, 4, NativePowerMode::S06Subset, false).is_ok());
        for next in [
            vec![10, 20, 30, 40],
            vec![10, 20, 0, 40],
            vec![0, 0, 30, 40],
            vec![0; 4],
            vec![10, 30, 40],
        ] {
            assert!(
                check_power_transition(&full, &next, 4, NativePowerMode::S06Subset, false).is_err()
            );
        }
        assert!(check_power_transition(&full, &full, 4, NativePowerMode::S06Subset, true).is_err());
        let mut wrong = active.clone();
        wrong[0].consensus = [8; 32];
        assert!(full_width_powers(&keys, &wrong, NativePowerMode::S06Subset).is_err());
        let mut duplicate = active.clone();
        duplicate.push(active[0].clone());
        assert!(full_width_powers(&keys, &duplicate, NativePowerMode::S06Subset).is_err());
        assert!(native_powers(&keys, &[10, 30, 40], NativePowerMode::S06Subset).is_err());
    }

    #[test]
    fn s07_nonempty_subsets_preserve_full_width_and_s06_fixed_refusals() {
        let keys = (1..=4).map(|n| [n; 32]).collect::<BTreeSet<_>>();
        for active in 0..=4 {
            let powers = (0..4)
                .map(|slot| if slot < active { 10 } else { 0 })
                .collect::<Vec<_>>();
            assert_eq!(
                check_power_vector(&powers, 4, NativePowerMode::S07Evidence).is_ok(),
                active > 0
            );
            assert_eq!(
                check_power_vector(&powers, 4, NativePowerMode::S06Subset).is_ok(),
                active >= 3
            );
            assert_eq!(
                check_power_vector(&powers, 4, NativePowerMode::Fixed).is_ok(),
                active == 4
            );
            if active == 0 {
                continue;
            }
            let keyed = native_powers(&keys, &powers, NativePowerMode::S07Evidence).unwrap();
            assert_eq!(keyed.len(), active);
            assert_eq!(
                full_width_powers(&keys, &keyed, NativePowerMode::S07Evidence).unwrap(),
                powers
            );
            assert_eq!(
                check_power_transition(&powers, &powers, 4, NativePowerMode::S07Evidence, true)
                    .is_ok(),
                active == 4
            );
        }
        // Other fixed consumers keep their exact roster, including singleton
        // fixed profiles. S07 never turns its original four slots into one slot.
        assert!(check_power_vector(&[10], 1, NativePowerMode::Fixed).is_ok());
        assert!(check_power_vector(&[10], 1, NativePowerMode::S07Evidence).is_err());
        for powers in [vec![10, 20], vec![0; 4], vec![u64::MAX, 1, 1, 1]] {
            assert!(check_power_vector(&powers, 4, NativePowerMode::S07Evidence).is_err());
        }
        let two = [10, 0, 30, 0];
        let singleton = [0, 0, 30, 0];
        assert!(
            check_power_transition(&two, &singleton, 4, NativePowerMode::S07Evidence, false)
                .is_ok()
        );
        for next in [[10, 0, 30, 0], [0, 10, 0, 0], [0; 4]] {
            assert!(
                check_power_transition(&singleton, &next, 4, NativePowerMode::S07Evidence, false)
                    .is_err()
            );
        }
        let keyed = vec![NativePower {
            consensus: [3; 32],
            power: 30,
        }];
        assert_eq!(
            full_width_powers(&keys, &keyed, NativePowerMode::S07Evidence).unwrap(),
            singleton
        );
        let foreign = vec![NativePower {
            consensus: [9; 32],
            power: 30,
        }];
        assert!(full_width_powers(&keys, &foreign, NativePowerMode::S07Evidence).is_err());
        assert!(
            full_width_powers(
                &keys,
                &[keyed[0].clone(), keyed[0].clone()],
                NativePowerMode::S07Evidence
            )
            .is_err()
        );
    }

    fn opaque() -> NativeEvidence {
        NativeEvidence {
            identity_hex: hex::encode([1; 32]),
            validator_hex: None,
            offense_height: 2,
            offense_seconds: 99,
            offense_nanos: 1,
            finalized_height: 3,
            finalized_seconds: 100,
            finalized_nanos: 1,
            kind: 0,
            verification: None,
        }
    }
    #[test]
    fn s07_stream_verdict_data_never_changes_opaque_observations() {
        let context = BlockContext {
            height: 3,
            engine_hash: Some([2; 32]),
            time: Some(ConsensusTime {
                seconds: 100,
                nanos: 1,
            }),
        };
        let expected = opaque().checked(context, false).unwrap();
        // Suffix verification can lack earlier history. Its disposition is DATA
        // and cannot change the input sent to the ledger's complete verifier.
        for disposition in ["verified-attributable", "unresolved"] {
            let mut row = opaque();
            row.verification = Some(serde_json::json!({
                "schema": "cec-native-evidence-verdict-v1",
                "disposition": disposition,
            }));
            assert_eq!(row.checked(context, true).unwrap(), expected);
            let mut legacy = opaque();
            legacy.verification = Some(serde_json::json!({
                "schema": "cec-native-evidence-verdict-v1",
                "disposition": disposition,
            }));
            assert!(legacy.checked(context, false).is_err());
        }
        let mut unknown = opaque();
        unknown.verification = Some(serde_json::json!({"schema": "future-evidence"}));
        assert!(unknown.checked(context, true).is_err());
    }

    #[test]
    fn opaque_native_evidence_preserves_hold_and_refuses_substituted_finality() {
        let context = BlockContext {
            height: 3,
            engine_hash: Some([2; 32]),
            time: Some(ConsensusTime {
                seconds: 100,
                nanos: 1,
            }),
        };
        let checked = opaque().checked(context, false).unwrap();
        assert_eq!(checked.identity, [1; 32]);
        assert_eq!(checked.validator, None);
        assert_eq!((checked.offense_height, checked.finalized_height), (2, 3));
        for changed in [0, 1, 2, 3] {
            let mut evidence = opaque();
            match changed {
                0 => evidence.finalized_height += 1,
                1 => evidence.finalized_seconds += 1,
                2 => evidence.offense_height = 4,
                _ => evidence.validator_hex = Some(hex::encode([3; 32])),
            }
            assert!(evidence.checked(context, false).is_err());
        }
        assert!(
            opaque()
                .checked(
                    BlockContext {
                        time: None,
                        ..context
                    },
                    false
                )
                .is_err()
        );
    }
}

#[cfg(all(test, feature = "pndr-local-network-candidate"))]
#[test]
fn s18_initial_handshake_routes_keep_public_transport_in_one_authenticated_root() {
    use cec_core::pndr_swaps_s18_binding::ROUTES;
    for route in ROUTES {
        let engine = Path::new(route.root).join("native/engine-genesis.json");
        assert_eq!(
            s18_initial_native_path(route, &engine).unwrap(),
            Path::new(route.root).join("native")
        );
        assert_eq!(s18_initial_route_for_engine(&engine).unwrap(), route);
        for other in ROUTES.into_iter().filter(|other| *other != route) {
            assert!(s18_initial_native_path(other, &engine).is_err());
        }
        for engine in [
            std::path::PathBuf::from(format!("{}/native/./engine-genesis.json", route.root)),
            std::path::PathBuf::from(format!("{}/native/engine-genesis.json/", route.root)),
            Path::new(route.root).join("native/../native/engine-genesis.json"),
            Path::new(route.root).join("engine-genesis.json"),
        ] {
            assert!(s18_initial_native_path(route, &engine).is_err());
            assert!(s18_initial_route_for_engine(&engine).is_err());
        }
    }
}
