//! Pinned serious-evidence verification. Retained files and decoded verdicts are
//! DATA; only a completed invocation over the exact authenticated closure creates
//! the private batch consumed by the reducer. No mutable authority is cached.
use crate::{
    BlockContext, Id, LedgerError, NativeBlockInput, NativePower, Result,
    native_verifier::{NativeExecutable, NativeProcess},
    staking::{
        EvidenceCategory, EvidenceDisposition, EvidenceOffender, EvidenceVerdict, ObservedEvidence,
    },
};
use cec_core::wire::Context;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    ffi::OsStr,
    path::{Path, PathBuf},
    sync::{Arc, atomic::AtomicBool},
    time::{Duration, Instant},
};

const VERIFY_BUDGET: Duration = Duration::from_secs(120);

/// One inspected executable inode and independently selected public-history root.
/// Opening this object does not verify history; every request does that afresh.
#[derive(Clone)]
pub struct EvidenceVerifier {
    executable: Arc<NativeExecutable>,
    genesis: PathBuf,
    source: EvidenceSource,
    genesis_sha: Id,
}
/// A per-opening signed-history source derived from one existing live verifier.
/// This owns no authority verdict and cannot replace the live ledger's source.
#[derive(Clone)]
pub struct ReplayHistoryVerifier {
    live: Arc<EvidenceVerifier>,
    pub(crate) history: EvidenceVerifier,
}
impl ReplayHistoryVerifier {
    pub(crate) fn matches_live(&self, live: &Arc<EvidenceVerifier>) -> bool {
        Arc::ptr_eq(live, &self.live)
    }
}
#[derive(Clone)]
enum EvidenceSource {
    History(PathBuf),
    Rpc(String),
}
impl EvidenceVerifier {
    pub(crate) fn replay_history(
        self: &Arc<Self>,
        history: &Path,
    ) -> Result<ReplayHistoryVerifier> {
        if !self.operational_native() || !matches!(&self.source, EvidenceSource::Rpc(_)) {
            return Err(LedgerError::Profile);
        }
        if !history.is_absolute() {
            return Err(LedgerError::PublicStateCorrupt);
        }
        let verifier = Self::from_pinned(
            Arc::clone(&self.executable),
            &self.genesis,
            history,
            self.genesis_sha,
        )?;
        Ok(ReplayHistoryVerifier {
            live: Arc::clone(self),
            history: verifier,
        })
    }
    pub fn open(binary: &Path, genesis: &Path, history: &Path, genesis_sha: Id) -> Result<Self> {
        if genesis_sha == [0; 32] || !genesis.is_file() || !history.is_dir() {
            return Err(LedgerError::PublicStateCorrupt);
        }
        let executable = NativeExecutable::pin_s07_controlled(
            binary,
            Arc::new(AtomicBool::new(false)),
            Instant::now() + VERIFY_BUDGET,
        )?;
        Self::from_pinned(Arc::new(executable), genesis, history, genesis_sha)
    }
    pub fn from_pinned(
        executable: Arc<NativeExecutable>,
        genesis: &Path,
        history: &Path,
        genesis_sha: Id,
    ) -> Result<Self> {
        if !executable.evidence_history()
            || genesis_sha == [0; 32]
            || !genesis.is_file()
            || !history.is_dir()
        {
            return Err(LedgerError::PublicStateCorrupt);
        }
        Ok(Self {
            executable,
            genesis: genesis
                .canonicalize()
                .map_err(|_| LedgerError::PublicStateIo)?,
            source: EvidenceSource::History(
                history
                    .canonicalize()
                    .map_err(|_| LedgerError::PublicStateIo)?,
            ),
            genesis_sha,
        })
    }
    /// The finalized ABCI hash is the live trust anchor. RPC supplies bytes,
    /// never a caller-selected verdict or a replacement signing history.
    pub fn open_live(binary: &Path, genesis: &Path, rpc: &str, genesis_sha: Id) -> Result<Self> {
        let executable = NativeExecutable::pin_s07_controlled(
            binary,
            Arc::new(AtomicBool::new(false)),
            Instant::now() + VERIFY_BUDGET,
        )?;
        Self::from_pinned_rpc(Arc::new(executable), genesis, rpc, genesis_sha)
    }
    pub fn from_pinned_rpc(
        executable: Arc<NativeExecutable>,
        genesis: &Path,
        rpc: &str,
        genesis_sha: Id,
    ) -> Result<Self> {
        if !(executable.s07_evidence() || executable.operational_native())
            || genesis_sha == [0; 32]
            || !genesis.is_file()
            || rpc.is_empty()
            || rpc.len() > 2048
            || rpc.contains('\0')
        {
            return Err(LedgerError::PublicStateCorrupt);
        }
        // The pinned helper requires an exact HTTP loopback address before I/O.
        Ok(Self {
            executable,
            genesis: genesis
                .canonicalize()
                .map_err(|_| LedgerError::PublicStateIo)?,
            source: EvidenceSource::Rpc(rpc.to_owned()),
            genesis_sha,
        })
    }
    pub fn genesis_sha(&self) -> Id {
        self.genesis_sha
    }
    pub(crate) fn operational_entry(&self) -> bool {
        self.executable.operational_entry()
    }
    pub(crate) fn native_lifecycle(&self) -> bool {
        self.executable.native_lifecycle()
    }
    pub(crate) fn authority_continuity(&self) -> bool {
        self.executable.authority_continuity()
    }
    pub(crate) fn operational_native(&self) -> bool {
        self.executable.operational_native()
    }
    pub(crate) fn rpc_matches(&self, rpc: &str) -> bool {
        matches!(&self.source, EvidenceSource::Rpc(endpoint) if endpoint == rpc)
    }
    pub(crate) fn history_matches(&self, path: &Path) -> bool {
        matches!(&self.source, EvidenceSource::History(history)
            if path.canonicalize().is_ok_and(|path| path == *history))
    }

    pub(crate) fn verify(
        &self,
        context: Context,
        native_genesis: Id,
        parent: Id,
        block: BlockContext,
        native: &NativeBlockInput,
        staking: Option<&crate::staking::State>,
    ) -> Result<CheckedEvidenceBatch> {
        if native_genesis != self.genesis_sha || parent == [0; 32] {
            return Err(LedgerError::PublicStateCorrupt);
        }
        native.encode()?;
        let genesis_sha = hex::encode(native_genesis);
        let height = block.height.to_string();
        let time = block.time.ok_or(LedgerError::PublicStateCorrupt)?;
        let hash = hex::encode(block.engine_hash.ok_or(LedgerError::PublicStateCorrupt)?);
        let seconds_arg = time.seconds.to_string();
        let nanos_arg = time.nanos.to_string();
        let mut arguments = vec![
            OsStr::new("--genesis"),
            self.genesis.as_os_str(),
            OsStr::new("--genesis-sha256"),
            OsStr::new(&genesis_sha),
            OsStr::new("--height"),
            OsStr::new(&height),
        ];
        let input = match &self.source {
            EvidenceSource::History(history) => {
                arguments.extend([
                    OsStr::new("--verify-evidence"),
                    OsStr::new("--blocks"),
                    history.as_os_str(),
                ]);
                None
            }
            EvidenceSource::Rpc(rpc) => {
                arguments.extend([
                    OsStr::new("--verify-finalized-evidence"),
                    OsStr::new("--rpc-url"),
                    OsStr::new(rpc),
                    OsStr::new("--expected-block-hash"),
                    OsStr::new(&hash),
                    OsStr::new("--time-seconds"),
                    OsStr::new(&seconds_arg),
                    OsStr::new("--time-nanos"),
                    OsStr::new(&nanos_arg),
                ]);
                let wire = |powers: &[NativePower]| {
                    powers.iter().map(|p| {
                            serde_json::json!({"consensus_key_hex": hex::encode(p.consensus), "power": p.power})
                        }).collect::<Vec<_>>()
                };
                let mut authority = serde_json::json!({
                    "current_validators":wire(&native.current),
                    "next_validators":wire(&native.next),
                    "app_hash_hex":hex::encode(parent),
                });
                if self.operational_native() {
                    let staking = staking.ok_or(LedgerError::PublicStateCorrupt)?;
                    let previous = if block.height == staking.config().initial_height {
                        Vec::new()
                    } else {
                        let height = block.height.checked_sub(1).ok_or(LedgerError::Height)?;
                        crate::staking::native_powers(
                            staking.authority_at(height).map_err(LedgerError::Staking)?,
                        )
                    };
                    authority["last_commit_validators"] = serde_json::json!(wire(&previous));
                }
                Some(serde_json::to_vec(&authority).map_err(|_| LedgerError::PublicStateCorrupt)?)
            }
        };
        let mut process = NativeProcess::spawn_pinned(
            &self.executable,
            &arguments,
            input.as_deref(),
            Arc::new(AtomicBool::new(false)),
            Instant::now() + VERIFY_BUDGET,
        )?;
        let data: BatchData = process.frame_json(1)?;
        process.finish()?;
        let time = block.time.ok_or(LedgerError::PublicStateCorrupt)?;
        let seconds = u64::try_from(time.seconds).map_err(|_| LedgerError::PublicStateCorrupt)?;
        if data.schema != "cec-s07-evidence-v1"
            || id(&data.genesis_sha256)? != native_genesis
            || data.chain_id != format!("cec0-{}", &hex::encode(context.config)[..40])
            || data.height != block.height
            || Some(id(&data.block_hash_hex)?) != block.engine_hash
            || id(&data.header_app_hash_hex)? != parent
            || data.time_seconds != seconds
            || data.time_nanos != time.nanos
            || id(&data.native_evidence_hash_hex)? != native.evidence_hash
            || data.native_evidence.len() != native.evidence.len()
            || powers(data.current_validators)? != sorted_powers(&native.current)
            || powers(data.next_validators)? != sorted_powers(&native.next)
        {
            return Err(LedgerError::PublicStateCorrupt);
        }
        // Exact export-byte provenance is DATA, not consensus state: another
        // valid RPC certificate/JSON representation must not change a verdict.
        id(&data.closure_digest_hex)?;
        let mut records = Vec::with_capacity(data.native_evidence.len());
        for (row, observed) in data.native_evidence.into_iter().zip(&native.evidence) {
            records.push(row.checked(
                observed,
                block.engine_hash.unwrap(),
                native.evidence_hash,
            )?);
        }
        Ok(CheckedEvidenceBatch {
            block,
            evidence_hash: native.evidence_hash,
            evidence: native.evidence.clone(),
            records,
        })
    }
}

/// No public constructor, no Deserialize, no decoded or caller validity flag.
/// ```compile_fail
/// use cec_ledger::evidence_verifier::CheckedEvidenceBatch;
/// fn forge() { let _ = CheckedEvidenceBatch { records: vec![] }; }
/// ```
pub struct CheckedEvidenceBatch {
    block: BlockContext,
    evidence_hash: Id,
    evidence: Vec<ObservedEvidence>,
    records: Vec<EvidenceVerdict>,
}
impl CheckedEvidenceBatch {
    pub(crate) fn records(&self) -> &[EvidenceVerdict] {
        &self.records
    }
    pub(crate) fn matches_block(
        &self,
        height: u64,
        seconds: u64,
        nanos: u32,
        block: Id,
        evidence_hash: Id,
        evidence: &[ObservedEvidence],
    ) -> bool {
        self.block.height == height
            && self.block.engine_hash == Some(block)
            && self
                .block
                .time
                .is_some_and(|t| u64::try_from(t.seconds).ok() == Some(seconds) && t.nanos == nanos)
            && self.evidence_hash == evidence_hash
            && self.evidence == evidence
    }
    #[cfg(test)]
    pub(crate) fn from_test_records(
        height: u64,
        seconds: u64,
        nanos: u32,
        block: Id,
        hash: Id,
        evidence: &[ObservedEvidence],
        records: Vec<EvidenceVerdict>,
    ) -> Self {
        Self {
            block: BlockContext {
                height,
                engine_hash: Some(block),
                time: Some(crate::ConsensusTime {
                    seconds: seconds.try_into().unwrap(),
                    nanos,
                }),
            },
            evidence_hash: hash,
            evidence: evidence.to_vec(),
            records,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BatchData {
    schema: String,
    genesis_sha256: String,
    chain_id: String,
    height: u64,
    block_hash_hex: String,
    header_app_hash_hex: String,
    time_seconds: u64,
    time_nanos: u32,
    native_evidence_hash_hex: String,
    closure_digest_hex: String,
    current_validators: Vec<PowerData>,
    next_validators: Vec<PowerData>,
    native_evidence: Vec<ObservationData>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PowerData {
    consensus_key_hex: String,
    power: u64,
}
fn sorted_powers(raw: &[NativePower]) -> Vec<(Id, u64)> {
    let mut powers = raw
        .iter()
        .map(|p| (p.consensus, p.power))
        .collect::<Vec<_>>();
    powers.sort();
    powers
}
fn powers(raw: Vec<PowerData>) -> Result<Vec<(Id, u64)>> {
    if raw.is_empty() || raw.len() > 1024 {
        return Err(LedgerError::PublicStateCorrupt);
    }
    let mut powers = raw
        .into_iter()
        .map(|p| Ok((id(&p.consensus_key_hex)?, p.power)))
        .collect::<Result<Vec<_>>>()?;
    powers.sort();
    if powers.iter().any(|p| p.1 == 0) || powers.windows(2).any(|p| p[0].0 == p[1].0) {
        return Err(LedgerError::PublicStateCorrupt);
    }
    Ok(powers)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ObservationData {
    identity_hex: String,
    validator_hex: Option<String>,
    kind: u32,
    offense_height: u64,
    offense_seconds: u64,
    offense_nanos: u32,
    finalized_height: u64,
    finalized_seconds: u64,
    finalized_nanos: u32,
    verification: VerdictData,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VerdictData {
    schema: String,
    category: u32,
    disposition: String,
    raw_evidence_hex: String,
    inclusion_block_hash_hex: String,
    native_evidence_root_hex: String,
    history_digest_hex: String,
    reference_header_hex: String,
    trusted_header_hex: String,
    reference_header_hash_hex: String,
    trusted_header_hash_hex: String,
    reference_seconds: u64,
    reference_nanos: u32,
    trusted_height: u64,
    unresolved_reason: String,
    conflicting_height: u64,
    engine_expired: bool,
    offenders: Vec<OffenderData>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OffenderData {
    consensus_key_hex: String,
    power: u64,
    attribution_height: u64,
}
impl ObservationData {
    fn checked(
        self,
        observed: &ObservedEvidence,
        block: Id,
        evidence_hash: Id,
    ) -> Result<EvidenceVerdict> {
        let actual = ObservedEvidence {
            identity: id(&self.identity_hex)?,
            validator: None,
            offense_height: self.offense_height,
            offense_seconds: self.offense_seconds,
            offense_nanos: self.offense_nanos,
            finalized_height: self.finalized_height,
            finalized_seconds: self.finalized_seconds,
            finalized_nanos: self.finalized_nanos,
            kind: 0,
        };
        let v = self.verification;
        let evidence = bytes(&v.raw_evidence_hex, 64 * 1024)?;
        if self.kind != 0
            || self.validator_hex.is_some()
            || actual != *observed
            || v.schema != "cec-native-evidence-verdict-v1"
            || evidence.is_empty()
            || <Id>::from(Sha256::digest(&evidence)) != observed.identity
            || id(&v.inclusion_block_hash_hex)? != block
            || <Id>::from(Sha256::digest(id(&v.native_evidence_root_hex)?)) != evidence_hash
            || v.offenders.len() > crate::staking::MAX_EVIDENCE_OFFENDERS
        {
            return Err(LedgerError::PublicStateCorrupt);
        }
        let category = match v.category {
            0 => None,
            1 => Some(EvidenceCategory::DuplicateVote),
            2 => Some(EvidenceCategory::AttributableLightClientAttack),
            _ => return Err(LedgerError::PublicStateCorrupt),
        };
        let disposition = match v.disposition.as_str() {
            "verified_attributable_timely" => EvidenceDisposition::VerifiedTimely,
            "verified_late" => EvidenceDisposition::VerifiedLate,
            "verified_non_attributable" => EvidenceDisposition::VerifiedNonAttributable,
            "duplicate" => EvidenceDisposition::DuplicateAlreadyRecorded,
            // A complete retained closure must never silently lose a dependency.
            _ => return Err(LedgerError::PublicStateCorrupt),
        };
        if !v.unresolved_reason.is_empty()
            || category.is_none()
            || v.reference_seconds != observed.offense_seconds
            || v.reference_nanos != observed.offense_nanos
            || bytes(&v.reference_header_hex, 4096)?.is_empty()
            || bytes(&v.trusted_header_hex, 4096)?.is_empty()
        {
            return Err(LedgerError::PublicStateCorrupt);
        }
        id(&v.reference_header_hash_hex)?;
        let offenders = v
            .offenders
            .into_iter()
            .map(|o| {
                Ok(EvidenceOffender {
                    consensus: id(&o.consensus_key_hex)?,
                    power: o.power,
                    attribution_height: o.attribution_height,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        if offenders
            .windows(2)
            .any(|w| w[0].consensus >= w[1].consensus)
        {
            return Err(LedgerError::PublicStateCorrupt);
        }
        Ok(EvidenceVerdict {
            identity: observed.identity,
            category,
            disposition,
            engine_expired: v.engine_expired,
            reference_height: observed.offense_height,
            reference_seconds: observed.offense_seconds,
            reference_nanos: observed.offense_nanos,
            conflicting_height: (v.conflicting_height != 0).then_some(v.conflicting_height),
            trusted_height: v.trusted_height,
            trusted_header: id(&v.trusted_header_hash_hex)?,
            history_digest: id(&v.history_digest_hex)?,
            offenders,
        })
    }
}
fn bytes(value: &str, maximum: usize) -> Result<Vec<u8>> {
    if value.len() > maximum * 2
        || !value.len().is_multiple_of(2)
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(LedgerError::PublicStateCorrupt);
    }
    hex::decode(value).map_err(|_| LedgerError::PublicStateCorrupt)
}
fn id(value: &str) -> Result<Id> {
    let id: Id = bytes(value, 32)?
        .try_into()
        .map_err(|_| LedgerError::PublicStateCorrupt)?;
    if id == [0; 32] {
        return Err(LedgerError::PublicStateCorrupt);
    }
    Ok(id)
}

#[cfg(test)]
mod tests {
    use super::*;
    /// DATA: consume an existing exact helper and public files only. This checks
    /// constructor/source identity, not signed-history validity or a native run.
    #[test]
    #[ignore = "explicit existing pinned operational helper and public genesis/history paths"]
    fn replay_history_source_is_bound_to_original_live_verifier() {
        let path = |name| PathBuf::from(std::env::var_os(name).expect(name));
        let binary = path("CEC_REPLAY_SOURCE_OBSERVER");
        let genesis = path("CEC_REPLAY_SOURCE_GENESIS");
        let history = path("CEC_REPLAY_SOURCE_HISTORY");
        let genesis_sha = Sha256::digest(std::fs::read(&genesis).unwrap()).into();
        let executable = Arc::new(
            NativeExecutable::pin_operational_entry_controlled(
                &binary,
                Arc::new(AtomicBool::new(false)),
                Instant::now() + VERIFY_BUDGET,
            )
            .unwrap(),
        );
        let rpc = "http://127.0.0.1:1";
        let live = Arc::new(
            EvidenceVerifier::from_pinned_rpc(Arc::clone(&executable), &genesis, rpc, genesis_sha)
                .unwrap(),
        );
        let replay = live.replay_history(&history).unwrap();
        assert!(replay.matches_live(&live));
        assert!(replay.matches_live(&Arc::clone(&live)));
        assert!(Arc::ptr_eq(&live.executable, &replay.history.executable));
        assert_eq!(live.genesis, replay.history.genesis);
        assert_eq!(live.genesis_sha, replay.history.genesis_sha);
        assert!(live.rpc_matches(rpc));
        assert!(!live.history_matches(&history));
        assert!(replay.history.history_matches(&history));
        assert!(!replay.history.rpc_matches(rpc));
        let offline = Arc::new(
            EvidenceVerifier::from_pinned(Arc::clone(&executable), &genesis, &history, genesis_sha)
                .unwrap(),
        );
        assert!(matches!(
            offline.replay_history(&history),
            Err(LedgerError::Profile)
        ));
        let separate = Arc::new(
            EvidenceVerifier::from_pinned_rpc(executable, &genesis, rpc, genesis_sha).unwrap(),
        );
        assert!(!replay.matches_live(&separate));
        assert!(live.replay_history(Path::new("relative-history")).is_err());
        assert!(
            live.replay_history(&history.join("missing-history"))
                .is_err()
        );
        assert!(live.rpc_matches(rpc));
    }
    /// Mapping DATA is not verification. Even a pinned helper's decoded output
    /// cannot admit an unsupported or locally undecidable economic hold.
    #[test]
    fn unsupported_or_missing_history_record_is_refused() {
        let raw = [17u8; 20];
        let block = [19; 32];
        let root = [20; 32];
        let evidence_hash = Sha256::digest(root).into();
        let observed = ObservedEvidence {
            identity: Sha256::digest(raw).into(),
            validator: None,
            kind: 0,
            offense_height: 1,
            offense_seconds: 1,
            offense_nanos: 0,
            finalized_height: 2,
            finalized_seconds: 2,
            finalized_nanos: 0,
        };
        let data = serde_json::json!({
            "identity_hex": hex::encode(observed.identity), "validator_hex": null, "kind": 0,
            "offense_height":1,"offense_seconds":1,"offense_nanos":0,
            "finalized_height":2,"finalized_seconds":2,"finalized_nanos":0,
            "verification": {"schema":"cec-native-evidence-verdict-v1","category":0,
                "disposition":"unresolved", "raw_evidence_hex":hex::encode(raw),
                "inclusion_block_hash_hex":hex::encode(block),"native_evidence_root_hex":hex::encode(root),
                "history_digest_hex":"", "reference_header_hex":"", "trusted_header_hex":"",
                "reference_header_hash_hex":"", "trusted_header_hash_hex":"",
                "reference_seconds":0,"reference_nanos":0,"trusted_height":0,
                "unresolved_reason":"unsupported_evidence_type","conflicting_height":0,
                "engine_expired":false,"offenders":[]}
        });
        let check = |data: serde_json::Value| {
            serde_json::from_value::<ObservationData>(data)
                .unwrap()
                .checked(&observed, block, evidence_hash)
        };
        assert!(check(data.clone()).is_err());
        let mut missing = data.clone();
        missing["verification"]["unresolved_reason"] =
            serde_json::json!("missing_authenticated_history");
        assert!(check(missing).is_err());
        let mut wrong = data;
        wrong["verification"]["raw_evidence_hex"] = serde_json::json!("00");
        assert!(check(wrong).is_err());
    }
}
