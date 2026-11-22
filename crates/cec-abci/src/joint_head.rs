//! Protected joint selection boundary for complete current public replay.
//!
//! Decoded records and object hashes are data, never VerifiedReplay authority.
//! The crate-private replay factory consumes only incremental::CompletedReplay;
//! production inclusion waits for joint review of that actual sealed observer.
//! RootedPrivateSelection is private DATA under the established owned lease;
//! WalletStore remains responsible for age/index/domain validation. PrivateCandidate
//! is retained solely for cfg(test) flat structural fixture transitions.
//! Both adapters must seal complete closures, not merely a list of touched pages.
//! The independent owner-only keyring anchor must remain intact: restoring or
//! compromising that anchor/identity is outside this threat model. Wallet object
//! substitution/rollback does not authorize a different protected selection.
//! The fixture's flat closures are bounded structural test objects, not a claim
//! about monetary validity or a production lifetime-sized closure representation.
//!
//! Fresh setup opens the established identity and sole writer.lock, then binds
//! its initial selection to the exact current context and wallet identity. No
//! retired wallet selector or ciphertext can bootstrap public replay authority.

use age::{secrecy::ExposeSecret, x25519};
use serde::{Deserialize, Serialize};
#[path = "joint_head_history.rs"]
mod history;
#[path = "joint_head_prepared.rs"]
mod prepared;
pub use history::{HistorySnapshot, OpenedHistoryRecovery, RecoveryReadLease};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};

type Hash = [u8; 32];
const INITIAL: &[u8] = b"CEC-PNDR-JOINT-INITIAL-v1\n";
const JOINT: &[u8] = b"CEC-WALLET-JOINT-HEAD-v2\n";
const NOFOLLOW: i32 = 0x20000; // Linux O_NOFOLLOW; other platforms fail closed.
const DIRECTORY: i32 = 0x10000;
const MAX_HEAD: usize = 4096;
// A replay record encodes its complete descriptor as a JSON byte array
// (at most four bytes per byte). Reserve the existing64KiB for metadata,
// and refuse unsupported joint descriptors before publishing any objects.
const MAX_DESCRIPTOR: usize = (MAX_OBJECT as usize - 64 * 1024) / 4;
const MAX_RECORD: usize = 4 * MAX_DESCRIPTOR + 64 * 1024;
const MAX_CLOSURE: usize = 256 * 1024;
const MAX_OBJECT: u64 = 65 * 1024 * 1024;
const MAX_CLOSURE_OBJECTS: usize = 4096;
static SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Io,
    Permissions,
    Busy,
    Codec,
    Limit,
    Foreign,
    Stale,
    Corrupt,
    InitializationRequired,
    Poisoned,
    Unsupported,
}
pub type Result<T> = std::result::Result<T, Error>;

/// Non-authorizing stage of a failed publication/install. The ordinary API
/// projects the identical underlying error; no additional operation is invoked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FinishStage {
    Current,
    LocalCurrent,
    RetainPrevious,
    PrepareLocalSelection,
    ProviderPublication,
    BeforeLocalSelection,
    LocalSelection,
    AfterLocalSelection,
}

// Candidate-network diagnostics contain only fixed stages and elapsed/budget
// counts. They never authorize a request or extend the inherited deadline.
struct PublicationTiming(&'static str, std::time::Instant);
impl PublicationTiming {
    fn new(stage: &'static str) -> Self {
        Self(stage, std::time::Instant::now())
    }
}
impl Drop for PublicationTiming {
    fn drop(&mut self) {
        #[cfg(feature = "pndr-local-network-candidate")]
        {
            let now = std::time::Instant::now();
            let deadline = crate::pndr_transport::current_request_deadline();
            eprintln!(
                "S23_HISTORY_BUDGET stage={} elapsed_ms={} scoped={} remaining_ms={}",
                self.0,
                now.duration_since(self.1).as_millis(),
                deadline.is_some(),
                deadline
                    .map(|end| end.saturating_duration_since(now).as_millis())
                    .unwrap_or(0)
            );
        }
        #[cfg(not(feature = "pndr-local-network-candidate"))]
        let _ = (self.0, self.1);
    }
}

/// Expected context is checked against the protected selection, not asserted as
/// replay authority. Genesis/profile verification remains the observer's job.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Context {
    pub network: Hash,
    pub config: Hash,
    pub genesis: Hash,
    pub profile: Hash,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StateRoot {
    namespace: String,
    root: Hash,
    count: u64,
}
// Complete common-ledger indexes plus witness tree and retained block evidence.
// The full canonical PagedStateDescriptor is the authoritative metadata binding;
// these rows must be derived by the sealed adapter, never caller assertions.
fn namespaces() -> Vec<&'static str> {
    std::iter::once("commitment_tree")
        .chain(
            cec_ledger::paged_state::PagedStateDescriptor::index_names()
                .iter()
                .copied(),
        )
        .chain(std::iter::once("block_evidence"))
        .collect()
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReplayRecord {
    version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    b06_keyed_prefix: Option<crate::observer::NativePrefix>,
    context: Context,
    wallet: Hash,
    height: u64,
    engine_genesis_sha: Hash,
    chain_id: String,
    validators_hash: Hash,
    current_powers: Vec<u64>,
    next_powers: Vec<u64>,
    next_validators_hash: Hash,
    consensus_hash: Hash,
    block_version: u64,
    app_version: u64,
    native_block_hash: Hash,
    native_part_set_total: u32,
    native_part_set_hash: Hash,
    header_time_seconds: i64,
    header_time_nanos: u32,
    results_hash: Hash,
    header_previous_app_hash: Hash,
    app_hash: Hash,
    paged_descriptor: Vec<u8>,
    paged_descriptor_sha: Hash,
    state_roots: Vec<StateRoot>,
    closure: Hash,
    public_kind: u8,
    block_evidence_descriptor: Vec<u8>,
    public_history: Hash,
}
impl ReplayRecord {
    fn retained_data(&self) -> ProtectedReplayData {
        ProtectedReplayData {
            b06_keyed_prefix: self.b06_keyed_prefix.clone(),
            context: self.context.clone(),
            wallet: self.wallet,
            height: self.height,
            engine_genesis_sha: self.engine_genesis_sha,
            chain_id: self.chain_id.clone(),
            validators_hash: self.validators_hash,
            current_powers: self.current_powers.clone(),
            next_powers: self.next_powers.clone(),
            next_validators_hash: self.next_validators_hash,
            consensus_hash: self.consensus_hash,
            block_version: self.block_version,
            app_version: self.app_version,
            block_hash: self.native_block_hash,
            part_set_total: self.native_part_set_total,
            part_set_hash: self.native_part_set_hash,
            time_seconds: self.header_time_seconds,
            time_nanos: self.header_time_nanos,
            result_hash: self.results_hash,
            header_previous_app_hash: self.header_previous_app_hash,
            app_hash: self.app_hash,
            paged_descriptor: self.paged_descriptor.clone(),
            paged_descriptor_sha: self.paged_descriptor_sha,
            block_evidence_descriptor: self.block_evidence_descriptor.clone(),
            public_history: self.public_history,
            state_roots: self
                .state_roots
                .iter()
                .map(|r| (r.namespace.clone(), r.root, r.count))
                .collect(),
        }
    }
    fn validate(&self) -> Result<()> {
        let valid_power_encoding = match self.version {
            6 => {
                self.b06_keyed_prefix.is_none()
                    && !self.current_powers.is_empty()
                    && self.current_powers.len() <= 1024
                    && self.current_powers.len() == self.next_powers.len()
                    && [&self.current_powers, &self.next_powers]
                        .iter()
                        .all(|powers| {
                            powers.iter().any(|power| *power != 0)
                                && powers
                                    .iter()
                                    .try_fold(0u64, |sum, power| sum.checked_add(*power))
                                    .is_some_and(|sum| sum <= i64::MAX as u64 / 8)
                        })
            }
            7 => self.b06_keyed_prefix.as_ref().is_some_and(|prefix| {
                self.public_kind == 2
                    && self.current_powers.is_empty()
                    && self.next_powers.is_empty()
                    && prefix
                        .validate_b06_retained_data(&self.retained_data())
                        .is_ok()
            }),
            _ => false,
        };
        if !valid_power_encoding
            || self.validators_hash == [0; 32]
            || self.next_validators_hash == [0; 32]
            || self.height > i64::MAX as u64
            || self.chain_id.is_empty()
            || self.chain_id.len() > 128
            || self.header_time_nanos >= 1_000_000_000
            || self.paged_descriptor.is_empty()
            || self.paged_descriptor.len() > MAX_DESCRIPTOR
            || hash(&self.paged_descriptor) != self.paged_descriptor_sha
            || !matches!(self.public_kind, 1 | 2)
            || self.block_evidence_descriptor.len() > MAX_HEAD
            || (self.public_kind == 2
                && (self.block_evidence_descriptor.is_empty()
                    || self.closure != self.paged_descriptor_sha
                    || self.public_history == [0; 32]))
            || self.state_roots.len() != namespaces().len()
            || self
                .state_roots
                .iter()
                .zip(namespaces().iter())
                .any(|(r, n)| r.namespace != *n)
            || (self.height > 0
                && (self.native_part_set_total == 0
                    || self.native_block_hash == [0; 32]
                    || self.native_part_set_hash == [0; 32]))
            || (self.height == 0
                && (self.native_part_set_total != 0
                    || self.native_block_hash != [0; 32]
                    || self.native_part_set_hash != [0; 32]))
        {
            return Err(Error::Codec);
        }
        if self.public_kind == 2 {
            let descriptor =
                cec_ledger::paged_state::PagedStateDescriptor::decode(&self.paged_descriptor)
                    .map_err(|_| Error::Codec)?;
            let evidence = cec_ledger::page_store::Root::decode(&self.block_evidence_descriptor)
                .map_err(|_| Error::Codec)?;
            if descriptor.context().network != self.context.network
                || descriptor.context().config != self.context.config
                || descriptor.context().profile != self.context.profile
                || descriptor.genesis() != self.context.genesis
                || descriptor.height() != self.height
                || descriptor.state_hash() != self.app_hash
                || evidence.count() != self.height
                || evidence.encode() != self.block_evidence_descriptor
            {
                return Err(Error::Codec);
            }
            let expected_block = (self.height > 0).then_some(self.native_block_hash);
            if descriptor.block_context().engine_hash != expected_block {
                return Err(Error::Codec);
            }
            if descriptor.block_context().time.is_some() && self.height > 0 {
                let time = descriptor.block_context().time.ok_or(Error::Codec)?;
                if time.seconds != self.header_time_seconds || time.nanos != self.header_time_nanos
                {
                    return Err(Error::Codec);
                }
            }
            let mut roots = vec![(descriptor.root(), descriptor.tree_size())];
            roots.extend(
                descriptor
                    .index_roots()
                    .iter()
                    .map(|root| (root.commitment(), root.count())),
            );
            roots.push((evidence.commitment(), evidence.count()));
            if self.state_roots.len() != roots.len() {
                return Err(Error::Codec);
            }
            if self
                .state_roots
                .iter()
                .zip(roots)
                .any(|(row, (root, count))| row.root != root || row.count != count)
            {
                return Err(Error::Codec);
            }
        }
        Ok(())
    }
}

/// Validate bounded archived public DATA before a wallet restore installs live
/// state. This grants no replay capability and performs no page traversal.
pub fn validate_archived_replay_record(
    raw: &[u8],
    context: &Context,
    wallet: Hash,
) -> Result<Hash> {
    let record: ReplayRecord = decode(raw, MAX_RECORD)?;
    record.validate()?;
    if record.context != *context || record.wallet != wallet {
        return Err(Error::Foreign);
    }
    if record.public_kind != 2 {
        return Err(Error::Codec);
    }
    Ok(record.closure)
}

#[cfg(feature = "local-fault-tests")]
#[path = "keyed_replay_test_support.rs"]
mod keyed_replay_test_support;
#[cfg(feature = "local-fault-tests")]
pub use keyed_replay_test_support::test_only_keyed_replay_record_refusals;

/// Bind a complete typed source inventory to the exact archived public record.
/// Successful DATA validation grants neither replay nor financial authority.
pub fn validate_archived_public_history(
    raw: &[u8],
    manifest: &[u8],
    context: &Context,
    wallet: Hash,
) -> Result<crate::recovery_history::Manifest> {
    let record: ReplayRecord = decode(raw, MAX_RECORD)?;
    record.validate()?;
    if record.context != *context || record.wallet != wallet || record.public_kind != 2 {
        return Err(Error::Foreign);
    }
    checked_history_manifest(&record, manifest)
}
fn check_record_height_envelope(
    record: &ReplayRecord,
    authority: &crate::pndr_publication::Authority,
) -> Result<()> {
    if record.height > authority.max_native_height() {
        return Err(Error::Limit);
    }
    if record.public_kind != 2 {
        return if record.height <= authority.capacity().max_native_height() {
            Ok(())
        } else {
            Err(Error::Foreign)
        };
    }
    let descriptor =
        cec_ledger::paged_state::PagedStateDescriptor::decode(&record.paged_descriptor)
            .map_err(|_| Error::Codec)?;
    match descriptor.operational_extension() {
        Some(activated)
            if authority
                .operational_extension()
                .map(|extension| extension.for_state_height(record.height).identity())
                == Some(activated.identity())
                && activated.engine_genesis_sha256() == record.engine_genesis_sha =>
        {
            Ok(())
        }
        Some(_) => Err(Error::Foreign),
        None if record.height <= authority.capacity().max_native_height() => Ok(()),
        None => Err(Error::Foreign),
    }
}
fn checked_history_manifest(
    record: &ReplayRecord,
    bytes: &[u8],
) -> Result<crate::recovery_history::Manifest> {
    if hash(bytes) != record.public_history {
        return Err(Error::Corrupt);
    }
    let descriptor =
        cec_ledger::paged_state::PagedStateDescriptor::decode(&record.paged_descriptor)
            .map_err(|_| Error::Codec)?;
    let manifest = crate::recovery_history::Manifest::decode_with_extension(
        bytes,
        descriptor.operational_extension(),
    )?;
    if manifest.context != record.context
        || manifest.engine_genesis != record.engine_genesis_sha
        || manifest.height != record.height
        || manifest.evidence != record.block_evidence_descriptor
    {
        return Err(Error::Foreign);
    }
    Ok(manifest)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Closure {
    version: u32,
    context: Context,
    wallet: Hash,
    manifest: Hash,
    objects: Vec<Hash>,
}
impl Closure {
    fn validate(&self) -> Result<()> {
        if self.version != 1
            || self.objects.is_empty()
            || self.objects.len() > MAX_CLOSURE_OBJECTS
            || !self.objects.windows(2).all(|w| w[0] < w[1])
            || self.objects.binary_search(&self.manifest).is_err()
        {
            return Err(Error::Codec);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Head {
    version: u32,
    context: Context,
    wallet: Hash,
    generation: u64,
    previous_head: Hash,
    private_closure: Hash,
    private_kind: u8,
    public_record: Hash,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct InitialSelection {
    purpose: String,
    context: Context,
    wallet: Hash,
}
fn initial_selection(context: &Context, wallet: Hash) -> Result<Vec<u8>> {
    let mut bytes = INITIAL.to_vec();
    bytes.extend(canonical(
        &InitialSelection {
            purpose: "cec-pndr-joint-fresh-initialization-v1".into(),
            context: context.clone(),
            wallet,
        },
        MAX_HEAD - INITIAL.len(),
    )?);
    Ok(bytes)
}

/// Strict initial-selection DATA validation for fail-closed preflight. This
/// creates no writer lease or replay authority; the constructor repeats the
/// same check under its actual exclusive lock before publishing any selection.
pub fn validate_initial_selection_data(
    bytes: &[u8],
    context: &Context,
    wallet: Hash,
) -> Result<()> {
    match decode_selection(bytes, context, wallet)? {
        Selected::Initial => Ok(()),
        Selected::Joint(_, _) => Err(Error::Stale),
    }
}

#[derive(Clone)]
enum Selected {
    Initial,
    Joint(Head, ReplayRecord),
}

/// Rooted private selection DATA, authorized by the already owned keyring lease.
/// WalletStore must validate append-only intents/policy, encrypt using the retained
/// identity, and validate every chosen index before submitting this descriptor.
/// It cannot change the selected public replay record or create VerifiedReplay.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RootedPrivateSelection {
    pub source_selection_sha: Hash,
    pub manifest_cipher_sha: Hash,
    pub manifest_cipher_len: u64,
    pub generation: u64,
    pub wallet: Hash,
    pub context: Context,
    pub rooted_manifest_commitment: Hash,
}

/// Strict source selection DATA used by the separate native archive verifier.
/// This validates canonical bytes and their binding only; it cannot construct a
/// writer lease, replay completion, or publication permit.
pub fn validate_rooted_private_data(
    head_bytes: &[u8],
    private_bytes: &[u8],
    context: &Context,
    wallet: Hash,
) -> Result<RootedPrivateSelection> {
    let head = match decode_selection(head_bytes, context, wallet)? {
        Selected::Joint(head, _) if head.private_kind == 2 => head,
        _ => return Err(Error::InitializationRequired),
    };
    if hash(private_bytes) != head.private_closure {
        return Err(Error::Corrupt);
    }
    let private: RootedPrivateSelection = decode(private_bytes, MAX_HEAD)?;
    if private.generation != head.generation
        || private.source_selection_sha != head.previous_head
        || private.wallet != head.wallet
        || private.context != head.context
        || private.manifest_cipher_len == 0
        || private.manifest_cipher_len > MAX_OBJECT
        || private.rooted_manifest_commitment == [0; 32]
    {
        return Err(Error::Corrupt);
    }
    Ok(private)
}

/// The four current archive metadata roles, in the producer's canonical order.
/// This describes bounded DATA only; it cannot create replay or writer authority.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArchiveMetadataRole {
    RootedPrivate,
    ReplayRecord,
    PublicDescriptor,
    RecoveryManifest,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArchiveMetadataFrame {
    pub role: ArchiveMetadataRole,
    pub sha256: Hash,
    pub max_bytes: usize,
}

/// Incremental current-format DATA validation. Identify each frame before its
/// body allocation; the record binds the later descriptor and manifest IDs.
/// No caller assertions can select a different role's larger read allowance.
pub struct ArchiveMetadataLayout {
    selected: Vec<u8>,
    head: Head,
    record: Option<ReplayRecord>,
    history: Option<crate::recovery_history::Manifest>,
    operational_extension: Option<cec_core::pndr_swaps_s08_extension::VerifiedOperationalExtension>,
    next: usize,
}
impl ArchiveMetadataLayout {
    pub const FRAMES: usize = 4;

    pub fn new(selected: &[u8]) -> Result<Self> {
        let head: Head = decode(
            selected.strip_prefix(JOINT).ok_or(Error::Codec)?,
            MAX_HEAD - JOINT.len(),
        )?;
        if head.version != 2 || head.private_kind != 2 {
            return Err(Error::Codec);
        }
        if head.private_closure == [0; 32]
            || head.public_record == [0; 32]
            || head.private_closure == head.public_record
        {
            return Err(Error::Corrupt);
        }
        Ok(Self {
            selected: selected.to_vec(),
            head,
            record: None,
            history: None,
            operational_extension: None,
            next: 0,
        })
    }

    pub fn frame(&self, index: usize) -> Result<ArchiveMetadataFrame> {
        let (role, sha256, max_bytes) = match index {
            0 => (
                ArchiveMetadataRole::RootedPrivate,
                self.head.private_closure,
                MAX_HEAD,
            ),
            1 => (
                ArchiveMetadataRole::ReplayRecord,
                self.head.public_record,
                MAX_RECORD,
            ),
            2 => (
                ArchiveMetadataRole::PublicDescriptor,
                self.record.as_ref().ok_or(Error::Codec)?.closure,
                MAX_DESCRIPTOR,
            ),
            3 => (
                ArchiveMetadataRole::RecoveryManifest,
                self.record.as_ref().ok_or(Error::Codec)?.public_history,
                crate::recovery_history::MANIFEST_CAP,
            ),
            _ => return Err(Error::Codec),
        };
        Ok(ArchiveMetadataFrame {
            role,
            sha256,
            max_bytes,
        })
    }

    pub fn accept(&mut self, index: usize, id: Hash, bytes: &[u8]) -> Result<()> {
        if index != self.next {
            return Err(Error::Codec);
        }
        let frame = self.frame(index)?;
        if id != frame.sha256 {
            return Err(Error::Corrupt);
        }
        if bytes.is_empty() || bytes.len() > frame.max_bytes {
            return Err(Error::Limit);
        }
        if hash(bytes) != id {
            return Err(Error::Corrupt);
        }
        match frame.role {
            ArchiveMetadataRole::RootedPrivate => {
                validate_rooted_private_data(
                    &self.selected,
                    bytes,
                    &self.head.context,
                    self.head.wallet,
                )?;
            }
            ArchiveMetadataRole::ReplayRecord => {
                let record: ReplayRecord = decode(bytes, MAX_RECORD)?;
                record.validate()?;
                if record.context != self.head.context || record.wallet != self.head.wallet {
                    return Err(Error::Foreign);
                }
                if record.public_kind != 2 {
                    return Err(Error::Codec);
                }
                let ids = [
                    self.head.private_closure,
                    self.head.public_record,
                    record.closure,
                    record.public_history,
                ];
                if ids.iter().any(|id| *id == [0; 32])
                    || ids.iter().enumerate().any(|(i, id)| ids[..i].contains(id))
                {
                    return Err(Error::Corrupt);
                }
                let descriptor =
                    cec_ledger::paged_state::PagedStateDescriptor::decode(&record.paged_descriptor)
                        .map_err(|_| Error::Codec)?;
                self.operational_extension = descriptor.operational_extension().cloned();
                self.record = Some(record);
            }
            ArchiveMetadataRole::PublicDescriptor => {
                if bytes != self.record.as_ref().ok_or(Error::Codec)?.paged_descriptor {
                    return Err(Error::Corrupt);
                }
            }
            ArchiveMetadataRole::RecoveryManifest => {
                self.history = Some(checked_history_manifest(
                    self.record.as_ref().ok_or(Error::Codec)?,
                    bytes,
                )?);
            }
        }
        self.next += 1;
        Ok(())
    }

    /// The exact activated descriptor DATA already checked by this layout.
    pub fn operational_extension(
        &self,
    ) -> Option<&cec_core::pndr_swaps_s08_extension::VerifiedOperationalExtension> {
        self.operational_extension.as_ref()
    }
    pub fn history(&self) -> Result<&crate::recovery_history::Manifest> {
        if self.next != Self::FRAMES {
            return Err(Error::Codec);
        }
        self.history.as_ref().ok_or(Error::Codec)
    }
}

/// Only the crate-private factory consuming actual CompletedReplay constructs
/// this opaque candidate. It binds the verified previous protected record,
/// previous height/app hash, all intermediate header previous-state linkages,
/// complete state/index roots and durable object closure. Serde is DATA ONLY.
pub struct ReplayCandidate {
    selected_hash: Hash,
    record: ReplayRecord,
    #[cfg(test)]
    closure: Closure,
    #[cfg(test)]
    objects: Vec<Vec<u8>>,
}
/// Synthetic bounded flat fixture only; never a production private authority.
#[cfg(test)]
struct PrivateCandidate {
    selected_hash: Hash,
    context: Context,
    wallet: Hash,
    closure: Closure,
    objects: Vec<Vec<u8>>,
}

/// Read-only data copied from the independently protected selected replay record.
/// Serializing this value cannot recreate OpenedJointHead or ReplayCandidate.
#[derive(Clone, Debug)]
pub(crate) struct ProtectedReplayData {
    pub(crate) b06_keyed_prefix: Option<crate::observer::NativePrefix>,
    pub(crate) context: Context,
    pub(crate) wallet: Hash,
    pub(crate) height: u64,
    pub(crate) engine_genesis_sha: Hash,
    pub(crate) chain_id: String,
    pub(crate) validators_hash: Hash,
    pub(crate) current_powers: Vec<u64>,
    pub(crate) next_powers: Vec<u64>,
    pub(crate) next_validators_hash: Hash,
    pub(crate) consensus_hash: Hash,
    pub(crate) block_version: u64,
    pub(crate) app_version: u64,
    pub(crate) block_hash: Hash,
    pub(crate) part_set_total: u32,
    pub(crate) part_set_hash: Hash,
    pub(crate) time_seconds: i64,
    pub(crate) time_nanos: u32,
    pub(crate) result_hash: Hash,
    pub(crate) header_previous_app_hash: Hash,
    pub(crate) app_hash: Hash,
    pub(crate) paged_descriptor: Vec<u8>,
    pub(crate) paged_descriptor_sha: Hash,
    pub(crate) block_evidence_descriptor: Vec<u8>,
    pub(crate) public_history: Hash,
    pub(crate) state_roots: Vec<(String, Hash, u64)>,
}

pub(crate) type RetainedReplay = ProtectedReplayData;

/// Logical content I/O actually issued by this adapter, including shared read
/// leases. Counts are cumulative from open; bytes are observed successful read/
/// write bytes, even before a later failure. Sync counters count actual attempts.
/// Metadata/permission checks, lock/identity callbacks, cache I/O in other
/// adapters and physical OS/device I/O are outside these logical counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Work {
    pub head_reads: u64,
    pub head_read_bytes: u64,
    pub head_writes: u64,
    pub head_write_bytes: u64,
    pub object_reads: u64,
    pub object_read_bytes: u64,
    pub object_writes: u64,
    pub object_write_bytes: u64,
    pub file_syncs: u64,
    pub directory_syncs: u64,
    /// Failed content open/read/write/sync operations. Bytes after a failed OS
    /// operation are unknown; this flag/counter forbids claiming complete bytes.
    pub failed_io_operations: u64,
    /// Actual full archive-verifier invocations (each owns its configured pair
    /// of independent auditors), including attempts that later refuse.
    pub archive_verification_calls: u64,
    /// Actual archive publication attempts at the owning provider boundary.
    pub provider_archive_publications: u64,
    /// Successful current-head replacements that change the public native head.
    /// Counted at rename, even when a later durability/currentness check fails.
    pub native_joint_head_selections: u64,
}
#[derive(Default)]
struct WorkCounters {
    head_reads: AtomicU64,
    head_read_bytes: AtomicU64,
    head_writes: AtomicU64,
    head_write_bytes: AtomicU64,
    object_reads: AtomicU64,
    object_read_bytes: AtomicU64,
    object_writes: AtomicU64,
    object_write_bytes: AtomicU64,
    file_syncs: AtomicU64,
    directory_syncs: AtomicU64,
    failed_io_operations: AtomicU64,
    archive_verification_calls: AtomicU64,
    provider_archive_publications: AtomicU64,
    native_joint_head_selections: AtomicU64,
}
fn count(counter: &AtomicU64, amount: u64) {
    let _ = counter.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
        Some(n.saturating_add(amount))
    });
}
impl WorkCounters {
    fn snapshot(&self) -> Work {
        Work {
            head_reads: self.head_reads.load(Ordering::Relaxed),
            head_read_bytes: self.head_read_bytes.load(Ordering::Relaxed),
            head_writes: self.head_writes.load(Ordering::Relaxed),
            head_write_bytes: self.head_write_bytes.load(Ordering::Relaxed),
            object_reads: self.object_reads.load(Ordering::Relaxed),
            object_read_bytes: self.object_read_bytes.load(Ordering::Relaxed),
            object_writes: self.object_writes.load(Ordering::Relaxed),
            object_write_bytes: self.object_write_bytes.load(Ordering::Relaxed),
            file_syncs: self.file_syncs.load(Ordering::Relaxed),
            directory_syncs: self.directory_syncs.load(Ordering::Relaxed),
            failed_io_operations: self.failed_io_operations.load(Ordering::Relaxed),
            archive_verification_calls: self.archive_verification_calls.load(Ordering::Relaxed),
            provider_archive_publications: self
                .provider_archive_publications
                .load(Ordering::Relaxed),
            native_joint_head_selections: self.native_joint_head_selections.load(Ordering::Relaxed),
        }
    }
    fn io<T>(&self, result: std::io::Result<T>) -> Result<T> {
        result.map_err(|_| {
            count(&self.failed_io_operations, 1);
            Error::Io
        })
    }
    fn sync_file(&self, file: &File) -> Result<()> {
        count(&self.file_syncs, 1);
        self.io(file.sync_all())
    }
}
#[derive(Clone, Copy)]
enum ContentKind {
    Head,
    Object,
}
/// Internal sole lock owner. No public constructor or raw File conversion.
struct WriterLock {
    _file: File,
    poisoned: AtomicBool,
    work: WorkCounters,
}

/// Opaque selected read lease, minted only by an established OpenedJointHead.
/// Shares the SAME lock FD; no second open/acquire and no deserialization path.
/// Dropping the actor owner cannot release writer.lock while a lease remains.
/// The lease does not select heads or mint a candidate from data descriptors.
pub struct ProtectedReadLease {
    _lock: Arc<WriterLock>,
    keyring: PathBuf,
    selected_sha: Hash,
    context: Context,
    wallet: Hash,
    publication: PublicationMode,
}
impl ProtectedReadLease {
    /// Every authenticated query checks this before interpreting rooted data.
    /// Concurrent queries should check again before returning; mutation must CAS
    /// the pinned selection even after a successful read. Old immutable data
    /// may remain valid history, but a changed head invalidates this live lease.
    pub fn check_current(&self) -> Result<()> {
        if self._lock.poisoned.load(Ordering::Acquire) {
            return Err(Error::Poisoned);
        }
        directory_file(&self.keyring)?;
        let current = read_counted(
            &self.keyring.join("current-head"),
            0o600,
            MAX_HEAD,
            &self._lock.work,
            ContentKind::Head,
        )?;
        if hash(&current) != self.selected_sha {
            return Err(Error::Stale);
        }
        match &self.publication {
            PublicationMode::Recovering(_) => return Err(Error::Poisoned),
            PublicationMode::Enrolled(authority) => authority
                .check_current(self.selected_sha)
                .map_err(publication_error)?,
            PublicationMode::LocalReadOnly => require_absent_publication_marker(&self.keyring)?,
            PublicationMode::Local
                if crate::pndr_publication::marker_present(&self.keyring)
                    .map_err(publication_error)? =>
            {
                return Err(Error::Poisoned);
            }
            PublicationMode::Guarded => {
                crate::pndr_publication::validate_guarded_marker(&self.keyring)
                    .map_err(publication_error)?
            }
            _ => (),
        }
        Ok(())
    }
    pub fn work(&self) -> Work {
        self._lock.work.snapshot()
    }
    /// Pinned DATA identity for compare-and-select; does not create authority.
    pub fn selection_hash(&self) -> Hash {
        self.selected_sha
    }
    pub fn expected_context(&self) -> &Context {
        &self.context
    }
    pub fn wallet_identity(&self) -> Hash {
        self.wallet
    }
}

/// The stopped wallet's authenticated replay cut under its actual writer lock.
/// Current signed client trust must independently match this cut before use.
#[cfg(feature = "pndr-local-network-candidate")]
pub struct StoppedStakingSelection {
    lease: ProtectedReadLease,
    pub(crate) engine_genesis: Hash,
    pub(crate) chain_id: String,
    pub(crate) height: u64,
    pub(crate) block: Hash,
    pub(crate) time: cec_core::block_context::ConsensusTime,
    pub(crate) state: Hash,
    pub(crate) root: Hash,
    pub(crate) tree_size: u64,
    pub(crate) payment_count: u64,
    pub(crate) public_record: Hash,
    pub(crate) public_descriptor: Hash,
}

#[cfg(feature = "pndr-local-network-candidate")]
impl StoppedStakingSelection {
    pub fn selection_hash(&self) -> Hash {
        self.lease.selection_hash()
    }

    pub(crate) fn context(&self) -> &Context {
        self.lease.expected_context()
    }

    pub(crate) fn check_current(&self) -> Result<()> {
        self.lease.check_current()
    }
}

/// Check the identity of a previously authenticated selected head. This is
/// a display invalidation check and does not open or authenticate a new head.
pub fn check_retained_selection(keyring: &Path, expected: Hash) -> Result<()> {
    if retained_selection_identity(keyring)? != expected {
        return Err(Error::Stale);
    }
    Ok(())
}

/// Sample the protected head identity for association with a native owning
/// read. This hash alone authenticates neither the selected head nor its data.
pub fn retained_selection_identity(keyring: &Path) -> Result<Hash> {
    directory_file(keyring)?;
    let current = read_file(&keyring.join("current-head"), 0o600, MAX_HEAD)?;
    Ok(hash(&current))
}

/// Holds the existing writer lock without opening wallet data or granting
/// authority to select another head.
pub struct StoppedSelectionLease {
    _lock: File,
    _publication: Option<File>,
}

pub fn lease_stopped_writer(keyring: &Path) -> Result<StoppedSelectionLease> {
    private_dir_chain(keyring)?;
    let lock = open_file(&keyring.join("writer.lock"), false, 0o600, MAX_HEAD as u64)?;
    lock.try_lock().map_err(|_| Error::Busy)?;
    Ok(StoppedSelectionLease {
        _lock: lock,
        _publication: None,
    })
}

/// Holds a previously authenticated local head stable for a short publication.
pub fn lease_stopped_retained_selection(
    keyring: &Path,
    expected: Hash,
) -> Result<StoppedSelectionLease> {
    let mut lease = lease_stopped_writer(keyring)?;
    lease._publication = Some(lease_retained_publication(keyring, expected)?);
    Ok(lease)
}

/// Fence an already authenticated local selection while a linked native
/// adapter commits metadata. The live owner must support this fence. Lock the
/// directory inode, which stays in place when the selected head is replaced.
pub fn lease_retained_publication(keyring: &Path, expected: Hash) -> Result<File> {
    let lease = directory_file(keyring)?;
    lease.try_lock_shared().map_err(|_| Error::Busy)?;
    check_retained_selection(keyring, expected)?;
    prepared::require_no_pending_publication(keyring, expected)?;
    Ok(lease)
}

/// Sole authority to select the protected head. No Clone, Deserialize, public
/// constructor from decoded head, or constructor accepting a lock is provided.
pub struct OpenedJointHead {
    keyring: PathBuf,
    objects: PathBuf,
    _lock: Arc<WriterLock>,
    identity: OpeningIdentity,
    selected_bytes: Vec<u8>,
    selected_hash: Hash,
    selected: Selected,
    expected_context: Context,
    expected_wallet: Hash,
    poisoned: bool,
    publication_budget: Option<cec_ledger::page_store::PublicationBudget>,
    publication: PublicationMode,
    #[cfg(test)]
    fail_after_replace: bool,
}

enum OpeningIdentity {
    Disk(File),
    Supplied(x25519::Identity),
}

/// Read-only selection DATA during custody authentication. The constructor owns
/// writer.lock throughout this borrow. No publication, writer or replay methods
/// are exposed, and the exact local selection is rechecked after authentication.
pub struct OpeningSelection<'a> {
    keyring: &'a Path,
    objects: &'a Path,
    bytes: &'a [u8],
    present: bool,
    context: &'a Context,
    wallet: Hash,
}
impl OpeningSelection<'_> {
    pub fn keyring_directory(&self) -> &Path {
        self.keyring
    }
    pub fn objects_directory(&self) -> &Path {
        self.objects
    }
    pub fn expected_context(&self) -> &Context {
        self.context
    }
    pub fn wallet_identity(&self) -> Hash {
        self.wallet
    }
    pub fn selection_hash(&self) -> Hash {
        hash(self.bytes)
    }
    pub fn private_selection(&self) -> Result<RootedPrivateSelection> {
        let head = match decode_selection(self.bytes, self.context, self.wallet)? {
            Selected::Joint(head, _) if head.private_kind == 2 => head,
            _ => return Err(Error::InitializationRequired),
        };
        let private = read_file(
            &self.objects.join(hex_hash(head.private_closure)),
            0o400,
            MAX_HEAD,
        )?;
        validate_rooted_private_data(self.bytes, &private, self.context, self.wallet)
    }
    pub fn check_current(&self) -> Result<()> {
        let path = self.keyring.join("current-head");
        if self.present {
            if read_file(&path, 0o600, MAX_HEAD)? != self.bytes {
                return Err(Error::Stale);
            }
        } else if !matches!(fs::symlink_metadata(path), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
        {
            return Err(Error::Stale);
        }
        Ok(())
    }
}

#[derive(Clone)]
enum PublicationMode {
    Local,
    LocalReadOnly,
    Guarded,
    Recovering(Arc<crate::pndr_publication::Authority>),
    Enrolled(Arc<crate::pndr_publication::Authority>),
}

fn require_absent_publication_marker(keyring: &Path) -> Result<()> {
    match fs::symlink_metadata(keyring.join(crate::pndr_publication::MARKER)) {
        Ok(_) => Err(Error::Poisoned),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(Error::Io),
    }
}

/// Exact durable candidate DATA under the current owned native lease. It is not
/// a selected head or a publication permit, and has no public data constructor.
pub struct PreparedPublication {
    source: Hash,
    authority_epoch: Option<Hash>,
    head: Head,
    record: ReplayRecord,
    encoded: Vec<u8>,
    metadata: Vec<(Hash, Vec<u8>)>,
    binding: cec_core::pndr_publication::NativeBinding,
}
impl PreparedPublication {
    pub fn source_hash(&self) -> Hash {
        self.source
    }
    pub fn head_bytes(&self) -> &[u8] {
        &self.encoded
    }
    pub fn metadata_objects(&self) -> &[(Hash, Vec<u8>)] {
        &self.metadata
    }
    pub fn binding(&self) -> &cec_core::pndr_publication::NativeBinding {
        &self.binding
    }
}
fn publication_error(error: crate::pndr_publication::Error) -> Error {
    use crate::pndr_publication::Error as E;
    match error {
        E::Io => Error::Io,
        E::Permissions => Error::Permissions,
        E::Stale | E::Historical => Error::Stale,
        E::Protocol | E::Fork => Error::Corrupt,
        E::Unavailable | E::Guarded | E::UnknownDecision => Error::Poisoned,
    }
}

impl OpenedJointHead {
    /// Trusted wallet composition only: authenticate the exact selected encrypted
    /// state under our lease before initialization writes, durability retries,
    /// publication reconciliation or authority attachment. The wallet callback
    /// owns age/plaintext format validation; it cannot replace replay validation.
    /// Supplied material is retained by this handle and never falls back to disk.
    pub fn open_custodied(
        keyring: &Path,
        objects: &Path,
        context: Context,
        wallet: Hash,
        identity: x25519::Identity,
        create_initial: bool,
        authority: Option<Arc<crate::pndr_publication::Authority>>,
        authenticate: impl FnOnce(&OpeningSelection<'_>, &x25519::Identity) -> Result<()>,
    ) -> Result<Self> {
        Self::open_mode_custody(
            keyring,
            objects,
            context,
            wallet,
            authority.map_or(PublicationMode::Local, PublicationMode::Enrolled),
            create_initial,
            None,
            Some(identity),
            authenticate,
            false,
        )
    }
    /// Guarded DATA recovery with retained caller custody. The callback must
    /// authenticate selected ciphertext before durability or reconciliation.
    pub fn open_guarded_custodied(
        keyring: &Path,
        objects: &Path,
        context: Context,
        wallet: Hash,
        identity: x25519::Identity,
        authenticate: impl FnOnce(&OpeningSelection<'_>, &x25519::Identity) -> Result<()>,
    ) -> Result<Self> {
        Self::open_mode_custody(
            keyring,
            objects,
            context,
            wallet,
            PublicationMode::Guarded,
            false,
            None,
            Some(identity),
            authenticate,
            false,
        )
    }

    /// Stopped local reads hold the established writer lock for the authenticated
    /// selection. Only an already rooted local head without pending publication is eligible.
    pub fn open_local_read_custodied(
        keyring: &Path,
        objects: &Path,
        context: Context,
        wallet: Hash,
        identity: x25519::Identity,
        authenticate: impl FnOnce(&OpeningSelection<'_>, &x25519::Identity) -> Result<()>,
    ) -> Result<Self> {
        Self::open_mode_custody(
            keyring,
            objects,
            context,
            wallet,
            PublicationMode::LocalReadOnly,
            false,
            None,
            Some(identity),
            authenticate,
            false,
        )
    }

    /// Exact signed successor handoff with supplied custody. All predecessor,
    /// selected-head and pending-publication checks match the ordinary opener.
    pub fn open_successor_publication_custodied(
        keyring: &Path,
        objects: &Path,
        context: Context,
        wallet: Hash,
        identity: x25519::Identity,
        authority: Arc<crate::pndr_publication::Authority>,
        expected_head: Hash,
        authenticate: impl FnOnce(&OpeningSelection<'_>, &x25519::Identity) -> Result<()>,
    ) -> Result<Self> {
        let anchor = authority.successor_anchor().ok_or(Error::Stale)?;
        if anchor.native_binding().head != expected_head {
            return Err(Error::Stale);
        }
        authority
            .check_owned_predecessor(keyring)
            .map_err(publication_error)?;
        Self::open_mode_custody(
            keyring,
            objects,
            context,
            wallet,
            PublicationMode::Enrolled(authority),
            false,
            Some(expected_head),
            Some(identity),
            authenticate,
            false,
        )
    }

    /// Resume only the retained initial publication mode with supplied custody.
    pub fn open_initial_publication_custodied(
        keyring: &Path,
        objects: &Path,
        context: Context,
        wallet: Hash,
        identity: x25519::Identity,
        authority: Arc<crate::pndr_publication::Authority>,
        authenticate: impl FnOnce(&OpeningSelection<'_>, &x25519::Identity) -> Result<()>,
    ) -> Result<Self> {
        use crate::pndr_publication::InitialPublicationMarker;
        let mode = match crate::pndr_publication::initial_publication_marker(keyring)
            .map_err(publication_error)?
        {
            InitialPublicationMarker::Absent => PublicationMode::Local,
            InitialPublicationMarker::Guarded => PublicationMode::Guarded,
            InitialPublicationMarker::Enrolled => PublicationMode::Enrolled(authority),
        };
        Self::open_mode_custody(
            keyring,
            objects,
            context,
            wallet,
            mode,
            false,
            None,
            Some(identity),
            authenticate,
            false,
        )
    }

    /// Create or resume only this exact purpose-tagged current initialization.
    /// The wrapping identity and writer lock must already be established by the
    /// secret adapter. No old wallet or caller-supplied public state is accepted.
    pub fn create_fresh(
        keyring: &Path,
        objects: &Path,
        context: Context,
        wallet: Hash,
    ) -> Result<Self> {
        Self::open_mode_initial(
            keyring,
            objects,
            context,
            wallet,
            PublicationMode::Local,
            true,
        )
    }

    /// DATA from the independently authenticated enrolled pair.
    pub fn publication_capacity(&self) -> Result<cec_core::pndr_publication::Capacity> {
        match &self.publication {
            PublicationMode::Enrolled(authority) | PublicationMode::Recovering(authority) => {
                Ok(authority.capacity())
            }
            _ => Err(Error::Unsupported),
        }
    }

    /// Effective height only; enrolled capacity and all other budgets stay fixed.
    pub fn publication_max_native_height(&self) -> Result<u64> {
        match &self.publication {
            PublicationMode::Enrolled(authority) | PublicationMode::Recovering(authority) => {
                Ok(authority.max_native_height())
            }
            _ => Err(Error::Unsupported),
        }
    }

    /// Validate a separately checked operational envelope against this actual
    /// selected head. It cannot change enrollment or activate a ledger permit.
    pub fn check_operational_publication_envelope(
        &self,
        authority: &crate::pndr_publication::Authority,
    ) -> Result<()> {
        self.check_local_current()?;
        authority
            .check_native_context(&self.expected_context, self.expected_wallet)
            .map_err(publication_error)?;
        if let Selected::Joint(_, record) = &self.selected {
            check_record_height_envelope(record, authority)?;
        }
        Ok(())
    }

    /// The exact authority used by this head and its new read leases. This
    /// observation performs no currentness check and grants no new permission.
    /// In particular, a newly connected release authority cannot substitute for
    /// this instance when attributing a failed protected read.
    pub fn publication_authority(&self) -> Option<Arc<crate::pndr_publication::Authority>> {
        match &self.publication {
            PublicationMode::Enrolled(authority) => Some(authority.clone()),
            _ => None,
        }
    }

    /// Convenience for an already opened, clean selected head. Normal startup
    /// installs the same guard on Authority before opening, then activates it
    /// with the method below after authenticating the exact selected target.
    pub fn set_b06_native_use_guard(
        &self,
        genesis: &crate::genesis::ApplicationGenesis,
        check: Arc<dyn Fn() -> crate::pndr_publication::Result<()> + Send + Sync>,
    ) -> Result<crate::pndr_publication::B06NativeUseGuard> {
        self.check_current()?;
        let authority = match &self.publication {
            PublicationMode::Enrolled(authority) | PublicationMode::Recovering(authority) => {
                authority
            }
            _ => return Err(Error::Poisoned),
        };
        authority
            .check_native_context(&self.expected_context, self.expected_wallet)
            .map_err(publication_error)?;
        let guard = authority
            .set_b06_native_use_guard(genesis, &self.keyring, self.expected_wallet, check)
            .map_err(publication_error)?;
        self.activate_b06_native_use_guard(&guard)?;
        Ok(guard)
    }

    /// Convenience for an already opened, clean selected head. Normal startup
    /// installs the same guard on Authority before opening, then activates it
    /// with the method below after authenticating the exact selected target.
    pub fn set_b04_native_use_guard(
        &self,
        genesis: &crate::genesis::ApplicationGenesis,
        check: Arc<dyn Fn() -> crate::pndr_publication::Result<()> + Send + Sync>,
    ) -> Result<crate::pndr_publication::B06NativeUseGuard> {
        self.check_current()?;
        let authority = match &self.publication {
            PublicationMode::Enrolled(authority) | PublicationMode::Recovering(authority) => {
                authority
            }
            _ => return Err(Error::Poisoned),
        };
        authority
            .check_native_context(&self.expected_context, self.expected_wallet)
            .map_err(publication_error)?;
        let guard = authority
            .set_b04_native_use_guard(genesis, &self.keyring, self.expected_wallet, check)
            .map_err(publication_error)?;
        self.activate_b06_native_use_guard(&guard)?;
        Ok(guard)
    }

    /// ReadOnlyOpen cannot send, resume or materialize a retained WAL. Only this
    /// exact clean v7 B06 head may promote its own token to checked import.
    /// Pending private/history duties remain untouched and require a separately
    /// checked continuation rather than automatic startup replay.
    pub fn activate_b06_native_use_guard(
        &self,
        guard: &crate::pndr_publication::B06NativeUseGuard,
    ) -> Result<()> {
        self.check_current()?;
        let selected_b06 = matches!(&self.selected, Selected::Joint(_, record)
            if record.version == 7 && record.b06_keyed_prefix.is_some());
        if !selected_b06 || !guard.matches_keyring_wallet(&self.keyring, self.expected_wallet) {
            return Err(Error::Foreign);
        }
        self.require_no_pending_private_publication()?;
        let authority = match &self.publication {
            PublicationMode::Enrolled(authority) | PublicationMode::Recovering(authority) => {
                authority
            }
            _ => return Err(Error::Poisoned),
        };
        authority
            .check_native_context(&self.expected_context, self.expected_wallet)
            .map_err(publication_error)?;
        authority
            .activate_b06_native_use_guard(guard)
            .map_err(publication_error)
    }

    pub fn publication_budget(&self) -> Option<cec_ledger::page_store::PublicationBudget> {
        self.publication_budget.clone()
    }
    pub fn set_publication_budget(&mut self, budget: cec_ledger::page_store::PublicationBudget) {
        self.publication_budget = Some(budget);
    }

    /// Opens an established owner-only keyring, retaining its sole writer lock.
    /// The object directory must already exist separately; no identity is made.
    /// An exact current initialization marker exposes no replay tip.
    pub fn open(keyring: &Path, objects: &Path, context: Context, wallet: Hash) -> Result<Self> {
        Self::open_mode(keyring, objects, context, wallet, PublicationMode::Local)
    }
    /// Guarded data/history recovery cannot create a current writer. The marker
    /// survives process loss and ordinary opens refuse the same destination.
    pub fn open_guarded(
        keyring: &Path,
        objects: &Path,
        context: Context,
        wallet: Hash,
    ) -> Result<Self> {
        Self::open_mode(keyring, objects, context, wallet, PublicationMode::Guarded)
    }
    pub fn open_publication(
        keyring: &Path,
        objects: &Path,
        context: Context,
        wallet: Hash,
        authority: Arc<crate::pndr_publication::Authority>,
    ) -> Result<Self> {
        Self::open_mode(
            keyring,
            objects,
            context,
            wallet,
            PublicationMode::Enrolled(authority),
        )
    }
    /// Reopen an unchanged owned head after a separately verified successor
    /// arrangement and genuine owner FENCE. This is not archive recovery or
    /// ordinary enrollment: an existing predecessor marker is mandatory.
    pub fn open_successor_publication(
        keyring: &Path,
        objects: &Path,
        context: Context,
        wallet: Hash,
        authority: Arc<crate::pndr_publication::Authority>,
        expected_head: Hash,
    ) -> Result<Self> {
        let anchor = authority.successor_anchor().ok_or(Error::Stale)?;
        if anchor.native_binding().head != expected_head {
            return Err(Error::Stale);
        }
        authority
            .check_owned_predecessor(keyring)
            .map_err(publication_error)?;
        Self::open_mode_handoff(
            keyring,
            objects,
            context,
            wallet,
            PublicationMode::Enrolled(authority),
            false,
            Some(expected_head),
        )
    }
    /// Check the current complete owner selection before holding it across a
    /// service transition. A pending private/history publication must finish
    /// through its original exact reconciliation path first.
    pub fn check_successor_handoff_source(&self) -> Result<()> {
        self.check_current()?;
        self.require_no_pending_private_publication()
    }
    /// Resume initial enrollment using the retained native publication marker,
    /// not a client status flag. An interrupted bootstrap remains guarded and
    /// may only replay its exact selected native binding. An enrolled marker
    /// requires ordinary current authority checks; it never falls back locally.
    pub fn open_initial_publication(
        keyring: &Path,
        objects: &Path,
        context: Context,
        wallet: Hash,
        authority: Arc<crate::pndr_publication::Authority>,
    ) -> Result<Self> {
        use crate::pndr_publication::InitialPublicationMarker;
        match crate::pndr_publication::initial_publication_marker(keyring)
            .map_err(publication_error)?
        {
            InitialPublicationMarker::Absent => Self::open(keyring, objects, context, wallet),
            InitialPublicationMarker::Guarded => {
                Self::open_guarded(keyring, objects, context, wallet)
            }
            InitialPublicationMarker::Enrolled => {
                Self::open_publication(keyring, objects, context, wallet, authority)
            }
        }
    }
    /// Validate the retained guard without creating or repairing it. Used by
    /// exact supplied-identity import continuation before any object writes.
    pub fn validate_recovery_guard(keyring: &Path) -> Result<()> {
        private_dir_chain(keyring)?;
        crate::pndr_publication::validate_guarded_marker(keyring).map_err(publication_error)
    }
    /// Read-only admission for an already enrolled publication. This validates
    /// the existing marker format without issuing publication authority.
    pub fn validate_enrolled_publication_marker(keyring: &Path) -> Result<()> {
        private_dir_chain(keyring)?;
        match crate::pndr_publication::initial_publication_marker(keyring)
            .map_err(publication_error)?
        {
            crate::pndr_publication::InitialPublicationMarker::Enrolled => Ok(()),
            _ => Err(Error::Poisoned),
        }
    }
    pub fn initialize_recovery_guard(keyring: &Path) -> Result<()> {
        private_dir_chain(keyring)?;
        crate::pndr_publication::initialize_guard(keyring).map_err(publication_error)
    }
    pub fn mark_recovery_guarded(&mut self) -> Result<()> {
        self.check_effect_mode()?;
        if !crate::pndr_publication::marker_present(&self.keyring).map_err(publication_error)? {
            Self::initialize_recovery_guard(&self.keyring)?;
        }
        self.publication = PublicationMode::Guarded;
        Ok(())
    }
    pub fn activate_publication(
        &mut self,
        authority: Arc<crate::pndr_publication::Authority>,
    ) -> Result<()> {
        self.check_effect_mode()?;
        self.check_current()?;
        authority
            .check_native_context(&self.expected_context, self.expected_wallet)
            .map_err(publication_error)?;
        authority
            .attach(&self.keyring, self.selected_hash, true)
            .map_err(publication_error)?;
        self.publication = PublicationMode::Enrolled(authority);
        self.check_writable()
    }
    /// Enroll an already verified native selection as the new publication
    /// ledger's genesis. ZERO is the ledger parent, not native ancestry.
    /// Persist guarded mode before any remote decision can be made.
    pub fn bootstrap_publication(
        &mut self,
        authority: Arc<crate::pndr_publication::Authority>,
        archive: Vec<u8>,
    ) -> Result<()> {
        self.check_effect_mode()?;
        self.check_current()?;
        if matches!(self.publication, PublicationMode::Enrolled(_)) || authority.generation() != 1 {
            return Err(Error::Stale);
        }
        authority
            .check_native_context(&self.expected_context, self.expected_wallet)
            .map_err(publication_error)?;
        let private = self.private_manifest_hash()?;
        let source_private =
            serde_json::to_vec(&self.private_selection()?).map_err(|_| Error::Codec)?;
        let public = self.public_record_hash()?;
        let mut command = b"CEC-PNDR-NATIVE-SELECT-v1\0".to_vec();
        command.extend([0u8; 32]);
        command.extend(private);
        command.extend(public);
        command.push(3);
        let binding = cec_core::pndr_publication::NativeBinding {
            parent: [0; 32],
            head: self.selected_hash,
            private_manifest: private,
            public_record: public,
            command: hash(&command),
            command_kind: 3,
            archive_digest: crate::pndr_archive::digest(&archive),
            archive_length: archive.len() as u64,
        };
        let token = self.with_identity_reader(|file| {
            let mut identity = cec_crypto::Zeroizing::new(Vec::new());
            file.take(257)
                .read_to_end(&mut identity)
                .map_err(|_| Error::Io)?;
            count(&self._lock.work.archive_verification_calls, 1);
            let result = authority
                .verify_archive(
                    binding.clone(),
                    &self.selected_bytes,
                    &self.selected_bytes,
                    &source_private,
                    &identity,
                    archive,
                )
                .map_err(publication_error);
            result
        })?;
        self.check_current()?;
        if matches!(self.publication, PublicationMode::Guarded) {
            let exact_b06 = matches!(&self.selected, Selected::Joint(_, record)
                if record.version == 7 && record.b06_keyed_prefix.is_some());
            if exact_b06 {
                let reconciliation = if [
                    cec_core::pndr_dpos_b04_binding::OWNER_ROOT,
                    cec_core::pndr_dpos_b04_binding::RECIPIENT_ROOT,
                ]
                .iter()
                .any(|root| self.keyring.as_os_str() == Path::new(root).join("keyring").as_os_str())
                {
                    authority.reconcile_b04_initial(&self.keyring, &binding)
                } else {
                    authority.reconcile_b06_initial(&self.keyring, &binding)
                };
                match reconciliation.map_err(publication_error)? {
                    crate::pndr_publication::B06InitialReconciliation::Committed => {
                        return self.activate_publication(authority);
                    }
                    crate::pndr_publication::B06InitialReconciliation::Virgin => (),
                }
            }
        }
        self.mark_recovery_guarded()?;
        // On guarded B06 continuation this can follow only two fresh signed
        // virgin observations. The exact same binding/archive reaches the
        // coordinator's retained-request path; provider PREPARE atomically
        // rechecks parent, original epoch and pending state after that query.
        count(&self._lock.work.provider_archive_publications, 1);
        authority
            .publish(&binding, &token)
            .map_err(publication_error)?;
        self.activate_publication(authority)
    }
    fn check_new_publication_effect(&self) -> Result<()> {
        self.check_effect_mode()?;
        match &self.publication {
            PublicationMode::Enrolled(authority) | PublicationMode::Recovering(authority) => {
                authority
                    .check_operational_effect()
                    .map_err(publication_error)
            }
            _ => Ok(()),
        }
    }
    fn check_publication_height(&self, record: &ReplayRecord) -> Result<()> {
        // Local storage has no provider publication profile. Its authenticated
        // replay/ledger bounds remain separate from enrolled service limits.
        if matches!(self.publication, PublicationMode::Local) {
            return Ok(());
        }
        let authority = match &self.publication {
            PublicationMode::Enrolled(authority) | PublicationMode::Recovering(authority) => {
                authority
            }
            _ => return Err(Error::Unsupported),
        };
        check_record_height_envelope(record, authority)
    }
    pub fn requires_publication_archive(&self) -> bool {
        matches!(self.publication, PublicationMode::Enrolled(_))
    }
    pub(crate) fn check_effect_mode(&self) -> Result<()> {
        if matches!(self.publication, PublicationMode::LocalReadOnly) {
            return Err(Error::Poisoned);
        }
        Ok(())
    }
    pub fn check_writable(&self) -> Result<()> {
        self.check_effect_mode()?;
        self.check_current()?;
        if matches!(
            self.publication,
            PublicationMode::Guarded | PublicationMode::Recovering(_)
        ) {
            return Err(Error::Poisoned);
        }
        Ok(())
    }
    fn open_mode(
        keyring: &Path,
        objects: &Path,
        context: Context,
        wallet: Hash,
        publication: PublicationMode,
    ) -> Result<Self> {
        Self::open_mode_initial(keyring, objects, context, wallet, publication, false)
    }
    fn open_mode_initial(
        keyring: &Path,
        objects: &Path,
        context: Context,
        wallet: Hash,
        publication: PublicationMode,
        create_initial: bool,
    ) -> Result<Self> {
        Self::open_mode_handoff(
            keyring,
            objects,
            context,
            wallet,
            publication,
            create_initial,
            None,
        )
    }
    fn open_mode_handoff(
        keyring: &Path,
        objects: &Path,
        context: Context,
        wallet: Hash,
        publication: PublicationMode,
        create_initial: bool,
        handoff: Option<Hash>,
    ) -> Result<Self> {
        Self::open_mode_custody(
            keyring,
            objects,
            context,
            wallet,
            publication,
            create_initial,
            handoff,
            None,
            |_, _| Ok(()),
            false,
        )
    }
    fn open_mode_custody(
        keyring: &Path,
        objects: &Path,
        context: Context,
        wallet: Hash,
        publication: PublicationMode,
        create_initial: bool,
        handoff: Option<Hash>,
        supplied: Option<x25519::Identity>,
        authenticate: impl FnOnce(&OpeningSelection<'_>, &x25519::Identity) -> Result<()>,
        retained_data_only: bool,
    ) -> Result<Self> {
        if retained_data_only
            && (create_initial
                || handoff.is_some()
                || !matches!(publication, PublicationMode::Recovering(_)))
        {
            return Err(Error::Foreign);
        }
        if supplied.is_none() {
            crate::local_custody::refuse_legacy(keyring)?;
            crate::local_custody::refuse_legacy(objects)?;
        }
        let managed = if supplied.is_some() {
            crate::local_custody::managed_keyring(keyring)?
        } else {
            false
        };
        if !cfg!(target_os = "linux") {
            return Err(Error::Unsupported);
        }
        private_dir_chain(keyring)?;
        private_dir_chain(objects)?;
        let keyring = keyring.canonicalize().map_err(|_| Error::Io)?;
        let objects = objects.canonicalize().map_err(|_| Error::Io)?;
        match &publication {
            PublicationMode::Local
                if crate::pndr_publication::marker_present(&keyring)
                    .map_err(publication_error)? =>
            {
                return Err(Error::Poisoned);
            }
            PublicationMode::Guarded => crate::pndr_publication::validate_guarded_marker(&keyring)
                .map_err(publication_error)?,
            _ => (),
        }
        if keyring.starts_with(&objects) || objects.starts_with(&keyring) {
            return Err(Error::Permissions);
        }
        let lock = open_file(&keyring.join("writer.lock"), false, 0o600, MAX_HEAD as u64)?;
        lock.try_lock().map_err(|_| Error::Busy)?;
        let local_read_only = matches!(publication, PublicationMode::LocalReadOnly);
        if local_read_only {
            require_absent_publication_marker(&keyring)?;
        }
        let identity = match supplied {
            Some(identity) => OpeningIdentity::Supplied(identity),
            None => {
                let file = open_file(&keyring.join("identity.txt"), false, 0o600, 256)?;
                if file.metadata().map_err(|_| Error::Io)?.len() == 0 {
                    return Err(Error::Corrupt);
                }
                OpeningIdentity::Disk(file)
            }
        };
        let work = WorkCounters::default();
        let head_path = keyring.join("current-head");
        let (bytes, present) = match fs::symlink_metadata(&head_path) {
            Ok(_) => {
                let bytes = read_counted(&head_path, 0o600, MAX_HEAD, &work, ContentKind::Head)?;
                if create_initial {
                    validate_initial_selection_data(&bytes, &context, wallet)?;
                }
                (bytes, true)
            }
            Err(error) if create_initial && error.kind() == std::io::ErrorKind::NotFound => {
                // Missing selection beside protected history or staged wallet
                // objects is loss/rewind, never permission to start again.
                if fs::read_dir(&objects)
                    .map_err(|_| Error::Io)?
                    .next()
                    .is_some()
                {
                    return Err(Error::Stale);
                }
                for entry in fs::read_dir(&keyring).map_err(|_| Error::Io)? {
                    let name = entry.map_err(|_| Error::Io)?.file_name();
                    let name = name.to_str().ok_or(Error::Foreign)?;
                    if !matches!(name, "writer.lock" | "identity.txt" | "llwr-wallet-id")
                        && !(managed && name == crate::local_custody::MARKER)
                        && !name.starts_with(".initial-")
                    {
                        return Err(Error::Stale);
                    }
                }
                (initial_selection(&context, wallet)?, false)
            }
            Err(_) => return Err(Error::Io),
        };
        let selected = decode_selection(&bytes, &context, wallet)?;
        if local_read_only
            && !matches!(&selected, Selected::Joint(head, _) if head.private_kind == 2)
        {
            return Err(Error::InitializationRequired);
        }
        let selection = OpeningSelection {
            keyring: &keyring,
            objects: &objects,
            bytes: &bytes,
            present,
            context: &context,
            wallet,
        };
        if let OpeningIdentity::Supplied(identity) = &identity {
            selection.check_current()?;
            authenticate(&selection, identity)?;
            selection.check_current()?;
        }
        if !present {
            let temporary = temporary(&keyring, "initial-head");
            durable_counted(
                &temporary,
                &bytes,
                0o600,
                &work,
                ContentKind::Head,
                None,
                0,
                0,
            )?;
            directory_file(&keyring)?
                .sync_all()
                .map_err(|_| Error::Io)?;
            fs::hard_link(&temporary, &head_path).map_err(|_| Error::Io)?;
            directory_file(&keyring)?
                .sync_all()
                .map_err(|_| Error::Io)?;
        }
        let mut opened = Self {
            keyring,
            objects,
            _lock: Arc::new(WriterLock {
                _file: lock,
                poisoned: AtomicBool::new(false),
                work,
            }),
            identity,
            selected_hash: hash(&bytes),
            selected_bytes: bytes,
            selected,
            expected_context: context,
            expected_wallet: wallet,
            poisoned: false,
            publication_budget: None,
            publication,
            #[cfg(test)]
            fail_after_replace: false,
        };
        if local_read_only {
            opened.require_no_pending_private_publication()?;
        }
        opened.validate_selected_objects()?;
        // Retry durability when reopening after an uncertain selected-head sync.
        if local_read_only {
            opened.check_current()?;
        } else if !retained_data_only {
            opened.sync_directory(&opened.keyring)?;
            opened.sync_directory(&opened.objects)?;
        }
        if let Some(expected) = handoff {
            if opened.selected_hash != expected {
                return Err(Error::Stale);
            }
            opened.require_no_pending_private_publication()?;
        } else if matches!(opened.publication, PublicationMode::Enrolled(_)) {
            opened.resume_private_publication()?;
            if opened.read_history_intent(opened.selected_hash)?.is_some() {
                return Err(Error::Poisoned);
            }
        }
        if let PublicationMode::Enrolled(authority) = &opened.publication {
            authority
                .check_native_context(&opened.expected_context, opened.expected_wallet)
                .map_err(publication_error)?;
            authority
                .attach(&opened.keyring, opened.selected_hash, handoff.is_some())
                .map_err(publication_error)?;
        }
        Ok(opened)
    }

    /// Bounded exact selector DATA for a coherent encrypted backup. No decoded
    /// header or restored bytes can create a replay/read authority.
    pub fn selected_head_bytes(&self) -> Result<Vec<u8>> {
        self.check_current()?;
        Ok(self.selected_bytes.clone())
    }
    /// Selected metadata, including the bounded public-source manifest.
    /// Ciphertext ancestry and typed public sources are streamed separately.
    pub fn selected_backup_objects(&self) -> Result<Vec<(Hash, Vec<u8>)>> {
        self.check_current()?;
        let (head, record) = match &self.selected {
            Selected::Joint(head, record) => (head, record),
            _ => return Err(Error::InitializationRequired),
        };
        if head.private_kind == 2 && record.public_kind == 2 {
            let out = self.current_metadata_objects(&self.selected_bytes)?;
            self.check_current()?;
            return Ok(out);
        }
        let private_limit = if head.private_kind == 2 {
            MAX_HEAD
        } else {
            MAX_CLOSURE
        };
        let public_limit = if record.public_kind == 2 {
            MAX_DESCRIPTOR
        } else {
            MAX_CLOSURE
        };
        let mut out = Vec::with_capacity(4);
        for (id, limit) in [
            (head.private_closure, private_limit),
            (head.public_record, MAX_RECORD),
            (record.closure, public_limit),
        ]
        .into_iter()
        .chain(
            (record.public_kind == 2)
                .then_some((record.public_history, crate::recovery_history::MANIFEST_CAP)),
        ) {
            if !out.iter().any(|(seen, _)| *seen == id) {
                out.push((id, self.read_object(id, limit)?));
            }
        }
        self.check_current()?;
        Ok(out)
    }
    fn current_metadata_objects(&self, selected: &[u8]) -> Result<Vec<(Hash, Vec<u8>)>> {
        let mut layout = ArchiveMetadataLayout::new(selected)?;
        let mut objects = Vec::with_capacity(ArchiveMetadataLayout::FRAMES);
        for index in 0..ArchiveMetadataLayout::FRAMES {
            let frame = layout.frame(index)?;
            let bytes = self.read_object(frame.sha256, frame.max_bytes)?;
            layout.accept(index, frame.sha256, &bytes)?;
            objects.push((frame.sha256, bytes));
        }
        layout.history()?;
        Ok(objects)
    }
    pub fn public_history_inventory(&self) -> Result<crate::recovery_history::Manifest> {
        self.check_current()?;
        let manifest = self.retained_public_history_inventory()?;
        self.check_current()?;
        Ok(manifest)
    }
    // Authenticated retained DATA under the owned lock and unchanged local
    // selector. A recovering historical parent is not an ordinary current head.
    fn retained_public_history_inventory(&self) -> Result<crate::recovery_history::Manifest> {
        self.check_local_current()?;
        let record = match &self.selected {
            Selected::Joint(_, record) if record.public_kind == 2 => record,
            _ => return Err(Error::InitializationRequired),
        };
        let bytes =
            self.read_object(record.public_history, crate::recovery_history::MANIFEST_CAP)?;
        let manifest = checked_history_manifest(record, &bytes)?;
        self.check_local_current()?;
        Ok(manifest)
    }
    pub(crate) fn materialize_public_history(
        &self,
        destination: &Path,
        cancel: &Arc<AtomicBool>,
        deadline: std::time::Instant,
        publication: Option<cec_ledger::page_store::PublicationBudget>,
    ) -> Result<()> {
        self.check_effect_mode()?;
        let manifest = self.public_history_inventory()?;
        let extension = match &self.selected {
            Selected::Joint(_, record) => {
                cec_ledger::paged_state::PagedStateDescriptor::decode(&record.paged_descriptor)
                    .map_err(|_| Error::Codec)?
                    .operational_extension()
                    .cloned()
            }
            _ => None,
        };
        crate::recovery_history::materialize_with_extension(
            &manifest,
            destination,
            cancel,
            deadline,
            publication,
            extension.as_ref(),
            |item| {
                self.check_current()?;
                let bytes = self.read_object(
                    item.sha256,
                    usize::try_from(item.kind.limit()).map_err(|_| Error::Limit)?,
                )?;
                item.verify(&bytes)?;
                Ok(bytes)
            },
        )?;
        self.check_current()
    }
    /// Read a finite historical private backup selection from the independent
    /// retained keyring anchor under this actual sole writer lease. This is DATA
    /// only: it cannot continue native replay, authorize a spend, select a head,
    /// or mint ProtectedReadLease/VerifiedIncremental. The original generation
    /// is preserved; there is no ancestry walk or refresh to the latest head.
    pub fn retained_private_backup(
        &self,
        selection_sha: Hash,
    ) -> Result<(Vec<u8>, RootedPrivateSelection, Vec<(Hash, Vec<u8>)>)> {
        self.check_current()?;
        let selected = if selection_sha == self.selected_hash {
            self.selected_bytes.clone()
        } else {
            read_counted(
                &self
                    .keyring
                    .join(format!("retained-head-{}", hex_hash(selection_sha))),
                0o400,
                MAX_HEAD,
                &self._lock.work,
                ContentKind::Head,
            )?
        };
        if hash(&selected) != selection_sha {
            return Err(Error::Corrupt);
        }
        let head = match decode_selection(&selected, &self.expected_context, self.expected_wallet)?
        {
            Selected::Joint(head, _) if head.private_kind == 2 => head,
            _ => return Err(Error::InitializationRequired),
        };
        let objects = self.current_metadata_objects(&selected)?;
        let private =
            validate_rooted_private_data(&selected, &objects[0].1, &head.context, head.wallet)?;
        self.check_current()?;
        Ok((selected, private, objects))
    }

    pub fn work(&self) -> Work {
        self._lock.work.snapshot()
    }

    /// Restricted observer restore seam; returned data is NEVER a replay token.
    /// The observer must additionally restore/validate complete rooted public
    /// ledger state and pinned native profile before consuming this prefix.
    pub(crate) fn continuation(&self) -> Result<RetainedReplay> {
        self.protected_replay_data()
    }

    pub(crate) fn protected_replay_data(&self) -> Result<ProtectedReplayData> {
        self.check_current()?;
        self.replay_data_unchecked()
    }
    fn replay_data_unchecked(&self) -> Result<ProtectedReplayData> {
        let r = match &self.selected {
            Selected::Joint(_, r) => r,
            _ => return Err(Error::InitializationRequired),
        };
        Ok(r.retained_data())
    }

    /// Mint a read lease from this actual validated protected selection. This
    /// releases Rust's owner borrow, allowing private index reads in the actor,
    /// while retaining the sole real writer lock. An initial selection has no replay.
    pub fn protected_read_lease(&self) -> Result<ProtectedReadLease> {
        self.check_current()?;
        if !matches!(self.selected, Selected::Joint(_, _)) {
            return Err(Error::InitializationRequired);
        }
        Ok(ProtectedReadLease {
            _lock: Arc::clone(&self._lock),
            keyring: self.keyring.clone(),
            selected_sha: self.selected_hash,
            context: self.expected_context.clone(),
            wallet: self.expected_wallet,
            publication: self.publication.clone(),
        })
    }

    /// Copy only the checked cut for the signed S01 inventory join. Borrowed
    /// wallet reads can proceed while this selection retains the same lock.
    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn stopped_staking_selection(&self) -> Result<StoppedStakingSelection> {
        if !matches!(self.publication, PublicationMode::LocalReadOnly) {
            return Err(Error::Unsupported);
        }
        let lease = self.protected_read_lease()?;
        let (head, record) = match &self.selected {
            Selected::Joint(head, record) if head.private_kind == 2 && record.public_kind == 2 => {
                (head, record)
            }
            _ => return Err(Error::InitializationRequired),
        };
        let tree = record.state_roots.first().ok_or(Error::Corrupt)?;
        let payments = record
            .state_roots
            .iter()
            .find(|root| root.namespace == "payments")
            .ok_or(Error::Corrupt)?;
        Ok(StoppedStakingSelection {
            lease,
            engine_genesis: record.engine_genesis_sha,
            chain_id: record.chain_id.clone(),
            height: record.height,
            block: record.native_block_hash,
            time: cec_core::block_context::ConsensusTime {
                seconds: record.header_time_seconds,
                nanos: record.header_time_nanos,
            },
            state: record.app_hash,
            root: tree.root,
            tree_size: tree.count,
            payment_count: payments.count,
            public_record: head.public_record,
            public_descriptor: record.paged_descriptor_sha,
        })
    }

    pub fn wallet_identity(&self) -> Result<Hash> {
        self.check_current()?;
        Ok(self.expected_wallet)
    }
    pub fn expected_context(&self) -> &Context {
        &self.expected_context
    }
    pub fn keyring_directory(&self) -> &Path {
        &self.keyring
    }
    pub fn objects_directory(&self) -> &Path {
        &self.objects
    }
    /// DATA copied from the selected protected private root. WalletStore must
    /// decrypt/validate the actual manifest and chosen indexes before using it.
    pub fn private_selection(&self) -> Result<RootedPrivateSelection> {
        self.check_current()?;
        match &self.selected {
            Selected::Joint(head, _) if head.private_kind == 2 => {
                self.read_rooted_private(head.private_closure)
            }
            _ => Err(Error::InitializationRequired),
        }
    }

    /// Retained DATA for an already-held local writer, including after an
    /// execution cutoff. This deliberately grants no current publication or
    /// financial authority. Only selection-neutral encrypted result retention
    /// may use it; adopting that result still requires ordinary fresh checks.
    pub fn retained_private_selection(&self) -> Result<RootedPrivateSelection> {
        self.check_local_current()?;
        self.with_retained_identity_reader(|_| Ok(()))?;
        let selected = match &self.selected {
            Selected::Joint(head, _) if head.private_kind == 2 => {
                self.read_rooted_private(head.private_closure)?
            }
            _ => return Err(Error::InitializationRequired),
        };
        if selected.wallet != self.expected_wallet || selected.context != self.expected_context {
            return Err(Error::Foreign);
        }
        self.check_local_current()?;
        Ok(selected)
    }

    /// Exact independently protected anchor, binding each initial or current transition.
    /// The returned digest alone cannot create a replay or lock capability.
    pub fn selection_hash(&self) -> Result<Hash> {
        self.check_current()?;
        Ok(self.selected_hash)
    }

    /// Stage immutable ciphertext DATA only. This does not change selection or
    /// construct PrivateCandidate; the rooted wallet adapter must validate the
    /// complete encrypted index/intent/policy closure before sealing a candidate.
    pub fn stage_ciphertext_object(&mut self, bytes: &[u8]) -> Result<Hash> {
        self.check_writable()?;
        self.set_poisoned(true);
        let id = self.publish(bytes)?;
        self.set_poisoned(false);
        Ok(id)
    }

    /// The actual age adapter can read the established identity under this owned
    /// lease. It must keep plaintext local/zeroizing and acquire no second lock.
    /// No writer-lock FD or caller supplied authority is accepted or returned.
    pub fn with_identity_reader<T>(
        &self,
        operation: impl FnOnce(&mut dyn Read) -> Result<T>,
    ) -> Result<T> {
        self.check_current()?;
        self.with_retained_identity_reader(operation)
    }
    /// Internal DATA-only access under the owned lock and unchanged local
    /// selector. Only prospective-intent authentication/reconciliation uses this
    /// while providers may already have committed the exact successor.
    fn with_retained_identity_reader<T>(
        &self,
        operation: impl FnOnce(&mut dyn Read) -> Result<T>,
    ) -> Result<T> {
        self.check_local_current()?;
        let result = match &self.identity {
            OpeningIdentity::Disk(original) => {
                let mut file = open_file(&self.keyring.join("identity.txt"), false, 0o600, 256)?;
                let original = original.metadata().map_err(|_| Error::Io)?;
                let current = file.metadata().map_err(|_| Error::Io)?;
                if original.dev() != current.dev() || original.ino() != current.ino() {
                    return Err(Error::Stale);
                }
                operation(&mut file)
            }
            OpeningIdentity::Supplied(identity) => {
                // age's SecretString zeroizes this temporary encoding on drop.
                let encoded = identity.to_string();
                operation(&mut encoded.expose_secret().as_bytes())
            }
        }?;
        self.check_local_current()?;
        Ok(result)
    }

    pub fn generation(&self) -> Result<u64> {
        self.check_current()?;
        match &self.selected {
            Selected::Joint(h, _) => Ok(h.generation),
            _ => Err(Error::InitializationRequired),
        }
    }
    pub fn replay_height(&self) -> Result<u64> {
        self.check_current()?;
        match &self.selected {
            Selected::Joint(_, r) => Ok(r.height),
            _ => Err(Error::InitializationRequired),
        }
    }
    /// Data reference for rooted-store restoration; does not create VerifiedReplay.
    pub fn public_record_hash(&self) -> Result<Hash> {
        self.check_current()?;
        match &self.selected {
            Selected::Joint(h, _) => Ok(h.public_record),
            _ => Err(Error::InitializationRequired),
        }
    }
    pub fn private_manifest_hash(&self) -> Result<Hash> {
        self.check_current()?;
        match &self.selected {
            Selected::Joint(h, _) if h.private_kind == 2 => Ok(self
                .read_rooted_private(h.private_closure)?
                .manifest_cipher_sha),
            Selected::Joint(h, _) => Ok(self.read_closure(h.private_closure)?.manifest),
            Selected::Initial => Err(Error::InitializationRequired),
        }
    }

    fn validate_rooted_private(
        &self,
        private: &RootedPrivateSelection,
        generation: u64,
    ) -> Result<()> {
        self.validate_rooted_private_data(private, generation)?;
        let f = open_file(
            &self.objects.join(hex_hash(private.manifest_cipher_sha)),
            false,
            0o400,
            MAX_OBJECT,
        )?;
        self._lock.work.sync_file(&f)?;
        self.sync_directory(&self.objects)
    }
    fn validate_rooted_private_data(
        &self,
        private: &RootedPrivateSelection,
        generation: u64,
    ) -> Result<()> {
        if self.publication_capacity().is_ok()
            && generation >= cec_core::pndr_publication::S28Local::MAX_PRIVATE_GENERATIONS as u64
        {
            return Err(Error::Limit);
        }
        if private.source_selection_sha != self.selected_hash || private.generation != generation {
            return Err(Error::Stale);
        }
        if private.wallet != self.expected_wallet || private.context != self.expected_context {
            return Err(Error::Foreign);
        }
        if private.manifest_cipher_len == 0
            || private.manifest_cipher_len > MAX_OBJECT
            || private.rooted_manifest_commitment == [0; 32]
        {
            return Err(Error::Limit);
        }
        let bytes = self.read_object(private.manifest_cipher_sha, MAX_OBJECT as usize)?;
        if bytes.len() as u64 != private.manifest_cipher_len {
            return Err(Error::Corrupt);
        }
        // Actual age authentication and complete chosen-index validation occur in
        // WalletStore under with_identity_reader, never inferred from this header.
        if !bytes.starts_with(b"age-encryption.org/v1\n") {
            return Err(Error::Codec);
        }
        Ok(())
    }
    fn read_rooted_private(&self, id: Hash) -> Result<RootedPrivateSelection> {
        decode(&self.read_object(id, MAX_HEAD)?, MAX_HEAD)
    }

    pub fn commit_private(&mut self, private: RootedPrivateSelection) -> Result<()> {
        let prepared = self.prepare_private(private)?;
        self.finish_publication(prepared, None)
    }
    pub fn prepare_private(
        &mut self,
        private: RootedPrivateSelection,
    ) -> Result<PreparedPublication> {
        self.check_writable()?;
        self.check_new_publication_effect()?;
        // Never replace an interrupted operation with fresh randomized private
        // ciphertext. Ordinary reopen reconciles the retained exact operation.
        self.require_no_pending_private_publication()?;
        let (old, record) = match &self.selected {
            Selected::Joint(h, r) => (h.clone(), r.clone()),
            _ => return Err(Error::InitializationRequired),
        };
        let generation = old.generation.checked_add(1).ok_or(Error::Limit)?;
        self.check_publication_height(&record)?;
        if let Err(error) = self.validate_rooted_private(&private, generation) {
            if error == Error::Io {
                self.set_poisoned(true);
            }
            return Err(error);
        }
        self.set_poisoned(true);
        let private_closure = self.publish(&canonical(&private, MAX_HEAD)?)?;
        self.prepare_install(
            Head {
                generation,
                previous_head: self.selected_hash,
                private_closure,
                private_kind: 2,
                ..old
            },
            record,
        )
    }

    fn check_replay_source(
        &self,
        source_public: Option<Hash>,
        source_selection: Hash,
    ) -> Result<()> {
        self.check_current()?;
        match (source_public, &self.selected) {
            (Some(source), Selected::Joint(head, _)) if source == head.public_record => Ok(()),
            (None, Selected::Initial) if source_selection == self.selected_hash => Ok(()),
            _ => Err(Error::Stale),
        }
    }

    /// Only the genuine incremental observer seal can authorize a changed public
    /// record. No public factory accepts decoded roots or serialized replay data.
    /// CompletedReplay is minted after full native completion AND shared evaluator
    /// activation; its retained paged repositories already own durable closures.
    #[cfg(not(test))]
    pub(crate) fn prepare_replay_candidate(
        &self,
        completed: crate::incremental::CompletedReplay,
    ) -> Result<ReplayCandidate> {
        self.check_current()?;
        self.prepare_replay_candidate_data(completed)
    }
    #[cfg(not(test))]
    fn prepare_replay_candidate_data(
        &self,
        completed: crate::incremental::CompletedReplay,
    ) -> Result<ReplayCandidate> {
        self.check_new_publication_effect()?;
        self.replay_candidate_data(completed, false)
    }
    #[cfg(not(test))]
    fn replay_candidate_data(
        &self,
        completed: crate::incremental::CompletedReplay,
        retained_only: bool,
    ) -> Result<ReplayCandidate> {
        self.check_local_current()?;
        // Long public verification may overlap private intent/outbox commits.
        // Rebase ONLY a sealed completion whose exact source public record is
        // still selected; no public root/context or new block is reinterpreted.
        match (completed.source_public_record_hash(), &self.selected) {
            (Some(source), Selected::Joint(head, _)) if source == head.public_record => (),
            (None, Selected::Initial)
                if completed.source_selection_hash() == self.selected_hash =>
            {
                ()
            }
            _ => return Err(Error::Stale),
        }
        match &self.selected {
            Selected::Joint(_, retained)
                if completed.source_height() != retained.height
                    || completed.source_app_hash() != retained.app_hash =>
            {
                return Err(Error::Corrupt);
            }
            Selected::Initial if completed.source_height() != 0 => return Err(Error::Corrupt),
            _ => (),
        }
        let context = completed.context();
        let context = Context {
            network: context.network,
            config: context.config,
            genesis: completed.genesis_hash(),
            profile: context.profile,
        };
        if context != self.expected_context {
            return Err(Error::Foreign);
        }
        let descriptor_bytes = completed.paged_descriptor().to_vec();
        if descriptor_bytes.len() > MAX_DESCRIPTOR {
            return Err(Error::Limit);
        }
        let descriptor = cec_ledger::paged_state::PagedStateDescriptor::decode(&descriptor_bytes)
            .map_err(|_| Error::Corrupt)?;
        if descriptor.encode().map_err(|_| Error::Corrupt)? != descriptor_bytes
            || descriptor.context().network != context.network
            || descriptor.context().config != context.config
            || descriptor.context().profile != context.profile
            || descriptor.genesis() != context.genesis
            || descriptor.state_hash() != completed.app_hash()
        {
            return Err(Error::Corrupt);
        }
        let evidence_bytes = completed.block_evidence_descriptor().to_vec();
        if evidence_bytes.len() > MAX_HEAD {
            return Err(Error::Limit);
        }
        let evidence =
            cec_ledger::page_store::Root::decode(&evidence_bytes).map_err(|_| Error::Corrupt)?;
        let prefix = completed.native_prefix();
        if prefix.height() != descriptor.height() || evidence.count() != prefix.height() {
            return Err(Error::Corrupt);
        }
        let mut history_objects = if completed.source_height() == 0 {
            Vec::new()
        } else {
            let retained = self.retained_public_history_inventory()?;
            if retained.height != completed.source_height() {
                return Err(Error::Corrupt);
            }
            retained.objects
        };
        for (item, path) in completed.history_sources() {
            let bytes = crate::recovery_history::read_source(path, item.kind.limit())?;
            item.verify(&bytes)?;
            if self.publication_object(&bytes, retained_only)? != item.sha256 {
                return Err(Error::Corrupt);
            }
            history_objects.push(item.clone());
        }
        let history = crate::recovery_history::Manifest {
            context: context.clone(),
            engine_genesis: prefix.engine_genesis_sha().map_err(|_| Error::Corrupt)?,
            height: prefix.height(),
            evidence: evidence_bytes.clone(),
            objects: history_objects,
        };
        let public_history = self.publication_object(
            &history.encode_with_extension(descriptor.operational_extension())?,
            retained_only,
        )?;
        let mut roots = vec![StateRoot {
            namespace: "commitment_tree".into(),
            root: descriptor.root(),
            count: descriptor.tree_size(),
        }];
        if cec_ledger::paged_state::PagedStateDescriptor::index_names().len()
            != descriptor.index_roots().len()
        {
            return Err(Error::Corrupt);
        }
        for (name, root) in cec_ledger::paged_state::PagedStateDescriptor::index_names()
            .iter()
            .zip(descriptor.index_roots())
        {
            roots.push(StateRoot {
                namespace: (*name).to_string(),
                root: root.commitment(),
                count: root.count(),
            });
        }
        roots.push(StateRoot {
            namespace: "block_evidence".into(),
            root: evidence.commitment(),
            count: evidence.count(),
        });
        let b06_keyed_prefix = completed.b06_keyed_prefix();
        let record = ReplayRecord {
            version: if b06_keyed_prefix.is_some() { 7 } else { 6 },
            b06_keyed_prefix,
            context,
            wallet: self.expected_wallet,
            height: prefix.height(),
            engine_genesis_sha: prefix.engine_genesis_sha().map_err(|_| Error::Corrupt)?,
            chain_id: prefix.chain_id().to_string(),
            validators_hash: prefix.validators_hash().map_err(|_| Error::Corrupt)?,
            current_powers: prefix.current_powers().to_vec(),
            next_powers: prefix.next_powers().to_vec(),
            next_validators_hash: prefix.next_validators_hash().map_err(|_| Error::Corrupt)?,
            consensus_hash: prefix.consensus_hash().map_err(|_| Error::Corrupt)?,
            block_version: prefix.block_version(),
            app_version: prefix.app_version(),
            native_block_hash: prefix.block_hash().map_err(|_| Error::Corrupt)?,
            native_part_set_total: prefix.part_set_total(),
            native_part_set_hash: prefix.part_set_hash().map_err(|_| Error::Corrupt)?,
            header_time_seconds: prefix.time_seconds(),
            header_time_nanos: prefix.time_nanos(),
            results_hash: prefix.result_hash().map_err(|_| Error::Corrupt)?,
            header_previous_app_hash: completed.previous_app_hash(),
            app_hash: completed.app_hash(),
            paged_descriptor_sha: hash(&descriptor_bytes),
            closure: hash(&descriptor_bytes),
            paged_descriptor: descriptor_bytes,
            state_roots: roots,
            public_kind: 2,
            block_evidence_descriptor: evidence_bytes,
            public_history,
        };
        record.validate()?;
        Ok(ReplayCandidate {
            selected_hash: self.selected_hash,
            record,
        })
    }

    pub fn commit_joint(
        &mut self,
        private: RootedPrivateSelection,
        replay: ReplayCandidate,
    ) -> Result<()> {
        let prepared = self.prepare_joint(private, replay)?;
        self.finish_publication(prepared, None)
    }
    pub fn prepare_joint(
        &mut self,
        private: RootedPrivateSelection,
        replay: ReplayCandidate,
    ) -> Result<PreparedPublication> {
        self.check_writable()?;
        self.require_no_pending_private_publication()?;
        self.prepare_joint_data(private, replay)
    }
    fn prepare_joint_data(
        &mut self,
        private: RootedPrivateSelection,
        replay: ReplayCandidate,
    ) -> Result<PreparedPublication> {
        self.check_new_publication_effect()?;
        self.prepare_joint_inner(private, replay, false)
    }
    fn prepare_joint_inner(
        &mut self,
        private: RootedPrivateSelection,
        replay: ReplayCandidate,
        retained_only: bool,
    ) -> Result<PreparedPublication> {
        self.check_local_current()?;
        if replay.selected_hash != self.selected_hash {
            return Err(Error::Stale);
        }
        replay.record.validate()?;
        self.check_publication_height(&replay.record)?;
        if replay.record.public_kind != 2
            || replay.record.context != self.expected_context
            || replay.record.wallet != self.expected_wallet
        {
            return Err(Error::Foreign);
        }
        let generation = match &self.selected {
            Selected::Joint(h, old) => {
                if replay.record.height <= old.height {
                    return Err(Error::Stale);
                }
                if replay.record.engine_genesis_sha != old.engine_genesis_sha
                    || replay.record.chain_id != old.chain_id
                    || replay.record.consensus_hash != old.consensus_hash
                    || replay.record.block_version != old.block_version
                    || replay.record.app_version != old.app_version
                {
                    return Err(Error::Foreign);
                }
                h.generation.checked_add(1).ok_or(Error::Limit)?
            }
            Selected::Initial => 0,
        };
        if let Err(error) = if retained_only {
            self.validate_rooted_private_data(&private, generation)
        } else {
            self.validate_rooted_private(&private, generation)
        } {
            if !retained_only && error == Error::Io {
                self.set_poisoned(true);
            }
            return Err(error);
        }
        if !retained_only {
            self.set_poisoned(true);
        }
        let private_closure =
            self.publication_object(&canonical(&private, MAX_HEAD)?, retained_only)?;
        let descriptor = self.publication_object(&replay.record.paged_descriptor, retained_only)?;
        if descriptor != replay.record.closure {
            return Err(Error::Corrupt);
        }
        let public_record =
            self.publication_object(&canonical(&replay.record, MAX_RECORD)?, retained_only)?;
        let head = Head {
            version: 2,
            context: self.expected_context.clone(),
            wallet: self.expected_wallet,
            generation,
            previous_head: self.selected_hash,
            private_closure,
            private_kind: 2,
            public_record,
        };
        if retained_only {
            self.prepare_install_data(head, replay.record)
        } else {
            self.prepare_install(head, replay.record)
        }
    }

    /// Ordinary private commits cannot supply or change a public reference.
    #[cfg(test)]
    fn commit_fixture_private(&mut self, candidate: PrivateCandidate) -> Result<()> {
        self.check_current()?;
        let (old, record) = match &self.selected {
            Selected::Joint(h, r) => (h.clone(), r.clone()),
            _ => return Err(Error::InitializationRequired),
        };
        self.check_private(&candidate)?;
        let generation = old.generation.checked_add(1).ok_or(Error::Limit)?;
        self.set_poisoned(true);
        let private_closure = self.persist_closure(&candidate.closure, &candidate.objects)?;
        let next = Head {
            generation,
            previous_head: self.selected_hash,
            private_closure,
            public_record: old.public_record,
            ..old
        };
        self.install(next, record)
    }

    /// Selects private and public changes together, after BOTH closures are durable.
    /// The opaque candidates must target this exact selected head, not a decoded
    /// generation number. Fresh initialization has no prior public replay authority.
    #[cfg(test)]
    fn commit_fixture_replay(
        &mut self,
        private: PrivateCandidate,
        replay: ReplayCandidate,
    ) -> Result<()> {
        self.check_current()?;
        self.check_private(&private)?;
        if replay.selected_hash != self.selected_hash {
            return Err(Error::Stale);
        }
        replay.record.validate()?;
        if replay.record.context != self.expected_context
            || replay.record.wallet != self.expected_wallet
        {
            return Err(Error::Foreign);
        }
        let generation = match &self.selected {
            Selected::Joint(h, old) => {
                if replay.record.engine_genesis_sha != old.engine_genesis_sha
                    || replay.record.chain_id != old.chain_id
                    || replay.record.consensus_hash != old.consensus_hash
                    || replay.record.block_version != old.block_version
                    || replay.record.app_version != old.app_version
                {
                    return Err(Error::Foreign);
                }
                if replay.record.height <= old.height {
                    return Err(Error::Stale);
                }
                // Full intermediate previous-state/header checks belong to the
                // sealed observer factory. A final header hash cannot stand in.
                h.generation.checked_add(1).ok_or(Error::Limit)?
            }
            Selected::Initial => 0,
        };
        if hash(&canonical(&replay.closure, MAX_CLOSURE)?) != replay.record.closure {
            return Err(Error::Corrupt);
        }
        self.set_poisoned(true);
        let private_closure = self.persist_closure(&private.closure, &private.objects)?;
        self.persist_closure(&replay.closure, &replay.objects)?;
        let public_record = self.publish(&canonical(&replay.record, MAX_RECORD)?)?;
        let next = Head {
            version: 2,
            context: self.expected_context.clone(),
            wallet: self.expected_wallet,
            generation,
            previous_head: self.selected_hash,
            private_closure,
            private_kind: 1,
            public_record,
        };
        self.install(next, replay.record)
    }

    #[cfg(test)]
    fn check_private(&self, candidate: &PrivateCandidate) -> Result<()> {
        if candidate.selected_hash != self.selected_hash {
            return Err(Error::Stale);
        }
        if candidate.context != self.expected_context
            || candidate.wallet != self.expected_wallet
            || candidate.closure.context != self.expected_context
            || candidate.closure.wallet != self.expected_wallet
        {
            return Err(Error::Foreign);
        }
        candidate.closure.validate()
    }
    fn set_poisoned(&mut self, value: bool) {
        self.poisoned = value;
        self._lock.poisoned.store(value, Ordering::Release);
    }
    fn ensure_usable(&self) -> Result<()> {
        if self.poisoned {
            Err(Error::Poisoned)
        } else {
            Ok(())
        }
    }
    fn check_local_current(&self) -> Result<()> {
        self.ensure_usable()?;
        self.check_local_selection_bytes()
    }
    // Internal byte CAS also used while an exact owning publication has
    // deliberately poisoned ordinary access. It creates no read/write lease.
    fn check_local_selection_bytes(&self) -> Result<()> {
        if read_counted(
            &self.keyring.join("current-head"),
            0o600,
            MAX_HEAD,
            &self._lock.work,
            ContentKind::Head,
        )? != self.selected_bytes
        {
            return Err(Error::Stale);
        }
        Ok(())
    }
    fn check_current(&self) -> Result<()> {
        self.check_local_current()?;
        match &self.publication {
            PublicationMode::Recovering(_) => return Err(Error::Poisoned),
            PublicationMode::Enrolled(authority) => authority
                .check_current(self.selected_hash)
                .map_err(publication_error)?,
            PublicationMode::LocalReadOnly => {
                require_absent_publication_marker(&self.keyring)?;
                self.require_no_pending_private_publication()?;
            }
            PublicationMode::Local
                if crate::pndr_publication::marker_present(&self.keyring)
                    .map_err(publication_error)? =>
            {
                return Err(Error::Poisoned);
            }
            PublicationMode::Guarded => {
                crate::pndr_publication::validate_guarded_marker(&self.keyring)
                    .map_err(publication_error)?
            }
            _ => (),
        }
        Ok(())
    }
    fn read_object(&self, id: Hash, limit: usize) -> Result<Vec<u8>> {
        let bytes = read_counted(
            &self.objects.join(hex_hash(id)),
            0o400,
            limit,
            &self._lock.work,
            ContentKind::Object,
        )?;
        if hash(&bytes) != id {
            return Err(Error::Corrupt);
        }
        Ok(bytes)
    }
    fn read_closure(&self, id: Hash) -> Result<Closure> {
        let closure: Closure = decode(&self.read_object(id, MAX_CLOSURE)?, MAX_CLOSURE)?;
        closure.validate()?;
        if closure.context != self.expected_context || closure.wallet != self.expected_wallet {
            return Err(Error::Foreign);
        }
        Ok(closure)
    }
    fn validate_closure_objects(&self, closure: &Closure) -> Result<()> {
        closure.validate()?;
        for id in &closure.objects {
            let file = open_file(&self.objects.join(hex_hash(*id)), false, 0o400, MAX_OBJECT)
                .map_err(|e| {
                    count(&self._lock.work.failed_io_operations, 1);
                    e
                })?;
            count(&self._lock.work.object_reads, 1);
            let mut digest = Sha256::new();
            let mut reader = file;
            let mut buffer = [0; 64 * 1024];
            loop {
                let n = self._lock.work.io(reader.read(&mut buffer))?;
                count(&self._lock.work.object_read_bytes, n as u64);
                if n == 0 {
                    break;
                }
                digest.update(&buffer[..n]);
            }
            let actual: Hash = digest.finalize().into();
            if actual != *id {
                return Err(Error::Corrupt);
            }
            self._lock.work.sync_file(&reader)?;
        }
        self.sync_directory(&self.objects)
    }
    fn validate_selected_objects(&mut self) -> Result<()> {
        if let Selected::Joint(head, _) = &self.selected {
            let head = head.clone();
            let record: ReplayRecord = decode(
                &self.read_object(head.public_record, MAX_RECORD)?,
                MAX_RECORD,
            )?;
            record.validate()?;
            if record.context != head.context || record.wallet != head.wallet {
                return Err(Error::Foreign);
            }
            match head.private_kind {
                1 if cfg!(test) => {
                    self.validate_closure_objects(&self.read_closure(head.private_closure)?)?
                }
                2 => {
                    let private = self.read_rooted_private(head.private_closure)?;
                    if private.context != head.context
                        || private.wallet != head.wallet
                        || private.generation != head.generation
                        || private.source_selection_sha != head.previous_head
                    {
                        return Err(Error::Foreign);
                    }
                    let bytes =
                        self.read_object(private.manifest_cipher_sha, MAX_OBJECT as usize)?;
                    if bytes.len() as u64 != private.manifest_cipher_len
                        || !bytes.starts_with(b"age-encryption.org/v1\n")
                    {
                        return Err(Error::Corrupt);
                    }
                }
                _ => return Err(Error::Codec),
            }
            match record.public_kind {
                1 if cfg!(test) && !matches!(self.publication, PublicationMode::LocalReadOnly) => {
                    self.validate_closure_objects(&self.read_closure(record.closure)?)?
                }
                2 => {
                    if self.read_object(record.closure, MAX_DESCRIPTOR)? != record.paged_descriptor
                    {
                        return Err(Error::Corrupt);
                    }
                    // Rooted restore and complete state validation precede replay
                    // capability construction in incremental, not in this codec.
                }
                _ => return Err(Error::Codec),
            }
            self.selected = Selected::Joint(head, record);
        }
        Ok(())
    }
    fn persist_closure(&self, closure: &Closure, objects: &[Vec<u8>]) -> Result<Hash> {
        closure.validate()?;
        if closure.context != self.expected_context || closure.wallet != self.expected_wallet {
            return Err(Error::Foreign);
        }
        if objects.len() > MAX_CLOSURE_OBJECTS {
            return Err(Error::Limit);
        }
        let mut supplied: Vec<Hash> = objects.iter().map(|v| hash(v)).collect();
        supplied.sort();
        if supplied != closure.objects {
            return Err(Error::Corrupt);
        }
        let total = objects
            .iter()
            .try_fold(0usize, |n, v| n.checked_add(v.len()).ok_or(Error::Limit))?;
        if total > MAX_OBJECT as usize {
            return Err(Error::Limit);
        }
        for bytes in objects {
            self.publish(bytes)?;
        }
        self.validate_closure_objects(closure)?;
        self.publish(&canonical(closure, MAX_CLOSURE)?)
    }
    fn publication_object(&self, bytes: &[u8], retained_only: bool) -> Result<Hash> {
        if !retained_only {
            return self.publish(bytes);
        }
        if bytes.len() as u64 > MAX_OBJECT {
            return Err(Error::Limit);
        }
        let id = hash(bytes);
        if self.read_object(id, MAX_OBJECT as usize)? != bytes {
            return Err(Error::Corrupt);
        }
        Ok(id)
    }
    fn publish(&self, bytes: &[u8]) -> Result<Hash> {
        self.check_effect_mode()?;
        if bytes.len() as u64 > MAX_OBJECT {
            return Err(Error::Limit);
        }
        let id = hash(bytes);
        let final_path = self.objects.join(hex_hash(id));
        if fs::symlink_metadata(&final_path).is_ok() {
            if self.read_object(id, MAX_OBJECT as usize)? != bytes {
                return Err(Error::Corrupt);
            }
            // A prior attempt may have failed after linking but before dirsync.
            self.sync_directory(&self.objects)?;
            return Ok(id);
        }
        let publication = cec_ledger::page_store::publication_budget(
            &self.objects,
            self.publication_budget.clone(),
        );
        let permit = publication
            .as_ref()
            .map(|budget| {
                budget(
                    &self.objects,
                    cec_ledger::page_store::PublicationGrowth {
                        bytes: (bytes.len() as u64).checked_mul(2).ok_or(())?,
                        files: 2,
                        retained_bytes: i64::try_from(bytes.len())
                            .map_err(|_| ())?
                            .checked_mul(2)
                            .ok_or(())?,
                        retained_files: 2,
                        height: None,
                    },
                )
            })
            .transpose()
            .map_err(|_| Error::Limit)?;
        let temporary = temporary(&self.objects, "object");
        durable_counted(
            &temporary,
            bytes,
            0o400,
            &self._lock.work,
            ContentKind::Object,
            permit.as_deref(),
            0,
            0,
        )?;
        self.sync_directory(&self.objects)?;
        match fs::hard_link(&temporary, &final_path) {
            Ok(()) => {
                if let Some(p) = &permit {
                    p.materialized(2 * bytes.len() as i64, 2)
                        .map_err(|_| Error::Limit)?;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (),
            Err(_) => return Err(Error::Io),
        }
        if self.read_object(id, MAX_OBJECT as usize)? != bytes {
            return Err(Error::Corrupt);
        }
        self.sync_directory(&self.objects)?;
        if let Some(p) = permit {
            p.published().map_err(|_| Error::Limit)?;
        }
        // Preserve both successful immutable aliases and failed temporary evidence.
        Ok(id)
    }
    fn install(&mut self, head: Head, record: ReplayRecord) -> Result<()> {
        let prepared = self.prepare_install(head, record)?;
        self.finish_publication(prepared, None)
    }
    fn prepare_install(&mut self, head: Head, record: ReplayRecord) -> Result<PreparedPublication> {
        self.check_new_publication_effect()?;
        let prepared = self.prepare_install_data(head, record)?;
        self.set_poisoned(false);
        Ok(prepared)
    }
    fn prepare_install_data(
        &self,
        head: Head,
        record: ReplayRecord,
    ) -> Result<PreparedPublication> {
        self.check_local_selection_bytes()?;
        record.validate()?;
        let mut encoded = JOINT.to_vec();
        encoded.extend(canonical(&head, MAX_HEAD - JOINT.len())?);
        let private = self.read_rooted_private(head.private_closure);
        let manifest = if head.private_kind == 2 {
            private?.manifest_cipher_sha
        } else {
            self.read_closure(head.private_closure)?.manifest
        };
        let mut command = b"CEC-PNDR-NATIVE-SELECT-v1\0".to_vec();
        command.extend(self.selected_hash);
        command.extend(manifest);
        command.extend(head.public_record);
        let command_kind = match &self.selected {
            Selected::Joint(old, _) if old.public_record == head.public_record => 1,
            _ => 2,
        };
        command.push(command_kind);
        let binding = cec_core::pndr_publication::NativeBinding {
            parent: self.selected_hash,
            head: hash(&encoded),
            private_manifest: manifest,
            public_record: head.public_record,
            command: hash(&command),
            command_kind,
            archive_digest: [0; 32],
            archive_length: 0,
        };
        let metadata = if head.private_kind == 2 && record.public_kind == 2 {
            self.current_metadata_objects(&encoded)?
        } else {
            let mut metadata = Vec::with_capacity(4);
            let private_limit = if head.private_kind == 2 {
                MAX_HEAD
            } else {
                MAX_CLOSURE
            };
            let public_limit = if record.public_kind == 2 {
                MAX_DESCRIPTOR
            } else {
                MAX_CLOSURE
            };
            for (id, limit) in [
                (head.private_closure, private_limit),
                (head.public_record, MAX_RECORD),
                (record.closure, public_limit),
            ]
            .into_iter()
            .chain(
                (record.public_kind == 2)
                    .then_some((record.public_history, crate::recovery_history::MANIFEST_CAP)),
            ) {
                if !metadata.iter().any(|(seen, _)| *seen == id) {
                    metadata.push((id, self.read_object(id, limit)?));
                }
            }
            metadata
        };
        let prepared = PreparedPublication {
            source: self.selected_hash,
            authority_epoch: match &self.publication {
                PublicationMode::Enrolled(authority) | PublicationMode::Recovering(authority) => {
                    Some(authority.epoch_identity().map_err(publication_error)?)
                }
                _ => None,
            },
            head,
            record,
            encoded,
            metadata,
            binding,
        };
        Ok(prepared)
    }
    /// Full native parser/auditor completion bound to this exact opaque staged
    /// candidate. There is no token factory accepting an asserted digest/pass.
    pub fn verify_publication_archive(
        &self,
        prepared: &mut PreparedPublication,
        archive: Vec<u8>,
    ) -> Result<crate::pndr_archive::ProtectedArchive> {
        self.check_writable()?;
        let token = self.verify_retained_publication_archive(prepared, archive)?;
        self.check_writable()?;
        Ok(token)
    }
    fn verify_retained_publication_archive(
        &self,
        prepared: &mut PreparedPublication,
        archive: Vec<u8>,
    ) -> Result<crate::pndr_archive::ProtectedArchive> {
        self.check_local_current()?;
        if prepared.source != self.selected_hash {
            return Err(Error::Stale);
        }
        let authority = match &self.publication {
            PublicationMode::Enrolled(a) | PublicationMode::Recovering(a) => a,
            _ => return Err(Error::Unsupported),
        };
        if prepared.authority_epoch != Some(authority.epoch_identity().map_err(publication_error)?)
        {
            return Err(Error::Stale);
        }
        prepared.binding.archive_digest = crate::pndr_archive::digest(&archive);
        prepared.binding.archive_length = archive.len() as u64;
        let source_private = match &self.selected {
            Selected::Joint(head, _) if head.private_kind == 2 => {
                serde_json::to_vec(&self.read_rooted_private(head.private_closure)?)
                    .map_err(|_| Error::Codec)?
            }
            _ => return Err(Error::Unsupported),
        };
        let token = self.with_retained_identity_reader(|file| {
            let mut identity = cec_crypto::Zeroizing::new(Vec::new());
            file.take(257)
                .read_to_end(&mut identity)
                .map_err(|_| Error::Io)?;
            count(&self._lock.work.archive_verification_calls, 1);
            let result = authority
                .verify_archive(
                    prepared.binding.clone(),
                    &prepared.encoded,
                    &self.selected_bytes,
                    &source_private,
                    &identity,
                    archive,
                )
                .map_err(publication_error);
            result
        })?;
        self.check_local_current()?;
        if prepared.source != self.selected_hash {
            return Err(Error::Stale);
        }
        Ok(token)
    }
    pub fn finish_publication(
        &mut self,
        prepared: PreparedPublication,
        archive: Option<crate::pndr_archive::ProtectedArchive>,
    ) -> Result<()> {
        self.finish_publication_diagnosed(prepared, archive)
            .map_err(|(_, error)| error)
    }
    pub fn finish_publication_diagnosed(
        &mut self,
        prepared: PreparedPublication,
        archive: Option<crate::pndr_archive::ProtectedArchive>,
    ) -> std::result::Result<(), (FinishStage, Error)> {
        self.check_writable()
            .map_err(|error| (FinishStage::Current, error))?;
        self.finish_retained_publication_diagnosed(prepared, archive)
    }
    fn finish_retained_publication(
        &mut self,
        prepared: PreparedPublication,
        archive: Option<crate::pndr_archive::ProtectedArchive>,
    ) -> Result<()> {
        self.finish_retained_publication_diagnosed(prepared, archive)
            .map_err(|(_, error)| error)
    }
    fn finish_retained_publication_diagnosed(
        &mut self,
        prepared: PreparedPublication,
        archive: Option<crate::pndr_archive::ProtectedArchive>,
    ) -> std::result::Result<(), (FinishStage, Error)> {
        self.finish_retained_publication_scoped(prepared, archive, None)
    }
    fn finish_exact_b04_history(
        &mut self,
        prepared: PreparedPublication,
        archive: crate::pndr_archive::ProtectedArchive,
        permit: &crate::pndr_publication::ExactB04HistoryPublication<'_>,
    ) -> Result<()> {
        self.finish_retained_publication_scoped(prepared, Some(archive), Some(permit))
            .map_err(|(_, error)| error)
    }
    fn finish_retained_publication_scoped(
        &mut self,
        prepared: PreparedPublication,
        archive: Option<crate::pndr_archive::ProtectedArchive>,
        exact: Option<&crate::pndr_publication::ExactB04HistoryPublication<'_>>,
    ) -> std::result::Result<(), (FinishStage, Error)> {
        let mut stage = FinishStage::LocalCurrent;
        let result = (|| {
            self.check_local_current()?;
            if prepared.source != self.selected_hash {
                return Err(Error::Stale);
            }
            let epoch = match &self.publication {
                PublicationMode::Enrolled(authority) | PublicationMode::Recovering(authority) => {
                    Some(authority.epoch_identity().map_err(publication_error)?)
                }
                _ => None,
            };
            if prepared.authority_epoch != epoch {
                return Err(Error::Stale);
            }
            if self.requires_publication_archive() && archive.is_none() {
                return Err(Error::Poisoned);
            }
            // Exclude short local metadata commits through WAL retention
            // and selection, including publication to an enrolled provider.
            let directory = directory_file(&self.keyring)?;
            directory.lock().map_err(|_| Error::Io)?;
            self.check_candidate_publication_effect(&prepared.binding, exact)?;
            if let Some(archive) = &archive {
                // A verifier token authenticates exact archive DATA, not the
                // active transport's codec allowance. Check that policy before
                // retaining an otherwise irreversible exact publication WAL.
                match &self.publication {
                    PublicationMode::Enrolled(authority)
                    | PublicationMode::Recovering(authority) => {
                        authority
                            .check_archive_admission(archive)
                            .map_err(publication_error)?;
                    }
                    _ => return Err(Error::Unsupported),
                }
                if exact.is_some() {
                    // The token pins the authenticated original history WAL.
                    // Missing intent cannot be recreated by this continuation.
                    self.check_candidate_publication_effect(&prepared.binding, exact)?;
                } else if prepared.binding.command_kind == 1 {
                    self.retain_private_publication(&prepared, archive)?;
                } else if prepared.binding.command_kind == 2 {
                    self.retain_history_publication(&prepared, archive)?;
                }
            }
            self.set_poisoned(true);
            let PreparedPublication {
                head,
                record,
                encoded,
                binding,
                ..
            } = prepared;
            // Retain exact previous independent anchor in the keyring, not the wallet.
            stage = FinishStage::RetainPrevious;
            let history = self
                .keyring
                .join(format!("retained-head-{}", hex_hash(self.selected_hash)));
            let retain_previous = !history.exists();
            let retained_bytes = if retain_previous {
                2 * self.selected_bytes.len() as i64
            } else {
                0
            };
            let retained_files = if retain_previous { 2 } else { 0 };
            let publication = cec_ledger::page_store::publication_budget(
                &self.keyring,
                self.publication_budget.clone(),
            );
            let permit = publication
                .as_ref()
                .map(|budget| {
                    budget(
                        &self.keyring,
                        cec_ledger::page_store::PublicationGrowth {
                            bytes: u64::try_from(retained_bytes)
                                .map_err(|_| ())?
                                .checked_add(encoded.len() as u64)
                                .ok_or(())?,
                            files: retained_files as u64 + 1,
                            retained_bytes: retained_bytes + encoded.len() as i64
                                - self.selected_bytes.len() as i64,
                            retained_files,
                            height: None,
                        },
                    )
                })
                .transpose()
                .map_err(|_| Error::Limit)?;
            if !retain_previous {
                if read_counted(
                    &history,
                    0o400,
                    MAX_HEAD,
                    &self._lock.work,
                    ContentKind::Head,
                )? != self.selected_bytes
                {
                    return Err(Error::Corrupt);
                }
                self.sync_directory(&self.keyring)?;
            } else {
                let temporary = temporary(&self.keyring, "retained-head");
                durable_counted(
                    &temporary,
                    &self.selected_bytes,
                    0o400,
                    &self._lock.work,
                    ContentKind::Head,
                    permit.as_deref(),
                    0,
                    0,
                )?;
                self.sync_directory(&self.keyring)?;
                fs::hard_link(&temporary, &history).map_err(|_| Error::Io)?;
                if let Some(p) = &permit {
                    p.materialized(retained_bytes, retained_files)
                        .map_err(|_| Error::Limit)?;
                }
                self.sync_directory(&self.keyring)?;
            }
            stage = FinishStage::PrepareLocalSelection;
            if read_counted(
                &self.keyring.join("current-head"),
                0o600,
                MAX_HEAD,
                &self._lock.work,
                ContentKind::Head,
            )? != self.selected_bytes
            {
                return Err(Error::Stale);
            }
            let temporary = temporary(&self.keyring, "selected-head");
            durable_counted(
                &temporary,
                &encoded,
                0o600,
                &self._lock.work,
                ContentKind::Head,
                permit.as_deref(),
                retained_bytes,
                retained_files,
            )?;
            self.sync_directory(&self.keyring)?;
            let committed = if let PublicationMode::Enrolled(authority)
            | PublicationMode::Recovering(authority) = &self.publication
            {
                stage = FinishStage::ProviderPublication;
                let timing = PublicationTiming::new("PROVIDER_PUBLICATION");
                let archive = archive.as_ref().ok_or(Error::Poisoned)?;
                count(&self._lock.work.provider_archive_publications, 1);
                let committed = authority
                    .publish_scoped(&binding, archive, exact)
                    .map_err(publication_error)?;
                drop(timing);
                stage = FinishStage::BeforeLocalSelection;
                authority
                    .before_materialize_scoped(&binding, exact)
                    .map_err(publication_error)?;
                Some(committed)
            } else {
                None
            };
            stage = FinishStage::LocalSelection;
            let _timing = PublicationTiming::new("LOCAL_SELECTION");
            self.check_candidate_publication_effect(&binding, exact)?;
            if exact.is_some() {
                // The ordinary handle is deliberately poisoned while finishing
                // this exact WAL. Compare its physical parent after all provider
                // waits without unpoisoning it or exposing a current read lease.
                self.check_local_selection_bytes()?;
            }
            fs::rename(&temporary, self.keyring.join("current-head")).map_err(|_| Error::Io)?;
            if binding.command_kind == 2 {
                count(&self._lock.work.native_joint_head_selections, 1);
            }
            if let Some(p) = &permit {
                p.materialized(
                    retained_bytes + encoded.len() as i64 - self.selected_bytes.len() as i64,
                    retained_files,
                )
                .map_err(|_| Error::Limit)?;
            }
            #[cfg(test)]
            if self.fail_after_replace {
                return Err(Error::Io);
            }
            self.sync_directory(&self.keyring)?;
            if let Some(p) = permit {
                p.published().map_err(|_| Error::Limit)?;
            }
            self.selected_hash = hash(&encoded);
            self.selected_bytes = encoded;
            self.selected = Selected::Joint(head, record);
            if let PublicationMode::Enrolled(authority) | PublicationMode::Recovering(authority) =
                &self.publication
            {
                // This is post-install classification, not a second commit point.
                // A fence after the shared decision preserves this historical head
                // but may not turn delayed copying into current old-writer success.
                stage = FinishStage::AfterLocalSelection;
                authority
                    .after_materialize_scoped(
                        committed.as_ref().ok_or(Error::Poisoned)?,
                        &binding,
                        exact,
                    )
                    .map_err(publication_error)?;
            }
            self.set_poisoned(false);
            Ok(())
        })();
        result.map_err(|error| (stage, error))
    }
    fn check_candidate_publication_effect(
        &self,
        candidate: &cec_core::pndr_publication::NativeBinding,
        exact: Option<&crate::pndr_publication::ExactB04HistoryPublication<'_>>,
    ) -> Result<()> {
        if let Some(permit) = exact {
            let authority = match &self.publication {
                PublicationMode::Recovering(authority) => authority,
                _ => return Err(Error::Foreign),
            };
            authority
                .check_exact_b04_history(permit, candidate)
                .map_err(publication_error)
        } else {
            self.check_new_publication_effect()
        }
    }
    fn sync_directory(&self, dir: &Path) -> Result<()> {
        let directory = directory_file(dir).map_err(|e| {
            count(&self._lock.work.failed_io_operations, 1);
            e
        })?;
        count(&self._lock.work.directory_syncs, 1);
        self._lock.work.io(directory.sync_all())
    }
}

fn decode_selection(bytes: &[u8], context: &Context, wallet: Hash) -> Result<Selected> {
    if bytes.starts_with(INITIAL) {
        let initial: InitialSelection = decode(&bytes[INITIAL.len()..], MAX_HEAD - INITIAL.len())?;
        if initial.purpose != "cec-pndr-joint-fresh-initialization-v1" {
            return Err(Error::Codec);
        }
        if initial.context != *context || initial.wallet != wallet {
            return Err(Error::Foreign);
        }
        return Ok(Selected::Initial);
    }
    if !bytes.starts_with(JOINT) {
        return Err(Error::Codec);
    }
    let head: Head = decode(&bytes[JOINT.len()..], MAX_HEAD - JOINT.len())?;
    if head.version != 2 {
        return Err(Error::Codec);
    }
    if head.context != *context || head.wallet != wallet {
        return Err(Error::Foreign);
    }
    // Record loaded and validated from its exact immutable hash by open().
    let placeholder = ReplayRecord {
        version: 6,
        b06_keyed_prefix: None,
        context: context.clone(),
        wallet,
        height: 0,
        engine_genesis_sha: [0; 32],
        chain_id: String::new(),
        validators_hash: [0; 32],
        current_powers: Vec::new(),
        next_powers: Vec::new(),
        next_validators_hash: [0; 32],
        consensus_hash: [0; 32],
        block_version: 0,
        app_version: 0,
        native_block_hash: [0; 32],
        native_part_set_total: 0,
        native_part_set_hash: [0; 32],
        header_time_seconds: 0,
        header_time_nanos: 0,
        results_hash: [0; 32],
        header_previous_app_hash: [0; 32],
        app_hash: [0; 32],
        paged_descriptor: Vec::new(),
        paged_descriptor_sha: [0; 32],
        state_roots: Vec::new(),
        closure: [0; 32],
        public_kind: 1,
        block_evidence_descriptor: Vec::new(),
        public_history: [0; 32],
    };
    Ok(Selected::Joint(head, placeholder))
}
fn canonical<T: Serialize>(value: &T, limit: usize) -> Result<Vec<u8>> {
    let bytes = serde_json::to_vec(value).map_err(|_| Error::Codec)?;
    if bytes.len() > limit {
        return Err(Error::Limit);
    }
    Ok(bytes)
}
fn decode<T: for<'de> Deserialize<'de> + Serialize>(bytes: &[u8], limit: usize) -> Result<T> {
    if bytes.len() > limit {
        return Err(Error::Limit);
    }
    let value: T = serde_json::from_slice(bytes).map_err(|_| Error::Codec)?;
    if canonical(&value, limit)? != bytes {
        return Err(Error::Codec);
    }
    Ok(value)
}
fn hash(bytes: &[u8]) -> Hash {
    Sha256::digest(bytes).into()
}
fn hex_hash(id: Hash) -> String {
    id.iter().map(|v| format!("{v:02x}")).collect()
}
fn temporary(dir: &Path, name: &str) -> PathBuf {
    let sequence = SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    dir.join(format!(".{name}-{}-{now}-{sequence}", std::process::id()))
}
fn owner() -> u32 {
    unsafe extern "C" {
        fn geteuid() -> u32;
    }
    // Linux-only open() gate; no dependency or credential handling.
    unsafe { geteuid() }
}
fn directory_file(path: &Path) -> Result<File> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(NOFOLLOW | DIRECTORY)
        .open(path)
        .map_err(|_| Error::Permissions)?;
    let m = f.metadata().map_err(|_| Error::Io)?;
    if !m.is_dir() || m.uid() != owner() || m.mode() & 0o777 != 0o700 {
        return Err(Error::Permissions);
    }
    Ok(f)
}
fn private_dir_chain(path: &Path) -> Result<()> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().map_err(|_| Error::Io)?.join(path)
    };
    let mut cursor = PathBuf::new();
    for component in absolute.components() {
        if matches!(component, std::path::Component::ParentDir) {
            return Err(Error::Permissions);
        }
        cursor.push(component);
        let m = fs::symlink_metadata(&cursor).map_err(|_| Error::Io)?;
        if !m.is_dir() || m.file_type().is_symlink() {
            return Err(Error::Permissions);
        }
    }
    directory_file(path)?;
    Ok(())
}
fn open_file(path: &Path, write: bool, mode: u32, max: u64) -> Result<File> {
    let f = OpenOptions::new()
        .read(true)
        .write(write)
        .custom_flags(NOFOLLOW)
        .open(path)
        .map_err(|_| Error::Permissions)?;
    let m = f.metadata().map_err(|_| Error::Io)?;
    if !m.is_file() || m.uid() != owner() || m.mode() & 0o777 != mode {
        return Err(Error::Permissions);
    }
    if m.len() > max {
        return Err(Error::Limit);
    }
    Ok(f)
}
fn read_counted(
    path: &Path,
    mode: u32,
    max: usize,
    work: &WorkCounters,
    kind: ContentKind,
) -> Result<Vec<u8>> {
    let mut file = open_file(path, false, mode, max as u64).map_err(|e| {
        count(&work.failed_io_operations, 1);
        e
    })?;
    let (files, bytes_counter) = match kind {
        ContentKind::Head => (&work.head_reads, &work.head_read_bytes),
        ContentKind::Object => (&work.object_reads, &work.object_read_bytes),
    };
    count(files, 1);
    let mut bytes = Vec::new();
    let mut buffer = [0; 64 * 1024];
    loop {
        let remaining = (max + 1).saturating_sub(bytes.len());
        if remaining == 0 {
            return Err(Error::Limit);
        }
        let limit = remaining.min(buffer.len());
        let n = match file.read(&mut buffer[..limit]) {
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            result => work.io(result)?,
        };
        count(bytes_counter, n as u64);
        if n == 0 {
            break;
        }
        bytes.extend_from_slice(&buffer[..n]);
    }
    if bytes.len() > max {
        return Err(Error::Limit);
    }
    Ok(bytes)
}
fn durable_counted(
    path: &Path,
    bytes: &[u8],
    mode: u32,
    work: &WorkCounters,
    kind: ContentKind,
    permit: Option<&dyn cec_ledger::page_store::PublicationPermit>,
    base_bytes: i64,
    base_files: i64,
) -> Result<()> {
    let mut file = work.io(OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(NOFOLLOW)
        .open(path))?;
    if let Some(p) = permit {
        p.materialized(base_bytes, base_files + 1)
            .map_err(|_| Error::Limit)?;
    }
    let (files, bytes_counter) = match kind {
        ContentKind::Head => (&work.head_writes, &work.head_write_bytes),
        ContentKind::Object => (&work.object_writes, &work.object_write_bytes),
    };
    count(files, 1);
    let mut written = 0;
    while written < bytes.len() {
        let n = match file.write(&bytes[written..]) {
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            result => work.io(result)?,
        };
        if n == 0 {
            count(&work.failed_io_operations, 1);
            return Err(Error::Io);
        }
        count(bytes_counter, n as u64);
        written += n;
        if let Some(p) = permit {
            p.materialized(base_bytes + written as i64, base_files + 1)
                .map_err(|_| Error::Limit)?;
        }
    }
    work.sync_file(&file)?;
    work.io(file.set_permissions(fs::Permissions::from_mode(mode)))?;
    work.sync_file(&file)
}
fn read_file(path: &Path, mode: u32, max: usize) -> Result<Vec<u8>> {
    let f = open_file(path, false, mode, max as u64)?;
    let mut bytes = Vec::new();
    f.take((max + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::Io)?;
    if bytes.len() > max {
        return Err(Error::Limit);
    }
    Ok(bytes)
}
#[cfg(test)]
fn durable_new(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(NOFOLLOW)
        .open(path)
        .map_err(|_| Error::Io)?;
    f.write_all(bytes).map_err(|_| Error::Io)?;
    f.sync_all().map_err(|_| Error::Io)?;
    f.set_permissions(fs::Permissions::from_mode(mode))
        .map_err(|_| Error::Io)?;
    f.sync_all().map_err(|_| Error::Io)?;
    Ok(())
}

#[cfg(all(test, feature = "pndr-local-network-candidate"))]
#[path = "joint_head_b06_tests.rs"]
mod b06_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{DirBuilderExt, symlink};

    struct Fixture {
        root: PathBuf,
        keyring: PathBuf,
        objects: PathBuf,
        context: Context,
        wallet: Hash,
        ciphertext: Vec<u8>,
    }
    impl Fixture {
        fn new() -> Self {
            let root = temporary(&std::env::temp_dir(), "llwr-joint-fixture");
            fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
            let keyring = root.join("keyring");
            let objects = root.join("objects");
            fs::DirBuilder::new().mode(0o700).create(&keyring).unwrap();
            fs::DirBuilder::new().mode(0o700).create(&objects).unwrap();
            // Synthetic structural identity marker; no age/monetary claim.
            durable_new(
                &keyring.join("identity.txt"),
                b"fixture-only-identity\n",
                0o600,
            )
            .unwrap();
            durable_new(&keyring.join("writer.lock"), b"", 0o600).unwrap();
            let ciphertext = b"fixture-only-current-ciphertext".to_vec();
            let fixture = Self {
                root,
                keyring,
                objects,
                context: Context {
                    network: [1; 32],
                    config: [2; 32],
                    genesis: [3; 32],
                    profile: [4; 32],
                },
                wallet: [5; 32],
                ciphertext,
            };
            drop(
                OpenedJointHead::create_fresh(
                    &fixture.keyring,
                    &fixture.objects,
                    fixture.context.clone(),
                    fixture.wallet,
                )
                .unwrap(),
            );
            fixture
        }
        fn open(&self) -> Result<OpenedJointHead> {
            OpenedJointHead::open(
                &self.keyring,
                &self.objects,
                self.context.clone(),
                self.wallet,
            )
        }
        fn initialized(&self) -> OpenedJointHead {
            let mut opened = self.open().unwrap();
            let private = private(&opened, self.ciphertext.clone());
            let replay = replay(&opened, 3);
            opened.commit_fixture_replay(private, replay).unwrap();
            opened
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            // Only disposable structural fixture directory created above.
            let _ = fs::remove_dir_all(&self.root);
        }
    }
    #[test]
    fn retained_history_objects_are_existing_exact_data_without_writes_or_syncs() {
        let fixture = Fixture::new();
        let opened = fixture.open().unwrap();
        let raw = b"exact previously retained history object";
        let id = opened.publish(raw).unwrap();
        let before = opened.work();
        assert_eq!(opened.publication_object(raw, true), Ok(id));
        assert!(
            opened
                .publication_object(b"absent history object", true)
                .is_err()
        );
        let after = opened.work();
        assert_eq!(after.object_writes, before.object_writes);
        assert_eq!(after.head_writes, before.head_writes);
        assert_eq!(after.file_syncs, before.file_syncs);
        assert_eq!(after.directory_syncs, before.directory_syncs);
        assert!(
            !fixture
                .objects
                .join(hex_hash(hash(b"absent history object")))
                .exists()
        );
        let path = fixture.objects.join(hex_hash(id));
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&path, b"substituted history object").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
        assert_eq!(opened.publication_object(raw, true), Err(Error::Corrupt));
        let final_work = opened.work();
        assert_eq!(final_work.object_writes, before.object_writes);
        assert_eq!(final_work.file_syncs, before.file_syncs);
        assert_eq!(final_work.directory_syncs, before.directory_syncs);
    }
    #[test]
    fn fresh_selector_resume_is_exact_and_foreign_or_retired_refuse_without_mutation() {
        let fixture = Fixture::new();
        let before = fs::read(fixture.keyring.join("current-head")).unwrap();
        let resumed = OpenedJointHead::create_fresh(
            &fixture.keyring,
            &fixture.objects,
            fixture.context.clone(),
            fixture.wallet,
        )
        .unwrap();
        assert_eq!(resumed.selected_head_bytes().unwrap(), before);
        drop(resumed);
        let mut foreign = fixture.context.clone();
        foreign.network[0] ^= 1;
        assert!(matches!(
            OpenedJointHead::create_fresh(
                &fixture.keyring,
                &fixture.objects,
                foreign,
                fixture.wallet
            ),
            Err(Error::Foreign)
        ));
        assert_eq!(
            fs::read(fixture.keyring.join("current-head")).unwrap(),
            before
        );
        assert_eq!(fs::read_dir(&fixture.objects).unwrap().count(), 0);
        // Minimal invalid input fixture, not a retained retired storage stack.
        let old = b"CEC-WALLET-HEAD-v1\nunsupported";
        fs::write(fixture.keyring.join("current-head"), old).unwrap();
        let keyring_entries = fs::read_dir(&fixture.keyring).unwrap().count();
        assert!(matches!(
            OpenedJointHead::create_fresh(
                &fixture.keyring,
                &fixture.objects,
                fixture.context.clone(),
                fixture.wallet
            ),
            Err(Error::Codec)
        ));
        assert!(matches!(fixture.open(), Err(Error::Codec)));
        assert_eq!(fs::read(fixture.keyring.join("current-head")).unwrap(), old);
        assert_eq!(
            fs::read_dir(&fixture.keyring).unwrap().count(),
            keyring_entries
        );
        assert_eq!(fs::read_dir(&fixture.objects).unwrap().count(), 0);
    }
    #[test]
    fn missing_current_selection_cannot_reset_retained_wallet_history() {
        let fixture = Fixture::new();
        drop(fixture.initialized());
        fs::remove_file(fixture.keyring.join("current-head")).unwrap();
        let entries = fs::read_dir(&fixture.keyring).unwrap().count();
        assert!(matches!(
            OpenedJointHead::create_fresh(
                &fixture.keyring,
                &fixture.objects,
                fixture.context.clone(),
                fixture.wallet
            ),
            Err(Error::Stale)
        ));
        assert!(!fixture.keyring.join("current-head").exists());
        assert_eq!(fs::read_dir(&fixture.keyring).unwrap().count(), entries);
    }
    #[test]
    fn native_prepublication_refusal_creates_no_joint_object_or_head_path() {
        let fixture = Fixture::new();
        let mut opened = fixture.initialized();
        let before_objects = fs::read_dir(&fixture.objects).unwrap().count();
        let before_heads = fs::read_dir(&fixture.keyring).unwrap().count();
        let selected = opened.selected_head_bytes().unwrap();
        opened.set_publication_budget(std::sync::Arc::new(|_, _| Err(())));
        assert!(matches!(
            opened.stage_ciphertext_object(b"fresh-object-quota-refusal"),
            Err(Error::Limit)
        ));
        assert_eq!(
            fs::read_dir(&fixture.objects).unwrap().count(),
            before_objects
        );
        assert_eq!(
            fs::read_dir(&fixture.keyring).unwrap().count(),
            before_heads
        );
        assert_eq!(
            fs::read(fixture.keyring.join("current-head")).unwrap(),
            selected
        );
        drop(opened);
        let mut reopened = fixture.open().unwrap();
        reopened.set_publication_budget(std::sync::Arc::new(|_, _| Err(())));
        // Reuse still verifies the complete selected object's immutable bytes.
        let id = hash(&fixture.ciphertext);
        assert_eq!(
            reopened
                .stage_ciphertext_object(&fixture.ciphertext)
                .unwrap(),
            id
        );
    }
    fn closure(opened: &OpenedJointHead, objects: &[Vec<u8>]) -> Closure {
        let mut ids: Vec<_> = objects.iter().map(|v| hash(v)).collect();
        ids.sort();
        Closure {
            version: 1,
            context: opened.expected_context.clone(),
            wallet: opened.expected_wallet,
            manifest: hash(&objects[0]),
            objects: ids,
        }
    }
    fn private(opened: &OpenedJointHead, bytes: Vec<u8>) -> PrivateCandidate {
        let objects = vec![bytes];
        PrivateCandidate {
            selected_hash: opened.selected_hash,
            context: opened.expected_context.clone(),
            wallet: opened.expected_wallet,
            closure: closure(opened, &objects),
            objects,
        }
    }
    fn replay(opened: &OpenedJointHead, height: u64) -> ReplayCandidate {
        let objects = vec![format!("fixture-only-public-state-{height}").into_bytes()];
        let closure = closure(opened, &objects);
        let record = ReplayRecord {
            version: 6,
            b06_keyed_prefix: None,
            context: opened.expected_context.clone(),
            wallet: opened.expected_wallet,
            height,
            engine_genesis_sha: [6; 32],
            chain_id: "fixture-chain".into(),
            validators_hash: [7; 32],
            current_powers: vec![10],
            next_powers: vec![10],
            next_validators_hash: [7; 32],
            consensus_hash: [8; 32],
            block_version: 11,
            app_version: 1,
            native_block_hash: [9; 32],
            native_part_set_total: 2,
            native_part_set_hash: [10; 32],
            header_time_seconds: 1_800_000_000,
            header_time_nanos: 123,
            results_hash: [11; 32],
            header_previous_app_hash: [12; 32],
            app_hash: [13; 32],
            paged_descriptor: br#"{"fixture_only":true}"#.to_vec(),
            paged_descriptor_sha: hash(br#"{"fixture_only":true}"#),
            state_roots: namespaces()
                .iter()
                .map(|n| StateRoot {
                    namespace: n.to_string(),
                    root: hash(n.as_bytes()),
                    count: height,
                })
                .collect(),
            closure: hash(&canonical(&closure, MAX_CLOSURE).unwrap()),
            public_kind: 1,
            block_evidence_descriptor: Vec::new(),
            public_history: [0; 32],
        };
        ReplayCandidate {
            selected_hash: opened.selected_hash,
            record,
            closure,
            objects,
        }
    }

    #[test]
    fn custody_authentication_owns_lease_and_precedes_initial_install() {
        let fixture = Fixture::new();
        fs::remove_file(fixture.keyring.join("current-head")).unwrap();
        let before = fs::read_dir(&fixture.keyring).unwrap().count();
        let result = OpenedJointHead::open_custodied(
            &fixture.keyring,
            &fixture.objects,
            fixture.context.clone(),
            fixture.wallet,
            x25519::Identity::generate(),
            true,
            None,
            |selection, _| {
                assert!(!fixture.keyring.join("current-head").exists());
                assert_eq!(selection.check_current(), Ok(()));
                assert!(matches!(fixture.open(), Err(Error::Busy)));
                Err(Error::Corrupt)
            },
        );
        assert!(matches!(result, Err(Error::Corrupt)));
        assert!(!fixture.keyring.join("current-head").exists());
        assert_eq!(fs::read_dir(&fixture.keyring).unwrap().count(), before);
        // A refused authenticator releases precisely its own lease.
        drop(
            OpenedJointHead::create_fresh(
                &fixture.keyring,
                &fixture.objects,
                fixture.context.clone(),
                fixture.wallet,
            )
            .unwrap(),
        );
    }

    #[test]
    fn custody_rechecks_selection_and_disk_reader_retains_inode_guard() {
        let fixture = Fixture::new();
        let selected = fs::read(fixture.keyring.join("current-head")).unwrap();
        let result = OpenedJointHead::open_custodied(
            &fixture.keyring,
            &fixture.objects,
            fixture.context.clone(),
            fixture.wallet,
            x25519::Identity::generate(),
            false,
            None,
            |_, _| {
                fs::write(
                    fixture.keyring.join("current-head"),
                    b"changed-during-authentication",
                )
                .unwrap();
                Ok(())
            },
        );
        assert!(matches!(result, Err(Error::Stale)));
        fs::write(fixture.keyring.join("current-head"), selected).unwrap();
        let opened = fixture.open().unwrap();
        let path = fixture.keyring.join("identity.txt");
        let bytes = fs::read(&path).unwrap();
        fs::rename(&path, fixture.keyring.join("old-identity")).unwrap();
        durable_new(&path, &bytes, 0o600).unwrap();
        assert_eq!(opened.with_identity_reader(|_| Ok(())), Err(Error::Stale));
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(
            opened.with_identity_reader(|_| Ok(())),
            Err(Error::Permissions)
        );
        fs::remove_file(&path).unwrap();
        symlink("old-identity", &path).unwrap();
        assert!(opened.with_identity_reader(|_| Ok(())).is_err());
    }

    #[test]
    fn established_lock_is_owned_and_identity_is_unchanged() {
        let fixture = Fixture::new();
        let identity = fs::read(fixture.keyring.join("identity.txt")).unwrap();
        let opened = fixture.open().unwrap();
        assert!(matches!(fixture.open(), Err(Error::Busy)));
        assert_eq!(opened.replay_height(), Err(Error::InitializationRequired));
        drop(opened);
        assert!(fixture.open().is_ok());
        assert_eq!(
            fs::read(fixture.keyring.join("identity.txt")).unwrap(),
            identity
        );
    }
    #[test]
    fn fresh_joint_retains_exact_independent_initial_anchor() {
        let fixture = Fixture::new();
        let old = fs::read(fixture.keyring.join("current-head")).unwrap();
        let opened = fixture.initialized();
        assert_eq!(opened.replay_height(), Ok(3));
        assert_eq!(opened.generation(), Ok(0));
        assert_eq!(
            read_file(
                &fixture
                    .keyring
                    .join(format!("retained-head-{}", hex_hash(hash(&old)))),
                0o400,
                MAX_HEAD
            )
            .unwrap(),
            old
        );
        drop(opened);
        let restored = fixture.open().unwrap();
        assert_eq!(restored.replay_height(), Ok(3));
        assert_eq!(
            restored.private_manifest_hash(),
            Ok(hash(&fixture.ciphertext))
        );
    }
    #[test]
    fn private_commit_retains_exact_public_reference_and_native_prefix() {
        let fixture = Fixture::new();
        let mut opened = fixture.initialized();
        let public = opened.public_record_hash().unwrap();
        let before = opened.protected_replay_data().unwrap();
        let next = private(&opened, b"next-fixture-ciphertext".to_vec());
        opened.commit_fixture_private(next).unwrap();
        assert_eq!(opened.public_record_hash(), Ok(public));
        assert_eq!(opened.generation(), Ok(1));
        let after = opened.protected_replay_data().unwrap();
        assert_eq!(before.block_hash, after.block_hash);
        assert_eq!(before.part_set_hash, after.part_set_hash);
        assert_eq!(before.part_set_total, after.part_set_total);
        assert_eq!(before.time_nanos, after.time_nanos);
        assert_eq!(before.app_hash, after.app_hash);
        drop(opened);
        assert_eq!(fixture.open().unwrap().public_record_hash(), Ok(public));
    }
    #[test]
    fn exact_selected_head_binding_refuses_stale_candidates() {
        let fixture = Fixture::new();
        let mut opened = fixture.initialized();
        let stale = private(&opened, b"stale-ciphertext".to_vec());
        let next = private(&opened, b"new-ciphertext".to_vec());
        opened.commit_fixture_private(next).unwrap();
        assert_eq!(opened.commit_fixture_private(stale), Err(Error::Stale));
        assert_eq!(opened.generation(), Ok(1));
    }
    #[test]
    fn retained_publication_lease_fences_exact_head_and_refuses_pending_intent() {
        let fixture = Fixture::new();
        let mut opened = fixture.initialized();
        let selection = opened.selection_hash().unwrap();
        let lease = lease_retained_publication(&fixture.keyring, selection).unwrap();
        assert!(directory_file(&fixture.keyring).unwrap().try_lock().is_err());
        drop(lease);

        for kind in ["private", "history"] {
            let intent = fixture
                .keyring
                .join(format!("pndr-prepared-{kind}-{}", hex_hash(selection)));
            durable_new(&intent, b"pending", 0o600).unwrap();
            assert!(matches!(
                lease_retained_publication(&fixture.keyring, selection),
                Err(Error::Poisoned)
            ));
            fs::remove_file(intent).unwrap();
        }

        let next = private(&opened, b"new-ciphertext".to_vec());
        opened.commit_fixture_private(next).unwrap();
        assert!(matches!(
            lease_retained_publication(&fixture.keyring, selection),
            Err(Error::Stale)
        ));
        assert!(lease_retained_publication(&fixture.keyring, opened.selection_hash().unwrap()).is_ok());
    }

    #[test]
    fn changed_protected_head_refuses_live_reader_and_writer() {
        let fixture = Fixture::new();
        let mut opened = fixture.initialized();
        let next = private(&opened, b"new-ciphertext".to_vec());
        let temporary = temporary(&fixture.keyring, "foreign-head");
        durable_new(&temporary, b"changed-protected-head", 0o600).unwrap();
        fs::rename(temporary, fixture.keyring.join("current-head")).unwrap();
        assert_eq!(opened.commit_fixture_private(next), Err(Error::Stale));
        assert!(matches!(opened.protected_replay_data(), Err(Error::Stale)));
    }
    #[test]
    fn foreign_context_wallet_and_candidate_are_refused() {
        let fixture = Fixture::new();
        let mut opened = fixture.initialized();
        let mut candidate = private(&opened, b"foreign".to_vec());
        candidate.wallet = [77; 32];
        assert_eq!(
            opened.commit_fixture_private(candidate),
            Err(Error::Foreign)
        );
        drop(opened);
        assert!(matches!(
            OpenedJointHead::open(
                &fixture.keyring,
                &fixture.objects,
                fixture.context.clone(),
                [77; 32]
            ),
            Err(Error::Foreign)
        ));
    }
    #[test]
    fn replay_record_substitution_and_missing_object_fail_closed() {
        let fixture = Fixture::new();
        let opened = fixture.initialized();
        let id = opened.public_record_hash().unwrap();
        drop(opened);
        let path = fixture.objects.join(hex_hash(id));
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&path, b"substitution").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
        assert!(matches!(fixture.open(), Err(Error::Corrupt)));
        fs::remove_file(&path).unwrap();
        assert!(fixture.open().is_err());
    }
    #[test]
    fn omitted_closure_member_cannot_be_selected() {
        let fixture = Fixture::new();
        let mut opened = fixture.initialized();
        let selected = fs::read(fixture.keyring.join("current-head")).unwrap();
        let mut next = private(&opened, b"changed".to_vec());
        next.closure.objects.push([99; 32]);
        next.closure.objects.sort();
        assert_eq!(opened.commit_fixture_private(next), Err(Error::Corrupt));
        assert_eq!(opened.generation(), Err(Error::Poisoned));
        assert_eq!(
            fs::read(fixture.keyring.join("current-head")).unwrap(),
            selected
        );
        drop(opened);
        assert_eq!(fixture.open().unwrap().generation(), Ok(0));
    }
    #[test]
    fn uncertain_post_replace_error_poisoned_until_reopen() {
        let fixture = Fixture::new();
        let mut opened = fixture.initialized();
        let public = opened.public_record_hash().unwrap();
        let next = private(&opened, b"durable-but-uncertain".to_vec());
        opened.fail_after_replace = true;
        assert_eq!(opened.commit_fixture_private(next), Err(Error::Io));
        assert_eq!(opened.public_record_hash(), Err(Error::Poisoned));
        drop(opened);
        let reopened = fixture.open().unwrap();
        assert_eq!(reopened.generation(), Ok(1));
        assert_eq!(reopened.public_record_hash(), Ok(public));
        assert_eq!(
            reopened.private_manifest_hash(),
            Ok(hash(b"durable-but-uncertain"))
        );
    }
    #[test]
    fn no_height_rewind_and_all_native_fields_roundtrip() {
        let fixture = Fixture::new();
        let mut opened = fixture.initialized();
        let prefix = opened.protected_replay_data().unwrap();
        assert_eq!(prefix.engine_genesis_sha, [6; 32]);
        assert_eq!(prefix.chain_id, "fixture-chain");
        assert_eq!(prefix.validators_hash, [7; 32]);
        assert_eq!(prefix.current_powers, vec![10]);
        assert_eq!(prefix.next_powers, vec![10]);
        assert_eq!(prefix.next_validators_hash, [7; 32]);
        assert_eq!(prefix.consensus_hash, [8; 32]);
        assert_eq!(prefix.block_version, 11);
        assert_eq!(prefix.app_version, 1);
        let private = private(&opened, b"same-height".to_vec());
        let replay = replay(&opened, 3);
        assert_eq!(
            opened.commit_fixture_replay(private, replay),
            Err(Error::Stale)
        );
        assert_eq!(opened.generation(), Ok(0));
    }
    #[test]
    fn strict_codec_rejects_noncanonical_missing_roots_and_duplicate_fields() {
        let fixture = Fixture::new();
        let opened = fixture.open().unwrap();
        let mut record = replay(&opened, 3).record;
        let mut retired = record.clone();
        retired.version = 5;
        assert_eq!(retired.validate(), Err(Error::Codec));
        assert_eq!(opened.publication_capacity(), Err(Error::Unsupported));
        let mut raw = canonical(&record, MAX_RECORD).unwrap();
        raw.push(b'\n');
        assert!(matches!(
            decode::<ReplayRecord>(&raw, MAX_RECORD),
            Err(Error::Codec)
        ));
        for namespace in ["fee_holdings", "payments", "block_evidence"] {
            let mut missing = record.clone();
            missing
                .state_roots
                .retain(|root| root.namespace != namespace);
            assert_eq!(missing.validate(), Err(Error::Codec));
        }
        record.state_roots.pop();
        assert_eq!(record.validate(), Err(Error::Codec));
        assert!(matches!(
            decode::<Context>(
                br#"{"network":[],"network":[],"config":[],"genesis":[],"profile":[]}"#,
                MAX_RECORD
            ),
            Err(Error::Codec)
        ));
    }
    #[test]
    fn native_authority_vectors_are_current_bounded_and_not_legacy_data() {
        let fixture = Fixture::new();
        let opened = fixture.open().unwrap();
        let record = replay(&opened, 3).record;
        record.validate().unwrap();
        for change in 0..5 {
            let mut invalid = record.clone();
            match change {
                0 => invalid.version = 3,
                1 => invalid.current_powers.clear(),
                2 => invalid.next_powers.push(1),
                3 => invalid.next_powers[0] = 0,
                _ => invalid.current_powers[0] = u64::MAX,
            }
            assert_eq!(invalid.validate(), Err(Error::Codec));
        }
        let encoded = canonical(&record, MAX_RECORD).unwrap();
        assert_eq!(
            decode::<ReplayRecord>(&encoded, MAX_RECORD).unwrap(),
            record
        );
    }
    #[test]
    fn replay_codec_preserves_full_width_inactive_slots_as_data() {
        let fixture = Fixture::new();
        let mut opened = fixture.open().unwrap();
        let mut candidate = replay(&opened, 3);
        let record = &mut candidate.record;
        record.current_powers = vec![10, 20, 30, 40];
        record.next_powers = vec![10, 0, 30, 40];
        record.validate().unwrap();
        let encoded = canonical(&record, MAX_RECORD).unwrap();
        let restored = decode::<ReplayRecord>(&encoded, MAX_RECORD).unwrap();
        assert_eq!(restored, *record);
        assert_eq!(restored.next_powers, vec![10, 0, 30, 40]);
        // Syntax retains data only. NativePrefix still requires an opaque,
        // checked S06 execution capability before these slots grant authority.
        for change in 0..3 {
            let mut bad = restored.clone();
            match change {
                0 => bad.next_powers.fill(0),
                1 => {
                    bad.next_powers.pop();
                }
                _ => bad.current_powers[0] = u64::MAX,
            }
            assert!(bad.validate().is_err());
        }
        let private = private(&opened, b"subset component data".to_vec());
        opened.commit_fixture_replay(private, candidate).unwrap();
        drop(opened);
        let reopened = fixture.open().unwrap();
        let prefix = reopened.protected_replay_data().unwrap();
        assert_eq!(prefix.current_powers, vec![10, 20, 30, 40]);
        assert_eq!(prefix.next_powers, vec![10, 0, 30, 40]);
    }
    #[test]
    fn symlink_permissions_and_missing_established_identity_refused() {
        let fixture = Fixture::new();
        let alias = fixture.root.join("alias");
        symlink(&fixture.keyring, &alias).unwrap();
        assert!(matches!(
            OpenedJointHead::open(
                &alias,
                &fixture.objects,
                fixture.context.clone(),
                fixture.wallet
            ),
            Err(Error::Permissions)
        ));
        fs::set_permissions(&fixture.keyring, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(fixture.open(), Err(Error::Permissions)));
        fs::set_permissions(&fixture.keyring, fs::Permissions::from_mode(0o700)).unwrap();
        fs::remove_file(fixture.keyring.join("identity.txt")).unwrap();
        assert!(fixture.open().is_err());
        assert!(!fixture.keyring.join("identity.txt").exists());
    }
    fn rooted(
        opened: &mut OpenedJointHead,
        payload: &[u8],
        generation: u64,
    ) -> RootedPrivateSelection {
        let mut ciphertext =
            b"age-encryption.org/v1\nfixture-only-not-real-age-authentication\n".to_vec();
        ciphertext.extend(payload);
        let source = opened.selection_hash().unwrap();
        let id = opened.stage_ciphertext_object(&ciphertext).unwrap();
        RootedPrivateSelection {
            source_selection_sha: source,
            manifest_cipher_sha: id,
            manifest_cipher_len: ciphertext.len() as u64,
            generation,
            wallet: opened.expected_wallet,
            context: opened.expected_context.clone(),
            rooted_manifest_commitment: hash(payload),
        }
    }
    #[test]
    fn rooted_private_data_changes_only_private_slot_and_reopens() {
        let fixture = Fixture::new();
        let mut opened = fixture.initialized();
        let public = opened.public_record_hash().unwrap();
        let next = rooted(&mut opened, b"rooted-data", 1);
        let id = next.manifest_cipher_sha;
        opened.commit_private(next.clone()).unwrap();
        assert_eq!(opened.private_selection(), Ok(next));
        assert_eq!(opened.public_record_hash(), Ok(public));
        assert_eq!(opened.private_manifest_hash(), Ok(id));
        drop(opened);
        let reopened = fixture.open().unwrap();
        assert_eq!(reopened.private_manifest_hash(), Ok(id));
        assert_eq!(reopened.public_record_hash(), Ok(public));
    }
    #[test]
    fn retained_private_data_never_supplies_publication_authority_and_refuses_changed_selector() {
        let fixture = Fixture::new();
        let mut opened = fixture.initialized();
        let next = rooted(&mut opened, b"retained-result-data", 1);
        opened.commit_private(next.clone()).unwrap();
        let selected = fs::read(fixture.keyring.join("current-head")).unwrap();
        // Missing current publication authority blocks ordinary access and all
        // financial selection. The already-owned local DATA remains readable.
        opened.publication = PublicationMode::Guarded;
        assert!(opened.private_selection().is_err());
        assert_eq!(opened.retained_private_selection(), Ok(next.clone()));
        assert!(opened.commit_private(next).is_err());
        assert_eq!(
            fs::read(fixture.keyring.join("current-head")).unwrap(),
            selected
        );
        let mut crossed = selected.clone();
        crossed[0] ^= 1;
        fs::write(fixture.keyring.join("current-head"), crossed).unwrap();
        assert_eq!(opened.retained_private_selection(), Err(Error::Stale));
        fs::write(fixture.keyring.join("current-head"), selected).unwrap();
        let identity = fs::read(fixture.keyring.join("identity.txt")).unwrap();
        fs::remove_file(fixture.keyring.join("identity.txt")).unwrap();
        let mut changed = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(fixture.keyring.join("identity.txt"))
            .unwrap();
        changed.write_all(&identity).unwrap();
        changed.sync_all().unwrap();
        assert_eq!(opened.retained_private_selection(), Err(Error::Stale));
    }
    #[test]
    fn rooted_private_wrong_generation_and_length_refuse_without_selection() {
        let fixture = Fixture::new();
        let mut opened = fixture.initialized();
        let mut next = rooted(&mut opened, b"rooted-data", 2);
        assert_eq!(opened.commit_private(next.clone()), Err(Error::Stale));
        next.generation = 1;
        next.manifest_cipher_len += 1;
        assert_eq!(opened.commit_private(next), Err(Error::Corrupt));
        assert_eq!(opened.generation(), Ok(0));
    }
    #[test]
    fn rooted_stage_cannot_activate_without_verified_public_candidate() {
        let fixture = Fixture::new();
        let mut opened = fixture.open().unwrap();
        let next = rooted(&mut opened, b"rooted-data", 0);
        assert_eq!(
            opened.commit_private(next),
            Err(Error::InitializationRequired)
        );
        assert_eq!(opened.replay_height(), Err(Error::InitializationRequired));
    }
    #[test]
    fn rooted_manifest_substitution_or_missing_data_refuses_reopen() {
        let fixture = Fixture::new();
        let mut opened = fixture.initialized();
        let next = rooted(&mut opened, b"rooted-data", 1);
        let id = next.manifest_cipher_sha;
        opened.commit_private(next).unwrap();
        drop(opened);
        fs::remove_file(fixture.objects.join(hex_hash(id))).unwrap();
        assert!(fixture.open().is_err());
    }
    #[test]
    fn sealed_public_source_rebinds_after_private_commit_but_not_public_change() {
        let fixture = Fixture::new();
        let mut opened = fixture.initialized();
        let source_public = opened.public_record_hash().unwrap();
        let source_selection = opened.selection_hash().unwrap();
        let next = private(&opened, b"concurrent-private-intent".to_vec());
        opened.commit_fixture_private(next).unwrap();
        assert_ne!(opened.selection_hash().unwrap(), source_selection);
        assert_eq!(
            opened.check_replay_source(Some(source_public), source_selection),
            Ok(())
        );
        let private = private(&opened, b"next-private-state".to_vec());
        let replay = replay(&opened, 4);
        opened.commit_fixture_replay(private, replay).unwrap();
        assert_eq!(
            opened.check_replay_source(Some(source_public), source_selection),
            Err(Error::Stale)
        );
    }
    #[test]
    fn initial_public_source_has_no_private_only_rebase() {
        let fixture = Fixture::new();
        let opened = fixture.open().unwrap();
        let source = opened.selection_hash().unwrap();
        assert_eq!(opened.check_replay_source(None, source), Ok(()));
        assert_eq!(
            opened.check_replay_source(None, [99; 32]),
            Err(Error::Stale)
        );
        assert_eq!(
            opened.check_replay_source(Some(source), source),
            Err(Error::Stale)
        );
    }
    #[test]
    fn opaque_read_lease_retains_sole_lock_after_owner_drops() {
        let fixture = Fixture::new();
        let opened = fixture.initialized();
        let lease = opened.protected_read_lease().unwrap();
        assert_eq!(lease.selection_hash(), opened.selection_hash().unwrap());
        assert_eq!(lease.expected_context(), &fixture.context);
        assert_eq!(lease.wallet_identity(), fixture.wallet);
        drop(opened);
        assert_eq!(lease.check_current(), Ok(()));
        assert!(matches!(fixture.open(), Err(Error::Busy)));
        drop(lease);
        assert!(fixture.open().is_ok());
    }
    fn history_pages(
        fixture: &Fixture,
    ) -> (
        cec_ledger::page_store::PageStore,
        cec_ledger::page_store::Root,
    ) {
        use cec_ledger::page_store::{Budget, Change, Coverage, PageStore};
        // Real authenticated pages holding structural DATA, not signed replay
        // and not a way to construct VerifiedIncremental or financial authority.
        let mut store = PageStore::open(
            &fixture.root.join("history-pages"),
            [9; 32],
            cec_ledger::page_store::Context {
                network: fixture.context.network,
                config: fixture.context.config,
                genesis: fixture.context.genesis,
                profile: fixture.context.profile,
            },
            "block_evidence",
            Coverage::DenseU64 { first: 1 },
        )
        .unwrap();
        let mut changes: Vec<_> = [1u64, 2]
            .into_iter()
            .map(|height| {
                let evidence = crate::observer::BlockEvidence {
                    height,
                    consensus_time: None,
                    block_hash: [0; 32],
                    block_file_sha256: [0; 32],
                    commit_file_sha256: [0; 32],
                    data_hash: [0; 32],
                    validator_hash: [0; 32],
                    result_hash: [0; 32],
                    state_hash: [height as u8; 32],
                    resource_usage: [0; 7],
                    fee_rates: vec![],
                };
                Change::Put(
                    height.to_be_bytes().to_vec(),
                    serde_json::to_vec(&evidence).unwrap(),
                )
            })
            .collect();
        changes.push(Change::Put(
            3u64.to_be_bytes().to_vec(),
            b"malformed".to_vec(),
        ));
        let root = store
            .apply(&store.empty_root(), &changes, Budget::default())
            .unwrap();
        (store, root)
    }
    #[test]
    fn batched_history_hashes_keep_fresh_edges_and_read_each_height_once() {
        use crate::{incremental::protected_state_hashes_at, observer::ReplayError};
        let fixture = Fixture::new();
        let mut opened = fixture.initialized();
        let lease = opened.protected_read_lease().unwrap();
        let (mut store, root) = history_pages(&fixture);
        let before = lease.work().head_reads;
        store.clear_cache();
        store.enable_observations();
        for _ in 0..3 {
            assert_eq!(
                protected_state_hashes_at(&lease, &mut store, &root, 3, [0; 32], [1]).unwrap(),
                [[1; 32]]
            );
        }
        assert_eq!(lease.work().head_reads - before, 6);
        assert_eq!(store.observation().unwrap().lookup_read.calls, 6);

        let before = lease.work().head_reads;
        store.clear_cache();
        store.enable_observations();
        assert_eq!(
            protected_state_hashes_at(&lease, &mut store, &root, 3, [0; 32], [1, 1, 1]).unwrap(),
            [[1; 32]; 3]
        );
        assert_eq!(lease.work().head_reads - before, 2);
        assert_eq!(store.observation().unwrap().lookup_read.calls, 2);

        let before = lease.work().head_reads;
        store.clear_cache();
        store.enable_observations();
        assert_eq!(
            protected_state_hashes_at(&lease, &mut store, &root, 3, [0; 32], [0, 2, 1, 2]).unwrap(),
            [[0; 32], [2; 32], [1; 32], [2; 32]]
        );
        assert_eq!(lease.work().head_reads - before, 2);
        assert_eq!(store.observation().unwrap().lookup_read.calls, 4);

        // Errors still pass through the second live check before returning.
        for (root, height) in [(&root, 4), (&root, 3), (&store.empty_root(), 1)] {
            let before = lease.work().head_reads;
            let result =
                protected_state_hashes_at(&lease, &mut store, root, 3, [0; 32], [1, height]);
            if height == 4 {
                assert!(matches!(result, Err(ReplayError::Evidence)));
            } else {
                assert!(matches!(result, Err(ReplayError::ProtectedState)));
            }
            assert_eq!(lease.work().head_reads - before, 2);
        }
        let private = private(&opened, b"private-progress-after-history-batch".to_vec());
        opened.commit_fixture_private(private).unwrap();
        assert!(matches!(
            protected_state_hashes_at(&lease, &mut store, &root, 3, [0; 32], [1, 1, 1]),
            Err(ReplayError::ProtectedState)
        ));
        let next = opened.protected_read_lease().unwrap();
        assert_eq!(
            protected_state_hashes_at(&next, &mut store, &root, 3, [0; 32], [1]).unwrap(),
            [[1; 32]]
        );
    }
    #[test]
    fn protected_read_diagnostics_use_attached_authority_not_new_connection() {
        use crate::pndr_publication::{
            Authority, Error as PublicationError, FailureStage, Floor, Observation, Publication,
            Result as PublicationResult, Transport,
        };
        use cec_core::pndr_publication::{Capacity, Domain, NativeBinding, Pair};
        struct Unavailable;
        impl Transport for Unavailable {
            fn observe(&self, _: Hash, _: [Floor; 2]) -> [PublicationResult<Observation>; 2] {
                [
                    Err(PublicationError::Unavailable),
                    Err(PublicationError::Unavailable),
                ]
            }
            fn current_publication(&self) -> PublicationResult<Publication> {
                Err(PublicationError::Unavailable)
            }
            fn publish(
                &self,
                _: &NativeBinding,
                _: &[u8],
                _: &[u8],
            ) -> PublicationResult<Publication> {
                Err(PublicationError::Unavailable)
            }
        }
        let fixture = Fixture::new();
        let mut opened = fixture.initialized();
        let mut lease = opened.protected_read_lease().unwrap();
        assert!(opened.publication_authority().is_none());
        let executable = fixture.root.join("unused-verifier");
        let bytes = b"unused structural verifier";
        durable_new(&executable, bytes, 0o500).unwrap();
        let verifier = Arc::new(
            crate::pndr_archive::Verifier::pin(&executable, hash(bytes), &fixture.root, 1).unwrap(),
        );
        let keys: [[u8; 32]; 2] = [
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        ]
        .map(|key| hex::decode(key).unwrap().try_into().unwrap());
        let pair = Pair {
            capacity: Capacity::S28LocalV1,
            original: [4; 160],
            domains: [0u8, 1].map(|domain| Domain {
                service: [domain + 1; 32],
                key: keys[domain as usize],
                enrollment: [domain + 21; 32],
            }),
        };
        let connect = || {
            Arc::new(
                Authority::connect(
                    pair.clone(),
                    1,
                    [7; 32],
                    [Floor::genesis(&pair).unwrap(); 2],
                    Arc::new(Unavailable),
                    verifier.clone(),
                )
                .unwrap(),
            )
        };
        let attached = connect();
        let release = connect();
        // Structural lease wiring only: no enrollment, archive, provider
        // certificate or monetary acceptance is manufactured by this fixture.
        opened.publication = PublicationMode::Enrolled(attached.clone());
        lease.publication = opened.publication.clone();
        let observed = opened.publication_authority().unwrap();
        assert!(Arc::ptr_eq(&observed, &attached));
        assert!(!Arc::ptr_eq(&observed, &release));
        let before = observed.diagnostic_position().unwrap();
        let unrelated = release.diagnostic_position().unwrap();
        assert_eq!(opened.public_record_hash(), Err(Error::Poisoned));
        let failure = observed.diagnostic_failure_since(before).unwrap().unwrap();
        assert!(failure.stage() == FailureStage::Current);
        assert_eq!(failure.error(), PublicationError::Unavailable);
        assert_eq!(failure.head(), lease.selection_hash());
        assert!(failure.candidate().is_none());
        assert!(
            release
                .diagnostic_failure_since(unrelated)
                .unwrap()
                .is_none()
        );
        let before = observed.diagnostic_position().unwrap();
        assert_eq!(lease.check_current(), Err(Error::Poisoned));
        let failure = observed.diagnostic_failure_since(before).unwrap().unwrap();
        assert!(failure.stage() == FailureStage::Current);
        assert_eq!(failure.error(), PublicationError::Unavailable);
        assert_eq!(failure.head(), lease.selection_hash());
        assert!(failure.candidate().is_none());
        let before = observed.diagnostic_position().unwrap();
        let (mut pages, root) = history_pages(&fixture);
        assert!(matches!(
            crate::incremental::protected_state_hashes_at(
                &lease,
                &mut pages,
                &root,
                3,
                [0; 32],
                [1, 1, 1]
            ),
            Err(crate::observer::ReplayError::ProtectedState)
        ));
        let failure = observed.diagnostic_failure_since(before).unwrap().unwrap();
        assert!(failure.stage() == FailureStage::Current);
        assert_eq!(failure.error(), PublicationError::Unavailable);
        assert_eq!(failure.head(), lease.selection_hash());
        for publication in [
            PublicationMode::Guarded,
            PublicationMode::Recovering(attached),
        ] {
            opened.publication = publication;
            assert!(opened.publication_authority().is_none());
        }
    }
    #[test]
    fn opaque_read_lease_is_stale_after_actual_private_commit() {
        let fixture = Fixture::new();
        let mut opened = fixture.initialized();
        let lease = opened.protected_read_lease().unwrap();
        let private = private(&opened, b"private-owner-progress".to_vec());
        opened.commit_fixture_private(private).unwrap();
        assert_eq!(lease.check_current(), Err(Error::Stale));
        let next = opened.protected_read_lease().unwrap();
        assert_eq!(next.check_current(), Ok(()));
        assert_ne!(next.selection_hash(), lease.selection_hash());
    }
    #[test]
    fn initial_data_cannot_mint_protected_replay_read_lease() {
        let fixture = Fixture::new();
        let opened = fixture.open().unwrap();
        assert!(matches!(
            opened.protected_read_lease(),
            Err(Error::InitializationRequired)
        ));
    }
    #[test]
    fn read_lease_shares_uncertainty_poison_even_when_old_head_unchanged() {
        let fixture = Fixture::new();
        let mut opened = fixture.initialized();
        let lease = opened.protected_read_lease().unwrap();
        let mut private = private(&opened, b"uncertain-private-object".to_vec());
        private.closure.objects.push([99; 32]);
        private.closure.objects.sort();
        assert_eq!(opened.commit_fixture_private(private), Err(Error::Corrupt));
        assert_eq!(
            hash(&fs::read(fixture.keyring.join("current-head")).unwrap()),
            lease.selection_hash()
        );
        assert_eq!(lease.check_current(), Err(Error::Poisoned));
        drop(opened);
        assert!(matches!(fixture.open(), Err(Error::Busy)));
        drop(lease);
        assert_eq!(fixture.open().unwrap().generation(), Ok(0));
    }
    #[test]
    fn bounded_selected_backup_is_exact_data_and_counts_actual_reads() {
        let fixture = Fixture::new();
        let opened = fixture.initialized();
        let before = opened.work();
        let head = opened.selected_head_bytes().unwrap();
        let after_head = opened.work();
        assert_eq!(hash(&head), opened.selected_hash);
        assert!(head.len() <= MAX_HEAD);
        assert_eq!(after_head.head_reads - before.head_reads, 1);
        assert_eq!(
            after_head.head_read_bytes - before.head_read_bytes,
            head.len() as u64
        );
        let objects = opened.selected_backup_objects().unwrap();
        let after = opened.work();
        assert_eq!(objects.len(), 3);
        assert_eq!(after.head_reads - after_head.head_reads, 2);
        assert_eq!(
            after.head_read_bytes - after_head.head_read_bytes,
            2 * head.len() as u64
        );
        assert_eq!(
            after.object_reads - after_head.object_reads,
            objects.len() as u64
        );
        assert_eq!(
            after.object_read_bytes - after_head.object_read_bytes,
            objects
                .iter()
                .map(|(_, bytes)| bytes.len() as u64)
                .sum::<u64>()
        );
        assert_eq!(after.object_writes, after_head.object_writes);
        for (id, bytes) in objects {
            assert_eq!(hash(&bytes), id);
        }
        let lease = opened.protected_read_lease().unwrap();
        let before_lease = opened.work();
        lease.check_current().unwrap();
        assert_eq!(lease.work(), opened.work());
        assert_eq!(lease.work().head_reads - before_lease.head_reads, 1);
    }
    #[test]
    fn exact_public_metadata_export_survives_private_commit_and_missing_fails() {
        let fixture = Fixture::new();
        let mut opened = fixture.initialized();
        let initial = opened.selected_backup_objects().unwrap();
        let public_hash = opened.public_record_hash().unwrap();
        let private = private(&opened, b"new-private-backup-fixture".to_vec());
        opened.commit_fixture_private(private).unwrap();
        let changed = opened.selected_backup_objects().unwrap();
        assert_ne!(changed[0], initial[0]);
        assert_eq!(changed[1], initial[1]);
        assert_eq!(changed[2], initial[2]);
        assert_eq!(changed[1].0, public_hash);
        let missing = fixture.objects.join(hex_hash(changed[0].0));
        fs::rename(
            &missing,
            fixture.root.join("retained-missing-backup-evidence"),
        )
        .unwrap();
        let before = opened.work();
        assert_eq!(opened.selected_backup_objects(), Err(Error::Permissions));
        assert_eq!(
            opened.work().failed_io_operations - before.failed_io_operations,
            1
        );
    }
    #[test]
    fn measured_head_and_object_writes_syncs_are_nonzero_and_reuse_writes_zero() {
        let fixture = Fixture::new();
        let mut opened = fixture.open().unwrap();
        let before = opened.work();
        let id = opened
            .stage_ciphertext_object(b"age-encryption.org/v1\nfixture-only")
            .unwrap();
        let after = opened.work();
        assert_eq!(after.object_writes - before.object_writes, 1);
        assert_eq!(
            after.object_write_bytes - before.object_write_bytes,
            b"age-encryption.org/v1\nfixture-only".len() as u64
        );
        assert_eq!(after.file_syncs - before.file_syncs, 2);
        assert_eq!(after.directory_syncs - before.directory_syncs, 2);
        assert_eq!(
            id,
            opened
                .stage_ciphertext_object(b"age-encryption.org/v1\nfixture-only")
                .unwrap()
        );
        let reused = opened.work();
        assert_eq!(reused.object_writes, after.object_writes);
        assert_eq!(reused.object_write_bytes, after.object_write_bytes);
        assert_eq!(reused.directory_syncs - after.directory_syncs, 1);
        let private = private(&opened, fixture.ciphertext.clone());
        let replay = replay(&opened, 3);
        opened.commit_fixture_replay(private, replay).unwrap();
        let selected = opened.work();
        assert_eq!(selected.head_writes - before.head_writes, 2);
        assert!(selected.head_write_bytes > before.head_write_bytes);
        assert!(selected.file_syncs > reused.file_syncs);
        assert_eq!(selected.failed_io_operations, 0);
    }
    // Synthetic test-only metadata shape. It claims no native/monetary validity
    // and cannot construct a production replay candidate from caller data.
    fn initialized_rooted_backup_fixture(fixture: &Fixture) -> OpenedJointHead {
        let mut opened = fixture.initialized();
        let (old, mut record) = match &opened.selected {
            Selected::Joint(head, record) => (head.clone(), record.clone()),
            _ => unreachable!(),
        };
        // Current descriptor structure, not a native validity claim. Build actual
        // bounded PageStore roots so the same strict decoder validates ingress.
        use cec_ledger::page_store::{Budget, Change, Coverage, PageStore};
        let tree = cec_crypto::tree_pages::TreePageDescriptor::empty();
        let tree_root = tree.root().unwrap().to_bytes();
        let mut indexes = Vec::new();
        record.state_roots = vec![StateRoot {
            namespace: "commitment_tree".into(),
            root: tree_root,
            count: 0,
        }];
        for name in &namespaces()[1..] {
            let count = match *name {
                "root_membership" => 1,
                "root_history" => 4,
                "block_evidence" => 3,
                _ => 0,
            };
            let mut store = PageStore::open(
                &fixture.root.join(name),
                [1; 32],
                cec_ledger::page_store::Context {
                    network: record.context.network,
                    config: record.context.config,
                    profile: record.context.profile,
                    genesis: record.context.genesis,
                },
                name,
                Coverage::Sparse,
            )
            .unwrap();
            let changes = (0u64..count)
                .map(|i| Change::Put(i.to_be_bytes().to_vec(), vec![1]))
                .collect::<Vec<_>>();
            let root = if changes.is_empty() {
                store.empty_root()
            } else {
                store
                    .apply(&store.empty_root(), &changes, Budget::default())
                    .unwrap()
            };
            record.state_roots.push(StateRoot {
                namespace: name.to_string(),
                root: root.commitment(),
                count,
            });
            if *name == "block_evidence" {
                record.block_evidence_descriptor = root.encode();
            } else {
                indexes.push(hex::encode(root.encode()));
            }
        }
        // These bytes exercise descriptor framing/binding only; they do not
        // authenticate genesis or establish monetary rights.
        let genesis_rights = b"NAM-GENESIS-RIGHTS1-synthetic-structural-only";
        let native = cec_nam::supply::NativeSupply {
            precision: 0,
            genesis_issued: cec_nam::supply::GENESIS_CEC,
            future_issued: 0,
            burned: 0,
            eligible_rewards: 0,
        };
        // Structural current registry only, authenticated here by its exact
        // codec/digest. No note or live authority is inferred from this fixture.
        let mut registry_bytes = b"NAM-LIVE1".to_vec();
        registry_bytes.extend([1; 128]);
        // RFC8032 public test vector; no signer/dependency or secret is needed.
        registry_bytes.extend(
            hex::decode("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
                .unwrap(),
        );
        let records = cec_nam::supply::encode_registry(&native, &[]).unwrap();
        registry_bytes.extend((records.len() as u32).to_le_bytes());
        registry_bytes.extend(records);
        registry_bytes.extend(0u16.to_le_bytes());
        let registry = cec_nam::registry::Registry::decode(&registry_bytes).unwrap();
        record.paged_descriptor = cec_core::cj::encode(&serde_json::json!({
            "schema":"cec-paged-ledger-nam-v4","registry":hex::encode(&registry_bytes),"registry_digest":hex::encode(registry.digest().unwrap()),"nam_genesis":hex::encode(b"NAMI2-synthetic-structural-only"),
            "genesis_rights":hex::encode(genesis_rights),
            "genesis_rights_digest":hex::encode(cec_nam::genesis_partition::state_digest(genesis_rights)),
            "context":{"network":hex::encode(record.context.network),"config":hex::encode(record.context.config),"profile":hex::encode(record.context.profile)},
            "genesis":hex::encode(record.context.genesis),"height":3,"root":hex::encode(tree_root),
            "tree_size":0,"history":hex::encode([0;32]),"state_hash":hex::encode(record.app_hash),
            "issued":cec_nam::supply::GENESIS_CEC.to_string(),"fees":"0","fee_digest":hex::encode(cec_ledger::empty_fee_digest()),"spent_count":0,"applied_count":0,"root_count":4,
            "genesis_leaves":0,"tree":hex::encode(tree.encode()),"indexes":indexes,
            "block_context":{"height":3,"time":null,"engine_hash":record.native_block_hash}
        })).unwrap();
        record.paged_descriptor_sha = hash(&record.paged_descriptor);
        record.public_kind = 2;
        record.closure = record.paged_descriptor_sha;
        let mut sources = Vec::new();
        for height in 1..=record.height {
            for kind in [
                crate::recovery_history::Kind::Block,
                crate::recovery_history::Kind::Commit,
            ] {
                let bytes =
                    format!("synthetic-structural-source-{}-{height}", kind as u8).into_bytes();
                sources.push(crate::recovery_history::Object {
                    kind,
                    height,
                    length: bytes.len() as u64,
                    sha256: opened.publish(&bytes).unwrap(),
                });
            }
        }
        record.public_history = opened
            .publish(
                &crate::recovery_history::Manifest {
                    context: record.context.clone(),
                    engine_genesis: record.engine_genesis_sha,
                    height: record.height,
                    evidence: record.block_evidence_descriptor.clone(),
                    objects: sources,
                }
                .encode()
                .unwrap(),
            )
            .unwrap();
        record.validate().unwrap();
        opened.publish(&record.paged_descriptor).unwrap();
        let public_record = opened
            .publish(&canonical(&record, MAX_RECORD).unwrap())
            .unwrap();
        let private = rooted(&mut opened, b"rooted-backup-original-generation", 1);
        let private_closure = opened
            .publish(&canonical(&private, MAX_HEAD).unwrap())
            .unwrap();
        let head = Head {
            generation: 1,
            previous_head: opened.selected_hash,
            private_closure,
            private_kind: 2,
            public_record,
            ..old
        };
        opened.install(head, record).unwrap();
        opened
    }
    #[test]
    fn typed_metadata_layout_binds_current_roles_and_rehashed_context_roots() {
        let fixture = Fixture::new();
        let opened = initialized_rooted_backup_fixture(&fixture);
        let selected = opened.selected_head_bytes().unwrap();
        let metadata = opened.selected_backup_objects().unwrap();
        let before = retained_history_files(&opened);
        let mut layout = ArchiveMetadataLayout::new(&selected).unwrap();
        assert!(layout.frame(2).is_err());
        assert!(layout.history().is_err());
        assert!(layout.accept(1, metadata[1].0, &metadata[1].1).is_err());
        for (index, (role, limit)) in [
            (ArchiveMetadataRole::RootedPrivate, MAX_HEAD),
            (ArchiveMetadataRole::ReplayRecord, MAX_RECORD),
            (ArchiveMetadataRole::PublicDescriptor, MAX_DESCRIPTOR),
            (
                ArchiveMetadataRole::RecoveryManifest,
                crate::recovery_history::MANIFEST_CAP,
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let frame = layout.frame(index).unwrap();
            assert_eq!((frame.role, frame.max_bytes), (role, limit));
            assert_eq!(frame.sha256, metadata[index].0);
            layout
                .accept(index, frame.sha256, &metadata[index].1)
                .unwrap();
        }
        assert_eq!(layout.history().unwrap().height, 3);
        assert!(layout.accept(4, [0; 32], b"extra").is_err());
        let head: Head = decode(&selected[JOINT.len()..], MAX_HEAD - JOINT.len()).unwrap();
        let record: ReplayRecord = decode(&metadata[1].1, MAX_RECORD).unwrap();
        for change in 0..5 {
            let mut bad_record = record.clone();
            let mut bad_metadata = metadata.clone();
            match change {
                0 => bad_record.wallet[0] ^= 1,
                1 => bad_record.context.network[0] ^= 1,
                2 => bad_record.state_roots[0].root[0] ^= 1,
                3 | 4 => {
                    let mut manifest = layout.history().unwrap().clone();
                    if change == 3 {
                        manifest.context.network[0] ^= 1;
                    } else {
                        manifest.engine_genesis[0] ^= 1;
                    }
                    let raw = manifest.encode().unwrap();
                    bad_record.public_history = hash(&raw);
                    bad_metadata[3] = (hash(&raw), raw);
                }
                _ => unreachable!(),
            }
            let raw = canonical(&bad_record, MAX_RECORD).unwrap();
            bad_metadata[1] = (hash(&raw), raw);
            let bad_head = Head {
                public_record: bad_metadata[1].0,
                ..head.clone()
            };
            let mut bad_selected = JOINT.to_vec();
            bad_selected.extend(canonical(&bad_head, MAX_HEAD - JOINT.len()).unwrap());
            let mut refused = ArchiveMetadataLayout::new(&bad_selected).unwrap();
            let result = bad_metadata
                .iter()
                .enumerate()
                .try_for_each(|(index, (id, bytes))| refused.accept(index, *id, bytes));
            assert!(result.is_err(), "rehashed context/root case {change}");
        }
        assert_eq!(opened.selected_head_bytes().unwrap(), selected);
        assert_eq!(retained_history_files(&opened), before);
    }
    #[test]
    fn current_descriptor_ingress_rejects_unsupported_rehashed_data_before_selection() {
        let fixture = Fixture::new();
        let mut opened = initialized_rooted_backup_fixture(&fixture);
        let (head, record) = match &opened.selected {
            Selected::Joint(head, record) => (head.clone(), record.clone()),
            _ => unreachable!(),
        };
        let before_head = opened.selected_head_bytes().unwrap();
        for change in 0..9 {
            let mut bad = record.clone();
            let mut value: serde_json::Value =
                serde_json::from_slice(&bad.paged_descriptor).unwrap();
            match change {
                0..=2 => value["schema"] = format!("cec-paged-ledger-v{}", change + 1).into(),
                3 => value["schema"] = "unknown".into(),
                4 => value["payment_binary_from"] = 0.into(),
                5 => value["context"]["network"] = hex::encode([99; 32]).into(),
                6 => value["state_hash"] = hex::encode([99; 32]).into(),
                7 => value["recovery_digest"] = hex::encode([99; 32]).into(),
                8 => value["swap_digest"] = hex::encode([99; 32]).into(),
                _ => unreachable!(),
            }
            bad.paged_descriptor = cec_core::cj::encode(&value).unwrap();
            bad.paged_descriptor_sha = hash(&bad.paged_descriptor);
            bad.closure = bad.paged_descriptor_sha;
            let raw = canonical(&bad, MAX_RECORD).unwrap();
            assert!(
                validate_archived_replay_record(&raw, &fixture.context, fixture.wallet).is_err()
            );
            let before = opened.work();
            assert!(opened.prepare_install(head.clone(), bad).is_err());
            assert_eq!(opened.work(), before);
            assert_eq!(opened.selected_head_bytes().unwrap(), before_head);
        }
        for damage in 0..3 {
            let mut bad = record.clone();
            match damage {
                0 => bad.state_roots[1].root[0] ^= 1,
                1 => bad.state_roots[7].count += 1,
                _ => bad.block_evidence_descriptor.push(0),
            }
            assert!(bad.validate().is_err());
        }
        assert_eq!(
            validate_archived_replay_record(
                &canonical(&record, MAX_RECORD).unwrap(),
                &fixture.context,
                fixture.wallet
            )
            .unwrap(),
            record.closure
        );
        assert!(
            validate_archived_replay_record(
                &canonical(&record, MAX_RECORD).unwrap(),
                &fixture.context,
                [99; 32]
            )
            .is_err()
        );
    }
    #[test]
    fn public_history_manifest_binds_exact_record_context_height_and_root() {
        let fixture = Fixture::new();
        let opened = initialized_rooted_backup_fixture(&fixture);
        let record = match &opened.selected {
            Selected::Joint(_, r) => r.clone(),
            _ => unreachable!(),
        };
        let bytes = opened
            .read_object(record.public_history, crate::recovery_history::MANIFEST_CAP)
            .unwrap();
        let manifest = checked_history_manifest(&record, &bytes).unwrap();
        assert_eq!(manifest.height, record.height);
        assert_eq!(manifest.objects.len(), 2 * record.height as usize);
        let denied = fixture.root.join("explicit-materialization-budget-denied");
        let budget: cec_ledger::page_store::PublicationBudget = Arc::new(|_, _| Err(()));
        assert_eq!(
            opened.materialize_public_history(
                &denied,
                &Arc::new(AtomicBool::new(false)),
                std::time::Instant::now() + std::time::Duration::from_secs(10),
                Some(budget)
            ),
            Err(Error::Limit)
        );
        assert!(fs::read_dir(&denied).unwrap().next().is_none());
        let raw = canonical(&record, MAX_RECORD).unwrap();
        assert!(
            validate_archived_public_history(&raw, &bytes, &record.context, record.wallet).is_ok()
        );
        assert!(validate_archived_public_history(&raw, &bytes, &record.context, [99; 32]).is_err());
        let mut altered = bytes.clone();
        let last = altered.len() - 1;
        altered[last] ^= 1;
        assert!(checked_history_manifest(&record, &altered).is_err());
        let mut foreign = manifest.clone();
        foreign.context.network[0] ^= 1;
        let foreign = foreign.encode().unwrap();
        let mut rebound = record.clone();
        rebound.public_history = hash(&foreign);
        assert_eq!(
            checked_history_manifest(&rebound, &foreign),
            Err(Error::Foreign)
        );
        let mut old = record;
        old.version = 4;
        assert!(
            validate_archived_replay_record(
                &canonical(&old, MAX_RECORD).unwrap(),
                &old.context,
                old.wallet
            )
            .is_err()
        );
    }
    fn retained_history_files(opened: &OpenedJointHead) -> Vec<(PathBuf, Vec<u8>)> {
        let mut files = [&opened.keyring, &opened.objects]
            .into_iter()
            .flat_map(|directory| fs::read_dir(directory).unwrap())
            .map(|entry| {
                let path = entry.unwrap().path();
                let bytes = fs::read(&path).unwrap();
                (path, bytes)
            })
            .collect::<Vec<_>>();
        files.sort_by(|a, b| a.0.cmp(&b.0));
        files
    }

    #[test]
    fn stopped_local_read_holds_writer_lock_without_sync_or_promotion() {
        let fixture = Fixture::new();
        let writable = initialized_rooted_backup_fixture(&fixture);
        let private = writable.private_selection().unwrap();
        let before = retained_history_files(&writable);
        let manifest = writable.public_history_inventory().unwrap();
        drop(writable);

        let mut read = OpenedJointHead::open_local_read_custodied(
            &fixture.keyring,
            &fixture.objects,
            fixture.context.clone(),
            fixture.wallet,
            x25519::Identity::generate(),
            |opening, _| {
                assert!(matches!(fixture.open(), Err(Error::Busy)));
                assert_eq!(opening.private_selection()?, private);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(read.private_selection().unwrap(), private);
        assert_eq!(read.public_history_inventory().unwrap(), manifest);
        assert_eq!(read.check_writable(), Err(Error::Poisoned));
        assert_eq!(read.check_new_publication_effect(), Err(Error::Poisoned));
        assert_eq!(read.mark_recovery_guarded(), Err(Error::Poisoned));
        assert_eq!(read.commit_private(private), Err(Error::Poisoned));
        assert_eq!(
            read.stage_ciphertext_object(b"new immutable ciphertext"),
            Err(Error::Poisoned)
        );
        let destination = fixture.root.join("refused-materialization");
        assert_eq!(
            read.materialize_public_history(
                &destination,
                &Arc::new(AtomicBool::new(false)),
                std::time::Instant::now() + std::time::Duration::from_secs(1),
                None,
            ),
            Err(Error::Poisoned)
        );
        assert!(!destination.exists());
        assert_eq!(retained_history_files(&read), before);
        let work = read.work();
        assert_eq!(work.head_writes, 0);
        assert_eq!(work.object_writes, 0);
        assert_eq!(work.file_syncs, 0);
        assert_eq!(work.directory_syncs, 0);
        assert_eq!(work.provider_archive_publications, 0);

        let lease = read.protected_read_lease().unwrap();
        drop(read);
        lease.check_current().unwrap();
        assert!(matches!(fixture.open(), Err(Error::Busy)));
        drop(lease);
        fixture.open().unwrap().check_writable().unwrap();
    }

    #[test]
    fn stopped_local_read_refuses_initial_pending_and_provider_marked_heads() {
        let fixture = Fixture::new();
        let open = || {
            OpenedJointHead::open_local_read_custodied(
                &fixture.keyring,
                &fixture.objects,
                fixture.context.clone(),
                fixture.wallet,
                x25519::Identity::generate(),
                |_, _| Ok(()),
            )
        };
        assert!(matches!(open(), Err(Error::InitializationRequired)));
        let writable = initialized_rooted_backup_fixture(&fixture);
        let parent = writable.selection_hash().unwrap();
        drop(writable);

        for kind in ["private", "history"] {
            let path = fixture
                .keyring
                .join(format!("pndr-prepared-{kind}-{}", hex_hash(parent)));
            durable_new(&path, b"retained intent presence", 0o400).unwrap();
            assert!(matches!(open(), Err(Error::Poisoned)));
            assert_eq!(fs::read(&path).unwrap(), b"retained intent presence");
            fs::remove_file(path).unwrap();
        }

        let read = open().unwrap();
        let lease = read.protected_read_lease().unwrap();
        OpenedJointHead::initialize_recovery_guard(&fixture.keyring).unwrap();
        assert_eq!(read.selection_hash(), Err(Error::Poisoned));
        assert_eq!(lease.check_current(), Err(Error::Poisoned));
        drop((lease, read));
        assert!(matches!(open(), Err(Error::Poisoned)));
        OpenedJointHead::validate_recovery_guard(&fixture.keyring).unwrap();
    }

    #[test]
    fn retained_history_data_read_preserves_recovering_public_refusal_and_state() {
        use crate::pndr_publication::{
            Authority, Floor, Observation, Publication, Result as PublicationResult, Transport,
        };
        use cec_core::pndr_publication::{Capacity, Domain, NativeBinding, Pair};
        struct NoProviderCalls;
        impl Transport for NoProviderCalls {
            fn observe(&self, _: Hash, _: [Floor; 2]) -> [PublicationResult<Observation>; 2] {
                panic!("retained DATA read must not observe providers")
            }
            fn current_publication(&self) -> PublicationResult<Publication> {
                panic!("retained DATA read must not query providers")
            }
            fn publish(
                &self,
                _: &NativeBinding,
                _: &[u8],
                _: &[u8],
            ) -> PublicationResult<Publication> {
                panic!("retained DATA read must not publish")
            }
        }
        let fixture = Fixture::new();
        let mut opened = initialized_rooted_backup_fixture(&fixture);
        let manifest = opened.public_history_inventory().unwrap();
        assert_eq!(
            opened.retained_public_history_inventory().unwrap(),
            manifest
        );
        // Structural mode wiring only. No provider permission, genuine replay
        // completion or financial activation is manufactured by this fixture.
        let executable = fixture.root.join("unused-history-verifier");
        let bytes = b"unused structural history verifier";
        durable_new(&executable, bytes, 0o500).unwrap();
        let verifier = Arc::new(
            crate::pndr_archive::Verifier::pin(&executable, hash(bytes), &fixture.root, 1).unwrap(),
        );
        let keys: [[u8; 32]; 2] = [
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        ]
        .map(|key| hex::decode(key).unwrap().try_into().unwrap());
        let pair = Pair {
            capacity: Capacity::S28LocalV1,
            original: [4; 160],
            domains: [0u8, 1].map(|domain| Domain {
                service: [domain + 1; 32],
                key: keys[domain as usize],
                enrollment: [domain + 21; 32],
            }),
        };
        let authority = Arc::new(
            Authority::connect(
                pair.clone(),
                1,
                [7; 32],
                [Floor::genesis(&pair).unwrap(); 2],
                Arc::new(NoProviderCalls),
                verifier,
            )
            .unwrap(),
        );
        opened.publication = PublicationMode::Recovering(authority);
        let files = retained_history_files(&opened);
        let before = opened.work();
        assert_eq!(
            opened.retained_public_history_inventory().unwrap(),
            manifest
        );
        assert_eq!(opened.public_history_inventory(), Err(Error::Poisoned));
        assert_eq!(opened.check_writable(), Err(Error::Poisoned));
        assert!(matches!(
            opened.protected_read_lease(),
            Err(Error::Poisoned)
        ));
        assert_eq!(opened.work().head_writes, before.head_writes);
        assert_eq!(opened.work().object_writes, before.object_writes);
        assert_eq!(retained_history_files(&opened), files);
    }
    #[test]
    fn retained_history_data_read_refuses_changed_head_missing_tampered_and_foreign_data() {
        let fixture = Fixture::new();
        let mut opened = initialized_rooted_backup_fixture(&fixture);
        let original = match &opened.selected {
            Selected::Joint(_, record) => record.clone(),
            _ => unreachable!(),
        };
        let path = opened.objects.join(hex_hash(original.public_history));
        let bytes = fs::read(&path).unwrap();
        let selected = fs::read(opened.keyring.join("current-head")).unwrap();
        let files = retained_history_files(&opened);
        // Change only disposable fixture inputs. Each refusal must preserve the
        // resulting directory bytes: it cannot repair a leaf, select or add WAL.
        fs::write(
            opened.keyring.join("current-head"),
            b"changed-local-selector",
        )
        .unwrap();
        let changed = retained_history_files(&opened);
        assert_eq!(
            opened.retained_public_history_inventory(),
            Err(Error::Stale)
        );
        assert_eq!(retained_history_files(&opened), changed);
        fs::write(opened.keyring.join("current-head"), &selected).unwrap();
        fs::remove_file(&path).unwrap();
        let missing = retained_history_files(&opened);
        assert_eq!(
            opened.retained_public_history_inventory(),
            Err(Error::Permissions)
        );
        assert_eq!(retained_history_files(&opened), missing);
        let mut tampered = bytes.clone();
        *tampered.last_mut().unwrap() ^= 1;
        durable_new(&path, &tampered, 0o400).unwrap();
        let changed = retained_history_files(&opened);
        assert_eq!(
            opened.retained_public_history_inventory(),
            Err(Error::Corrupt)
        );
        assert_eq!(retained_history_files(&opened), changed);
        fs::remove_file(&path).unwrap();
        durable_new(&path, &bytes, 0o400).unwrap();
        // Keep the manifest itself well-formed and vary its record association,
        // exercising every binding independently of the object hash check.
        for field in 0..4 {
            let record = match &mut opened.selected {
                Selected::Joint(_, record) => record,
                _ => unreachable!(),
            };
            *record = original.clone();
            match field {
                0 => record.context.network[0] ^= 1,
                1 => record.engine_genesis_sha[0] ^= 1,
                2 => record.height += 1,
                _ => record.block_evidence_descriptor[0] ^= 1,
            }
            assert_eq!(
                opened.retained_public_history_inventory(),
                Err(Error::Foreign)
            );
            assert_eq!(retained_history_files(&opened), files);
        }
        if let Selected::Joint(_, record) = &mut opened.selected {
            *record = original;
        }
        opened.retained_public_history_inventory().unwrap();
        assert_eq!(retained_history_files(&opened), files);
    }
    #[test]
    fn retained_backup_is_exact_old_generation_without_refresh_or_ancestry_scan() {
        let fixture = Fixture::new();
        let mut opened = initialized_rooted_backup_fixture(&fixture);
        let original_sha = opened.selection_hash().unwrap();
        let original = opened.retained_private_backup(original_sha).unwrap();
        assert_eq!(original.1.generation, 1);
        assert_eq!(original.2.len(), 4);
        let next = rooted(&mut opened, b"later-private-generation", 2);
        opened.commit_private(next).unwrap();
        let current = opened.selection_hash().unwrap();
        let before = opened.work();
        let historical = opened.retained_private_backup(original_sha).unwrap();
        let after = opened.work();
        assert_eq!(historical, original);
        assert_eq!(after.head_reads - before.head_reads, 3);
        assert_eq!(after.object_reads - before.object_reads, 4);
        assert_eq!(after.head_writes, before.head_writes);
        assert_eq!(after.object_writes, before.object_writes);
        assert_eq!(opened.selection_hash().unwrap(), current);
        assert_eq!(
            opened
                .retained_private_backup(current)
                .unwrap()
                .1
                .generation,
            2
        );
        drop(opened);
        let reopened = fixture.open().unwrap();
        assert_eq!(
            reopened.retained_private_backup(original_sha).unwrap(),
            original
        );
    }
    #[test]
    fn retained_backup_missing_foreign_and_substituted_anchor_fail_closed() {
        let fixture = Fixture::new();
        let opened = initialized_rooted_backup_fixture(&fixture);
        assert_eq!(
            opened.retained_private_backup([99; 32]),
            Err(Error::Permissions)
        );
        let other = Fixture::new();
        let other_opened = initialized_rooted_backup_fixture(&other);
        // Different context/wallet under the separate intact keyring. Copy only
        // synthetic retained DATA to this test keyring to exercise strict binding.
        let mut foreign = other_opened.selected_bytes.clone();
        let mut foreign_head: Head =
            decode(&foreign[JOINT.len()..], MAX_HEAD - JOINT.len()).unwrap();
        foreign_head.wallet[0] ^= 1;
        foreign = JOINT.to_vec();
        foreign.extend(canonical(&foreign_head, MAX_HEAD - JOINT.len()).unwrap());
        let foreign_sha = hash(&foreign);
        let path = fixture
            .keyring
            .join(format!("retained-head-{}", hex_hash(foreign_sha)));
        durable_new(&path, &foreign, 0o400).unwrap();
        assert_eq!(
            opened.retained_private_backup(foreign_sha),
            Err(Error::Foreign)
        );
        let substituted_sha = [98; 32];
        let path = fixture
            .keyring
            .join(format!("retained-head-{}", hex_hash(substituted_sha)));
        durable_new(&path, &foreign, 0o400).unwrap();
        assert_eq!(
            opened.retained_private_backup(substituted_sha),
            Err(Error::Corrupt)
        );
        let selected = opened.selection_hash().unwrap();
        let (_, _, metadata) = opened.retained_private_backup(selected).unwrap();
        let private_path = fixture.objects.join(hex_hash(metadata[0].0));
        fs::rename(
            &private_path,
            fixture
                .root
                .join("retained-missing-private-descriptor-evidence"),
        )
        .unwrap();
        assert_eq!(
            opened.retained_private_backup(selected),
            Err(Error::Permissions)
        );
    }

    #[test]
    fn current_replay_binds_every_fee_and_commitment_membership_root() {
        let fixture = Fixture::new();
        let opened = initialized_rooted_backup_fixture(&fixture);
        let Selected::Joint(_, record) = &opened.selected else {
            unreachable!()
        };
        let names = namespaces();
        assert_eq!(names.len(), record.state_roots.len());
        assert_eq!(
            names.len(),
            2 + cec_ledger::paged_state::PagedStateDescriptor::index_names().len()
        );
        for namespace in ["fee_holdings", "commitment_membership"] {
            let position = names.iter().position(|name| *name == namespace).unwrap();
            let mut altered = record.clone();
            altered.state_roots[position].root[0] ^= 1;
            assert_eq!(altered.validate(), Err(Error::Codec));
            let mut missing = record.clone();
            missing.state_roots.remove(position);
            assert_eq!(missing.validate(), Err(Error::Codec));
        }
        let mut predecessor = record.clone();
        predecessor.version = 2;
        assert_eq!(predecessor.validate(), Err(Error::Codec));
        assert!(MAX_RECORD as u64 <= MAX_OBJECT);
    }
}
