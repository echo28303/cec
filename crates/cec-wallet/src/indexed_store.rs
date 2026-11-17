//! Current encrypted Joint wallet page and blob engine.
//! Public history authority is supplied only by the protected native replay.
//! All objects and index separators are age ciphertext. Protected independent
//! heads select immutable generations; old selected objects are never replaced.
use crate::{Result, WalletError};
use age::{secrecy::ExposeSecret, x25519};
use cec_abci::{
    incremental::CompletedReplay,
    joint_head::{
        ArchiveMetadataLayout, Context as JointContext, OpenedJointHead, RootedPrivateSelection,
    },
};
use cec_core::pndr_publication::{Capacity as PublicationCapacity, S28Local};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs::{self, DirBuilder, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Component, Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Instant,
};
use zeroize::Zeroizing;
#[cfg(all(test, feature = "pndr-local-network-candidate"))]
#[path = "dpos_mixed_storage.rs"]
pub(crate) mod dpos_mixed_storage;

const SCHEMA: &str = "cec-wallet-store-v2-prototype-1";
const HEAD: &[u8] = b"CEC-WALLET-INDEXED-HEAD-v2\n";
const JOINT_EXPORT: &[u8] = b"CEC-WALLET-JOINT-EXPORT-v3\n";
const PUBLIC_HISTORY: &[u8] = b"CEC-PUBLIC-HISTORY-FRAMES-v1\n";
const MAX_ARCHIVE_OBJECT: u64 = 65 * 1024 * 1024;
const FANOUT: usize = 32;
const MAX_OBJECT: usize = 2 * 1024 * 1024;
const MAX_CIPHER: usize = MAX_OBJECT + 64 * 1024;
pub const MAX_VALUE: usize = 256 * 1024;
pub const MAX_METADATA: usize = 64 * 1024;
pub const MAX_KEY: usize = 128;
pub const MAX_PAGE_ROWS: usize = 128;
pub const MAX_PAGE_BYTES: usize = 2 * 1024 * 1024;
const MAX_DEPTH: usize = 32;
const MAX_JOB_BYTES: usize = 128 * 1024;
const MAX_ACTIVE_JOBS: usize = 3;
const JOB_SCHEMA: &str = "cec-wallet-export-job-data-v1";
const RESTORE_STAGE: &str = ".llwr-restore-stage-v1.age";
const MAINTENANCE_QUANTUM: usize = 64 * 1024;
const MAINTENANCE_OVERHEAD: u64 = 64 * 1024;
const CURRENT_INDEX_PREFIX: &[u8] = b"p/index/";
type Hash = [u8; 32];

/// Owner-local backup observations only. This journal cannot select a private
/// generation, create replay authority, or reserve financial authorization.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct JobEnvelope {
    schema: String,
    wallet: Hash,
    context: Hash,
    id: Hash,
    payload: Vec<u8>,
}
impl Drop for JobEnvelope {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.payload);
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Reference {
    hash: Hash,
    min: Vec<u8>,
    max: Vec<u8>,
    count: u64,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Row {
    key: Vec<u8>,
    record: Hash,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "kind", content = "body", deny_unknown_fields)]
enum Object {
    Record {
        key: Vec<u8>,
        value: Vec<u8>,
    },
    Leaf {
        rows: Vec<Row>,
    },
    Branch {
        children: Vec<Reference>,
    },
    Manifest {
        generation: u64,
        previous: Option<Hash>,
        root: Option<Reference>,
        metadata: Vec<u8>,
    },
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    schema: String,
    wallet: Hash,
    context: Hash,
    object: Object,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Anchor {
    schema: String,
    wallet: Hash,
    context: Hash,
    generation: u64,
    manifest: Hash,
}
/// Resumable fresh-initialization hint, bound to the protected initial selector.
/// It grants no financial or replay authority; private counters remain encrypted.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct InitializationStage {
    version: u32,
    source_selection: Hash,
    anchor: Anchor,
}

#[derive(Clone)]
struct ExportSelection {
    // Guarded archive DATA can borrow the immutable reader without export authority.
    capacity: Option<PublicationCapacity>,
    selected_head: Vec<u8>,
    metadata_objects: Vec<(Hash, Vec<u8>)>,
}
/// A captured immutable private generation, usable only by the backup worker.
/// It has no writer lock, joint-head handle, replay token or mutation interface.
/// The wrapping identity never has a serialization/debug or accessor route.
pub(crate) struct FrozenExport {
    reader: IndexedStore,
    selection_hash: Hash,
}
/// One retained, fully audited unselected history publication. This is DATA,
/// never a replay or writer capability. Only a genuine completed replay may
/// consume it, after comparing every resulting private row and metadata byte.
pub(crate) struct RetainedHistoryCandidate {
    reader: Box<IndexedStore>,
    private: RootedPrivateSelection,
    binding: cec_core::pndr_publication::NativeBinding,
    selection: ExportSelection,
    descriptor: Zeroizing<Vec<u8>>,
    archive: Zeroizing<Vec<u8>>,
    height: u64,
}
impl RetainedHistoryCandidate {
    pub(crate) fn height(&self) -> u64 {
        self.height
    }
}
pub(crate) struct ExportReport {
    pub generation: u64,
    pub selection_hash: Hash,
    pub work: Work,
}
/// Exact selected snapshot DATA plus a finite caller-supplied completion plan.
/// No provider credit or financial authorization is created by this arithmetic.
pub(crate) struct S28ArchiveBudget {
    pub selected_head: Hash,
    pub generation: u64,
    pub usage: ArchiveExportUsage,
    pub reserved_ciphertext_bytes: u64,
    pub reserved_objects: u64,
    pub reserved_generations: u64,
    pub commitment: Hash,
}
impl FrozenExport {
    /// Audit only immutable send DATA. The live owner must separately check
    /// this selection before capture and after the audit; this reader cannot
    /// authorize a signature, publication or release.
    #[cfg(feature = "pndr-send-candidate")]
    pub(crate) fn audit_pndr_send(mut self, context: &JointContext, wallet: Hash) -> Result<()> {
        if self.reader.anchor.wallet != wallet
            || self.reader.anchor.context != context_digest(context)?
        {
            return Err(WalletError::Network);
        }
        self.reader.check_current()?;
        crate::wallet_store::pndr_send_store::audit_pndr_send_data(self.reader, context)
    }
    /// Finite protection binding DATA. The live caller owns both selected-head
    /// checks; this reader carries no protection or release authority.
    #[cfg(feature = "pndr-send-candidate")]
    pub(crate) fn pndr_send_protection_data(
        mut self,
        context: &JointContext,
        wallet: Hash,
        command: &Hash,
    ) -> Result<(Hash, Hash)> {
        if self.reader.anchor.wallet != wallet
            || self.reader.anchor.context != context_digest(context)?
        {
            return Err(WalletError::Network);
        }
        self.reader.check_current()?;
        crate::wallet_store::pndr_send_store::pndr_send_protection_data(
            self.reader,
            context,
            command,
        )
    }
    /// One consumed SwapClaim permit's immutable rows. The live caller owns
    /// both selected-head edges and rechecks its clock after the final edge.
    #[cfg(feature = "pndr-send-candidate")]
    pub(crate) fn check_swap_claim_recovery_permit(
        mut self,
        context: &JointContext,
        wallet: Hash,
        permit: &crate::wallet_store::pndr_workflow_store::OwnerRecoveryPermit,
        operation: &crate::wallet_store::pndr_workflow_store::WorkflowOperation,
    ) -> Result<()> {
        if self.reader.anchor.wallet != wallet
            || self.reader.anchor.context != context_digest(context)?
        {
            return Err(WalletError::Network);
        }
        self.reader.check_current()?;
        crate::wallet_store::pndr_workflow_store::check_swap_claim_recovery_permit_data(
            self.reader,
            context,
            wallet,
            permit,
            operation,
        )
    }
    /// Recovery rows are immutable DATA, never an action permit. The live
    /// caller checks the same selected head again before returning these facts.
    #[cfg(feature = "pndr-send-candidate")]
    pub(crate) fn swap_claim_recovery_data(
        mut self,
        context: &JointContext,
        wallet: Hash,
        native: &Hash,
    ) -> Result<crate::wallet_store::pndr_workflow_store::SwapClaimRecoveryData> {
        if self.reader.anchor.wallet != wallet
            || self.reader.anchor.context != context_digest(context)?
        {
            return Err(WalletError::Network);
        }
        self.reader.check_current()?;
        crate::wallet_store::pndr_workflow_store::swap_claim_recovery_data(
            self.reader,
            context,
            wallet,
            native,
        )
    }
    /// Complete monitor DATA in one selected snapshot; no action authority
    /// escapes, and the live caller must check the selected head afterward.
    #[cfg(feature = "pndr-send-candidate")]
    pub(crate) fn swap_monitor_data(
        mut self,
        context: &JointContext,
        wallet: Hash,
        trade: &Hash,
    ) -> Result<Option<crate::swap_monitor::MonitorData>> {
        if self.reader.anchor.wallet != wallet
            || self.reader.anchor.context != context_digest(context)?
        {
            return Err(WalletError::Network);
        }
        self.reader.check_current()?;
        crate::wallet_store::swap_owner_store::swap_monitor_data(
            self.reader,
            context,
            wallet,
            trade,
        )
    }
    /// Finite prospective recovery projection from this immutable selection.
    #[cfg(feature = "pndr-send-candidate")]
    pub(crate) fn swap_claim_recovery_projection_data(
        mut self,
        context: &JointContext,
        wallet: Hash,
        trade: Hash,
        prior: Hash,
        completion: &crate::swap_monitor::CompletionGrant,
    ) -> Result<crate::swap_monitor::MonitorData> {
        if self.reader.anchor.wallet != wallet
            || self.reader.anchor.context != context_digest(context)?
        {
            return Err(WalletError::Network);
        }
        self.reader.check_current()?;
        crate::wallet_store::swap_owner_store::swap_claim_recovery_projection_data(
            self.reader,
            context,
            wallet,
            trade,
            prior,
            completion,
        )
    }
    /// Complete swap closure audit on immutable DATA; the live caller still
    /// owns the identical selected-head check after this consuming read.
    #[cfg(feature = "pndr-send-candidate")]
    pub(crate) fn audit_swap_owner_data(
        mut self,
        context: &JointContext,
        wallet: Hash,
    ) -> Result<()> {
        if self.reader.anchor.wallet != wallet
            || self.reader.anchor.context != context_digest(context)?
        {
            return Err(WalletError::Network);
        }
        self.reader.check_current()?;
        crate::wallet_store::swap_owner_store::audit_swap_owner_data(self.reader, context)
    }
    /// Exact preparation/dispatch/unsigned DATA, bound to this captured head.
    #[cfg(feature = "pndr-send-candidate")]
    pub(crate) fn swap_claim_recovery_binding_data(
        mut self,
        context: &JointContext,
        wallet: Hash,
        command: [u8; 16],
        native: Hash,
    ) -> Result<crate::wallet_store::pndr_workflow_store::OwnerRecoveryBinding> {
        if self.reader.anchor.wallet != wallet
            || self.reader.anchor.context != context_digest(context)?
        {
            return Err(WalletError::Network);
        }
        self.reader.check_current()?;
        let selected = self.selection_hash();
        crate::wallet_store::pndr_workflow_store::swap_claim_recovery_binding_data(
            self.reader,
            context,
            wallet,
            selected,
            command,
            native,
        )
    }
    /// Fixed retained-candidate time DATA, never a new proof/recovery permit.
    #[cfg(feature = "pndr-send-candidate")]
    pub(crate) fn swap_retained_candidate_completion_data(
        mut self,
        context: &JointContext,
        wallet: Hash,
        native: &Hash,
    ) -> Result<Option<crate::wallet_store::pndr_workflow_store::RetainedCandidateCompletion>> {
        if self.reader.anchor.wallet != wallet
            || self.reader.anchor.context != context_digest(context)?
        {
            return Err(WalletError::Network);
        }
        self.reader.check_current()?;
        crate::wallet_store::pndr_workflow_store::swap_retained_candidate_completion_data(
            self.reader,
            context,
            wallet,
            native,
        )
    }
    /// Protected completion time and its original retained lineage.
    #[cfg(feature = "pndr-send-candidate")]
    pub(crate) fn swap_protected_candidate_completion_data(
        mut self,
        context: &JointContext,
        wallet: Hash,
        native: &Hash,
    ) -> Result<Option<crate::wallet_store::pndr_workflow_store::ProtectedCandidateCompletion>>
    {
        if self.reader.anchor.wallet != wallet
            || self.reader.anchor.context != context_digest(context)?
        {
            return Err(WalletError::Network);
        }
        self.reader.check_current()?;
        crate::wallet_store::pndr_workflow_store::swap_protected_candidate_completion_data(
            self.reader,
            context,
            wallet,
            native,
        )
    }
    /// Protected readiness completion and its original retained lineage.
    #[cfg(feature = "pndr-send-candidate")]
    pub(crate) fn swap_protected_readiness_completion_data(
        mut self,
        context: &JointContext,
        wallet: Hash,
        native: &Hash,
    ) -> Result<Option<crate::wallet_store::pndr_workflow_store::ProtectedReadinessCompletion>>
    {
        if self.reader.anchor.wallet != wallet
            || self.reader.anchor.context != context_digest(context)?
        {
            return Err(WalletError::Network);
        }
        self.reader.check_current()?;
        crate::wallet_store::pndr_workflow_store::swap_protected_readiness_completion_data(
            self.reader,
            context,
            wallet,
            native,
        )
    }
    /// Protected release completion and its original retained lineage.
    #[cfg(feature = "pndr-send-candidate")]
    pub(crate) fn swap_protected_release_completion_data(
        mut self,
        context: &JointContext,
        wallet: Hash,
        native: &Hash,
    ) -> Result<Option<crate::wallet_store::pndr_workflow_store::ProtectedReleaseCompletion>> {
        if self.reader.anchor.wallet != wallet
            || self.reader.anchor.context != context_digest(context)?
        {
            return Err(WalletError::Network);
        }
        self.reader.check_current()?;
        crate::wallet_store::pndr_workflow_store::swap_protected_release_completion_data(
            self.reader,
            context,
            wallet,
            native,
        )
    }
    /// Protected handover completion and its original retained lineage.
    #[cfg(feature = "pndr-send-candidate")]
    pub(crate) fn swap_protected_handover_completion_data(
        mut self,
        context: &JointContext,
        wallet: Hash,
        native: &Hash,
    ) -> Result<Option<crate::wallet_store::pndr_workflow_store::ProtectedHandoverCompletion>> {
        if self.reader.anchor.wallet != wallet
            || self.reader.anchor.context != context_digest(context)?
        {
            return Err(WalletError::Network);
        }
        self.reader.check_current()?;
        crate::wallet_store::pndr_workflow_store::swap_protected_handover_completion_data(
            self.reader,
            context,
            wallet,
            native,
        )
    }
    /// One bounded reconciliation page from this exact private generation.
    /// The live caller owns fresh selected-head checks at both edges.
    #[cfg(feature = "pndr-send-candidate")]
    pub(crate) fn workflow_reconciliation_page(
        mut self,
        context: &JointContext,
        wallet: Hash,
        after: Option<[u8; 16]>,
        limit: u16,
    ) -> Result<Vec<crate::wallet_store::pndr_workflow_store::WorkflowReconciliationData>> {
        if self.reader.anchor.wallet != wallet
            || self.reader.anchor.context != context_digest(context)?
        {
            return Err(WalletError::Network);
        }
        self.reader.check_current()?;
        crate::wallet_store::pndr_workflow_store::workflow_reconciliation_page_data(
            self.reader,
            context,
            after,
            limit,
        )
    }
    /// Finite fixture DATA only; no mutable authority or writer escapes.
    #[cfg(all(test, feature = "pndr-send-candidate"))]
    pub(crate) fn retained_swap_reconciliation_data(
        mut self,
        context: &JointContext,
        wallet: Hash,
        command: [u8; 16],
        native: Hash,
        trade: Hash,
        fee: Hash,
    ) -> Result<crate::wallet_store::pndr_workflow_store::RetainedSwapReconciliationData> {
        if self.reader.anchor.wallet != wallet
            || self.reader.anchor.context != context_digest(context)?
        {
            return Err(WalletError::Network);
        }
        self.reader.check_current()?;
        crate::wallet_store::pndr_workflow_store::retained_swap_reconciliation_data(
            self.reader,
            context,
            wallet,
            command,
            native,
            trade,
            fee,
        )
    }
    /// Operational completion DATA with its complete retained predecessor.
    #[cfg(feature = "pndr-send-candidate")]
    pub(crate) fn swap_operational_completion_data(
        mut self,
        context: &JointContext,
        wallet: Hash,
        native: &Hash,
    ) -> Result<Option<crate::wallet_store::pndr_workflow_store::OperationalClaimCompletion>> {
        if self.reader.anchor.wallet != wallet
            || self.reader.anchor.context != context_digest(context)?
        {
            return Err(WalletError::Network);
        }
        self.reader.check_current()?;
        crate::wallet_store::pndr_workflow_store::swap_operational_completion_data(
            self.reader,
            context,
            wallet,
            native,
        )
    }
    #[cfg(feature = "pndr-send-candidate")]
    pub(crate) fn swap_operational_effect_data(
        mut self,
        context: &JointContext,
        wallet: Hash,
        native: &Hash,
    ) -> Result<(
        Option<crate::wallet_store::pndr_workflow_store::OperationalClaimCompletion>,
        Option<crate::wallet_store::pndr_workflow_store::OperationalEffectLease>,
        Option<crate::wallet_store::pndr_workflow_store::OperationalEffectLease>,
        Option<crate::wallet_store::pndr_workflow_store::OperationalEffectLease>,
        Option<crate::wallet_store::pndr_workflow_store::OperationalEffectLease>,
        Vec<crate::wallet_store::pndr_workflow_store::OperationalEffectLease>,
    )> {
        if self.reader.anchor.wallet != wallet
            || self.reader.anchor.context != context_digest(context)?
        {
            return Err(WalletError::Network);
        }
        self.reader.check_current()?;
        crate::wallet_store::pndr_workflow_store::swap_operational_effect_data(
            self.reader,
            context,
            wallet,
            native,
        )
    }
    /// The stage table must independently justify remaining generations. The
    /// object reserve must cover their authenticated per-generation maximum;
    /// every later selection still checks its exact byte and object growth.
    pub(crate) fn check_s28_completion_reserve(
        &mut self,
        remaining_generations: u64,
        remaining_objects: u64,
    ) -> Result<S28ArchiveBudget> {
        {}
        let usage = self.reader.count_export(s28_export_limits())?;
        let growth = remaining_generations
            .checked_mul(S28Local::GENERATION_GROWTH_BYTES)
            .ok_or(WalletError::Limit)?;
        check_s28_reserve(
            self.generation(),
            usage,
            remaining_generations,
            remaining_objects,
        )?;
        let mut hash = Sha256::new();
        hash.update(b"CEC-S28-EXACT-ANCESTRY-RESERVE-v1\0");
        hash.update(self.reader.export_capacity()?.identity());
        hash.update(self.selection_hash);
        for n in [
            self.generation(),
            usage.archive_bytes,
            usage.ciphertext_ancestry_bytes,
            usage.seen_files,
            remaining_generations,
            remaining_objects,
            growth,
        ] {
            hash.update(n.to_le_bytes());
        }
        hash.update(usage.stream_sha256);
        Ok(S28ArchiveBudget {
            selected_head: self.selection_hash,
            generation: self.generation(),
            usage,
            reserved_ciphertext_bytes: growth,
            reserved_objects: remaining_objects,
            reserved_generations: remaining_generations,
            commitment: hash.finalize().into(),
        })
    }
    #[cfg(all(feature = "pndr-recovery-candidate", feature = "pndr-send-candidate"))]
    pub(crate) fn retained_signed_projection_diagnosed(
        self,
        context: &JointContext,
        wallet: Hash,
        command: Hash,
    ) -> std::result::Result<Zeroizing<Vec<u8>>, (&'static str, WalletError)> {
        let reader = crate::wallet_store::WalletStore::audit_publication_candidate(
            self.reader,
            context,
            wallet,
        )
        .map_err(|error| ("SNAPSHOT_AUDIT", error))?;
        crate::wallet_store::pndr_recovery::retained_signed_projection_from_data(reader, command)
    }
    #[cfg(all(feature = "pndr-recovery-candidate", feature = "pndr-send-candidate"))]
    pub(crate) fn retained_parent_projections(
        self,
        context: &JointContext,
        wallet: Hash,
        command: Hash,
    ) -> Result<(Zeroizing<Vec<u8>>, Zeroizing<Vec<u8>>)> {
        let reader = crate::wallet_store::WalletStore::audit_publication_candidate(
            self.reader,
            context,
            wallet,
        )?;
        crate::wallet_store::pndr_recovery::retained_parent_projections_from_data(reader, command)
    }
    #[cfg(all(feature = "pndr-recovery-candidate", feature = "pndr-send-candidate"))]
    pub(crate) fn retained_escape_projection(
        self,
        context: &JointContext,
        wallet: Hash,
        operation: &crate::wallet_store::pndr_workflow_store::WorkflowOperation,
    ) -> Result<(Hash, Zeroizing<Vec<u8>>)> {
        let reader = crate::wallet_store::WalletStore::audit_publication_candidate(
            self.reader,
            context,
            wallet,
        )?;
        crate::wallet_store::pndr_recovery::retained_escape_projection_from_data(reader, operation)
    }
    pub(crate) fn check_archive_binding(&mut self, digest: Hash, length: u64) -> Result<()> {
        let bound = { S28Local::RAW_ARCHIVE_BYTES };
        let usage = self.reader.count_export(ArchiveExportLimits {
            max_archive_bytes: bound,
            max_seen_files: bound / 36,
        })?;
        if usage.stream_sha256 != digest || usage.archive_bytes != length {
            return Err(WalletError::JournalRollback);
        }
        Ok(())
    }
    pub(crate) fn generation(&self) -> u64 {
        self.reader.anchor.generation
    }
    pub(crate) fn selection_hash(&self) -> Hash {
        self.selection_hash
    }
    pub(crate) fn prepare(
        mut self,
        destination: &Path,
        limits: ArchiveExportLimits,
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<PreparedNativeExport> {
        if limits.max_archive_bytes == 0
            || limits.max_seen_files == 0
            || self.reader.export_snapshot.is_none()
        {
            return Err(WalletError::Limit);
        }
        self.reader.export_control = Some((cancel, deadline));
        self.reader.check_current()?;
        crate::wallet_store::audit_export_engine(&mut self.reader)?;
        let parent_binding = ExportParentBinding::prepare(destination)?;
        let parent = destination.parent().ok_or(WalletError::Permissions)?;
        if parent.starts_with(&self.reader.directory)
            || parent.starts_with(&self.reader.keyring)
            || self.reader.directory.starts_with(parent)
            || self.reader.keyring.starts_with(parent)
        {
            return Err(WalletError::Permissions);
        }
        let temporary = parent.join(format!(".llwr-export-{}.partial", random_name()?));
        let marker = parent.join(format!(".llwr-export-seen-{}", random_name()?));
        for path in [destination, temporary.as_path(), marker.as_path()] {
            require_absent(path)?;
        }
        let usage = self.reader.count_export(limits)?;
        usage
            .archive_bytes
            .checked_mul(2)
            .and_then(|n| i64::try_from(n).ok().map(|_| n))
            .ok_or(WalletError::Limit)?;
        usage
            .seen_files
            .checked_add(2)
            .and_then(|n| i64::try_from(n).ok().map(|_| n))
            .ok_or(WalletError::Limit)?;
        self.reader.check_current()?;
        let capacity = self.reader.export_capacity()?;
        Ok(PreparedNativeExport {
            capacity,
            frozen: self,
            destination: destination.to_owned(),
            temporary,
            marker,
            usage,
            parent_binding,
        })
    }
    pub(crate) fn write_to(
        mut self,
        path: &Path,
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<ExportReport> {
        self.reader.export_control = Some((cancel, deadline));
        self.reader.check_current()?;
        crate::wallet_store::audit_export_engine(&mut self.reader)?;
        // export itself validates the complete deduplicated ancestry. Walking
        // every full historical root first would repeat unchanged pages.
        self.reader.export(path)?;
        Ok(ExportReport {
            generation: self.reader.anchor.generation,
            selection_hash: self.selection_hash,
            work: self.reader.work,
        })
    }
}

/// Logical object/head I/O and encrypted plaintext work, not physical disk
/// I/O or native acceptance. `syncs` covers object and selected-head writes,
/// excluding key/lock provisioning and archive output.
#[derive(Default, Clone, Copy, Debug)]
pub struct Work {
    pub objects_read: u64,
    pub objects_written: u64,
    pub ciphertext_read: u64,
    pub ciphertext_written: u64,
    pub syncs: u64,
    pub index_pages_decoded: u64,
    pub records_decoded: u64,
    pub manifests_decoded: u64,
    pub plaintext_decrypted: u64,
    pub plaintext_encrypted: u64,
    pub encryption_calls: u64,
    pub head_reads: u64,
    pub head_bytes_read: u64,
    /// Separate mutable encrypted backup DATA, excluding financial objects.
    pub job_files_read: u64,
    pub job_read_bytes: u64,
    pub job_files_written: u64,
    pub job_written_bytes: u64,
    pub job_file_sync_attempts: u64,
    pub job_directory_sync_attempts: u64,
}

/// A page's cursor binds the selected wallet/context/manifest/index generation
/// and is exclusive of the last emitted key.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cursor {
    wallet: Hash,
    context: Hash,
    manifest: Hash,
    root: Option<Hash>,
    generation: u64,
    after: Vec<u8>,
    lower: Option<Vec<u8>>,
    upper: Option<Vec<u8>>,
}
pub struct Page {
    pub rows: Vec<(Vec<u8>, Zeroizing<Vec<u8>>)>,
    pub next: Option<Cursor>,
}

/// Only current-index references may be removed. Original operation, receipt
/// and event keys have no deletion interface. Append-only domain rules remain
/// the responsibility of the private WalletStore integration.
#[derive(Clone)]
pub struct CurrentIndexKey(Vec<u8>);
impl CurrentIndexKey {
    pub fn new(suffix: &[u8]) -> Result<Self> {
        if suffix.is_empty() || suffix.len() > MAX_KEY - CURRENT_INDEX_PREFIX.len() {
            return Err(WalletError::Limit);
        }
        let mut key = CURRENT_INDEX_PREFIX.to_vec();
        key.extend(suffix);
        Ok(Self(key))
    }
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

struct RangeRows {
    rows: Vec<(Vec<u8>, Zeroizing<Vec<u8>>)>,
    limit: usize,
    byte_limit: usize,
    bytes: usize,
    more: bool,
}

#[cfg(test)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Failpoint {
    ObjectWrite,
    ObjectSync,
    ObjectDurable,
    ManifestDurable,
    HeadDurable,
    KillManifestDurable,
    KillHeadDurable,
    KillObjectDurable,
}
#[cfg(test)]
std::thread_local! {
    // Test-child-only injection into the actual direct initialization path. This
    // has no production environment flag or alternate authority constructor.
    static NEXT_JOINT_INITIALIZATION_FAILURE: std::cell::Cell<Option<Failpoint>> = const {
        std::cell::Cell::new(None)
    };
    static TEST_CRASH_RECEIPT: std::cell::RefCell<Option<File>> = const {
        std::cell::RefCell::new(None)
    };
}

#[derive(Clone)]
struct MaintenanceBudget {
    requirement: Arc<Mutex<u64>>,
    protected_devices: [u64; 2],
    control: Option<(Arc<AtomicBool>, Instant)>,
}
impl MaintenanceBudget {
    fn guard<'a>(
        &'a self,
        file: &File,
        bytes: u64,
    ) -> std::io::Result<std::sync::MutexGuard<'a, u64>> {
        if self
            .control
            .as_ref()
            .is_some_and(|(cancel, end)| cancel.load(Ordering::Acquire) || Instant::now() >= *end)
        {
            return Err(std::io::Error::other("MAINTENANCE_CANCELLED_OR_DEADLINE"));
        }
        let requirement = self
            .requirement
            .lock()
            .map_err(|_| std::io::Error::other("MAINTENANCE_CAPACITY_UNCERTAIN"))?;
        let mut stats: libc::statvfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstatvfs(std::os::fd::AsRawFd::as_raw_fd(file), &mut stats) } != 0 {
            return Err(std::io::Error::other("MAINTENANCE_FILESYSTEM_UNAVAILABLE"));
        }
        let fragment = if stats.f_frsize == 0 {
            stats.f_bsize
        } else {
            stats.f_frsize
        } as u128;
        let reserve = if self.protected_devices.contains(&file.metadata()?.dev()) {
            u128::from(*requirement)
        } else {
            0
        };
        if fragment == 0 {
            return Err(std::io::Error::other("MAINTENANCE_FILESYSTEM_UNAVAILABLE"));
        }
        let allocation = (u128::from(bytes) + fragment - 1) / fragment * fragment;
        let needed = reserve + allocation + u128::from(MAINTENANCE_OVERHEAD);
        // Conservatively retain both data blocks and possible future object/
        // head inodes. Host-wide unrelated writes are outside this local budget.
        if u128::from(stats.f_bavail) * fragment < needed
            || u128::from(stats.f_favail) < (reserve + fragment - 1) / fragment + 16
        {
            return Err(std::io::Error::other("MAINTENANCE_SPACE_RESERVED"));
        }
        Ok(requirement)
    }
    fn metadata_guard<'a>(&'a self, parent: &Path) -> Result<std::sync::MutexGuard<'a, u64>> {
        let directory = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(parent)
            .map_err(|_| WalletError::Io)?;
        self.guard(&directory, MAINTENANCE_OVERHEAD)
            .map_err(|_| WalletError::Limit)
    }
}
struct BudgetedWriter {
    file: File,
    budget: MaintenanceBudget,
    observed_path: Option<PathBuf>,
    publication: Option<Box<dyn cec_ledger::page_store::PublicationPermit>>,
    written: u64,
    materialized_files: i64,
}
impl Write for BudgetedWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let length = bytes.len().min(MAINTENANCE_QUANTUM);
        let _guard = self.budget.guard(&self.file, length as u64)?;
        #[cfg(feature = "local-fault-tests")]
        let _measurement = if self.publication.is_some() {
            None
        } else {
            self.observed_path
                .as_ref()
                .map(|path| {
                    cec_swap_core::store::retention_measurement::PathMutation::begin(&[
                        path.as_path()
                    ])
                })
                .transpose()?
        };
        let count = self.file.write(&bytes[..length])?;
        self.written = self
            .written
            .checked_add(count as u64)
            .ok_or_else(|| std::io::Error::other("PUBLICATION_LIMIT"))?;
        if let Some(permit) = &self.publication {
            permit
                .materialized(
                    i64::try_from(self.written)
                        .map_err(|_| std::io::Error::other("PUBLICATION_LIMIT"))?,
                    self.materialized_files,
                )
                .map_err(|_| std::io::Error::other("PUBLICATION_LIMIT"))?;
        }
        Ok(count)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.file.flush()
    }
}
impl BudgetedWriter {
    fn sync_all(&self) -> std::io::Result<()> {
        self.file.sync_all()
    }
}

/// Finite caller job bounds, independent of ordinary native lifetime capacity.
#[derive(Clone, Copy)]
pub struct ArchiveExportLimits {
    pub max_archive_bytes: u64,
    pub max_seen_files: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArchiveExportUsage {
    pub archive_bytes: u64,
    /// Unique retained public-source and ciphertext frames. The four metadata
    /// objects, archive head/anchor and trailer do not create dedup marks.
    pub seen_files: u64,
    pub stream_sha256: Hash,
    /// Sum of unique retained ciphertext lengths plus each 36-byte frame.
    pub ciphertext_ancestry_bytes: u64,
}
fn s28_export_limits() -> ArchiveExportLimits {
    ArchiveExportLimits {
        max_archive_bytes: S28Local::RAW_ARCHIVE_BYTES,
        max_seen_files: S28Local::MAX_EXPORT_MARKS as u64,
    }
}
fn check_s28_reserve(
    generation: u64,
    usage: ArchiveExportUsage,
    generations: u64,
    objects: u64,
) -> Result<()> {
    let growth = generations
        .checked_mul(S28Local::GENERATION_GROWTH_BYTES)
        .ok_or(WalletError::Limit)?;
    let object_growth = generations
        .checked_mul(S28Local::GENERATION_GROWTH_OBJECTS)
        .ok_or(WalletError::Limit)?;
    if objects < object_growth
        || generation
            .checked_add(generations)
            .ok_or(WalletError::Limit)?
            >= S28Local::MAX_PRIVATE_GENERATIONS as u64
        || usage
            .ciphertext_ancestry_bytes
            .checked_add(growth)
            .ok_or(WalletError::Limit)?
            > S28Local::CIPHERTEXT_ANCESTRY_BYTES
        || usage
            .seen_files
            .checked_add(objects)
            .ok_or(WalletError::Limit)?
            > S28Local::MAX_EXPORT_MARKS as u64
        || usage.archive_bytes > S28Local::RAW_ARCHIVE_BYTES
    {
        return Err(WalletError::Limit);
    }
    Ok(())
}

fn check_s28_initial_usage(usage: ArchiveExportUsage) -> Result<()> {
    if usage.ciphertext_ancestry_bytes > S28Local::INITIAL_CIPHERTEXT_BYTES
        || usage.seen_files > S28Local::INITIAL_CIPHERTEXT_OBJECTS
    {
        return Err(WalletError::Limit);
    }
    Ok(())
}

fn check_s28_generation_growth(
    before_bytes: u64,
    after_bytes: u64,
    new_objects: u64,
) -> Result<()> {
    if after_bytes
        .checked_sub(before_bytes)
        .ok_or(WalletError::JournalRollback)?
        > S28Local::GENERATION_GROWTH_BYTES
        || new_objects > S28Local::GENERATION_GROWTH_OBJECTS
    {
        return Err(WalletError::Limit);
    }
    Ok(())
}

// The authenticated initial allowance is cumulative across the initial
// history, including setup/contact generations after provider enrollment.
// Once either initial allowance is exceeded, each new generation must satisfy
// the unchanged growth bounds. Readers and candidate writers own the same rule.
fn check_s28_history_growth(
    before_bytes: u64,
    after_bytes: u64,
    total_objects: u64,
    new_objects: u64,
) -> Result<()> {
    if after_bytes < before_bytes {
        return Err(WalletError::JournalRollback);
    }
    if after_bytes <= S28Local::INITIAL_CIPHERTEXT_BYTES
        && total_objects <= S28Local::INITIAL_CIPHERTEXT_OBJECTS
    {
        return Ok(());
    }
    check_s28_generation_growth(before_bytes, after_bytes, new_objects)
}
/// Opaque source-bound plan; only the maintained count pass constructs it.
pub(crate) struct PreparedNativeExport {
    capacity: PublicationCapacity,
    frozen: FrozenExport,
    destination: PathBuf,
    temporary: PathBuf,
    marker: PathBuf,
    usage: ArchiveExportUsage,
    parent_binding: ExportParentBinding,
}
impl PreparedNativeExport {
    pub(crate) fn usage(&self) -> ArchiveExportUsage {
        self.usage
    }
    pub(crate) fn inventory(&self) -> (&Path, &Path, &Path) {
        (&self.destination, &self.temporary, &self.marker)
    }
    pub(crate) fn commitment(&self) -> Hash {
        let mut hash = Sha256::new();
        hash.update(b"cec-joint-export-plan-v1\0");
        hash.update(self.frozen.selection_hash);
        hash.update(self.frozen.reader.anchor.generation.to_le_bytes());
        hash.update(self.usage.archive_bytes.to_le_bytes());
        hash.update(self.usage.seen_files.to_le_bytes());
        {
            hash.update(self.capacity.identity());
            hash.update(self.usage.ciphertext_ancestry_bytes.to_le_bytes());
        }
        hash.update(self.usage.stream_sha256);
        self.parent_binding.commitment(&mut hash);
        for path in [&self.destination, &self.temporary, &self.marker] {
            let bytes = path.as_os_str().as_encoded_bytes();
            hash.update((bytes.len() as u64).to_le_bytes());
            hash.update(bytes);
        }
        hash.finalize().into()
    }
    pub(crate) fn publish(
        mut self,
        publication: cec_ledger::page_store::PublicationBudget,
    ) -> Result<ExportReport> {
        // The caller creates a future capture namespace only after shared job
        // admission. Recheck its original canonical anchor before any callback.
        self.parent_binding.check_current()?;
        self.frozen.reader.export_prepared(
            &self.destination,
            &self.temporary,
            &self.marker,
            self.usage,
            publication,
        )?;
        Ok(ExportReport {
            generation: self.frozen.reader.anchor.generation,
            selection_hash: self.frozen.selection_hash,
            work: self.frozen.reader.work,
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct ExportDirectoryIdentity {
    device: u64,
    inode: u64,
    owner: u32,
    mode: u32,
}
impl ExportDirectoryIdentity {
    fn read(path: &Path) -> Result<Self> {
        private_dir(path)?;
        let meta = fs::symlink_metadata(path).map_err(|_| WalletError::Io)?;
        Ok(Self {
            device: meta.dev(),
            inode: meta.ino(),
            owner: meta.uid(),
            mode: meta.mode() & 0o7777,
        })
    }
}
struct ExportParentBinding {
    parent: PathBuf,
    anchor: PathBuf,
    identity: ExportDirectoryIdentity,
    future: bool,
}
impl ExportParentBinding {
    fn prepare(destination: &Path) -> Result<Self> {
        // Path::components normalizes interior dots/separators. Compare its
        // exact reconstructed bytes too; only RootDir/Normal spelling is valid.
        let mut normal = PathBuf::new();
        for component in destination.components() {
            match component {
                Component::RootDir | Component::Normal(_) => normal.push(component.as_os_str()),
                _ => return Err(WalletError::Permissions),
            }
        }
        if !destination.is_absolute()
            || destination.file_name().is_none()
            || normal.as_os_str() != destination.as_os_str()
        {
            return Err(WalletError::Permissions);
        }
        let parent = destination.parent().ok_or(WalletError::Permissions)?;
        let future = match fs::symlink_metadata(parent) {
            Ok(_) => false,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => true,
            Err(_) => return Err(WalletError::Permissions),
        };
        // At most one absent immediate parent; its grandparent must already be
        // the exact canonical owner-private 0700 directory, without symlinks.
        let anchor = if future {
            parent.parent().ok_or(WalletError::Permissions)?
        } else {
            parent
        };
        if anchor
            .canonicalize()
            .map_err(|_| WalletError::Permissions)?
            != anchor
        {
            return Err(WalletError::Permissions);
        }
        let identity = ExportDirectoryIdentity::read(anchor)?;
        if future && identity.mode != 0o700 {
            return Err(WalletError::Permissions);
        }
        Ok(Self {
            parent: parent.to_owned(),
            anchor: anchor.to_owned(),
            identity,
            future,
        })
    }
    fn check_current(&self) -> Result<()> {
        if self
            .anchor
            .canonicalize()
            .map_err(|_| WalletError::Permissions)?
            != self.anchor
            || ExportDirectoryIdentity::read(&self.anchor)? != self.identity
            || self
                .parent
                .canonicalize()
                .map_err(|_| WalletError::Permissions)?
                != self.parent
        {
            return Err(WalletError::Permissions);
        }
        let parent = ExportDirectoryIdentity::read(&self.parent)?;
        if self.future && (parent.mode != 0o700 || parent.device != self.identity.device) {
            return Err(WalletError::Permissions);
        }
        Ok(())
    }
    fn commitment(&self, hash: &mut Sha256) {
        hash.update([u8::from(self.future)]);
        hash.update(self.identity.device.to_le_bytes());
        hash.update(self.identity.inode.to_le_bytes());
        hash.update(self.identity.owner.to_le_bytes());
        hash.update(self.identity.mode.to_le_bytes());
        let bytes = self.anchor.as_os_str().as_encoded_bytes();
        hash.update((bytes.len() as u64).to_le_bytes());
        hash.update(bytes);
    }
}

// Both modes run the same framing and authenticated ancestry walker. Only the
// count mode uses a caller-bounded opaque-hash set; ordinary output keeps its
// original disk-marker deduplication and unlimited historical coverage.
struct ExportStream {
    writer: Option<BudgetedWriter>,
    marker: Option<PathBuf>,
    seen: BTreeSet<Hash>,
    limits: ArchiveExportLimits,
    seen_files: u64,
    ancestry_bytes: u64,
    max_ancestry_bytes: u64,
    bytes: u64,
    hash: Sha256,
}
impl ExportStream {
    fn count(limits: ArchiveExportLimits) -> Self {
        Self {
            writer: None,
            marker: None,
            seen: BTreeSet::new(),
            limits,
            seen_files: 0,
            ancestry_bytes: 0,
            max_ancestry_bytes: u64::MAX,
            bytes: 0,
            hash: Sha256::new(),
        }
    }
    fn output(writer: BudgetedWriter, marker: PathBuf, limits: ArchiveExportLimits) -> Self {
        Self {
            writer: Some(writer),
            marker: Some(marker),
            seen: BTreeSet::new(),
            limits,
            seen_files: 0,
            ancestry_bytes: 0,
            max_ancestry_bytes: u64::MAX,
            bytes: 0,
            hash: Sha256::new(),
        }
    }
    fn usage(&self) -> ArchiveExportUsage {
        ArchiveExportUsage {
            archive_bytes: self.bytes,
            seen_files: self.seen_files,
            stream_sha256: self.hash.clone().finalize().into(),
            ciphertext_ancestry_bytes: self.ancestry_bytes,
        }
    }
    fn select_capacity(&mut self, _capacity: PublicationCapacity, generation: u64) -> Result<()> {
        {
            // Generation zero is retained too. This is a count of complete
            // private generations, never a pruning or ancestry omission rule.
            if generation >= S28Local::MAX_PRIVATE_GENERATIONS as u64 {
                return Err(WalletError::Limit);
            }
            self.limits.max_archive_bytes = self
                .limits
                .max_archive_bytes
                .min(S28Local::RAW_ARCHIVE_BYTES);
            self.limits.max_seen_files = self
                .limits
                .max_seen_files
                .min(S28Local::MAX_EXPORT_MARKS as u64);
            self.max_ancestry_bytes = S28Local::CIPHERTEXT_ANCESTRY_BYTES;
        }
        Ok(())
    }
    fn account_frame(&mut self, ciphertext_length: usize) -> Result<()> {
        let next = (ciphertext_length as u64)
            .checked_add(36)
            .and_then(|frame| self.ancestry_bytes.checked_add(frame))
            .ok_or(WalletError::Limit)?;
        if next > self.max_ancestry_bytes {
            return Err(WalletError::Limit);
        }
        self.ancestry_bytes = next;
        Ok(())
    }
    fn first_visit(&mut self, hash: Hash) -> Result<bool> {
        if let Some(writer) = &mut self.writer {
            let marker = self.marker.as_ref().ok_or(WalletError::Artifact)?;
            let mark = marker.join(hex::encode(hash));
            if self.seen_files >= self.limits.max_seen_files {
                if mark.try_exists().map_err(|_| WalletError::Io)? {
                    return Ok(false);
                }
                return Err(WalletError::Limit);
            }
            let result = {
                let _guard = writer.budget.metadata_guard(marker)?;
                #[cfg(feature = "local-fault-tests")]
                let _measurement = if writer.publication.is_none() {
                    Some(
                        cec_swap_core::store::retention_measurement::PathMutation::begin(&[&mark])
                            .map_err(|_| WalletError::Io)?,
                    )
                } else {
                    None
                };
                OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                    .open(&mark)
            };
            match result {
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => return Ok(false),
                Err(_) => return Err(WalletError::Io),
            }
            self.seen_files = self.seen_files.checked_add(1).ok_or(WalletError::Limit)?;
            writer.materialized_files =
                1 + i64::try_from(self.seen_files).map_err(|_| WalletError::Limit)?;
            if let Some(permit) = &writer.publication {
                permit
                    .materialized(
                        i64::try_from(writer.written).map_err(|_| WalletError::Limit)?,
                        writer.materialized_files,
                    )
                    .map_err(|_| WalletError::Limit)?;
            }
        } else {
            if self.seen.contains(&hash) {
                return Ok(false);
            }
            if self.seen_files >= self.limits.max_seen_files {
                return Err(WalletError::Limit);
            }
            self.seen.insert(hash);
            self.seen_files = self.seen_files.checked_add(1).ok_or(WalletError::Limit)?;
        }
        Ok(true)
    }
}
impl Write for ExportStream {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if bytes.len() as u64 > self.limits.max_archive_bytes.saturating_sub(self.bytes) {
            return Err(std::io::Error::other("EXPORT_JOB_LIMIT"));
        }
        let n = if let Some(writer) = &mut self.writer {
            writer.write(bytes)?
        } else {
            bytes.len()
        };
        self.bytes = self
            .bytes
            .checked_add(n as u64)
            .ok_or_else(|| std::io::Error::other("EXPORT_JOB_LIMIT"))?;
        self.hash.update(&bytes[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        if let Some(writer) = &mut self.writer {
            writer.flush()
        } else {
            Ok(())
        }
    }
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct RestoreStage {
    version: u32,
    selected_head_sha: Hash,
    archive_sha: Hash,
    archive_length: u64,
    wallet: Hash,
    context: Hash,
    destination: PathBuf,
}

// The sole logical writer owns this non-cloneable guard. Closing a File alone
// can leave its flock alive in an unrelated child between fork and exec, even
// with CLOEXEC. Deliberate owner teardown releases the lease before closing;
// an inherited guard in a fork child must never unlock the still-active owner.
struct WriterLock {
    file: File,
    creator_pid: libc::pid_t,
}
impl Drop for WriterLock {
    fn drop(&mut self) {
        if self.creator_pid == unsafe { libc::getpid() } {
            // Drop cannot return an I/O error. If unlock fails, close retains
            // normal kernel cleanup; no acquisition or durability is assumed.
            let _ = self.file.unlock();
        }
    }
}

// Private, finite decrypted DATA reuse for one owned immutable archive audit.
// Never serialized or installed on a writer. Cached plaintext zeroizes on drop.
type ObjectStamp = (u64, u64, u64, i64, i64, i64, i64, u32, u32, u64);
fn object_stamp(m: &fs::Metadata) -> ObjectStamp {
    (
        m.dev(),
        m.ino(),
        m.len(),
        m.mtime(),
        m.mtime_nsec(),
        m.ctime(),
        m.ctime_nsec(),
        m.mode(),
        m.uid(),
        m.nlink(),
    )
}
#[derive(Default)]
struct ArchiveAuditObjects {
    values: std::collections::BTreeMap<Hash, (ObjectStamp, Zeroizing<Vec<u8>>)>,
    bytes: usize,
    hits: u64,
    reused_cipher_bytes: u64,
}

pub struct IndexedStore {
    directory: PathBuf,
    keyring: PathBuf,
    identity: x25519::Identity,
    joint: Option<OpenedJointHead>,
    native_publication_budget: Option<cec_ledger::page_store::PublicationBudget>,
    export_snapshot: Option<ExportSelection>,
    archive_audit_objects: Option<ArchiveAuditObjects>,
    local_capacity_installed: Option<PublicationCapacity>,
    export_control: Option<(Arc<AtomicBool>, Instant)>,
    exact_history_resume: Option<RetainedHistoryCandidate>,
    history_overlay: Option<Arc<cec_abci::joint_head::RecoveryReadLease>>,
    maintenance_space: Arc<Mutex<u64>>,
    initializing: bool,
    staging_source: Option<Hash>,
    staging_parent: Option<Hash>,
    staging_generation: Option<u64>,
    anchor: Anchor,
    root: Option<Reference>,
    metadata: Zeroizing<Vec<u8>>,
    poisoned: bool,
    work: Work,
    #[cfg(test)]
    failpoint: Option<Failpoint>,
    #[cfg(test)]
    fixture_export_hook: Option<RuntimeExportHook>,
    #[cfg(all(test, feature = "pndr-local-network-candidate"))]
    component_data: Option<dpos_mixed_storage::ComponentData>,
}

pub struct Transaction<'a> {
    store: &'a mut IndexedStore,
    root: Option<Reference>,
    metadata: Zeroizing<Vec<u8>>,
}

impl IndexedStore {
    /// Authenticate selected DATA before the joint opener may produce effects.
    /// No financial store, replay capability or writer is constructed here.
    pub(crate) fn authenticate_opening(
        selection: &cec_abci::joint_head::OpeningSelection<'_>,
        identity: &x25519::Identity,
    ) -> Result<()> {
        selection.check_current().map_err(joint_error)?;
        let mut anchor = Anchor {
            schema: SCHEMA.into(),
            wallet: selection.wallet_identity(),
            context: context_digest(selection.expected_context())?,
            generation: 0,
            manifest: [0; 32],
        };
        let expected_len = match selection.private_selection() {
            Ok(selected) => {
                anchor.generation = selected.generation;
                anchor.manifest = selected.manifest_cipher_sha;
                if selected.rooted_manifest_commitment != digest(&encode_anchor(&anchor)?) {
                    return Err(WalletError::JournalRollback);
                }
                Some(selected.manifest_cipher_len)
            }
            Err(cec_abci::joint_head::Error::InitializationRequired) => {
                let path = selection.keyring_directory().join(format!(
                    "llwr-initialization-stage-{}.json",
                    hex::encode(selection.selection_hash())
                ));
                match fs::symlink_metadata(&path) {
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
                    Ok(_) => (),
                    Err(_) => return Err(WalletError::Io),
                }
                let bytes = read_private(&path, 4096)?;
                let stage: InitializationStage =
                    serde_json::from_slice(&bytes).map_err(|_| WalletError::Artifact)?;
                validate_initialization_stage(&stage, selection.selection_hash(), &anchor)?;
                anchor = stage.anchor;
                None
            }
            Err(e) => return Err(joint_error(e)),
        };
        let cipher = read_private(
            &selection
                .objects_directory()
                .join(hex::encode(anchor.manifest)),
            MAX_CIPHER,
        )?;
        if digest(&cipher) != anchor.manifest
            || expected_len.is_some_and(|len| len != cipher.len() as u64)
        {
            return Err(WalletError::JournalRollback);
        }
        let (object, _) = decode_envelope(identity, &anchor, &cipher)?;
        let (root, metadata) = manifest_parts(object, anchor.generation)?;
        let _metadata = Zeroizing::new(metadata);
        if let Some(root) = root {
            check_reference(&root)?;
        }
        selection.check_current().map_err(joint_error)
    }
    /// Restore only from the directly opened, exclusively owned protected head.
    /// The head supplies authority; ciphertext decoding alone supplies none.
    pub(crate) fn open_joint(directory: &Path, head: OpenedJointHead) -> Result<Self> {
        Self::open_joint_internal(directory, head, false)
    }
    fn open_joint_internal(
        directory: &Path,
        head: OpenedJointHead,
        restoring: bool,
    ) -> Result<Self> {
        if !restoring {
            for path in [
                directory.join(RESTORE_STAGE),
                restore_stage_path(directory, head.keyring_directory())?,
            ] {
                match fs::symlink_metadata(path) {
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
                    _ => return Err(WalletError::PersistenceUncertain),
                }
            }
        }
        private_dir(directory)?;
        private_dir(&directory.join("objects"))?;
        if directory
            .join("objects")
            .canonicalize()
            .map_err(|_| WalletError::Io)?
            != head.objects_directory()
        {
            return Err(WalletError::Permissions);
        }
        let selected = head.private_selection().map_err(joint_error)?;
        let identity = established_identity(&head)?;
        let keyring = head.keyring_directory().to_path_buf();
        let mut store = Self {
            directory: directory.to_path_buf(),
            keyring,
            identity,
            joint: Some(head),
            native_publication_budget: None,
            local_capacity_installed: None,
            export_snapshot: None,
            export_control: None,
            exact_history_resume: None,
            history_overlay: None,
            maintenance_space: Arc::new(Mutex::new(0)),
            initializing: false,
            staging_source: None,
            staging_parent: None,
            staging_generation: None,
            anchor: Anchor {
                schema: SCHEMA.into(),
                wallet: selected.wallet,
                context: context_digest(&selected.context)?,
                generation: selected.generation,
                manifest: selected.manifest_cipher_sha,
            },
            root: None,
            metadata: Zeroizing::new(Vec::new()),
            poisoned: false,
            archive_audit_objects: None,
            work: Work::default(),
            #[cfg(test)]
            failpoint: None,
            #[cfg(test)]
            fixture_export_hook: None,
            #[cfg(all(test, feature = "pndr-local-network-candidate"))]
            component_data: None,
        };
        if selected.rooted_manifest_commitment != digest(&encode_anchor(&store.anchor)?) {
            return Err(WalletError::JournalRollback);
        }
        store.load_joint_manifest()?;
        if store.export_capacity().is_ok() {
            store.audit_s28_retained_growth()?;
        }
        Ok(store)
    }

    /// Stage current fresh initialization under the protected identity and lease.
    /// No selected private/public generation exists until verified replay commits.
    pub(crate) fn stage_joint_fresh(directory: &Path, head: OpenedJointHead) -> Result<Self> {
        private_dir(directory)?;
        private_dir(&directory.join("objects"))?;
        if directory
            .join("objects")
            .canonicalize()
            .map_err(|_| WalletError::Io)?
            != head.objects_directory()
        {
            return Err(WalletError::Permissions);
        }
        if !matches!(
            head.private_selection(),
            Err(cec_abci::joint_head::Error::InitializationRequired)
        ) {
            return Err(WalletError::JournalRollback);
        }
        let identity = established_identity(&head)?;
        let staging_source = head.selection_hash().map_err(joint_error)?;
        let wallet = head.wallet_identity().map_err(joint_error)?;
        let context = context_digest(head.expected_context())?;
        let keyring = head.keyring_directory().to_path_buf();
        let mut store = Self {
            directory: directory.to_path_buf(),
            keyring,
            identity,
            joint: Some(head),
            native_publication_budget: None,
            local_capacity_installed: None,
            export_snapshot: None,
            export_control: None,
            exact_history_resume: None,
            history_overlay: None,
            maintenance_space: Arc::new(Mutex::new(0)),
            initializing: true,
            staging_source: Some(staging_source),
            staging_parent: None,
            staging_generation: Some(0),
            anchor: Anchor {
                schema: SCHEMA.into(),
                wallet,
                context,
                generation: 0,
                manifest: [0; 32],
            },
            root: None,
            metadata: Zeroizing::new(Vec::new()),
            poisoned: false,
            archive_audit_objects: None,
            work: Work::default(),
            #[cfg(test)]
            failpoint: None,
            #[cfg(test)]
            fixture_export_hook: None,
            #[cfg(all(test, feature = "pndr-local-network-candidate"))]
            component_data: None,
        };
        store.restore_initialization_stage()?;
        #[cfg(test)]
        {
            store.failpoint = NEXT_JOINT_INITIALIZATION_FAILURE.with(|failure| failure.take());
        }
        Ok(store)
    }
    /// Begin a bounded staged private scan. Ordinary actor mutations must defer
    /// until final commit_joint; only the same selected source may be read.
    pub(crate) fn begin_coherent_update(&mut self) -> Result<()> {
        self.check_current()?;
        if self.staging_source.is_some() {
            return Err(WalletError::Busy);
        }
        let source = self.joint_head()?.selection_hash().map_err(joint_error)?;
        let generation = self
            .anchor
            .generation
            .checked_add(1)
            .ok_or(WalletError::Limit)?;
        self.staging_source = Some(source);
        self.staging_parent = Some(self.anchor.manifest);
        self.staging_generation = Some(generation);
        Ok(())
    }
    pub(crate) fn coherent_update_pending(&self) -> bool {
        self.staging_source.is_some()
    }
    /// Discard only this handle's unselected scan view. The selected keyring
    /// head and every immutable candidate object remain unchanged. No elected
    /// counter, reservation, outbox or signing history is rolled back.
    pub(crate) fn abort_coherent_update(&mut self) -> Result<()> {
        self.check_current()?;
        if self.staging_source.is_none() {
            return Ok(());
        }
        if self.initializing {
            return Err(WalletError::Busy);
        }
        let head = self.joint_head()?;
        let selected = head.private_selection().map_err(joint_error)?;
        if Some(head.selection_hash().map_err(joint_error)?) != self.staging_source {
            return Err(WalletError::JournalRollback);
        }
        let anchor = Anchor {
            schema: SCHEMA.into(),
            wallet: selected.wallet,
            context: context_digest(&selected.context)?,
            generation: selected.generation,
            manifest: selected.manifest_cipher_sha,
        };
        if selected.rooted_manifest_commitment != digest(&encode_anchor(&anchor)?) {
            return Err(WalletError::JournalRollback);
        }
        self.poisoned = true;
        self.anchor = anchor;
        self.root = None;
        self.metadata = Zeroizing::new(Vec::new());
        self.load_joint_manifest()?;
        self.staging_source = None;
        self.staging_parent = None;
        self.staging_generation = None;
        self.poisoned = false;
        self.check_current()
    }
    fn initialization_stage_path(&self) -> Result<PathBuf> {
        let source = self.staging_source.ok_or(WalletError::Artifact)?;
        Ok(self.keyring.join(format!(
            "llwr-initialization-stage-{}.json",
            hex::encode(source)
        )))
    }
    fn restore_initialization_stage(&mut self) -> Result<()> {
        if !self.initializing {
            return Err(WalletError::Artifact);
        }
        self.check_current()?;
        let path = self.initialization_stage_path()?;
        let bytes = match fs::symlink_metadata(&path) {
            Ok(_) => read_private(&path, 4096)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(_) => return Err(WalletError::Io),
        };
        let stage: InitializationStage =
            serde_json::from_slice(&bytes).map_err(|_| WalletError::Artifact)?;
        validate_initialization_stage(
            &stage,
            self.staging_source.ok_or(WalletError::Artifact)?,
            &self.anchor,
        )?;
        self.anchor = stage.anchor;
        self.load_joint_manifest()?;
        self.check_current()
    }
    fn persist_initialization_stage(&self) -> Result<()> {
        if !self.initializing {
            return Ok(());
        }
        let stage = InitializationStage {
            version: 1,
            source_selection: self.staging_source.ok_or(WalletError::Artifact)?,
            anchor: self.anchor.clone(),
        };
        let bytes = serde_json::to_vec(&stage).map_err(|_| WalletError::Artifact)?;
        if bytes.len() > 4096 {
            return Err(WalletError::Limit);
        }
        let target = self.initialization_stage_path()?;
        let temporary = self
            .keyring
            .join(format!(".llwr-initialization-stage-{}.tmp", random_name()?));
        write_new(&temporary, &bytes)?;
        sync_dir(&self.keyring)?;
        observed_rename(temporary, target).map_err(|_| WalletError::Io)?;
        sync_dir(&self.keyring)
    }
    pub(crate) fn joint_head(&self) -> Result<&OpenedJointHead> {
        self.joint.as_ref().ok_or(WalletError::NotSynchronized)
    }
    /// Install the prospective envelope only from the independently connected
    /// original authority. This does not enroll/promote the local native head.
    pub(crate) fn install_s28_capacity(
        &mut self,
        authority: &cec_abci::pndr_publication::Authority,
    ) -> Result<()> {
        self.install_local_capacity(authority, PublicationCapacity::S28LocalV1)
    }

    /// The caller supplies its verified descriptor/permit selection. A storage
    /// path or numeric limit cannot select I5 or convert an enrolled profile.
    pub(crate) fn install_local_capacity(
        &mut self,
        authority: &cec_abci::pndr_publication::Authority,
        expected: PublicationCapacity,
    ) -> Result<()> {
        // Capacity installation selects read/export bounds only. An interrupted
        // first publication must export its exact guarded head for the normal
        // bootstrap retry; ordinary mutations still require check_native_writable.
        self.check_current()?;
        let head = self.joint_head()?;
        authority
            .check_native_context(head.expected_context(), self.anchor.wallet)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        if authority.capacity() != expected
            || self
                .local_capacity_installed
                .is_some_and(|old| old != expected)
            || head
                .publication_capacity()
                .ok()
                .is_some_and(|selected| selected != expected)
        {
            return Err(WalletError::RecoveryGuarded);
        }
        head.check_operational_publication_envelope(authority)
            .map_err(joint_error)?;
        let enrolled = head.publication_capacity().ok() == Some(expected);
        if enrolled {
            self.audit_s28_retained_growth()?;
        } else if self.local_capacity_installed.is_none() {
            // The independently checked authority selects the current capacity
            // for this read-only initial audit. Refusal cannot leave it installed.
            self.local_capacity_installed = Some(expected);
            let initial = (|| {
                let mut snapshot = self.prepare_export()?;
                let usage = snapshot.reader.count_export(s28_export_limits())?;
                if self.anchor.generation >= S28Local::MAX_PRIVATE_GENERATIONS as u64 {
                    return Err(WalletError::Limit);
                }
                check_s28_initial_usage(usage)
            })();
            if let Err(error) = initial {
                self.local_capacity_installed = None;
                return Err(error);
            }
        }
        self.local_capacity_installed = Some(expected);
        Ok(())
    }

    /// Verify the finite bound on reopen without treating a grown archive as a
    /// fresh initial archive. A retained prefix of at most 4MiB and 16384
    /// ciphertext objects is an initial allowance; subsequent complete
    /// generations add at most 256KiB and 512 unique ciphertext objects each.
    fn audit_s28_retained_growth(&mut self) -> Result<()> {
        if self.anchor.generation >= S28Local::MAX_PRIVATE_GENERATIONS as u64 {
            return Err(WalletError::Limit);
        }
        let mut manifests = Vec::new();
        let mut next = Some(self.anchor.manifest);
        let mut expected = self.anchor.generation;
        while let Some(hash) = next {
            let Object::Manifest {
                generation,
                previous,
                root,
                metadata,
            } = self.read_object(hash)?
            else {
                return Err(WalletError::Artifact);
            };
            if generation != expected
                || metadata.len() > MAX_METADATA
                || (generation == 0) != previous.is_none()
            {
                return Err(WalletError::Artifact);
            }
            manifests.push((hash, root));
            next = previous;
            expected = expected.saturating_sub(1);
        }
        let mut seen = BTreeSet::new();
        let mut total = 0u64;
        for (manifest, root) in manifests.into_iter().rev() {
            let before = total;
            let before_objects = seen.len() as u64;
            let mut pending = vec![(manifest, 0usize)];
            if let Some(root) = root {
                self.load_page(&root)?;
                pending.push((root.hash, 0));
            }
            while let Some((hash, depth)) = pending.pop() {
                self.check_export_control()?;
                if depth > MAX_DEPTH {
                    return Err(WalletError::Limit);
                }
                if seen.contains(&hash) {
                    continue;
                }
                if seen.len() >= S28Local::MAX_EXPORT_MARKS {
                    return Err(WalletError::Limit);
                }
                seen.insert(hash);
                let cipher = self.read_cipher(hash)?;
                total = total
                    .checked_add(cipher.len() as u64)
                    .and_then(|v| v.checked_add(36))
                    .ok_or(WalletError::Limit)?;
                if total > S28Local::CIPHERTEXT_ANCESTRY_BYTES {
                    return Err(WalletError::Limit);
                }
                match self.decode_object(&cipher)? {
                    Object::Manifest { .. } => {
                        if hash != manifest {
                            return Err(WalletError::Artifact);
                        }
                    }
                    Object::Branch { children } => {
                        validate_branch(&children)?;
                        for child in children {
                            self.load_page(&child)?;
                            pending.push((child.hash, depth + 1));
                        }
                    }
                    Object::Leaf { rows } => {
                        validate_leaf(&rows)?;
                        for row in rows {
                            self.read_record(&row)?;
                            pending.push((row.record, depth + 1));
                        }
                    }
                    Object::Record { key, value } => {
                        check_key(&key)?;
                        if value.len() > MAX_VALUE {
                            return Err(WalletError::Limit);
                        }
                    }
                }
            }
            check_s28_history_growth(
                before,
                total,
                seen.len() as u64,
                seen.len() as u64 - before_objects,
            )?;
        }
        Ok(())
    }

    fn check_s28_candidate_growth(
        &self,
        anchor: &Anchor,
        root: Option<Reference>,
        metadata: Zeroizing<Vec<u8>>,
    ) -> Result<()> {
        let head = self.joint_head()?;
        let private = head.private_selection().map_err(joint_error)?;
        let source_anchor = Anchor {
            schema: SCHEMA.into(),
            wallet: private.wallet,
            context: context_digest(&private.context)?,
            generation: private.generation,
            manifest: private.manifest_cipher_sha,
        };
        let selection = ExportSelection {
            capacity: Some(self.export_capacity()?),
            selected_head: head.selected_head_bytes().map_err(joint_error)?,
            metadata_objects: head.selected_backup_objects().map_err(joint_error)?,
        };
        let mut parent = self.history_comparison_reader(
            source_anchor,
            None,
            Zeroizing::new(Vec::new()),
            selection.clone(),
        );
        parent.load_joint_manifest()?;
        let (before, old_objects) = parent.count_export_inventory(s28_export_limits())?;
        let mut candidate =
            self.history_comparison_reader(anchor.clone(), root, metadata, selection);
        let (after, new_objects) = candidate.count_export_inventory(s28_export_limits())?;
        if !old_objects.is_subset(&new_objects) {
            return Err(WalletError::Limit);
        }
        let added_objects = new_objects.difference(&old_objects).count() as u64;
        let growth = check_s28_history_growth(
            before.ciphertext_ancestry_bytes,
            after.ciphertext_ancestry_bytes,
            after.seen_files,
            added_objects,
        );
        #[cfg(all(test, feature = "pndr-send-candidate"))]
        if growth.is_err() {
            eprintln!(
                "PNDR_PREPARE stage=GENERATION_GROWTH before_bytes={} after_bytes={} added_objects={} byte_bound={} object_bound={}",
                before.ciphertext_ancestry_bytes,
                after.ciphertext_ancestry_bytes,
                added_objects,
                S28Local::GENERATION_GROWTH_BYTES,
                S28Local::GENERATION_GROWTH_OBJECTS
            );
        }
        history_stage("GENERATION_GROWTH", growth)
    }
    pub(crate) fn check_native_writable(&mut self) -> Result<()> {
        #[cfg(all(test, feature = "pndr-local-network-candidate"))]
        if self.component_data.is_some() {
            return self.component_check_writable();
        }
        self.check_current()?;
        if self.export_snapshot.is_some() {
            return Err(WalletError::Permissions);
        }
        if let Some(head) = &self.joint {
            head.check_writable().map_err(joint_error)?;
        }
        Ok(())
    }
    #[cfg(feature = "pndr-recovery-candidate")]
    pub(crate) fn activate_pndr_publication(
        &mut self,
        authority: Arc<cec_abci::pndr_publication::Authority>,
    ) -> Result<()> {
        self.check_current()?;
        self.joint
            .as_mut()
            .ok_or(WalletError::NotSynchronized)?
            .activate_publication(authority)
            .map_err(joint_error)?;
        if self.export_capacity().is_ok() {
            self.audit_s28_retained_growth()?;
        }
        self.check_current()
    }
    #[cfg(feature = "pndr-recovery-candidate")]
    pub(crate) fn bootstrap_pndr_publication(
        &mut self,
        authority: Arc<cec_abci::pndr_publication::Authority>,
        archive: Vec<u8>,
    ) -> Result<()> {
        self.check_current()?;
        if authority.capacity() == PublicationCapacity::S28LocalV1 {
            self.install_s28_capacity(&authority)?;
        } else if self.local_capacity_installed != Some(authority.capacity()) {
            // I5 requires the verified caller's explicit selection first.
            return Err(WalletError::RecoveryGuarded);
        }
        self.joint
            .as_mut()
            .ok_or(WalletError::NotSynchronized)?
            .bootstrap_publication(authority, archive)
            .map_err(joint_error)?;
        self.check_current()
    }
    pub(crate) fn check_joint_selection(&self, expected: Hash) -> Result<()> {
        if self.joint_head()?.selection_hash().map_err(joint_error)? != expected {
            return Err(WalletError::History);
        }
        Ok(())
    }
    #[cfg(feature = "pndr-send-candidate")]
    pub(crate) fn check_selected_send_audit(
        &mut self,
        selected: Hash,
        generation: u64,
        context: &JointContext,
        wallet: Hash,
    ) -> Result<()> {
        self.check_current()?;
        self.check_joint_selection(selected)?;
        let head = self.joint_head()?;
        if self.export_snapshot.is_some()
            || self.coherent_update_pending()
            || self.history_overlay.is_some()
            || self.initializing
            || self.generation() != generation
            || head.expected_context() != context
            || self.anchor.wallet != wallet
            || self.anchor.context != context_digest(context)?
        {
            return Err(WalletError::JournalRollback);
        }
        Ok(())
    }
    fn load_joint_manifest(&mut self) -> Result<()> {
        let object = self.read_object(self.anchor.manifest)?;
        let (root, metadata) = manifest_parts(object, self.anchor.generation)?;
        if let Some(reference) = &root {
            check_reference(reference)?;
            self.load_page(reference)?;
        }
        self.root = root;
        self.metadata = Zeroizing::new(metadata);
        Ok(())
    }
    pub fn generation(&self) -> u64 {
        self.anchor.generation
    }
    pub fn count(&self) -> u64 {
        self.root.as_ref().map_or(0, |r| r.count)
    }
    pub fn metadata(&mut self) -> Result<&[u8]> {
        self.check_current()?;
        Ok(&self.metadata)
    }
    pub(crate) fn set_native_publication_budget(
        &mut self,
        budget: cec_ledger::page_store::PublicationBudget,
    ) -> Result<()> {
        self.native_publication_budget = Some(budget.clone());
        self.joint
            .as_mut()
            .ok_or(WalletError::NotSynchronized)?
            .set_publication_budget(budget);
        Ok(())
    }
    pub fn work(&self) -> Work {
        self.work
    }

    /// Best-effort fresh-work admission against both persistence locations.
    /// The caller includes ALL still-reserved completion credits, not lifetime
    /// history. Completion writes do not use this gate. Other host writers can
    /// still consume space later; an I/O failure retains the selected history
    /// and poisons uncertain handles rather than inventing successful capacity.
    /// Numeric capacity DATA shared only with the captured backup reader. It
    /// cannot select a root, construct replay authority or authorize a payment.
    pub(crate) fn set_maintenance_space_requirement(&mut self, bytes: u64) -> Result<()> {
        if self.export_snapshot.is_some() && self.history_overlay.is_none() {
            return Err(WalletError::Artifact);
        }
        let provisional = self.coherent_update_pending() || self.initializing;
        let mut current = self
            .maintenance_space
            .lock()
            .map_err(|_| WalletError::PersistenceUncertain)?;
        *current = if provisional {
            (*current).max(bytes)
        } else {
            bytes
        };
        Ok(())
    }
    pub(crate) fn raise_maintenance_space_requirement(&mut self, bytes: u64) -> Result<()> {
        if self.export_snapshot.is_some() && self.history_overlay.is_none() {
            return Err(WalletError::Artifact);
        }
        let mut current = self
            .maintenance_space
            .lock()
            .map_err(|_| WalletError::PersistenceUncertain)?;
        *current = (*current).max(bytes);
        Ok(())
    }
    fn maintenance_budget(&self) -> Result<MaintenanceBudget> {
        Ok(MaintenanceBudget {
            requirement: self.maintenance_space.clone(),
            protected_devices: [
                fs::metadata(&self.directory)
                    .map_err(|_| WalletError::Io)?
                    .dev(),
                fs::metadata(&self.keyring)
                    .map_err(|_| WalletError::Io)?
                    .dev(),
            ],
            control: self.export_control.clone(),
        })
    }

    pub(crate) fn check_admission_headroom(
        &mut self,
        object_bytes: u64,
        head_bytes: u64,
    ) -> Result<()> {
        self.check_native_writable()?;
        let capacity = self.maintenance_space.clone();
        let _capacity_guard = capacity
            .lock()
            .map_err(|_| WalletError::PersistenceUncertain)?;
        self.check_current()?;
        if self.export_snapshot.is_some() || object_bytes == 0 || head_bytes == 0 {
            return Err(WalletError::Limit);
        }
        // If both locations share a filesystem, this sum conservatively counts
        // both obligations. On separate filesystems it remains conservative.
        let required = object_bytes
            .checked_add(head_bytes)
            .ok_or(WalletError::Limit)?;
        for path in [&self.directory, &self.keyring] {
            let file = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(path)
                .map_err(|_| WalletError::Io)?;
            let metadata = file.metadata().map_err(|_| WalletError::Io)?;
            if !metadata.is_dir()
                || metadata.uid() != unsafe { libc::geteuid() }
                || metadata.mode() & 0o077 != 0
            {
                return Err(WalletError::Permissions);
            }
            // SAFETY: fstatvfs fills a live numeric C struct for this owned fd.
            let mut stats: libc::statvfs = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstatvfs(std::os::fd::AsRawFd::as_raw_fd(&file), &mut stats) } != 0 {
                return Err(WalletError::Io);
            }
            let fragment = if stats.f_frsize == 0 {
                stats.f_bsize
            } else {
                stats.f_frsize
            };
            let available = u128::from(stats.f_bavail) * u128::from(fragment);
            // Match maintenance admission: reserve potential object/head
            // inodes as well as blocks before auxiliary/fresh financial work.
            // Selected completion and recovery do not call this admission gate.
            if fragment == 0
                || available < u128::from(required)
                || u128::from(stats.f_favail)
                    < u128::from(required).div_ceil(u128::from(fragment)) + 16
            {
                return Err(WalletError::Limit);
            }
        }
        self.check_current()
    }
    fn check_job_current(&mut self, retained: bool) -> Result<()> {
        if !retained {
            return self.check_current();
        }
        // Only the live sole local writer can retain unselected result DATA.
        // Export readers, staging writers and publication-budget adapters must
        // use their own ordinary contracts; this is not an authority fallback.
        if self.poisoned
            || self.export_snapshot.is_some()
            || self.history_overlay.is_some()
            || self.export_control.is_some()
            || self.staging_source.is_some()
            || self.initializing
            || self.native_publication_budget.is_some()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let selected = self
            .joint
            .as_ref()
            .ok_or(WalletError::Permissions)?
            .retained_private_selection()
            .map_err(joint_error)?;
        if selected.manifest_cipher_sha != self.anchor.manifest
            || selected.generation != self.anchor.generation
            || selected.wallet != self.anchor.wallet
            || context_digest(&selected.context)? != self.anchor.context
            || selected.rooted_manifest_commitment != digest(&encode_anchor(&self.anchor)?)
        {
            return Err(WalletError::JournalRollback);
        }
        self.read_cipher(self.anchor.manifest)?;
        Ok(())
    }
    fn job_directories(
        &mut self,
        create: bool,
        retained: bool,
    ) -> Result<Option<(PathBuf, PathBuf)>> {
        if self.export_snapshot.is_some() || self.joint.is_none() {
            return Err(WalletError::Permissions);
        }
        self.check_job_current(retained)?;
        if !retained {
            self.joint_head()?.generation().map_err(joint_error)?;
        }
        let budget = self.maintenance_budget()?;
        let base = self.keyring.join("export-jobs-v1");
        match fs::symlink_metadata(&base) {
            Ok(_) => private_dir(&base)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && !create => return Ok(None),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let _guard = budget.metadata_guard(&self.keyring)?;
                make_dir(&base)?;
            }
            Err(_) => return Err(WalletError::Io),
        }
        let records = base.join("records");
        let active = base.join("active");
        for path in [&records, &active] {
            match fs::symlink_metadata(path) {
                Ok(_) => private_dir(path)?,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound && create => {
                    let _guard = budget.metadata_guard(&base)?;
                    make_dir(path)?;
                }
                Err(_) => return Err(WalletError::Artifact),
            }
        }
        self.check_job_current(retained)?;
        Ok(Some((records, active)))
    }
    fn job_active_ids(&mut self, active: &Path) -> Result<Vec<Hash>> {
        private_dir(active)?;
        let mut ids = Vec::with_capacity(MAX_ACTIVE_JOBS);
        for item in fs::read_dir(active).map_err(|_| WalletError::Io)? {
            if ids.len() == MAX_ACTIVE_JOBS {
                return Err(WalletError::Limit);
            }
            let item = item.map_err(|_| WalletError::Io)?;
            let name = item
                .file_name()
                .into_string()
                .map_err(|_| WalletError::Artifact)?;
            if name.len() != 64
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                return Err(WalletError::Artifact);
            }
            let id: Hash = hex::decode(name)
                .map_err(|_| WalletError::Artifact)?
                .try_into()
                .map_err(|_| WalletError::Artifact)?;
            let marker = read_private(&item.path(), 1)?;
            self.work.job_files_read = self
                .work
                .job_files_read
                .checked_add(1)
                .ok_or(WalletError::Limit)?;
            self.work.job_read_bytes = self
                .work
                .job_read_bytes
                .checked_add(marker.len() as u64)
                .ok_or(WalletError::Limit)?;
            if marker.as_slice() != [1] {
                return Err(WalletError::Artifact);
            }
            ids.push(id);
        }
        ids.sort();
        Ok(ids)
    }
    pub(crate) fn runtime_job_record(&mut self, id: Hash) -> Result<Option<Zeroizing<Vec<u8>>>> {
        self.job_record(id, false)
    }
    pub(crate) fn runtime_retained_job_record(
        &mut self,
        id: Hash,
    ) -> Result<Option<Zeroizing<Vec<u8>>>> {
        self.job_record(id, true)
    }
    fn job_record(&mut self, id: Hash, retained: bool) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let Some((records, _)) = self.job_directories(false, retained)? else {
            return Ok(None);
        };
        self.runtime_job_record_at(&records, id, retained)
    }
    fn runtime_job_record_at(
        &mut self,
        records: &Path,
        id: Hash,
        retained: bool,
    ) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let payload = self.runtime_job_payload_at(records, id)?;
        if payload.is_some() {
            self.check_job_current(retained)?;
        }
        Ok(payload)
    }
    // Envelope authentication stays identical for individual and bounded batch
    // reads. The batch owns current checks on both sides under the same writer.
    fn runtime_job_payload_at(
        &mut self,
        records: &Path,
        id: Hash,
    ) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let path = records.join(hex::encode(id));
        match fs::symlink_metadata(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(WalletError::Io),
            Ok(_) => {}
        }
        let ciphertext = read_private(&path, MAX_JOB_BYTES + 64 * 1024)?;
        self.work.job_files_read = self
            .work
            .job_files_read
            .checked_add(1)
            .ok_or(WalletError::Limit)?;
        self.work.job_read_bytes = self
            .work
            .job_read_bytes
            .checked_add(ciphertext.len() as u64)
            .ok_or(WalletError::Limit)?;
        let payload = decode_job_payload(&self.identity, &self.anchor, id, &ciphertext)?;
        Ok(Some(payload))
    }
    #[cfg(feature = "pndr-local-network-candidate")]
    pub(crate) fn b04_inactive_runtime_records(
        &mut self,
        selection: Hash,
        slots: &std::collections::BTreeSet<Hash>,
    ) -> Result<std::collections::BTreeMap<Hash, Zeroizing<Vec<u8>>>> {
        if slots.len() > 3 * crate::wallet_store::dpos_owner_store::MAX_PLANS {
            return Err(WalletError::Limit);
        }
        self.check_joint_selection(selection)?;
        let paths = self.job_directories(false, false)?;
        let mut records = std::collections::BTreeMap::new();
        if let Some((directory, active)) = paths {
            if !self.job_active_ids(&active)?.is_empty() {
                return Err(WalletError::RecoveryGuarded);
            }
            for id in slots {
                if let Some(raw) = self.runtime_job_payload_at(&directory, *id)? {
                    records.insert(*id, raw);
                }
            }
        }
        self.check_current()?;
        self.check_joint_selection(selection)?;
        Ok(records)
    }
    fn job_atomic(
        &mut self,
        directory: &Path,
        name: &str,
        bytes: &[u8],
        retained: bool,
    ) -> Result<()> {
        // Retained incomplete writes never enter the finite active directory.
        let staging = directory.parent().ok_or(WalletError::Io)?;
        private_dir(staging)?;
        let budget = self.maintenance_budget()?;
        let temporary = staging.join(format!(".{}.partial", random_name()?));
        let target = directory.join(name);
        let old = match fs::symlink_metadata(&target) {
            Ok(m) if m.is_file() && !m.file_type().is_symlink() => Some(m.len()),
            Ok(_) => return Err(WalletError::Permissions),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(_) => return Err(WalletError::Io),
        };
        let retained_bytes = i64::try_from(bytes.len()).map_err(|_| WalletError::Limit)?
            - i64::try_from(old.unwrap_or(0)).map_err(|_| WalletError::Limit)?;
        let retained_files = i64::from(old.is_none());
        let permit = self
            .native_publication_budget
            .as_ref()
            .map(|callback| {
                callback(
                    staging,
                    cec_ledger::page_store::PublicationGrowth {
                        bytes: bytes.len() as u64,
                        files: 1,
                        retained_bytes,
                        retained_files,
                        height: None,
                    },
                )
            })
            .transpose()
            .map_err(|_| WalletError::Limit)?;
        let created = {
            let _guard = budget.metadata_guard(staging)?;
            if permit.is_some() {
                new_file_unobserved(&temporary)?
            } else {
                new_file(&temporary)?
            }
        };
        if let Some(p) = &permit {
            p.materialized(0, 1).map_err(|_| WalletError::Limit)?;
        }
        let mut file = BudgetedWriter {
            file: created,
            budget: budget.clone(),
            observed_path: if permit.is_some() {
                None
            } else {
                Some(temporary.clone())
            },
            publication: None,
            written: 0,
            materialized_files: 1,
        };
        self.work.job_files_written = self
            .work
            .job_files_written
            .checked_add(1)
            .ok_or(WalletError::Limit)?;
        // Count each successful bounded write even if a later capacity check,
        // fsync or publication refuses; the retained temp remains evidence.
        let mut written = 0;
        while written < bytes.len() {
            let count = file
                .write(&bytes[written..])
                .map_err(|_| WalletError::Limit)?;
            if count == 0 {
                return Err(WalletError::Io);
            }
            self.work.job_written_bytes = self
                .work
                .job_written_bytes
                .checked_add(count as u64)
                .ok_or(WalletError::Limit)?;
            written = written.checked_add(count).ok_or(WalletError::Limit)?;
            if let Some(p) = &permit {
                p.materialized(written as i64, 1)
                    .map_err(|_| WalletError::Limit)?;
            }
        }
        self.work.job_file_sync_attempts = self
            .work
            .job_file_sync_attempts
            .checked_add(1)
            .ok_or(WalletError::Limit)?;
        file.sync_all().map_err(|_| WalletError::Io)?;
        drop(file);
        self.work.job_directory_sync_attempts = self
            .work
            .job_directory_sync_attempts
            .checked_add(1)
            .ok_or(WalletError::Limit)?;
        sync_dir(staging)?;
        self.check_job_current(retained)?;
        {
            let _guard = budget.metadata_guard(directory)?;
            if permit.is_some() {
                fs::rename(&temporary, &target)
            } else {
                observed_rename(&temporary, &target)
            }
            .map_err(|_| WalletError::Io)?;
            if let Some(p) = &permit {
                p.materialized(retained_bytes, retained_files)
                    .map_err(|_| WalletError::Limit)?;
            }
        }
        self.work.job_directory_sync_attempts = self
            .work
            .job_directory_sync_attempts
            .checked_add(1)
            .ok_or(WalletError::Limit)?;
        sync_dir(directory)?;
        self.work.job_directory_sync_attempts = self
            .work
            .job_directory_sync_attempts
            .checked_add(1)
            .ok_or(WalletError::Limit)?;
        sync_dir(staging)?;
        if let Some(p) = permit {
            p.published().map_err(|_| WalletError::Limit)?;
        }
        self.check_job_current(retained)
    }
    /// Encrypted inactive auxiliary DATA only. The caller supplies an exact
    /// authenticated operation/ticket envelope; neither this record nor its
    /// existence may select a financial head or authorize another proof.
    pub(crate) fn runtime_retained_job_write(&mut self, id: Hash, bytes: &[u8]) -> Result<()> {
        if id == [0; 32] || bytes.len() > MAX_JOB_BYTES - 1024 {
            return Err(WalletError::Limit);
        }
        let (records, active) = self
            .job_directories(true, true)?
            .ok_or(WalletError::Artifact)?;
        let name = hex::encode(id);
        match fs::symlink_metadata(active.join(&name)) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            _ => return Err(WalletError::RecoveryGuarded),
        }
        let raw = Zeroizing::new(
            serde_json::to_vec(&JobEnvelope {
                schema: JOB_SCHEMA.into(),
                wallet: self.anchor.wallet,
                context: self.anchor.context,
                id,
                payload: bytes.to_vec(),
            })
            .map_err(|_| WalletError::Artifact)?,
        );
        if raw.len() > MAX_JOB_BYTES {
            return Err(WalletError::Limit);
        }
        let ciphertext =
            age::encrypt(&self.identity.to_public(), &raw).map_err(|_| WalletError::Encryption)?;
        self.job_atomic(&records, &name, &ciphertext, true)
    }
    pub(crate) fn runtime_job_write(&mut self, id: Hash, bytes: &[u8], active: bool) -> Result<()> {
        if bytes.len() > MAX_JOB_BYTES - 1024 {
            return Err(WalletError::Limit);
        }
        let (records, active_directory) = self
            .job_directories(true, false)?
            .ok_or(WalletError::Artifact)?;
        let ids = self.job_active_ids(&active_directory)?;
        let already_active = ids.binary_search(&id).is_ok();
        if active && !already_active && ids.len() == MAX_ACTIVE_JOBS {
            return Err(WalletError::Limit);
        }
        let name = hex::encode(id);
        let raw = Zeroizing::new(
            serde_json::to_vec(&JobEnvelope {
                schema: JOB_SCHEMA.into(),
                wallet: self.anchor.wallet,
                context: self.anchor.context,
                id,
                payload: bytes.to_vec(),
            })
            .map_err(|_| WalletError::Artifact)?,
        );
        if raw.len() > MAX_JOB_BYTES {
            return Err(WalletError::Limit);
        }
        let ciphertext =
            age::encrypt(&self.identity.to_public(), &raw).map_err(|_| WalletError::Encryption)?;
        // Selection is deliberately unchanged; durable active admission is ACKed
        // only after both record and bounded marker have reached their directories.
        self.job_atomic(&records, &name, &ciphertext, false)?;
        if active && !already_active {
            self.job_atomic(&active_directory, &name, &[1], false)?;
        } else if !active && already_active {
            let permit = self
                .native_publication_budget
                .as_ref()
                .map(|callback| {
                    callback(
                        &active_directory,
                        cec_ledger::page_store::PublicationGrowth {
                            bytes: 0,
                            files: 0,
                            retained_bytes: -1,
                            retained_files: -1,
                            height: None,
                        },
                    )
                })
                .transpose()
                .map_err(|_| WalletError::Limit)?;
            let target = active_directory.join(&name);
            if permit.is_some() {
                fs::remove_file(&target)
            } else {
                observed_remove_file(&target)
            }
            .map_err(|_| WalletError::Io)?;
            if let Some(p) = permit {
                p.published().map_err(|_| WalletError::Limit)?;
            }
        }
        // Retry uncertain marker publication/removal durability even when its
        // new state is already visible. File existence alone never supplies ACK.
        self.work.job_directory_sync_attempts = self
            .work
            .job_directory_sync_attempts
            .checked_add(1)
            .ok_or(WalletError::Limit)?;
        sync_dir(&active_directory)?;
        self.check_current()
    }
    pub(crate) fn runtime_job_active(
        &mut self,
        after: Option<Hash>,
        limit: usize,
    ) -> Result<Vec<(Hash, Zeroizing<Vec<u8>>)>> {
        if limit == 0 || limit > 32 {
            return Err(WalletError::Limit);
        }
        let Some((_, active)) = self.job_directories(false, false)? else {
            return Ok(Vec::new());
        };
        let ids = self.job_active_ids(&active)?;
        let mut result = Vec::with_capacity(limit.min(MAX_ACTIVE_JOBS));
        for id in ids
            .into_iter()
            .filter(|id| after.is_none_or(|after| *id > after))
            .take(limit)
        {
            let record = self.runtime_job_record(id)?.ok_or(WalletError::Artifact)?;
            result.push((id, record));
        }
        self.check_current()?;
        Ok(result)
    }
    /// Complete owning census of the separate encrypted runtime-job domain.
    /// Recovered Start permits only its exact inactive owner policy; old jobs,
    /// orphan markers, incomplete directories and unknown record names refuse.
    pub(crate) fn recovered_start_runtime_inventory(&mut self, policy: Hash) -> Result<Hash> {
        // The real writer/current admission remains outside the shared scanner.
        let paths = self.job_directories(false, false)?;
        match paths {
            Some((records, active)) => {
                self.recovered_runtime_inventory_at(policy, &records, &active)
            }
            None => {
                self.check_current()?;
                Ok(Sha256::digest(b"CEC-RECOVERED-RUNTIME-INVENTORY-v1\0").into())
            }
        }
    }
    #[cfg(feature = "pndr-local-network-candidate")]
    pub(crate) fn recovered_b04_start_runtime_inventory(
        &mut self,
        policy: Hash,
        expected: &crate::dpos_owner::B04InactiveRuntimeCensus,
    ) -> Result<Hash> {
        self.check_joint_selection(expected.selection())?;
        let result = match self.job_directories(false, false)? {
            Some((records, active)) => {
                self.recovered_b04_runtime_inventory_at(policy, expected, &records, &active)
            }
            None if expected.len() == 0 => {
                Ok(Sha256::digest(b"CEC-B04-RECOVERED-RUNTIME-INVENTORY-v1\0").into())
            }
            None => Err(WalletError::RecoveryGuarded),
        }?;
        self.check_joint_selection(expected.selection())?;
        Ok(result)
    }
    #[cfg(feature = "pndr-local-network-candidate")]
    fn recovered_b04_runtime_inventory_at(
        &mut self,
        policy: Hash,
        expected: &crate::dpos_owner::B04InactiveRuntimeCensus,
        records: &Path,
        active: &Path,
    ) -> Result<Hash> {
        private_dir(records)?;
        private_dir(active)?;
        let base = records.parent().ok_or(WalletError::Artifact)?;
        if active.parent() != Some(base)
            || records.file_name().and_then(|name| name.to_str()) != Some("records")
            || active.file_name().and_then(|name| name.to_str()) != Some("active")
        {
            return Err(WalletError::Artifact);
        }
        private_dir(base)?;
        for entry in fs::read_dir(base).map_err(|_| WalletError::Io)? {
            if !matches!(
                entry.map_err(|_| WalletError::Io)?.file_name().to_str(),
                Some("records" | "active")
            ) {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        if !self.job_active_ids(active)?.is_empty() {
            return Err(WalletError::RecoveryGuarded);
        }
        let mut ids = std::collections::BTreeSet::new();
        for entry in fs::read_dir(records).map_err(|_| WalletError::Io)? {
            if ids.len() >= expected.len() + 1 {
                return Err(WalletError::RecoveryGuarded);
            }
            let name = entry.map_err(|_| WalletError::Io)?.file_name();
            let name = name.to_str().ok_or(WalletError::RecoveryGuarded)?;
            if name.len() != 64
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                return Err(WalletError::RecoveryGuarded);
            }
            let id: Hash = hex::decode(name)
                .map_err(|_| WalletError::RecoveryGuarded)?
                .try_into()
                .map_err(|_| WalletError::RecoveryGuarded)?;
            if !ids.insert(id) {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        let mut digest = Sha256::new();
        digest.update(b"CEC-B04-RECOVERED-RUNTIME-INVENTORY-v1\0");
        let mut observed = 0;
        for id in ids {
            let raw = self
                .runtime_job_record_at(records, id, false)?
                .ok_or(WalletError::Artifact)?;
            if id == policy {
                if expected.matches(id, &raw) {
                    return Err(WalletError::RecoveryGuarded);
                }
            } else if expected.matches(id, &raw) {
                observed += 1;
            } else {
                return Err(WalletError::RecoveryGuarded);
            }
            digest.update(id);
            digest.update((raw.len() as u64).to_le_bytes());
            digest.update(raw.as_slice());
        }
        if observed != expected.len() {
            return Err(WalletError::RecoveryGuarded);
        }
        self.check_current()?;
        Ok(digest.finalize().into())
    }
    fn recovered_runtime_inventory_at(
        &mut self,
        policy: Hash,
        records: &Path,
        active: &Path,
    ) -> Result<Hash> {
        private_dir(records)?;
        private_dir(active)?;
        let mut digest = Sha256::new();
        digest.update(b"CEC-RECOVERED-RUNTIME-INVENTORY-v1\0");
        let base = records.parent().ok_or(WalletError::Artifact)?;
        if active.parent() != Some(base)
            || records.file_name().and_then(|name| name.to_str()) != Some("records")
            || active.file_name().and_then(|name| name.to_str()) != Some("active")
        {
            return Err(WalletError::Artifact);
        }
        private_dir(base)?;
        for entry in fs::read_dir(base).map_err(|_| WalletError::Io)? {
            let entry = entry.map_err(|_| WalletError::Io)?;
            if !matches!(entry.file_name().to_str(), Some("records" | "active")) {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        if !self.job_active_ids(active)?.is_empty() {
            return Err(WalletError::RecoveryGuarded);
        }
        let expected = hex::encode(policy);
        let mut count = 0;
        for entry in fs::read_dir(records).map_err(|_| WalletError::Io)? {
            let entry = entry.map_err(|_| WalletError::Io)?;
            if entry.file_name().to_str() != Some(expected.as_str()) || count != 0 {
                return Err(WalletError::RecoveryGuarded);
            }
            let raw = self
                .runtime_job_record_at(records, policy, false)?
                .ok_or(WalletError::Artifact)?;
            digest.update(policy);
            digest.update(raw.as_slice());
            count += 1;
        }
        self.check_current()?;
        Ok(digest.finalize().into())
    }
    // Only the private recovery adapter can mint this DATA overlay. Normal
    // transaction()/check_native_writable remain closed to all export readers.
    pub(crate) fn history_overlay_active(&self) -> bool {
        self.history_overlay.is_some()
    }
    pub(crate) fn history_overlay_transaction(&mut self) -> Result<Transaction<'_>> {
        self.check_current()?;
        if self.history_overlay.is_none()
            || self.export_snapshot.is_none()
            || self.joint.is_some()
            || self.staging_source.is_none()
        {
            return Err(WalletError::Permissions);
        }
        let root = self.root.clone();
        let metadata = self.metadata.clone();
        Ok(Transaction {
            store: self,
            root,
            metadata,
        })
    }
    #[cfg(feature = "pndr-recovery-candidate")]
    pub(crate) fn history_overlay_pair(
        recovery: &cec_abci::joint_head::OpenedHistoryRecovery,
    ) -> Result<(Self, Self)> {
        let parent = recovery.parent_snapshot().map_err(joint_error)?;
        let target = recovery.target_snapshot().map_err(joint_error)?;
        let identity = recovery
            .with_identity_reader(parse_identity_reader)
            .map_err(joint_error)?;
        let build = |data: cec_abci::joint_head::HistorySnapshot| -> Result<Self> {
            let private = data.private;
            let mut reader = Self {
                directory: recovery
                    .objects_directory()
                    .parent()
                    .ok_or(WalletError::Artifact)?
                    .to_path_buf(),
                keyring: recovery.keyring_directory().to_path_buf(),
                identity: identity.clone(),
                joint: None,
                native_publication_budget: None,
                local_capacity_installed: None,
                export_snapshot: Some(ExportSelection {
                    capacity: Some(data.capacity),
                    selected_head: data.selected_head,
                    metadata_objects: data.metadata_objects,
                }),
                export_control: None,
                exact_history_resume: None,
                history_overlay: None,
                maintenance_space: Arc::new(Mutex::new(0)),
                initializing: false,
                staging_source: None,
                staging_parent: None,
                staging_generation: None,
                anchor: Anchor {
                    schema: SCHEMA.into(),
                    wallet: private.wallet,
                    context: context_digest(&private.context)?,
                    generation: private.generation,
                    manifest: private.manifest_cipher_sha,
                },
                root: None,
                metadata: Zeroizing::new(Vec::new()),
                poisoned: false,
                archive_audit_objects: None,
                work: Work::default(),
                #[cfg(test)]
                failpoint: None,
                #[cfg(test)]
                fixture_export_hook: None,
                #[cfg(all(test, feature = "pndr-local-network-candidate"))]
                component_data: None,
            };
            if private.rooted_manifest_commitment != digest(&encode_anchor(&reader.anchor)?) {
                return Err(WalletError::JournalRollback);
            }
            reader.load_joint_manifest()?;
            crate::wallet_store::WalletStore::audit_publication_candidate(
                reader,
                recovery.context(),
                recovery.wallet(),
            )
        };
        let source = digest(&parent.selected_head);
        if target.private.source_selection_sha != source
            || parent.private.generation.checked_add(1) != Some(target.private.generation)
            || parent.private.context != target.private.context
            || parent.private.wallet != target.private.wallet
        {
            return Err(WalletError::JournalRollback);
        }
        let mut parent = build(parent)?;
        let mut target = build(target)?;
        match target.read_object(target.anchor.manifest)? {
            Object::Manifest {
                previous: Some(previous),
                ..
            } if previous == parent.anchor.manifest => (),
            _ => return Err(WalletError::JournalRollback),
        }
        target.audit_retained_history_original_closure()?;
        parent.staging_source = Some(source);
        parent.staging_parent = Some(parent.anchor.manifest);
        parent.staging_generation = Some(target.anchor.generation);
        parent.history_overlay = Some(recovery.read_lease().map_err(joint_error)?);
        Ok((parent, target))
    }
    #[cfg(feature = "pndr-recovery-candidate")]
    pub(crate) fn compare_history_overlay(
        mut self,
        mut target: Self,
        context: &JointContext,
        wallet: Hash,
    ) -> Result<()> {
        self.check_current()?;
        if self.history_overlay.is_none()
            || self.staging_generation != Some(target.anchor.generation)
        {
            return Err(WalletError::Permissions);
        }
        // Adopt only comparison identity; never load target rows or metadata into
        // the independently recomputed root. No selected file is changed.
        self.anchor = target.anchor.clone();
        self.export_snapshot = target.export_snapshot.clone();
        let mut expected =
            crate::wallet_store::WalletStore::audit_publication_candidate(self, context, wallet)?;
        Self::same_history_effects(&mut expected, &mut target)?;
        expected.check_current()
    }
    pub fn transaction(&mut self) -> Result<Transaction<'_>> {
        #[cfg(all(test, feature = "pndr-local-network-candidate"))]
        if self.component_data.is_some() {
            return self.component_transaction();
        }
        if self.export_snapshot.is_some() {
            return Err(WalletError::Permissions);
        }
        self.check_current()?;
        self.check_native_writable()?;
        let root = self.root.clone();
        let metadata = self.metadata.clone();
        Ok(Transaction {
            store: self,
            root,
            metadata,
        })
    }
    pub(crate) fn prepare_export(&mut self) -> Result<FrozenExport> {
        self.check_current()?;
        if self.coherent_update_pending() || self.export_snapshot.is_some() {
            return Err(WalletError::Busy);
        }
        let head = self.joint_head()?;
        let selected_head = head.selected_head_bytes().map_err(joint_error)?;
        let metadata_objects = head.selected_backup_objects().map_err(joint_error)?;
        let capacity = self.export_capacity()?;
        let selection_hash = digest(&selected_head);
        if head.selection_hash().map_err(joint_error)? != selection_hash {
            return Err(WalletError::JournalRollback);
        }
        Ok(FrozenExport {
            selection_hash,
            reader: Self {
                directory: self.directory.clone(),
                keyring: self.keyring.clone(),
                identity: self.identity.clone(),
                joint: None,
                native_publication_budget: None,
                local_capacity_installed: None,
                export_snapshot: Some(ExportSelection {
                    capacity: Some(capacity),
                    selected_head,
                    metadata_objects,
                }),
                export_control: None,
                exact_history_resume: None,
                history_overlay: None,
                maintenance_space: self.maintenance_space.clone(),
                initializing: false,
                staging_source: None,
                staging_parent: None,
                staging_generation: None,
                anchor: self.anchor.clone(),
                root: self.root.clone(),
                metadata: self.metadata.clone(),
                poisoned: false,
                archive_audit_objects: None,
                work: Work::default(),
                #[cfg(test)]
                failpoint: None,
                #[cfg(test)]
                fixture_export_hook: None,
                #[cfg(all(test, feature = "pndr-local-network-candidate"))]
                component_data: None,
            },
        })
    }
    /// Only the live selected reader can use this send-audit shortcut. Staged,
    /// historical and unselected DATA retain their original audit read path.
    #[cfg(feature = "pndr-send-candidate")]
    pub(crate) fn prepare_selected_send_audit(
        &mut self,
    ) -> Result<Option<(FrozenExport, JointContext, Hash)>> {
        if self.export_snapshot.is_some()
            || self.coherent_update_pending()
            || self.history_overlay.is_some()
            || self.initializing
            || self.joint.is_none()
        {
            return Ok(None);
        }
        self.check_current()?;
        let head = self.joint_head()?;
        match head.publication_capacity() {
            Ok(_) => {}
            // A guarded import or local head can be fully audited without
            // acquiring an export profile. Use the existing row audit.
            Err(cec_abci::joint_head::Error::Unsupported) => return Ok(None),
            Err(error) => return Err(joint_error(error)),
        }
        let context = head.expected_context().clone();
        let wallet = head.wallet_identity().map_err(joint_error)?;
        let frozen = self.prepare_export()?;
        self.check_selected_send_audit(
            frozen.selection_hash(),
            frozen.generation(),
            &context,
            wallet,
        )?;
        Ok(Some((frozen, context, wallet)))
    }
    /// Export the complete *unselected* candidate through the maintained joint
    /// grammar. PreparedPublication is opaque native DATA from the real head;
    /// this snapshot cannot create a writer, substitute roots or select itself.
    #[cfg(feature = "pndr-recovery-candidate")]
    fn publication_candidate_archive(
        &self,
        prepared: &cec_abci::joint_head::PreparedPublication,
        anchor: &Anchor,
        root: Option<Reference>,
        metadata: Zeroizing<Vec<u8>>,
    ) -> Result<Zeroizing<Vec<u8>>> {
        record_observation_archive_build();
        let _timing = HistoryTiming::new("ARCHIVE_WORK");
        let head = self.joint_head()?;
        let lease = head.protected_read_lease().map_err(joint_error)?;
        if lease.selection_hash() != prepared.source_hash() {
            return Err(WalletError::JournalRollback);
        }
        let mut candidate = Self {
            directory: self.directory.clone(),
            keyring: self.keyring.clone(),
            identity: self.identity.clone(),
            joint: None,
            native_publication_budget: None,
            local_capacity_installed: None,
            export_snapshot: Some(ExportSelection {
                capacity: Some(self.export_capacity()?),
                selected_head: prepared.head_bytes().to_vec(),
                metadata_objects: prepared.metadata_objects().to_vec(),
            }),
            export_control: self.export_control.clone(),
            exact_history_resume: None,
            history_overlay: None,
            maintenance_space: self.maintenance_space.clone(),
            initializing: false,
            staging_source: None,
            staging_parent: None,
            staging_generation: None,
            anchor: anchor.clone(),
            root,
            metadata,
            poisoned: false,
            archive_audit_objects: None,
            work: Work::default(),
            #[cfg(test)]
            failpoint: None,
            #[cfg(test)]
            fixture_export_hook: None,
            #[cfg(all(test, feature = "pndr-local-network-candidate"))]
            component_data: None,
        };
        // Parse the staged manifest itself before using copied root/metadata.
        // This proves that prepared head, actual ciphertext and all domain
        // audits describe exactly the same native candidate.
        history_stage("ARCHIVE_MANIFEST", candidate.load_joint_manifest())?;
        candidate = history_stage(
            "ARCHIVE_AUDIT",
            crate::wallet_store::WalletStore::audit_publication_candidate(
                candidate,
                head.expected_context(),
                anchor.wallet,
            ),
        )?;
        lease.check_current().map_err(joint_error)?;
        let limits = ArchiveExportLimits {
            max_archive_bytes: crate::pndr_archive_verifier::ARCHIVE_CAP,
            max_seen_files: crate::pndr_archive_verifier::ARCHIVE_CAP / 36,
        };
        let usage = candidate.count_export(limits)?;
        let budget = candidate.maintenance_budget()?;
        let archive = self
            .directory
            .join(format!(".pndr-publication-{}.archive", random_name()?));
        let marker = self
            .directory
            .join(format!(".pndr-publication-seen-{}", random_name()?));
        let file = {
            let _guard = budget.metadata_guard(&self.directory)?;
            make_dir(&marker)?;
            new_file(&archive)?
        };
        let writer = BudgetedWriter {
            file,
            budget: budget.clone(),
            observed_path: Some(archive.clone()),
            publication: None,
            written: 0,
            materialized_files: 1,
        };
        let mut output = ExportStream::output(writer, marker.clone(), limits);
        if candidate.stream_export(&mut output)?.as_deref() != Some(prepared.head_bytes())
            || output.usage() != usage
        {
            return Err(WalletError::JournalRollback);
        }
        let writer = output.writer.take().ok_or(WalletError::Artifact)?;
        writer.sync_all().map_err(|_| WalletError::Io)?;
        drop(writer);
        sync_dir(&self.directory)?;
        lease.check_current().map_err(joint_error)?;
        let bytes = Zeroizing::new(read_private(
            &archive,
            crate::pndr_archive_verifier::ARCHIVE_CAP as usize,
        )?);
        if bytes.len() as u64 != usage.archive_bytes || digest(&bytes) != usage.stream_sha256 {
            return Err(WalletError::Artifact);
        }
        for entry in fs::read_dir(&marker).map_err(|_| WalletError::Io)? {
            observed_remove_file(entry.map_err(|_| WalletError::Io)?.path())
                .map_err(|_| WalletError::Io)?;
        }
        fs::remove_dir(&marker).map_err(|_| WalletError::Io)?;
        sync_dir(&self.directory)?;
        lease.check_current().map_err(joint_error)?;
        // Exact archive bytes remain retained local evidence after either
        // provider outcome. Nothing here installs or promotes the candidate.
        Ok(bytes)
    }
    pub(crate) fn resume_export(
        &mut self,
        selected: Hash,
        generation: u64,
    ) -> Result<FrozenExport> {
        self.check_current()?;
        if self.coherent_update_pending() || self.export_snapshot.is_some() {
            return Err(WalletError::Busy);
        }
        let head = self.joint_head()?;
        let capacity = self.export_capacity()?;
        let (selected_head, private, metadata_objects) = head
            .retained_private_backup(selected)
            .map_err(joint_error)?;
        if digest(&selected_head) != selected || private.generation != generation {
            return Err(WalletError::JournalRollback);
        }
        let anchor = Anchor {
            schema: SCHEMA.into(),
            wallet: private.wallet,
            context: context_digest(&private.context)?,
            generation,
            manifest: private.manifest_cipher_sha,
        };
        if private.rooted_manifest_commitment != digest(&encode_anchor(&anchor)?) {
            return Err(WalletError::JournalRollback);
        }
        let mut reader = Self {
            directory: self.directory.clone(),
            keyring: self.keyring.clone(),
            identity: self.identity.clone(),
            joint: None,
            native_publication_budget: None,
            local_capacity_installed: None,
            export_snapshot: Some(ExportSelection {
                capacity: Some(capacity),
                selected_head,
                metadata_objects,
            }),
            export_control: None,
            exact_history_resume: None,
            history_overlay: None,
            maintenance_space: self.maintenance_space.clone(),
            initializing: false,
            staging_source: None,
            staging_parent: None,
            staging_generation: None,
            anchor,
            root: None,
            metadata: Zeroizing::new(Vec::new()),
            poisoned: false,
            archive_audit_objects: None,
            work: Work::default(),
            #[cfg(test)]
            failpoint: None,
            #[cfg(test)]
            fixture_export_hook: None,
            #[cfg(all(test, feature = "pndr-local-network-candidate"))]
            component_data: None,
        };
        reader.load_joint_manifest()?;
        Ok(FrozenExport {
            reader,
            selection_hash: selected,
        })
    }

    /// Called only after the maintained owner import and complete private DATA
    /// audits. Captures immutable DATA without retaining a guarded writer handle.
    #[cfg(feature = "pndr-recovery-candidate")]
    pub(crate) fn retained_history_candidate(
        &mut self,
        binding: cec_core::pndr_publication::NativeBinding,
        descriptor: Zeroizing<Vec<u8>>,
        archive: Zeroizing<Vec<u8>>,
    ) -> Result<RetainedHistoryCandidate> {
        let head = self.joint_head()?;
        let private = head.private_selection().map_err(joint_error)?;
        let height = head.replay_height().map_err(joint_error)?;
        if binding.command_kind != 2
            || binding.parent != private.source_selection_sha
            || binding.head != head.selection_hash().map_err(joint_error)?
            || binding.private_manifest != private.manifest_cipher_sha
            || binding.public_record != head.public_record_hash().map_err(joint_error)?
            || binding.archive_length != archive.len() as u64
            || binding.archive_digest != digest(&archive)
            || archive.len() > 4 * 1024 * 1024
            || descriptor.len() > 24576
        {
            return Err(WalletError::JournalRollback);
        }
        let mut command = b"CEC-PNDR-NATIVE-SELECT-v1\0".to_vec();
        command.extend(binding.parent);
        command.extend(binding.private_manifest);
        command.extend(binding.public_record);
        command.push(binding.command_kind);
        if digest(&command) != binding.command {
            return Err(WalletError::JournalRollback);
        }
        let frozen = self.prepare_export()?;
        let selection = frozen
            .reader
            .export_snapshot
            .clone()
            .ok_or(WalletError::Artifact)?;
        Ok(RetainedHistoryCandidate {
            reader: Box::new(frozen.reader),
            private,
            binding,
            selection,
            descriptor,
            archive,
            height,
        })
    }

    pub(crate) fn arm_exact_history_resume(
        &mut self,
        target: RetainedHistoryCandidate,
    ) -> Result<()> {
        self.check_current()?;
        self.check_native_writable()?;
        let head = self.joint_head()?;
        let private = head.private_selection().map_err(joint_error)?;
        if self.exact_history_resume.is_some()
            || self.coherent_update_pending()
            || self.export_snapshot.is_some()
            || target.binding.parent != head.selection_hash().map_err(joint_error)?
            || target.private.generation
                != private
                    .generation
                    .checked_add(1)
                    .ok_or(WalletError::Limit)?
            || target.private.context != private.context
            || target.private.wallet != private.wallet
            || target.reader.identity.to_public().to_string()
                != self.identity.to_public().to_string()
            || target.height <= head.replay_height().map_err(joint_error)?
        {
            return Err(WalletError::JournalRollback);
        }
        self.exact_history_resume = Some(target);
        Ok(())
    }
    pub(crate) fn disarm_exact_history_resume(&mut self) -> bool {
        self.exact_history_resume.take().is_some()
    }

    // Same DATA-only reader grammar as publication_candidate_archive. No lock,
    // joint authority, mutation interface, or replay capability is copied.
    fn history_comparison_reader(
        &self,
        anchor: Anchor,
        root: Option<Reference>,
        metadata: Zeroizing<Vec<u8>>,
        selection: ExportSelection,
    ) -> Self {
        Self {
            directory: self.directory.clone(),
            keyring: self.keyring.clone(),
            identity: self.identity.clone(),
            joint: None,
            native_publication_budget: None,
            local_capacity_installed: None,
            export_snapshot: Some(selection),
            export_control: self.export_control.clone(),
            exact_history_resume: None,
            history_overlay: None,
            maintenance_space: self.maintenance_space.clone(),
            initializing: false,
            staging_source: None,
            staging_parent: None,
            staging_generation: None,
            anchor,
            root,
            metadata,
            poisoned: false,
            archive_audit_objects: None,
            work: Work::default(),
            #[cfg(test)]
            failpoint: None,
            #[cfg(test)]
            fixture_export_hook: None,
            #[cfg(all(test, feature = "pndr-local-network-candidate"))]
            component_data: None,
        }
    }

    /// Compare complete decrypted logical state, including unknown future keys,
    /// retained obligations and all current indexes. Ciphertext identities need
    /// not match: ordinary staging uses randomized authenticated encryption.
    fn same_history_effects(expected: &mut Self, retained: &mut Self) -> Result<()> {
        if expected.anchor.wallet != retained.anchor.wallet
            || expected.anchor.context != retained.anchor.context
            || expected.generation() != retained.generation()
            || expected.metadata()? != retained.metadata()?
            || expected.count() != retained.count()
        {
            return Err(WalletError::JournalRollback);
        }
        let mut a = None;
        let mut b = None;
        let mut count = 0u64;
        loop {
            let left = expected.page(a.as_ref(), 32)?;
            let right = retained.page(b.as_ref(), 32)?;
            if left.rows.len() != right.rows.len()
                || left
                    .rows
                    .iter()
                    .zip(&right.rows)
                    .any(|(x, y)| x.0 != y.0 || x.1 != y.1)
                || left.next.is_some() != right.next.is_some()
            {
                return Err(WalletError::JournalRollback);
            }
            count = count
                .checked_add(left.rows.len() as u64)
                .ok_or(WalletError::Limit)?;
            for (old, next, rows) in [(&a, &left.next, &left.rows), (&b, &right.next, &right.rows)]
            {
                if next.as_ref().is_some_and(|next| {
                    rows.is_empty() || old.as_ref().is_some_and(|old| next.after <= old.after)
                }) {
                    return Err(WalletError::JournalRollback);
                }
            }
            a = left.next;
            b = right.next;
            if a.is_none() {
                return if count == expected.count() && count == retained.count() {
                    Ok(())
                } else {
                    Err(WalletError::JournalRollback)
                };
            }
        }
    }

    fn audit_retained_history_original_closure(&mut self) -> Result<()> {
        // Current-root equality is insufficient: the original store must also
        // retain every historical manifest, index/record and referenced blob.
        // Use the maintained publication retention rules; never copy missing
        // objects back from the independently complete audit quarantine.
        self.audit_retained_ancestry_inner(true)
    }

    /// Read-only installed-candidate audit. The maintained count-only exporter
    /// traverses the complete immutable ancestry and hashes its canonical bytes
    /// without creating disk markers or writing into the original wallet.
    #[cfg(feature = "pndr-recovery-candidate")]
    pub(crate) fn compare_selected_history_data(
        &mut self,
        recovered: &mut Self,
        binding: &cec_core::pndr_publication::NativeBinding,
    ) -> Result<()> {
        let mut actual = self.prepare_export()?.reader;
        let mut expected = recovered.prepare_export()?.reader;
        if actual.identity.to_public().to_string() != expected.identity.to_public().to_string() {
            return Err(WalletError::JournalRollback);
        }
        Self::same_history_effects(&mut actual, &mut expected)?;
        let usage = actual.count_export(ArchiveExportLimits {
            max_archive_bytes: 4 * 1024 * 1024,
            max_seen_files: 4 * 1024 * 1024 / 36,
        })?;
        if usage.archive_bytes != binding.archive_length
            || usage.stream_sha256 != binding.archive_digest
        {
            return Err(WalletError::JournalRollback);
        }
        self.check_joint_selection(binding.head)
    }

    pub fn read(&mut self, key: &[u8]) -> Result<Option<Zeroizing<Vec<u8>>>> {
        self.check_current()?;
        check_key(key)?;
        let Some(mut current) = self.root.clone() else {
            return Ok(None);
        };
        for _ in 0..MAX_DEPTH {
            // Even out-of-range absence authenticates the selected page.
            match self.load_page(&current)? {
                Object::Leaf { rows } => {
                    return match rows.binary_search_by(|r| r.key.as_slice().cmp(key)) {
                        Ok(index) => self.read_record(&rows[index]).map(Some),
                        Err(_) => Ok(None),
                    };
                }
                Object::Branch { children } => {
                    let Some(child) = children
                        .into_iter()
                        .find(|r| key >= r.min.as_slice() && key <= r.max.as_slice())
                    else {
                        return Ok(None);
                    };
                    current = child;
                }
                _ => return Err(WalletError::Artifact),
            }
        }
        Err(WalletError::Limit)
    }

    pub fn page(&mut self, cursor: Option<&Cursor>, limit: usize) -> Result<Page> {
        self.range(None, None, cursor, limit, MAX_PAGE_BYTES)
    }

    /// Seek through rooted ranges. Lower is inclusive and upper exclusive;
    /// cursors bind these query bounds as well as the selected generation.
    pub fn range(
        &mut self,
        lower: Option<&[u8]>,
        upper: Option<&[u8]>,
        cursor: Option<&Cursor>,
        limit: usize,
        byte_limit: usize,
    ) -> Result<Page> {
        self.check_current()?;
        if !(1..=MAX_PAGE_ROWS).contains(&limit) || !(1..=MAX_PAGE_BYTES).contains(&byte_limit) {
            return Err(WalletError::Limit);
        }
        if let Some(lower) = lower {
            check_key(lower)?;
        }
        if let Some(upper) = upper {
            check_upper_bound(upper)?;
        }
        if lower.zip(upper).is_some_and(|(lower, upper)| lower > upper) {
            return Err(WalletError::Artifact);
        }
        if cursor.is_some_and(|c| {
            c.wallet != self.anchor.wallet
                || c.context != self.anchor.context
                || c.manifest != self.anchor.manifest
                || c.root != self.root.as_ref().map(|root| root.hash)
                || c.generation != self.anchor.generation
                || c.lower.as_deref() != lower
                || c.upper.as_deref() != upper
        }) {
            return Err(WalletError::JournalRollback);
        }
        let after = cursor.map(|c| c.after.as_slice());
        let mut output = RangeRows {
            rows: Vec::with_capacity(limit),
            limit,
            byte_limit,
            bytes: 0,
            more: false,
        };
        if let Some(root) = self.root.clone() {
            self.collect_range(&root, lower, upper, after, &mut output, 0)?;
        }
        let next = if output.more {
            output.rows.last().map(|r| Cursor {
                wallet: self.anchor.wallet,
                context: self.anchor.context,
                manifest: self.anchor.manifest,
                root: self.root.as_ref().map(|root| root.hash),
                generation: self.anchor.generation,
                after: r.0.clone(),
                lower: lower.map(Vec::from),
                upper: upper.map(Vec::from),
            })
        } else {
            None
        };
        Ok(Page {
            rows: output.rows,
            next,
        })
    }

    pub fn prefix(
        &mut self,
        prefix: &[u8],
        cursor: Option<&Cursor>,
        limit: usize,
        byte_limit: usize,
    ) -> Result<Page> {
        check_key(prefix)?;
        let mut upper = prefix.to_vec();
        while upper.last() == Some(&u8::MAX) {
            upper.pop();
        }
        let last = upper.last_mut().ok_or(WalletError::Artifact)?;
        *last = last.checked_add(1).ok_or(WalletError::Limit)?;
        self.range(Some(prefix), Some(&upper), cursor, limit, byte_limit)
    }

    /// Explicit complete audit; ordinary point queries/reopen do not walk history.
    pub fn audit(&mut self) -> Result<u64> {
        self.check_current()?;
        let Some(root) = self.root.clone() else {
            return Ok(0);
        };
        self.audit_page(&root, 0)
    }

    /// Stream the complete immutable generation ancestry, deduplicating object
    /// hashes with owner-only disk markers instead of a lifetime-sized RAM set.
    /// The output contains ciphertext and a public opaque root, never private rows.
    pub fn export(&mut self, path: &Path) -> Result<()> {
        self.check_current()?;
        if self.coherent_update_pending() {
            return Err(WalletError::Busy);
        }
        let parent = path.parent().ok_or(WalletError::Io)?;
        private_dir(parent)?;
        let budget = self.maintenance_budget()?;
        let marker = parent.join(format!(".llwr-export-seen-{}", random_name()?));
        {
            let _guard = budget.metadata_guard(parent)?;
            make_dir(&marker)?;
        }
        if fs::symlink_metadata(path).is_ok() {
            return Err(WalletError::Io);
        }
        // Keep an incomplete archive under a private evidence name. The final
        // requested path appears only after a complete durable trailer.
        let temporary = parent.join(format!(".llwr-export-{}.partial", random_name()?));
        let file = {
            let _guard = budget.metadata_guard(parent)?;
            new_file(&temporary)?
        };
        let output = BudgetedWriter {
            file,
            budget: budget.clone(),
            observed_path: Some(temporary.clone()),
            publication: None,
            written: 0,
            materialized_files: 1,
        };
        let mut stream = ExportStream::output(
            output,
            marker.clone(),
            ArchiveExportLimits {
                max_archive_bytes: u64::MAX,
                max_seen_files: u64::MAX,
            },
        );
        let selected = self.stream_export(&mut stream)?;
        let output = stream.writer.take().ok_or(WalletError::Artifact)?;
        output.sync_all().map_err(|_| WalletError::Io)?;
        drop(output);
        sync_dir(parent)?;
        self.check_current()?;
        if let Some(selected) = selected {
            if self.export_snapshot.is_none() {
                if self
                    .joint_head()?
                    .selected_head_bytes()
                    .map_err(joint_error)?
                    != selected
                {
                    return Err(WalletError::JournalRollback);
                }
            }
        }
        self.check_export_control()?;
        {
            let _guard = budget.metadata_guard(parent)?;
            observed_hard_link(&temporary, path).map_err(|_| WalletError::Io)?;
        }
        sync_dir(parent)?;
        for entry in fs::read_dir(&marker).map_err(|_| WalletError::Io)? {
            self.check_export_control()?;
            let entry = entry.map_err(|_| WalletError::Io)?;
            observed_remove_file(entry.path()).map_err(|_| WalletError::Io)?;
        }
        fs::remove_dir(&marker).map_err(|_| WalletError::Io)?;
        Ok(())
    }

    fn export_capacity(&self) -> Result<PublicationCapacity> {
        if let Some(capacity) = self.local_capacity_installed {
            return Ok(capacity);
        }
        if let Some(snapshot) = &self.export_snapshot {
            return snapshot.capacity.ok_or(WalletError::Permissions);
        }
        self.joint
            .as_ref()
            .ok_or(WalletError::NotSynchronized)?
            .publication_capacity()
            .map_err(joint_error)
    }

    fn count_export(&mut self, limits: ArchiveExportLimits) -> Result<ArchiveExportUsage> {
        Ok(self.count_export_inventory(limits)?.0)
    }
    fn count_export_inventory(
        &mut self,
        limits: ArchiveExportLimits,
    ) -> Result<(ArchiveExportUsage, BTreeSet<Hash>)> {
        self.check_current()?;
        let mut output = ExportStream::count(limits);
        self.stream_export(&mut output)?;
        self.check_current()?;
        Ok((output.usage(), output.seen))
    }
    fn stream_export(&mut self, output: &mut ExportStream) -> Result<Option<Vec<u8>>> {
        let selection = if let Some(snapshot) = &self.export_snapshot {
            Some(snapshot.clone())
        } else if let Some(head) = self.joint.as_ref() {
            Some(ExportSelection {
                capacity: Some(self.export_capacity()?),
                selected_head: head.selected_head_bytes().map_err(joint_error)?,
                metadata_objects: head.selected_backup_objects().map_err(joint_error)?,
            })
        } else {
            return Err(WalletError::Permissions);
        };
        let selected = if let Some(selection) = selection {
            output.select_capacity(
                selection.capacity.ok_or(WalletError::Permissions)?,
                self.anchor.generation,
            )?;
            let selected = selection.selected_head;
            output
                .write_all(JOINT_EXPORT)
                .map_err(|_| WalletError::Io)?;
            write_bounded_bytes(output, &selected, 4096)?;
            let objects = selection.metadata_objects;
            let (history, extension) = write_archive_metadata(output, &selected, &objects)?;
            self.stream_public_history_with_extension(output, &history, extension.as_ref())?;
            Some(selected)
        } else {
            return Err(WalletError::Permissions);
        };
        self.stream_export_ancestry(output)?;
        Ok(selected)
    }
    fn stream_public_history(
        &mut self,
        output: &mut ExportStream,
        history: &cec_abci::recovery_history::Manifest,
    ) -> Result<()> {
        self.stream_public_history_with_extension(output, history, None)
    }
    fn stream_public_history_with_extension(
        &mut self,
        output: &mut ExportStream,
        history: &cec_abci::recovery_history::Manifest,
        extension: Option<&cec_core::pndr_swaps_s08_extension::VerifiedOperationalExtension>,
    ) -> Result<()> {
        history
            .validate_with_extension(extension)
            .map_err(|_| WalletError::Artifact)?;
        output
            .write_all(PUBLIC_HISTORY)
            .and_then(|_| output.write_all(&(history.objects.len() as u32).to_le_bytes()))
            .map_err(|_| WalletError::Io)?;
        for item in &history.objects {
            self.check_export_control()?;
            if !output.first_visit(item.sha256)? {
                return Err(WalletError::Artifact);
            }
            output
                .write_all(&item.encode())
                .map_err(|_| WalletError::Io)?;
            let mut input = open_readonly_object(&self.path(item.sha256), item.kind.limit())?;
            if input.metadata().map_err(|_| WalletError::Io)?.len() != item.length {
                return Err(WalletError::Artifact);
            }
            let mut hash = Sha256::new();
            let mut remaining = item.length;
            let mut buffer = [0; MAINTENANCE_QUANTUM];
            while remaining > 0 {
                self.check_export_control()?;
                let n = remaining.min(buffer.len() as u64) as usize;
                input
                    .read_exact(&mut buffer[..n])
                    .map_err(|_| WalletError::Artifact)?;
                hash.update(&buffer[..n]);
                output
                    .write_all(&buffer[..n])
                    .map_err(|_| WalletError::Io)?;
                remaining -= n as u64;
            }
            if <Hash>::from(hash.finalize()) != item.sha256 {
                return Err(WalletError::Artifact);
            }
        }
        Ok(())
    }
    fn stream_export_ancestry(&mut self, output: &mut ExportStream) -> Result<()> {
        let head = encode_anchor(&self.anchor)?;
        write_bounded_bytes(output, &head, 2048)?;
        #[cfg(test)]
        let mut first_written_frame = true;
        let mut pending = vec![(self.anchor.manifest, 0usize)];
        while let Some((hash, depth)) = pending.pop() {
            // Manifest ancestry is processed sequentially, not at tree depth.
            if depth > MAX_DEPTH {
                return Err(WalletError::Limit);
            }
            if !output.first_visit(hash)? {
                continue;
            }
            // The retained immutable file's bounded length is available before
            // allocating its ciphertext buffer. Refuse the frame first; still
            // hash/check the actual bytes and length after the read.
            let framed_length = fs::symlink_metadata(self.path(hash))
                .map_err(|_| WalletError::Io)?
                .len();
            output
                .account_frame(usize::try_from(framed_length).map_err(|_| WalletError::Limit)?)?;
            let ciphertext = self.read_cipher(hash)?;
            if ciphertext.len() as u64 != framed_length {
                return Err(WalletError::Artifact);
            }
            let object = self.decode_object(&ciphertext)?;
            match object {
                Object::Manifest {
                    generation,
                    previous,
                    root,
                    metadata,
                } => {
                    if metadata.len() > MAX_METADATA || (generation == 0) != previous.is_none() {
                        return Err(WalletError::Artifact);
                    }
                    if let Some(previous) = previous {
                        match self.read_object(previous)? {
                            Object::Manifest {
                                generation: prior, ..
                            } if prior.checked_add(1) == Some(generation) => (),
                            _ => return Err(WalletError::Artifact),
                        }
                        pending.push((previous, 0));
                    }
                    if let Some(root) = root {
                        self.load_page(&root)?;
                        pending.push((root.hash, 0));
                    }
                }
                Object::Branch { children } => {
                    validate_branch(&children)?;
                    for child in children.into_iter().rev() {
                        self.load_page(&child)?;
                        pending.push((child.hash, depth + 1));
                    }
                }
                Object::Leaf { rows } => {
                    validate_leaf(&rows)?;
                    for row in rows.into_iter().rev() {
                        self.read_record(&row)?;
                        pending.push((row.record, depth + 1));
                    }
                }
                Object::Record { key, value } => {
                    check_key(&key)?;
                    if value.len() > MAX_VALUE {
                        return Err(WalletError::Limit);
                    }
                }
            }
            output
                .write_all(&hash)
                .and_then(|_| output.write_all(&(ciphertext.len() as u32).to_le_bytes()))
                .and_then(|_| output.write_all(&ciphertext))
                .map_err(|_| WalletError::Io)?;
            #[cfg(test)]
            if first_written_frame {
                first_written_frame = false;
                if let Some(hook) = &self.fixture_export_hook {
                    if let Some(writer) = &output.writer {
                        let written = writer.file.metadata().map_err(|_| WalletError::Io)?.len();
                        hook(
                            writer.observed_path.as_ref().ok_or(WalletError::Artifact)?,
                            written,
                        )?;
                    }
                }
            }
        }
        // Explicit trailer: truncated archives cannot be reported as complete.
        output
            .write_all(&[0; 32])
            .and_then(|_| output.write_all(&0u32.to_le_bytes()))
            .map_err(|_| WalletError::Io)?;
        Ok(())
    }
    fn export_prepared(
        &mut self,
        destination: &Path,
        temporary: &Path,
        marker: &Path,
        planned: ArchiveExportUsage,
        publication: cec_ledger::page_store::PublicationBudget,
    ) -> Result<()> {
        self.check_current()?;
        if self.export_snapshot.is_none() || self.coherent_update_pending() {
            return Err(WalletError::Busy);
        }
        let parent = destination.parent().ok_or(WalletError::Io)?;
        private_dir(parent)?;
        for path in [destination, temporary, marker] {
            require_absent(path)?;
        }
        let budget = self.maintenance_budget()?;
        let bytes = planned
            .archive_bytes
            .checked_mul(2)
            .ok_or(WalletError::Limit)?;
        let files = planned
            .seen_files
            .checked_add(2)
            .ok_or(WalletError::Limit)?;
        let permit = publication(
            parent,
            cec_ledger::page_store::PublicationGrowth {
                bytes,
                files,
                retained_bytes: i64::try_from(bytes).map_err(|_| WalletError::Limit)?,
                retained_files: 2,
                height: None,
            },
        )
        .map_err(|_| WalletError::Limit)?;
        {
            let _guard = budget.metadata_guard(parent)?;
            make_dir(marker)?;
        }
        let file = {
            let _guard = budget.metadata_guard(parent)?;
            new_file_unobserved(temporary)?
        };
        permit.materialized(0, 1).map_err(|_| WalletError::Limit)?;
        let writer = BudgetedWriter {
            file,
            budget: budget.clone(),
            observed_path: Some(temporary.to_owned()),
            publication: Some(permit),
            written: 0,
            materialized_files: 1,
        };
        let mut output = ExportStream::output(
            writer,
            marker.to_owned(),
            ArchiveExportLimits {
                max_archive_bytes: planned.archive_bytes,
                max_seen_files: planned.seen_files,
            },
        );
        self.stream_export(&mut output)?;
        if output.usage() != planned {
            return Err(WalletError::Artifact);
        }
        let mut writer = output.writer.take().ok_or(WalletError::Artifact)?;
        writer.sync_all().map_err(|_| WalletError::Io)?;
        let permit = writer.publication.take().ok_or(WalletError::Permissions)?;
        drop(writer);
        sync_dir(parent)?;
        self.check_current()?;
        self.check_export_control()?;
        {
            let _guard = budget.metadata_guard(parent)?;
            fs::hard_link(temporary, destination).map_err(|_| WalletError::Io)?;
        }
        permit
            .materialized(
                i64::try_from(bytes).map_err(|_| WalletError::Limit)?,
                i64::try_from(files).map_err(|_| WalletError::Limit)?,
            )
            .map_err(|_| WalletError::Limit)?;
        sync_dir(parent)?;
        let mut remaining = planned.seen_files;
        for entry in fs::read_dir(marker).map_err(|_| WalletError::Io)? {
            self.check_export_control()?;
            fs::remove_file(entry.map_err(|_| WalletError::Io)?.path())
                .map_err(|_| WalletError::Io)?;
            remaining = remaining.checked_sub(1).ok_or(WalletError::Artifact)?;
            permit
                .materialized(
                    i64::try_from(bytes).map_err(|_| WalletError::Limit)?,
                    2 + i64::try_from(remaining).map_err(|_| WalletError::Limit)?,
                )
                .map_err(|_| WalletError::Limit)?;
        }
        if remaining != 0 {
            return Err(WalletError::Artifact);
        }
        fs::remove_dir(marker).map_err(|_| WalletError::Io)?;
        sync_dir(parent)?;
        permit.published().map_err(|_| WalletError::Limit)
    }

    /// Restore one exact private generation against the already retained
    /// independent keyring. No head, key or identity is created or replaced.
    /// Public cache pages are reconstructible and are not granted authority by
    /// this archive; the observer still has to restore or repair their exact
    /// protected roots before any financial command can run.
    pub(crate) fn restore_joint(
        directory: &Path,
        keyring: &Path,
        archive: &Path,
        context: JointContext,
        wallet: Hash,
    ) -> Result<Self> {
        Self::restore_joint_with_control(
            directory,
            keyring,
            archive,
            context,
            wallet,
            Arc::new(AtomicBool::new(false)),
            Instant::now() + std::time::Duration::from_secs(1800),
        )
    }

    pub(crate) fn restore_joint_with_control(
        directory: &Path,
        keyring: &Path,
        archive: &Path,
        context: JointContext,
        wallet: Hash,
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<Self> {
        Self::restore_joint_with_control_inner(
            directory, keyring, archive, context, wallet, cancel, deadline, None, false, None,
        )
    }

    pub(crate) fn restore_joint_with_control_budgeted(
        directory: &Path,
        keyring: &Path,
        archive: &Path,
        context: JointContext,
        wallet: Hash,
        cancel: Arc<AtomicBool>,
        deadline: Instant,
        publication: cec_ledger::page_store::PublicationBudget,
    ) -> Result<Self> {
        Self::restore_joint_with_control_inner(
            directory,
            keyring,
            archive,
            context,
            wallet,
            cancel,
            deadline,
            Some(publication),
            false,
            None,
        )
    }

    /// Trusted supplied-custody restore. The established two-pass archive and
    /// encrypted exact journal are unchanged; no disk identity is consulted.
    pub(crate) fn restore_joint_with_identity(
        directory: &Path,
        keyring: &Path,
        archive: &Path,
        context: JointContext,
        wallet: Hash,
        identity: &x25519::Identity,
        cancel: Arc<AtomicBool>,
        deadline: Instant,
        publication: Option<cec_ledger::page_store::PublicationBudget>,
        recovery_guarded: bool,
    ) -> Result<Self> {
        Self::restore_joint_with_control_inner(
            directory,
            keyring,
            archive,
            context,
            wallet,
            cancel,
            deadline,
            publication,
            recovery_guarded,
            Some(identity),
        )
    }

    fn restore_joint_with_control_inner(
        directory: &Path,
        keyring: &Path,
        archive: &Path,
        context: JointContext,
        wallet: Hash,
        cancel: Arc<AtomicBool>,
        deadline: Instant,
        publication: Option<cec_ledger::page_store::PublicationBudget>,
        recovery_guarded: bool,
        supplied: Option<&x25519::Identity>,
    ) -> Result<Self> {
        if supplied.is_none() {
            crate::secret_store::refuse_managed(keyring)?;
            crate::secret_store::refuse_managed(directory)?;
        }
        let control = (cancel, deadline);
        let check = || {
            if control.0.load(Ordering::Acquire) || Instant::now() >= control.1 {
                Err(WalletError::Busy)
            } else {
                Ok(())
            }
        };
        check()?;
        private_dir(keyring)?;
        let owner = lock(keyring, false)?;
        let actual = read_private(&keyring.join("current-head"), 4096)?;
        let identity = match supplied {
            Some(identity) => identity.clone(),
            None => {
                let raw = Zeroizing::new(read_private(&keyring.join("identity.txt"), 256)?);
                std::str::from_utf8(&raw)
                    .map_err(|_| WalletError::Encryption)?
                    .parse::<x25519::Identity>()
                    .map_err(|_| WalletError::Encryption)?
            }
        };
        let mut input = open_private_archive(archive)?;
        let original = input.metadata().map_err(|_| WalletError::Io)?;
        // First pass authenticates the complete input and decodes ONLY the
        // manifest selected by the actual protected head. No archive-controlled
        // budget or destination object is admitted before this finishes.
        let mut first = ArchiveReader {
            file: &mut input,
            hash: Sha256::new(),
            length: 0,
            control: &control,
        };
        #[cfg(feature = "pndr-recovery-candidate")]
        let timer = crate::pndr_archive_verifier::Stage::start("restore_first_authentication");
        let checked =
            checked_restore_archive(&mut first, &actual, &context, wallet, &identity, None)?;
        let archive_length = first.length;
        let archive_sha: Hash = first.hash.finalize().into();
        if archive_length != original.len() {
            return Err(WalletError::Artifact);
        }
        check()?;
        if read_private(&keyring.join("current-head"), 4096)? != actual {
            return Err(WalletError::JournalRollback);
        }
        #[cfg(feature = "pndr-recovery-candidate")]
        drop(timer);
        #[cfg(feature = "pndr-recovery-candidate")]
        let timer = crate::pndr_archive_verifier::Stage::start("restore_stage_durability");
        let destination = restore_destination(directory)?;
        let stage_path = restore_stage_path(directory, keyring)?;
        let stage = RestoreStage {
            version: 1,
            selected_head_sha: digest(&actual),
            archive_sha,
            archive_length,
            wallet,
            context: context_digest(&context)?,
            destination,
        };
        let parent = directory.parent().ok_or(WalletError::Io)?;
        let budget = MaintenanceBudget {
            requirement: Arc::new(Mutex::new(checked.requirement)),
            protected_devices: [
                fs::metadata(parent).map_err(|_| WalletError::Io)?.dev(),
                fs::metadata(keyring).map_err(|_| WalletError::Io)?.dev(),
            ],
            control: Some(control.clone()),
        };
        match fs::symlink_metadata(&stage_path) {
            Ok(_) => verify_restore_stage(&stage_path, &identity, &stage)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                // Refuse an unrelated or already-complete destination. The
                // protected sidecar is installed before creating the directory,
                // making a kill between mkdir and journal linking resumable.
                match fs::symlink_metadata(directory) {
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
                    _ => return Err(WalletError::Artifact),
                }
                let raw =
                    Zeroizing::new(serde_json::to_vec(&stage).map_err(|_| WalletError::Artifact)?);
                if raw.len() > 4096 {
                    return Err(WalletError::Limit);
                }
                let cipher = age::encrypt(&identity.to_public(), &raw)
                    .map_err(|_| WalletError::Encryption)?;
                publish_restore_stage_budgeted(
                    keyring,
                    &stage_path,
                    &cipher,
                    &budget,
                    publication.as_ref(),
                )?;
                verify_restore_stage(&stage_path, &identity, &stage)?;
            }
            Err(_) => return Err(WalletError::Io),
        }
        match fs::symlink_metadata(directory) {
            Ok(_) => private_dir(directory)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let _guard = budget.metadata_guard(parent)?;
                make_dir(directory)?;
                sync_dir(parent)?;
            }
            Err(_) => return Err(WalletError::Io),
        }
        locations(directory, keyring)?;
        let inner_stage = directory.join(RESTORE_STAGE);
        match fs::symlink_metadata(&inner_stage) {
            Ok(_) => verify_restore_stage(&inner_stage, &identity, &stage)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                // Keyring and object store can be on different filesystems;
                // publish an independently durable equal ciphertext, not a
                // cross-device hardlink or a new wrapping identity.
                let cipher = read_private(&stage_path, 16 * 1024)?;
                publish_restore_stage_budgeted(
                    directory,
                    &inner_stage,
                    &cipher,
                    &budget,
                    publication.as_ref(),
                )?;
                verify_restore_stage(&inner_stage, &identity, &stage)?;
            }
            Err(_) => return Err(WalletError::Io),
        }
        let objects = directory.join("objects");
        match fs::symlink_metadata(&objects) {
            Ok(_) => private_dir(&objects)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let _guard = budget.metadata_guard(directory)?;
                make_dir(&objects)?;
                sync_dir(directory)?;
            }
            Err(_) => return Err(WalletError::Io),
        }
        input
            .seek(SeekFrom::Start(0))
            .map_err(|_| WalletError::Io)?;
        let mut second = ArchiveReader {
            file: &mut input,
            hash: Sha256::new(),
            length: 0,
            control: &control,
        };
        #[cfg(feature = "pndr-recovery-candidate")]
        drop(timer);
        #[cfg(feature = "pndr-recovery-candidate")]
        let timer = crate::pndr_archive_verifier::Stage::start("restore_second_materialization");
        let repeated = checked_restore_archive(
            &mut second,
            &actual,
            &context,
            wallet,
            &identity,
            Some((&objects, &budget, publication.as_ref())),
        )?;
        let second_length = second.length;
        let second_sha: Hash = second.hash.finalize().into();
        if second_length != archive_length
            || second_sha != archive_sha
            || repeated.anchor != checked.anchor
            || repeated.requirement != checked.requirement
        {
            return Err(WalletError::JournalRollback);
        }
        let after = input.metadata().map_err(|_| WalletError::Io)?;
        if after.dev() != original.dev()
            || after.ino() != original.ino()
            || after.len() != original.len()
        {
            return Err(WalletError::Artifact);
        }
        sync_dir(&objects)?;
        sync_dir(directory)?;
        check()?;
        if read_private(&keyring.join("current-head"), 4096)? != actual {
            return Err(WalletError::JournalRollback);
        }
        drop(owner);
        // Actual head/keyring ownership, exact source and complete audits remain
        // mandatory on EVERY retry. The resume journal never mints authority.
        #[cfg(feature = "pndr-recovery-candidate")]
        drop(timer);
        #[cfg(feature = "pndr-recovery-candidate")]
        let timer = crate::pndr_archive_verifier::Stage::start("restore_open");
        let authenticate = |selection: &cec_abci::joint_head::OpeningSelection<'_>,
                            material: &x25519::Identity| {
            Self::authenticate_opening(selection, material)
                .map_err(|_| cec_abci::joint_head::Error::Corrupt)
        };
        let mut head = match (supplied, recovery_guarded) {
            (Some(_), true) => OpenedJointHead::open_guarded_custodied(
                keyring,
                &objects,
                context,
                wallet,
                identity.clone(),
                authenticate,
            ),
            (Some(_), false) => OpenedJointHead::open_custodied(
                keyring,
                &objects,
                context,
                wallet,
                identity.clone(),
                false,
                None,
                authenticate,
            ),
            (None, true) => OpenedJointHead::open_guarded(keyring, &objects, context, wallet),
            (None, false) => OpenedJointHead::open(keyring, &objects, context, wallet),
        }
        .map_err(joint_error)?;
        if let Some(callback) = &publication {
            head.set_publication_budget(callback.clone());
        }
        if head.selected_head_bytes().map_err(joint_error)? != actual {
            return Err(WalletError::JournalRollback);
        }
        let mut restored = Self::open_joint_internal(directory, head, true)?;
        if let Some(callback) = &publication {
            restored.set_native_publication_budget(callback.clone())?;
        }
        restored.export_control = Some(control);
        restored.maintenance_space = budget.requirement.clone();
        if encode_anchor(&restored.anchor)? != checked.anchor {
            return Err(WalletError::JournalRollback);
        }
        #[cfg(feature = "pndr-recovery-candidate")]
        drop(timer);
        #[cfg(feature = "pndr-recovery-candidate")]
        let timer = crate::pndr_archive_verifier::Stage::start("restore_ancestry");
        restored.audit_retained_ancestry()?;
        #[cfg(feature = "pndr-recovery-candidate")]
        drop(timer);
        #[cfg(feature = "pndr-recovery-candidate")]
        let timer = crate::pndr_archive_verifier::Stage::start("restore_export_audit");
        crate::wallet_store::audit_export_engine(&mut restored)?;
        #[cfg(feature = "pndr-recovery-candidate")]
        drop(timer);
        #[cfg(feature = "pndr-recovery-candidate")]
        let _timer = crate::pndr_archive_verifier::Stage::start("restore_completion");
        restored.check_export_control()?;
        restored.check_current()?;
        verify_restore_stage(&stage_path, &restored.identity, &stage)?;
        verify_restore_stage(&inner_stage, &restored.identity, &stage)?;
        remove_publication_file(&inner_stage, publication.as_ref())?;
        sync_dir(directory)?;
        remove_publication_file(&stage_path, publication.as_ref())?;
        sync_dir(keyring)?;
        restored.export_control = None;
        Ok(restored)
    }

    /// Backup/restore qualification walks all retained private generations in
    /// bounded memory. Ordinary reopen and point queries never perform this.
    fn audit_retained_ancestry(&mut self) -> Result<()> {
        self.audit_retained_ancestry_inner(false)
    }
    fn audit_retained_ancestry_inner(&mut self, publication_retention: bool) -> Result<()> {
        self.check_current()?;
        let budget = self.maintenance_budget()?;
        let marker = self
            .directory
            .join(format!(".llwr-audit-seen-{}", random_name()?));
        {
            let _guard = budget.metadata_guard(&self.directory)?;
            make_dir(&marker)?;
        }
        let mut pending = vec![(self.anchor.manifest, 0usize, Some(self.anchor.generation))];
        while let Some((hash, depth, expected_generation)) = pending.pop() {
            self.check_export_control()?;
            if depth > MAX_DEPTH {
                return Err(WalletError::Limit);
            }
            let object = self.read_object(hash)?;
            if let Some(expected) = expected_generation {
                if !matches!(&object, Object::Manifest { generation, .. } if *generation == expected)
                {
                    return Err(WalletError::Artifact);
                }
            }
            let mark = marker.join(hex::encode(hash));
            if mark.try_exists().map_err(|_| WalletError::Io)? {
                continue;
            }
            let permit = self
                .native_publication_budget
                .as_ref()
                .map(|callback| {
                    callback(
                        &marker,
                        cec_ledger::page_store::PublicationGrowth {
                            bytes: 0,
                            files: 1,
                            retained_bytes: 0,
                            retained_files: 1,
                            height: None,
                        },
                    )
                })
                .transpose()
                .map_err(|_| WalletError::Limit)?;
            {
                let _guard = budget.metadata_guard(&marker)?;
                if permit.is_some() {
                    new_file_unobserved(&mark)?;
                } else {
                    new_file(&mark)?;
                }
            }
            if let Some(p) = &permit {
                p.materialized(0, 1).map_err(|_| WalletError::Limit)?;
            }
            sync_dir(&marker)?;
            if let Some(p) = permit {
                p.published().map_err(|_| WalletError::Limit)?;
            }
            match object {
                Object::Manifest {
                    generation,
                    previous,
                    root,
                    metadata,
                } => {
                    if expected_generation != Some(generation) || metadata.len() > MAX_METADATA {
                        return Err(WalletError::Artifact);
                    }
                    if publication_retention {
                        crate::wallet_store::audit_publication_metadata_retention(
                            &self.metadata,
                            &metadata,
                        )?;
                    }
                    match (generation, previous) {
                        (0, None) => (),
                        (0, Some(_)) | (_, None) => return Err(WalletError::Artifact),
                        (_, Some(prior)) => pending.push((prior, 0, Some(generation - 1))),
                    }
                    if let Some(root) = root {
                        self.load_page(&root)?;
                        pending.push((root.hash, 0, None));
                    }
                }
                Object::Branch { children } => {
                    if expected_generation.is_some() {
                        return Err(WalletError::Artifact);
                    }
                    validate_branch(&children)?;
                    for child in children.into_iter().rev() {
                        self.load_page(&child)?;
                        pending.push((child.hash, depth + 1, None));
                    }
                }
                Object::Leaf { rows } => {
                    if expected_generation.is_some() {
                        return Err(WalletError::Artifact);
                    }
                    validate_leaf(&rows)?;
                    for row in rows.into_iter().rev() {
                        self.read_record(&row)?;
                        pending.push((row.record, depth + 1, None));
                    }
                }
                Object::Record { key, value } => {
                    if expected_generation.is_some() || value.len() > MAX_VALUE {
                        return Err(WalletError::Artifact);
                    }
                    check_key(&key)?;
                    if publication_retention
                        && !key.starts_with(CURRENT_INDEX_PREFIX)
                        && self.read(&key)?.as_ref().map(|bytes| bytes.as_slice())
                            != Some(value.as_slice())
                    {
                        return Err(WalletError::JournalRollback);
                    }
                }
            }
        }
        for entry in fs::read_dir(&marker).map_err(|_| WalletError::Io)? {
            self.check_export_control()?;
            remove_publication_file(
                &entry.map_err(|_| WalletError::Io)?.path(),
                self.native_publication_budget.as_ref(),
            )?;
        }
        fs::remove_dir(&marker).map_err(|_| WalletError::Io)?;
        self.check_current()
    }

    fn check_current(&mut self) -> Result<()> {
        #[cfg(all(test, feature = "pndr-local-network-candidate"))]
        if self.component_data.is_some() {
            return self.component_check_current();
        }
        self.check_export_control()?;
        if let Some(lease) = &self.history_overlay {
            lease.check().map_err(joint_error)?;
        }
        if self.poisoned {
            return Err(WalletError::PersistenceUncertain);
        }
        if self.export_snapshot.is_some() {
            // Backup-only reader pins one immutable chosen generation. Later
            // actor commits do not turn it into current financial authority.
            self.read_cipher(self.anchor.manifest)?;
            return Ok(());
        }
        if let Some(head) = self.joint.as_ref() {
            if let Some(source) = self.staging_source {
                // No chunk is selected. All staged generations remain tied to
                // the exact old head until one final joint activation.
                if head.selection_hash().map_err(joint_error)? != source {
                    return Err(WalletError::JournalRollback);
                }
                if self.initializing
                    && !matches!(
                        head.private_selection(),
                        Err(cec_abci::joint_head::Error::InitializationRequired)
                    )
                {
                    return Err(WalletError::JournalRollback);
                }
                if self.anchor.manifest != [0; 32] {
                    self.read_cipher(self.anchor.manifest)?;
                }
                return Ok(());
            }
            let selected = head.private_selection().map_err(joint_error)?;
            if selected.manifest_cipher_sha != self.anchor.manifest
                || selected.generation != self.anchor.generation
                || selected.wallet != self.anchor.wallet
                || context_digest(&selected.context)? != self.anchor.context
                || selected.rooted_manifest_commitment != digest(&encode_anchor(&self.anchor)?)
            {
                return Err(WalletError::JournalRollback);
            }
            self.read_cipher(self.anchor.manifest)?;
            return Ok(());
        }
        Err(WalletError::Permissions)
    }
    fn path(&self, hash: Hash) -> PathBuf {
        self.directory.join("objects").join(hex::encode(hash))
    }
    fn read_cipher(&mut self, hash: Hash) -> Result<Vec<u8>> {
        self.check_export_control()?;
        let bytes = read_private(&self.path(hash), MAX_CIPHER)?;
        self.work.objects_read = self.work.objects_read.saturating_add(1);
        self.work.ciphertext_read = self.work.ciphertext_read.saturating_add(bytes.len() as u64);
        if digest(&bytes) != hash {
            return Err(WalletError::Artifact);
        }
        Ok(bytes)
    }
    fn check_export_control(&self) -> Result<()> {
        if let Some((cancel, deadline)) = &self.export_control {
            if cancel.load(Ordering::Acquire) || Instant::now() >= *deadline {
                return Err(WalletError::Busy);
            }
        }
        Ok(())
    }
    fn decrypt_object(&mut self, ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let decryptor =
            age::Decryptor::new_buffered(ciphertext).map_err(|_| WalletError::Encryption)?;
        let mut reader = decryptor
            .decrypt(std::iter::once(&self.identity as &dyn age::Identity))
            .map_err(|_| WalletError::Encryption)?;
        let mut raw = Zeroizing::new(Vec::new());
        (&mut reader)
            .take((MAX_OBJECT + 1) as u64)
            .read_to_end(&mut raw)
            .map_err(|_| WalletError::Encryption)?;
        drop(reader);
        self.work.plaintext_decrypted = self
            .work
            .plaintext_decrypted
            .saturating_add(raw.len() as u64);
        if raw.len() > MAX_OBJECT {
            return Err(WalletError::Limit);
        }
        Ok(raw)
    }
    fn decode_object(&mut self, ciphertext: &[u8]) -> Result<Object> {
        let raw = self.decrypt_object(ciphertext)?;
        self.decode_envelope(&raw)
    }
    fn decode_envelope(&mut self, raw: &[u8]) -> Result<Object> {
        let envelope: Envelope = serde_json::from_slice(raw).map_err(|_| WalletError::Artifact)?;
        if envelope.schema != SCHEMA
            || envelope.wallet != self.anchor.wallet
            || envelope.context != self.anchor.context
        {
            return Err(WalletError::Artifact);
        }
        let object = envelope.object;
        match &object {
            Object::Leaf { .. } | Object::Branch { .. } => {
                self.work.index_pages_decoded = self.work.index_pages_decoded.saturating_add(1)
            }
            Object::Record { .. } => {
                self.work.records_decoded = self.work.records_decoded.saturating_add(1)
            }
            Object::Manifest { .. } => {
                self.work.manifests_decoded = self.work.manifests_decoded.saturating_add(1)
            }
        }
        Ok(object)
    }
    fn read_object(&mut self, hash: Hash) -> Result<Object> {
        if self.archive_audit_objects.is_some() {
            return self.read_archive_audit_object(hash);
        }
        let bytes = self.read_cipher(hash)?;
        self.decode_object(&bytes)
    }
    fn read_archive_audit_object(&mut self, hash: Hash) -> Result<Object> {
        self.check_export_control()?;
        let mut file = open_readonly_object(&self.path(hash), MAX_CIPHER as u64)?;
        let before = file.metadata().map_err(|_| WalletError::Io)?;
        let stamp = object_stamp(&before);
        let cache = self
            .archive_audit_objects
            .as_mut()
            .ok_or(WalletError::Permissions)?;
        if let Some((checked, raw)) = cache.values.get(&hash) {
            // Reuse only the same authenticated immutable inode. Replacing,
            // truncating, chmod/chown, rewriting or relinking it fails closed.
            if *checked != stamp {
                return Err(WalletError::Artifact);
            }
            let raw = raw.clone();
            cache.hits = cache.hits.saturating_add(1);
            cache.reused_cipher_bytes = cache.reused_cipher_bytes.saturating_add(before.len());
            return self.decode_envelope(&raw);
        }
        let mut bytes = Vec::with_capacity(before.len() as usize);
        Read::by_ref(&mut file)
            .take(MAX_CIPHER as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| WalletError::Io)?;
        if object_stamp(&file.metadata().map_err(|_| WalletError::Io)?) != stamp
            || bytes.len() as u64 != before.len()
            || digest(&bytes) != hash
        {
            return Err(WalletError::Artifact);
        }
        self.work.objects_read = self.work.objects_read.saturating_add(1);
        self.work.ciphertext_read = self.work.ciphertext_read.saturating_add(bytes.len() as u64);
        let raw = self.decrypt_object(&bytes)?;
        let object = self.decode_envelope(&raw)?;
        if object_stamp(&file.metadata().map_err(|_| WalletError::Io)?) != stamp {
            return Err(WalletError::Artifact);
        }
        let cache = self
            .archive_audit_objects
            .as_mut()
            .ok_or(WalletError::Permissions)?;
        // Soft memory bound: an uncached object is still fully authenticated.
        if cache.values.len() < 8192
            && raw.len() <= (8 * 1024 * 1024usize).saturating_sub(cache.bytes)
        {
            cache.bytes += raw.len();
            cache.values.insert(hash, (stamp, raw));
        }
        Ok(object)
    }
    #[cfg(feature = "pndr-send-candidate")]
    pub(crate) fn archive_audit_work(&self) -> (usize, u64, u64, Work) {
        let c = self.archive_audit_objects.as_ref();
        (
            c.map_or(0, |c| c.values.len()),
            c.map_or(0, |c| c.hits),
            c.map_or(0, |c| c.reused_cipher_bytes),
            self.work,
        )
    }
    fn write_object(&mut self, object: Object) -> Result<Hash> {
        let raw = Zeroizing::new(
            serde_json::to_vec(&Envelope {
                schema: SCHEMA.into(),
                wallet: self.anchor.wallet,
                context: self.anchor.context,
                object,
            })
            .map_err(|_| WalletError::Artifact)?,
        );
        if raw.len() > MAX_OBJECT {
            return Err(WalletError::Limit);
        }
        self.work.encryption_calls = self.work.encryption_calls.saturating_add(1);
        self.work.plaintext_encrypted = self
            .work
            .plaintext_encrypted
            .saturating_add(raw.len() as u64);
        let bytes =
            age::encrypt(&self.identity.to_public(), &raw).map_err(|_| WalletError::Encryption)?;
        if bytes.len() > MAX_CIPHER {
            return Err(WalletError::Limit);
        }
        let hash = digest(&bytes);
        if let Some(head) = self.joint.as_mut() {
            let staged = head.stage_ciphertext_object(&bytes).map_err(joint_error)?;
            if staged != hash {
                return Err(WalletError::Artifact);
            }
            self.work.objects_written = self.work.objects_written.saturating_add(1);
            self.work.ciphertext_written = self
                .work
                .ciphertext_written
                .saturating_add(bytes.len() as u64);
            #[cfg(test)]
            self.trip(Failpoint::ObjectDurable)?;
            return Ok(hash);
        }
        #[cfg(test)]
        self.trip(Failpoint::ObjectWrite)?;
        let path = self.path(hash);
        let mut file = new_file(&path)?;
        #[cfg(feature = "local-fault-tests")]
        let _measurement =
            cec_swap_core::store::retention_measurement::PathMutation::begin(&[&path])
                .map_err(|_| WalletError::Io)?;
        file.write_all(&bytes).map_err(|_| WalletError::Io)?;
        #[cfg(test)]
        self.trip(Failpoint::ObjectSync)?;
        file.sync_all().map_err(|_| WalletError::Io)?;
        sync_dir(&self.directory.join("objects"))?;
        self.work.objects_written = self.work.objects_written.saturating_add(1);
        self.work.ciphertext_written = self
            .work
            .ciphertext_written
            .saturating_add(bytes.len() as u64);
        self.work.syncs = self.work.syncs.saturating_add(2);
        #[cfg(test)]
        self.trip(Failpoint::ObjectDurable)?;
        Ok(hash)
    }
    fn load_page(&mut self, expected: &Reference) -> Result<Object> {
        check_reference(expected)?;
        let page = self.read_object(expected.hash)?;
        let (min, max, count) = match &page {
            Object::Leaf { rows } => {
                validate_leaf(rows)?;
                (
                    rows[0].key.clone(),
                    rows[rows.len() - 1].key.clone(),
                    rows.len() as u64,
                )
            }
            Object::Branch { children } => {
                validate_branch(children)?;
                (
                    children[0].min.clone(),
                    children[children.len() - 1].max.clone(),
                    sum_counts(children)?,
                )
            }
            _ => return Err(WalletError::Artifact),
        };
        if min != expected.min || max != expected.max || count != expected.count {
            return Err(WalletError::Artifact);
        }
        Ok(page)
    }
    fn read_record(&mut self, row: &Row) -> Result<Zeroizing<Vec<u8>>> {
        match self.read_object(row.record)? {
            Object::Record { key, value } if key == row.key && value.len() <= MAX_VALUE => {
                Ok(Zeroizing::new(value))
            }
            _ => Err(WalletError::Artifact),
        }
    }
    fn write_page(&mut self, page: Object) -> Result<Reference> {
        let (min, max, count) = match &page {
            Object::Leaf { rows } => {
                validate_leaf(rows)?;
                (
                    rows[0].key.clone(),
                    rows[rows.len() - 1].key.clone(),
                    rows.len() as u64,
                )
            }
            Object::Branch { children } => {
                validate_branch(children)?;
                (
                    children[0].min.clone(),
                    children[children.len() - 1].max.clone(),
                    sum_counts(children)?,
                )
            }
            _ => return Err(WalletError::Artifact),
        };
        Ok(Reference {
            hash: self.write_object(page)?,
            min,
            max,
            count,
        })
    }
    fn insert(&mut self, reference: &Reference, row: Row, depth: usize) -> Result<Vec<Reference>> {
        if depth >= MAX_DEPTH {
            return Err(WalletError::Limit);
        }
        match self.load_page(reference)? {
            Object::Leaf { mut rows } => {
                match rows.binary_search_by(|old| old.key.cmp(&row.key)) {
                    Ok(i) => rows[i] = row,
                    Err(i) => rows.insert(i, row),
                }
                if rows.len() <= FANOUT {
                    return Ok(vec![self.write_page(Object::Leaf { rows })?]);
                }
                let right = rows.split_off(rows.len() / 2);
                Ok(vec![
                    self.write_page(Object::Leaf { rows })?,
                    self.write_page(Object::Leaf { rows: right })?,
                ])
            }
            Object::Branch { mut children } => {
                let index = children
                    .iter()
                    .position(|r| row.key <= r.max)
                    .unwrap_or(children.len() - 1);
                let replacements = self.insert(&children[index], row, depth + 1)?;
                children.splice(index..=index, replacements);
                if children.len() <= FANOUT {
                    return Ok(vec![self.write_page(Object::Branch { children })?]);
                }
                let right = children.split_off(children.len() / 2);
                Ok(vec![
                    self.write_page(Object::Branch { children })?,
                    self.write_page(Object::Branch { children: right })?,
                ])
            }
            _ => Err(WalletError::Artifact),
        }
    }
    fn collect_range(
        &mut self,
        reference: &Reference,
        lower: Option<&[u8]>,
        upper: Option<&[u8]>,
        after: Option<&[u8]>,
        output: &mut RangeRows,
        depth: usize,
    ) -> Result<()> {
        if depth >= MAX_DEPTH {
            return Err(WalletError::Limit);
        }
        match self.load_page(reference)? {
            Object::Leaf { rows } => {
                for row in rows {
                    if lower.is_none_or(|k| row.key.as_slice() >= k)
                        && upper.is_none_or(|k| row.key.as_slice() < k)
                        && after.is_none_or(|k| row.key.as_slice() > k)
                    {
                        if output.rows.len() == output.limit {
                            output.more = true;
                            break;
                        }
                        let value = self.read_record(&row)?;
                        let bytes = row
                            .key
                            .len()
                            .checked_add(value.len())
                            .ok_or(WalletError::Limit)?;
                        if output
                            .bytes
                            .checked_add(bytes)
                            .is_none_or(|bytes| bytes > output.byte_limit)
                        {
                            if output.rows.is_empty() {
                                return Err(WalletError::Limit);
                            }
                            output.more = true;
                            break;
                        }
                        output.bytes += bytes;
                        output.rows.push((row.key, value));
                    }
                }
            }
            Object::Branch { children } => {
                for child in children {
                    if lower.is_none_or(|k| child.max.as_slice() >= k)
                        && upper.is_none_or(|k| child.min.as_slice() < k)
                        && after.is_none_or(|k| child.max.as_slice() > k)
                    {
                        self.collect_range(&child, lower, upper, after, output, depth + 1)?;
                        if output.more {
                            break;
                        }
                    }
                }
            }
            _ => return Err(WalletError::Artifact),
        }
        Ok(())
    }

    fn remove_index(
        &mut self,
        reference: &Reference,
        key: &[u8],
        depth: usize,
    ) -> Result<(Option<Reference>, bool)> {
        if depth >= MAX_DEPTH {
            return Err(WalletError::Limit);
        }
        match self.load_page(reference)? {
            Object::Leaf { mut rows } => {
                let Ok(index) = rows.binary_search_by(|row| row.key.as_slice().cmp(key)) else {
                    return Ok((Some(reference.clone()), false));
                };
                rows.remove(index);
                if rows.is_empty() {
                    Ok((None, true))
                } else {
                    Ok((Some(self.write_page(Object::Leaf { rows })?), true))
                }
            }
            Object::Branch { mut children } => {
                let Some(index) = children
                    .iter()
                    .position(|child| key >= child.min.as_slice() && key <= child.max.as_slice())
                else {
                    return Ok((Some(reference.clone()), false));
                };
                let (replacement, changed) = self.remove_index(&children[index], key, depth + 1)?;
                if !changed {
                    return Ok((Some(reference.clone()), false));
                }
                match replacement {
                    Some(child) => {
                        children[index] = child;
                        self.rebalance_children(&mut children, index)?;
                    }
                    None => {
                        children.remove(index);
                    }
                }
                match children.len() {
                    0 => Ok((None, true)),
                    _ => Ok((Some(self.write_page(Object::Branch { children })?), true)),
                }
            }
            _ => Err(WalletError::Artifact),
        }
    }
    fn rebalance_children(&mut self, children: &mut Vec<Reference>, index: usize) -> Result<()> {
        if children.len() < 2 {
            return Ok(());
        }
        let child = self.load_page(&children[index])?;
        let occupancy = match &child {
            Object::Leaf { rows } => rows.len(),
            Object::Branch { children } => children.len(),
            _ => return Err(WalletError::Artifact),
        };
        if occupancy >= FANOUT / 2 {
            return Ok(());
        }
        let left = if index == 0 { 0 } else { index - 1 };
        let right = left + 1;
        let first = if index == left {
            child.clone()
        } else {
            self.load_page(&children[left])?
        };
        let second = if index == right {
            child
        } else {
            self.load_page(&children[right])?
        };
        let replacements = match (first, second) {
            (Object::Leaf { mut rows }, Object::Leaf { rows: next }) => {
                rows.extend(next);
                if rows.len() <= FANOUT {
                    vec![self.write_page(Object::Leaf { rows })?]
                } else {
                    let next = rows.split_off(rows.len() / 2);
                    vec![
                        self.write_page(Object::Leaf { rows })?,
                        self.write_page(Object::Leaf { rows: next })?,
                    ]
                }
            }
            (Object::Branch { children: mut refs }, Object::Branch { children: next }) => {
                refs.extend(next);
                if refs.len() <= FANOUT {
                    vec![self.write_page(Object::Branch { children: refs })?]
                } else {
                    let next = refs.split_off(refs.len() / 2);
                    vec![
                        self.write_page(Object::Branch { children: refs })?,
                        self.write_page(Object::Branch { children: next })?,
                    ]
                }
            }
            _ => return Err(WalletError::Artifact),
        };
        children.splice(left..=right, replacements);
        Ok(())
    }
    fn audit_page(&mut self, reference: &Reference, depth: usize) -> Result<u64> {
        if depth >= MAX_DEPTH {
            return Err(WalletError::Limit);
        }
        let count = match self.load_page(reference)? {
            Object::Leaf { rows } => {
                for row in &rows {
                    self.read_record(row)?;
                }
                rows.len() as u64
            }
            Object::Branch { children } => {
                let mut count = 0u64;
                for child in children {
                    count = count
                        .checked_add(self.audit_page(&child, depth + 1)?)
                        .ok_or(WalletError::Limit)?;
                }
                count
            }
            _ => return Err(WalletError::Artifact),
        };
        if count != reference.count {
            return Err(WalletError::Artifact);
        }
        Ok(count)
    }
    #[cfg(test)]
    pub fn fail_once(&mut self, failpoint: Failpoint) {
        self.failpoint = Some(failpoint);
    }
    #[cfg(test)]
    pub(crate) fn fail_next_joint_initialization(failpoint: Failpoint) {
        NEXT_JOINT_INITIALIZATION_FAILURE.with(|failure| failure.set(Some(failpoint)));
    }
    #[cfg(test)]
    pub(crate) fn set_crash_receipt(writer: File) {
        TEST_CRASH_RECEIPT.with(|receipt| *receipt.borrow_mut() = Some(writer));
    }
    #[cfg(test)]
    fn trip(&mut self, at: Failpoint) -> Result<()> {
        if matches!(
            (self.failpoint, at),
            (
                Some(Failpoint::KillManifestDurable),
                Failpoint::ManifestDurable
            ) | (Some(Failpoint::KillHeadDurable), Failpoint::HeadDurable)
                | (Some(Failpoint::KillObjectDurable), Failpoint::ObjectDurable)
        ) {
            TEST_CRASH_RECEIPT.with(|receipt| {
                if let Some(writer) = receipt.borrow_mut().as_mut() {
                    let marker: &[u8] = match at {
                        Failpoint::ObjectDurable => b"LLWR_KILL_OBJECT_DURABLE\n",
                        Failpoint::ManifestDurable => b"LLWR_KILL_MANIFEST_DURABLE\n",
                        Failpoint::HeadDurable => b"LLWR_KILL_HEAD_DURABLE\n",
                        _ => unreachable!("invalid test crash boundary"),
                    };
                    writer
                        .write_all(marker)
                        .expect("test boundary receipt write");
                }
            });
            unsafe {
                libc::kill(libc::getpid(), libc::SIGKILL);
            }
            unreachable!("SIGKILL failed");
        }
        if self.failpoint == Some(at) {
            self.failpoint = None;
            return Err(WalletError::PersistenceUncertain);
        }
        Ok(())
    }
}

impl Transaction<'_> {
    /// Private effects and the completed native/CEC suffix become visible only
    /// through this single joint protected selection. Every earlier object is
    /// immutable and unselected until install succeeds.
    pub(crate) fn commit_joint(self, completed: CompletedReplay) -> Result<u64> {
        let retained = self.store.exact_history_resume.take();
        self.select_joint(Some(completed), retained)
    }
    fn select_joint(
        self,
        completed: Option<CompletedReplay>,
        retained: Option<RetainedHistoryCandidate>,
    ) -> Result<u64> {
        self.store.check_current()?;
        self.store.check_native_writable()?;
        let staged = self.store.staging_source.is_some();
        let generation = if let Some(generation) = self.store.staging_generation {
            generation
        } else {
            self.store
                .anchor
                .generation
                .checked_add(1)
                .ok_or(WalletError::Limit)?
        };
        if let Ok(capacity) = self.store.export_capacity() {
            let height_limit = match self.store.joint_head()?.publication_max_native_height() {
                Ok(limit) => limit,
                Err(cec_abci::joint_head::Error::Unsupported) => capacity.max_native_height(),
                Err(error) => return Err(joint_error(error)),
            };
            if generation >= S28Local::MAX_PRIVATE_GENERATIONS as u64
                || completed
                    .as_ref()
                    .is_some_and(|c| c.height() > height_limit)
            {
                return Err(WalletError::Limit);
            }
        }
        let previous = if staged {
            self.store.staging_parent
        } else {
            Some(self.store.anchor.manifest)
        };
        if let Some(retained) = retained {
            #[cfg(feature = "pndr-recovery-candidate")]
            return self.select_retained_history(
                completed.ok_or(WalletError::Permissions)?,
                retained,
                generation,
                previous,
            );
            #[cfg(not(feature = "pndr-recovery-candidate"))]
            {
                let _ = retained;
                return Err(WalletError::RecoveryGuarded);
            }
        }
        self.store.poisoned = true;
        let manifest = history_stage(
            "MANIFEST_PERSIST",
            self.store.write_object(Object::Manifest {
                generation,
                previous,
                root: self.root.clone(),
                metadata: self.metadata.to_vec(),
            }),
        )?;
        let anchor = Anchor {
            generation,
            manifest,
            ..self.store.anchor.clone()
        };
        if self.store.export_capacity().is_ok() {
            self.store.check_s28_candidate_growth(
                &anchor,
                self.root.clone(),
                self.metadata.clone(),
            )?;
        }
        let len = self.store.read_cipher(manifest)?.len() as u64;
        #[cfg(test)]
        self.store.trip(Failpoint::ManifestDurable)?;
        if staged && completed.is_none() {
            // Fresh initialization and coherent scans stage bounded private chunks.
            // Only the verified final Joint commit selects public/private state.
            self.store
                .joint_head()?
                .selection_hash()
                .map_err(joint_error)?;
            self.store.anchor = anchor;
            self.store.root = self.root;
            self.store.metadata = self.metadata;
            self.store.persist_initialization_stage()?;
            self.store.poisoned = false;
            return Ok(generation);
        }
        let head = self
            .store
            .joint
            .as_mut()
            .ok_or(WalletError::NotSynchronized)?;
        let private = RootedPrivateSelection {
            source_selection_sha: head.selection_hash().map_err(joint_error)?,
            manifest_cipher_sha: manifest,
            manifest_cipher_len: len,
            generation,
            wallet: anchor.wallet,
            context: head.expected_context().clone(),
            rooted_manifest_commitment: digest(&encode_anchor(&anchor)?),
        };
        let mut prepared = if let Some(completed) = completed {
            let candidate = history_stage(
                "REPLAY_CANDIDATE",
                completed.candidate(head).map_err(|_| WalletError::History),
            )?;
            history_stage(
                "PREPARE_CANDIDATE",
                head.prepare_joint(private, candidate).map_err(joint_error),
            )?
        } else {
            head.prepare_private(private).map_err(joint_error)?
        };
        let requires_archive = head.requires_publication_archive();
        #[cfg(feature = "pndr-recovery-candidate")]
        let archive = if requires_archive {
            Some(history_stage(
                "ARCHIVE_BUILD",
                self.store.publication_candidate_archive(
                    &prepared,
                    &anchor,
                    self.root.clone(),
                    self.metadata.clone(),
                ),
            )?)
        } else {
            None
        };
        #[cfg(not(feature = "pndr-recovery-candidate"))]
        let archive: Option<Zeroizing<Vec<u8>>> = if requires_archive {
            return Err(WalletError::RecoveryGuarded);
        } else {
            None
        };
        let protected = if let Some(archive) = archive {
            Some(history_stage(
                "VERIFY_ARCHIVE",
                self.store
                    .joint_head()?
                    .verify_publication_archive(&mut prepared, archive.to_vec())
                    .map_err(joint_error),
            )?)
        } else {
            None
        };
        let publication_timing = HistoryTiming::new("PROVIDER_PUBLICATION_LOCAL_SELECTION");
        self.store
            .joint
            .as_mut()
            .ok_or(WalletError::NotSynchronized)?
            .finish_publication_diagnosed(prepared, protected)
            .map_err(|(stage, error)| {
                let label = match stage {
                    cec_abci::joint_head::FinishStage::Current => "PUBLISH_CURRENT",
                    cec_abci::joint_head::FinishStage::LocalCurrent => "PUBLISH_LOCAL_CURRENT",
                    cec_abci::joint_head::FinishStage::RetainPrevious => "RETAIN_PREVIOUS",
                    cec_abci::joint_head::FinishStage::PrepareLocalSelection => {
                        "PREPARE_LOCAL_SELECTION"
                    }
                    cec_abci::joint_head::FinishStage::ProviderPublication => {
                        "PROVIDER_PUBLICATION"
                    }
                    cec_abci::joint_head::FinishStage::BeforeLocalSelection => {
                        "BEFORE_LOCAL_SELECTION"
                    }
                    cec_abci::joint_head::FinishStage::LocalSelection => "LOCAL_SELECTION",
                    cec_abci::joint_head::FinishStage::AfterLocalSelection => {
                        "AFTER_LOCAL_SELECTION"
                    }
                };
                let error = joint_error(error);
                history_failure(label, &error);
                error
            })?;
        drop(publication_timing);
        #[cfg(test)]
        self.store.trip(Failpoint::HeadDurable)?;
        self.store.anchor = anchor;
        self.store.root = self.root;
        self.store.metadata = self.metadata;
        self.store.initializing = false;
        self.store.staging_source = None;
        self.store.staging_parent = None;
        self.store.staging_generation = None;
        self.store.poisoned = false;
        Ok(generation)
    }

    #[cfg(feature = "pndr-recovery-candidate")]
    fn select_retained_history(
        self,
        completed: CompletedReplay,
        mut target: RetainedHistoryCandidate,
        generation: u64,
        previous: Option<Hash>,
    ) -> Result<u64> {
        // Taking the target precedes every fallible operation. No error can
        // leave an armed target available for another commit or private turn.
        self.store.poisoned = true;
        let source = self.store.staging_source.ok_or(WalletError::Permissions)?;
        if self.store.initializing
            || source != target.binding.parent
            || completed.source_selection_hash() != source
            || completed.height() != target.height
            || generation != target.private.generation
        {
            return Err(WalletError::JournalRollback);
        }
        match history_stage(
            "TARGET_MANIFEST",
            target.reader.read_object(target.reader.anchor.manifest),
        )? {
            Object::Manifest {
                generation: actual,
                previous: parent,
                ..
            } if actual == generation && parent == previous => {}
            _ => return Err(WalletError::JournalRollback),
        }
        let anchor = Anchor {
            generation,
            manifest: target.private.manifest_cipher_sha,
            ..self.store.anchor.clone()
        };
        if target.private.rooted_manifest_commitment != digest(&encode_anchor(&anchor)?) {
            return Err(WalletError::JournalRollback);
        }
        let mut expected = self.store.history_comparison_reader(
            anchor.clone(),
            self.root,
            self.metadata,
            target.selection.clone(),
        );
        // Audit both full closures, including blob references, before equality.
        let context = target.private.context.clone();
        expected = history_stage(
            "RECONSTRUCTED_AUDIT",
            crate::wallet_store::WalletStore::audit_publication_candidate(
                expected,
                &context,
                target.private.wallet,
            ),
        )?;
        history_stage(
            "RECONSTRUCTED_EQUALITY",
            IndexedStore::same_history_effects(&mut expected, &mut target.reader),
        )?;
        let target_root = target.reader.root.clone();
        let target_metadata = target.reader.metadata.clone();
        // The original store already durably retained these exact immutable
        // ciphertexts during attempt07. Refuse missing/different objects rather
        // than restoring, replacing or copying the audit quarantine into it.
        let mut retained_here = self.store.history_comparison_reader(
            anchor.clone(),
            target_root.clone(),
            target_metadata.clone(),
            target.selection.clone(),
        );
        history_stage("RETAINED_MANIFEST", retained_here.load_joint_manifest())?;
        retained_here = history_stage(
            "RETAINED_AUDIT",
            crate::wallet_store::WalletStore::audit_publication_candidate(
                retained_here,
                &context,
                target.private.wallet,
            ),
        )?;
        history_stage(
            "RETAINED_ANCESTRY",
            retained_here.audit_retained_history_original_closure(),
        )?;
        history_stage(
            "RETAINED_EQUALITY",
            IndexedStore::same_history_effects(&mut retained_here, &mut target.reader),
        )?;
        if self.store.export_capacity().is_ok() {
            self.store.check_s28_candidate_growth(
                &anchor,
                target_root.clone(),
                target_metadata.clone(),
            )?;
        }
        let head = self
            .store
            .joint
            .as_mut()
            .ok_or(WalletError::NotSynchronized)?;
        let replay = history_stage(
            "REPLAY_CANDIDATE",
            completed.candidate(head).map_err(|_| WalletError::History),
        )?;
        let mut prepared = history_stage(
            "PREPARE_CANDIDATE",
            head.prepare_joint(target.private, replay)
                .map_err(history_joint_error),
        )?;
        if prepared.head_bytes() != target.selection.selected_head
            || prepared.metadata_objects() != target.selection.metadata_objects
        {
            return history_stage("PREPARED_EQUALITY", Err(WalletError::JournalRollback));
        }
        let protected = history_stage(
            "VERIFY_ARCHIVE",
            head.verify_publication_archive(&mut prepared, target.archive.to_vec())
                .map_err(history_joint_error),
        )?;
        if prepared.binding() != &target.binding || target.descriptor.is_empty() {
            return history_stage("BINDING_EQUALITY", Err(WalletError::JournalRollback));
        }
        // The pinned verifier has independently decoded exactly this archive;
        // the transport also compares its descriptor byte-for-byte with the
        // retained descriptor before reconciling the retained statement.
        history_stage(
            "PUBLISH_SELECT",
            head.finish_publication_diagnosed(prepared, Some(protected))
                .map_err(|(stage, error)| {
                    #[cfg(all(test, feature = "pndr-send-candidate"))]
                    eprintln!("S23_HISTORY_NATIVE stage={stage:?} class={error:?}");
                    let _ = stage;
                    joint_error(error)
                }),
        )?;
        self.store.anchor = anchor;
        self.store.root = target_root;
        self.store.metadata = target_metadata;
        self.store.initializing = false;
        self.store.staging_source = None;
        self.store.staging_parent = None;
        self.store.staging_generation = None;
        self.store.poisoned = false;
        Ok(generation)
    }
    /// Current-key replacement preserves old encrypted bytes through immutable
    /// prior manifests. Domain-specific append-only rules belong to integration.
    pub fn put(&mut self, key: &[u8], value: &[u8]) -> Result<()> {
        self.put_retained(key, value)
    }
    pub fn put_retained(&mut self, key: &[u8], value: &[u8]) -> Result<()> {
        if key.starts_with(CURRENT_INDEX_PREFIX) {
            return Err(WalletError::Artifact);
        }
        self.put_record(key, value)
    }
    pub fn put_current(&mut self, key: &CurrentIndexKey, value: &[u8]) -> Result<()> {
        self.put_record(key.as_bytes(), value)
    }
    /// Removes one current-index reference. All prior selected roots and their
    /// record bytes remain immutable and reachable through retained ancestry.
    pub fn remove_current(&mut self, key: &CurrentIndexKey) -> Result<bool> {
        self.store.check_current()?;
        let Some(root) = self.root.clone() else {
            return Ok(false);
        };
        self.store.poisoned = true;
        let (mut root, changed) = self.store.remove_index(&root, key.as_bytes(), 0)?;
        // Collapse only the root; sibling merging/redistribution preserves
        // leaf depth underneath it across repeated current-index reuse.
        for _ in 0..MAX_DEPTH {
            let Some(reference) = &root else {
                break;
            };
            match self.store.load_page(reference)? {
                Object::Branch { mut children } if children.len() == 1 => {
                    root = Some(children.remove(0))
                }
                _ => break,
            }
        }
        self.root = root;
        self.store.poisoned = false;
        Ok(changed)
    }
    fn put_record(&mut self, key: &[u8], value: &[u8]) -> Result<()> {
        self.store.check_current()?;
        check_key(key)?;
        if value.len() > MAX_VALUE {
            return Err(WalletError::Limit);
        }
        self.store.poisoned = true;
        let record = self.store.write_object(Object::Record {
            key: key.to_vec(),
            value: value.to_vec(),
        })?;
        let row = Row {
            key: key.to_vec(),
            record,
        };
        let roots = match self.root.clone() {
            Some(root) => self.store.insert(&root, row, 0)?,
            None => vec![self.store.write_page(Object::Leaf { rows: vec![row] })?],
        };
        self.root = Some(if roots.len() == 1 {
            roots[0].clone()
        } else {
            self.store.write_page(Object::Branch { children: roots })?
        });
        self.store.poisoned = false;
        Ok(())
    }
    pub fn set_metadata(&mut self, metadata: &[u8]) -> Result<()> {
        if metadata.len() > MAX_METADATA {
            return Err(WalletError::Limit);
        }
        self.metadata = Zeroizing::new(metadata.to_vec());
        Ok(())
    }
    pub(crate) fn commit_history_overlay(self) -> Result<u64> {
        self.store.check_current()?;
        if self.store.history_overlay.is_none()
            || self.store.export_snapshot.is_none()
            || self.store.joint.is_some()
            || self.store.staging_source.is_none()
        {
            return Err(WalletError::Permissions);
        }
        self.store.root = self.root;
        self.store.metadata = self.metadata;
        self.store.poisoned = false;
        Ok(self.store.anchor.generation)
    }
    pub fn commit(self) -> Result<u64> {
        #[cfg(all(test, feature = "pndr-local-network-candidate"))]
        if self.store.component_data.is_some() {
            return self.component_commit();
        }
        if self.store.history_overlay.is_some() {
            return Err(WalletError::Permissions);
        }
        if self.store.exact_history_resume.is_some() && self.store.staging_source.is_none() {
            self.store.exact_history_resume.take();
            return Err(WalletError::Permissions);
        }
        if self.store.joint.is_some() {
            return self.select_joint(None, None);
        }
        Err(WalletError::Permissions)
    }
}

fn check_key(key: &[u8]) -> Result<()> {
    // Reserved namespaces have no generic writer path. No verified authority
    // may be inferred from caller-owned private keys or metadata.
    if key.is_empty() || key.len() > MAX_KEY || key[0] != b'p' {
        return Err(WalletError::Artifact);
    }
    Ok(())
}
fn check_upper_bound(key: &[u8]) -> Result<()> {
    // The exclusive successor of the complete private namespace is `q`.
    if key == b"q" { Ok(()) } else { check_key(key) }
}
fn check_reference(reference: &Reference) -> Result<()> {
    check_key(&reference.min)?;
    check_key(&reference.max)?;
    if reference.count == 0 || reference.min > reference.max {
        return Err(WalletError::Artifact);
    }
    Ok(())
}
fn validate_leaf(rows: &[Row]) -> Result<()> {
    if rows.is_empty() || rows.len() > FANOUT {
        return Err(WalletError::Artifact);
    }
    for row in rows {
        check_key(&row.key)?;
    }
    if rows.windows(2).any(|pair| pair[0].key >= pair[1].key) {
        return Err(WalletError::Artifact);
    }
    Ok(())
}
fn validate_branch(children: &[Reference]) -> Result<()> {
    // A one-child branch can exist transiently during COW deletion; parent
    // rebalancing or final root collapse happens before selection.
    if children.is_empty() || children.len() > FANOUT {
        return Err(WalletError::Artifact);
    }
    for child in children {
        check_reference(child)?;
    }
    if children.windows(2).any(|pair| pair[0].max >= pair[1].min) {
        return Err(WalletError::Artifact);
    }
    sum_counts(children)?;
    Ok(())
}
fn sum_counts(children: &[Reference]) -> Result<u64> {
    children.iter().try_fold(0u64, |count, child| {
        count.checked_add(child.count).ok_or(WalletError::Limit)
    })
}
fn digest(bytes: &[u8]) -> Hash {
    Sha256::digest(bytes).into()
}
fn encode_anchor(anchor: &Anchor) -> Result<Vec<u8>> {
    let mut raw = HEAD.to_vec();
    raw.extend(serde_json::to_vec(anchor).map_err(|_| WalletError::Artifact)?);
    Ok(raw)
}
fn private_dir(path: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(path).map_err(|_| WalletError::Io)?;
    if !meta.is_dir() || meta.mode() & 0o077 != 0 || meta.uid() != unsafe { libc::geteuid() } {
        return Err(WalletError::Permissions);
    }
    Ok(())
}
fn make_dir(path: &Path) -> Result<()> {
    DirBuilder::new()
        .mode(0o700)
        .create(path)
        .map_err(|_| WalletError::Io)?;
    private_dir(path)?;
    sync_dir(path.parent().ok_or(WalletError::Io)?)
}
fn locations(directory: &Path, keyring: &Path) -> Result<()> {
    let directory = directory.canonicalize().map_err(|_| WalletError::Io)?;
    let keyring = keyring.canonicalize().map_err(|_| WalletError::Io)?;
    if directory.starts_with(&keyring) || keyring.starts_with(&directory) {
        return Err(WalletError::Permissions);
    }
    Ok(())
}
fn observed_rename(from: impl AsRef<Path>, to: impl AsRef<Path>) -> std::io::Result<()> {
    #[cfg(feature = "local-fault-tests")]
    let _measurement = cec_swap_core::store::retention_measurement::PathMutation::begin(&[
        from.as_ref(),
        to.as_ref(),
    ])?;
    fs::rename(from, to)
}
fn observed_hard_link(from: impl AsRef<Path>, to: impl AsRef<Path>) -> std::io::Result<()> {
    #[cfg(feature = "local-fault-tests")]
    let _measurement = cec_swap_core::store::retention_measurement::PathMutation::begin(&[
        from.as_ref(),
        to.as_ref(),
    ])?;
    fs::hard_link(from, to)
}
fn observed_remove_file(path: impl AsRef<Path>) -> std::io::Result<()> {
    #[cfg(feature = "local-fault-tests")]
    let _measurement =
        cec_swap_core::store::retention_measurement::PathMutation::begin(&[path.as_ref()])?;
    fs::remove_file(path)
}
fn require_absent(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        _ => Err(WalletError::Permissions),
    }
}
fn new_file(path: &Path) -> Result<File> {
    #[cfg(feature = "local-fault-tests")]
    let _measurement = cec_swap_core::store::retention_measurement::PathMutation::begin(&[path])
        .map_err(|_| WalletError::Io)?;
    new_file_unobserved(path)
}
fn new_file_unobserved(path: &Path) -> Result<File> {
    private_dir(path.parent().ok_or(WalletError::Io)?)?;
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| WalletError::Io)
}
fn new_readonly_object(path: &Path) -> Result<File> {
    private_dir(path.parent().ok_or(WalletError::Io)?)?;
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o400)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| WalletError::Io)
}
fn open_readonly_object(path: &Path, limit: u64) -> Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| WalletError::Io)?;
    let meta = file.metadata().map_err(|_| WalletError::Io)?;
    if !meta.is_file()
        || meta.mode() & 0o777 != 0o400
        || meta.uid() != unsafe { libc::geteuid() }
        || meta.len() == 0
        || meta.len() > limit
    {
        return Err(WalletError::Permissions);
    }
    Ok(file)
}
fn open_private_archive(path: &Path) -> Result<File> {
    private_dir(path.parent().ok_or(WalletError::Io)?)?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| WalletError::Io)?;
    let meta = file.metadata().map_err(|_| WalletError::Io)?;
    if !meta.is_file() || meta.mode() & 0o777 != 0o600 || meta.uid() != unsafe { libc::geteuid() } {
        return Err(WalletError::Permissions);
    }
    Ok(file)
}
fn write_bounded_bytes(output: &mut impl Write, bytes: &[u8], bound: usize) -> Result<()> {
    if bytes.is_empty() || bytes.len() > bound {
        return Err(WalletError::Limit);
    }
    let length = u32::try_from(bytes.len()).map_err(|_| WalletError::Limit)?;
    output
        .write_all(&length.to_le_bytes())
        .and_then(|_| output.write_all(bytes))
        .map_err(|_| WalletError::Io)
}
fn read_u32(input: &mut impl Read) -> Result<u32> {
    let mut bytes = [0; 4];
    input
        .read_exact(&mut bytes)
        .map_err(|_| WalletError::Artifact)?;
    Ok(u32::from_le_bytes(bytes))
}
fn read_hash(input: &mut impl Read) -> Result<Hash> {
    let mut hash = [0; 32];
    input
        .read_exact(&mut hash)
        .map_err(|_| WalletError::Artifact)?;
    Ok(hash)
}
fn read_bounded_bytes(input: &mut impl Read, bound: usize) -> Result<Vec<u8>> {
    let length = read_u32(input)? as usize;
    if length == 0 || length > bound {
        return Err(WalletError::Limit);
    }
    let mut bytes = vec![0; length];
    input
        .read_exact(&mut bytes)
        .map_err(|_| WalletError::Artifact)?;
    Ok(bytes)
}
/// DATA decoded only from the actual retained current-head under writer.lock.
/// This local codec has no public replay/private selection constructor.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RestoreHead {
    version: u32,
    context: JointContext,
    wallet: Hash,
    generation: u64,
    previous_head: Hash,
    private_closure: Hash,
    private_kind: u8,
    public_record: Hash,
}
struct CheckedArchive {
    anchor: Vec<u8>,
    requirement: u64,
}
fn metadata_error(error: cec_abci::joint_head::Error) -> WalletError {
    match error {
        cec_abci::joint_head::Error::Limit => WalletError::Limit,
        _ => WalletError::Artifact,
    }
}
fn archive_metadata_layout(
    actual: &[u8],
    metadata: &[(Hash, Vec<u8>)],
) -> Result<ArchiveMetadataLayout> {
    if metadata.len() != ArchiveMetadataLayout::FRAMES {
        return Err(WalletError::Artifact);
    }
    let mut layout = ArchiveMetadataLayout::new(actual).map_err(metadata_error)?;
    for (index, (id, bytes)) in metadata.iter().enumerate() {
        layout.accept(index, *id, bytes).map_err(metadata_error)?;
    }
    layout.history().map_err(metadata_error)?;
    Ok(layout)
}
fn write_archive_metadata(
    output: &mut impl Write,
    actual: &[u8],
    metadata: &[(Hash, Vec<u8>)],
) -> Result<(
    cec_abci::recovery_history::Manifest,
    Option<cec_core::pndr_swaps_s08_extension::VerifiedOperationalExtension>,
)> {
    let layout = archive_metadata_layout(actual, metadata)?;
    output
        .write_all(&(ArchiveMetadataLayout::FRAMES as u32).to_le_bytes())
        .map_err(|_| WalletError::Io)?;
    for (index, (id, bytes)) in metadata.iter().enumerate() {
        let frame = layout.frame(index).map_err(metadata_error)?;
        output.write_all(id).map_err(|_| WalletError::Io)?;
        write_bounded_bytes(output, bytes, frame.max_bytes)?;
    }
    Ok((
        layout.history().map_err(metadata_error)?.clone(),
        layout.operational_extension().cloned(),
    ))
}
fn read_archive_metadata(
    input: &mut impl Read,
    actual: &[u8],
) -> Result<(
    Vec<(Hash, Vec<u8>)>,
    cec_abci::recovery_history::Manifest,
    Option<cec_core::pndr_swaps_s08_extension::VerifiedOperationalExtension>,
)> {
    if read_u32(input)? as usize != ArchiveMetadataLayout::FRAMES {
        return Err(WalletError::Artifact);
    }
    let mut layout = ArchiveMetadataLayout::new(actual).map_err(metadata_error)?;
    let mut metadata = Vec::with_capacity(ArchiveMetadataLayout::FRAMES);
    for index in 0..ArchiveMetadataLayout::FRAMES {
        let frame = layout.frame(index).map_err(metadata_error)?;
        let id = read_hash(input)?;
        // Authenticate the typed identity before reading its length or allocating
        // its body. Only the selected record receives the record-sized bound.
        if id != frame.sha256 {
            return Err(WalletError::Artifact);
        }
        let bytes = read_bounded_bytes(input, frame.max_bytes)?;
        layout.accept(index, id, &bytes).map_err(metadata_error)?;
        metadata.push((id, bytes));
    }
    Ok((
        metadata,
        layout.history().map_err(metadata_error)?.clone(),
        layout.operational_extension().cloned(),
    ))
}
fn read_public_history(
    input: &mut impl Read,
    history: &cec_abci::recovery_history::Manifest,
    target: Option<(
        &Path,
        &MaintenanceBudget,
        Option<&cec_ledger::page_store::PublicationBudget>,
    )>,
) -> Result<()> {
    read_public_history_with_extension(input, history, target, None)
}
fn read_public_history_with_extension(
    input: &mut impl Read,
    history: &cec_abci::recovery_history::Manifest,
    target: Option<(
        &Path,
        &MaintenanceBudget,
        Option<&cec_ledger::page_store::PublicationBudget>,
    )>,
    extension: Option<&cec_core::pndr_swaps_s08_extension::VerifiedOperationalExtension>,
) -> Result<()> {
    history
        .validate_with_extension(extension)
        .map_err(|_| WalletError::Artifact)?;
    let mut tag = vec![0; PUBLIC_HISTORY.len()];
    input
        .read_exact(&mut tag)
        .map_err(|_| WalletError::Artifact)?;
    if tag != PUBLIC_HISTORY || read_u32(input)? as usize != history.objects.len() {
        return Err(WalletError::Artifact);
    }
    for expected in &history.objects {
        let mut frame = [0; 49];
        input
            .read_exact(&mut frame)
            .map_err(|_| WalletError::Artifact)?;
        if frame != expected.encode() {
            return Err(WalletError::Artifact);
        }
        if let Some((directory, budget, publication)) = target {
            publish_restore_object_budgeted(
                directory,
                expected.sha256,
                input,
                expected.length,
                budget,
                publication,
            )?;
        } else {
            let mut hash = Sha256::new();
            let mut remaining = expected.length;
            let mut buffer = [0; MAINTENANCE_QUANTUM];
            while remaining > 0 {
                let n = remaining.min(buffer.len() as u64) as usize;
                input
                    .read_exact(&mut buffer[..n])
                    .map_err(|_| WalletError::Artifact)?;
                hash.update(&buffer[..n]);
                remaining -= n as u64;
            }
            if <Hash>::from(hash.finalize()) != expected.sha256 {
                return Err(WalletError::Artifact);
            }
        }
    }
    Ok(())
}
struct ArchiveReader<'a> {
    file: &'a mut File,
    hash: Sha256,
    length: u64,
    control: &'a (Arc<AtomicBool>, Instant),
}
impl Read for ArchiveReader<'_> {
    fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
        if self.control.0.load(Ordering::Acquire) || Instant::now() >= self.control.1 {
            return Err(std::io::Error::other("RESTORE_CANCELLED_OR_DEADLINE"));
        }
        let size = bytes.len().min(MAINTENANCE_QUANTUM);
        let count = self.file.read(&mut bytes[..size])?;
        self.length = self
            .length
            .checked_add(count as u64)
            .ok_or_else(|| std::io::Error::other("RESTORE_LENGTH_LIMIT"))?;
        self.hash.update(&bytes[..count]);
        Ok(count)
    }
}
fn decode_job_payload(
    identity: &x25519::Identity,
    anchor: &Anchor,
    id: Hash,
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let decryptor =
        age::Decryptor::new_buffered(ciphertext).map_err(|_| WalletError::Encryption)?;
    let mut reader = decryptor
        .decrypt(std::iter::once(identity as &dyn age::Identity))
        .map_err(|_| WalletError::Encryption)?;
    let mut raw = Zeroizing::new(Vec::new());
    (&mut reader)
        .take((MAX_JOB_BYTES + 1) as u64)
        .read_to_end(&mut raw)
        .map_err(|_| WalletError::Encryption)?;
    if raw.len() > MAX_JOB_BYTES {
        return Err(WalletError::Limit);
    }
    let mut envelope: JobEnvelope =
        serde_json::from_slice(&raw).map_err(|_| WalletError::Artifact)?;
    if envelope.schema != JOB_SCHEMA
        || envelope.wallet != anchor.wallet
        || envelope.context != anchor.context
        || envelope.id != id
    {
        return Err(WalletError::Artifact);
    }
    Ok(Zeroizing::new(std::mem::take(&mut envelope.payload)))
}

fn decode_with_identity(
    identity: &x25519::Identity,
    bytes: &[u8],
    bound: usize,
) -> Result<Zeroizing<Vec<u8>>> {
    cec_swap_core::private_io::decrypt(identity, bytes, bound).map_err(WalletError::from)
}
fn checked_restore_archive(
    input: &mut impl Read,
    actual: &[u8],
    context: &JointContext,
    wallet: Hash,
    identity: &x25519::Identity,
    target: Option<(
        &Path,
        &MaintenanceBudget,
        Option<&cec_ledger::page_store::PublicationBudget>,
    )>,
) -> Result<CheckedArchive> {
    let raw_head = actual
        .strip_prefix(b"CEC-WALLET-JOINT-HEAD-v2\n")
        .ok_or(WalletError::JournalRollback)?;
    let selected: RestoreHead =
        serde_json::from_slice(raw_head).map_err(|_| WalletError::Artifact)?;
    if selected.version != 2
        || selected.private_kind != 2
        || selected.context != *context
        || selected.wallet != wallet
    {
        return Err(WalletError::JournalRollback);
    }
    // previous_head remains selected DATA; it is never installed or replaced.
    let _ = selected.previous_head;
    let mut magic = vec![0; JOINT_EXPORT.len()];
    input
        .read_exact(&mut magic)
        .map_err(|_| WalletError::Artifact)?;
    if magic != JOINT_EXPORT {
        return Err(WalletError::Artifact);
    }
    if read_bounded_bytes(input, 4096)? != actual {
        return Err(WalletError::JournalRollback);
    }
    let (metadata, history, extension) = read_archive_metadata(input, actual)?;
    if let Some((directory, budget, publication)) = target {
        for (hash, bytes) in &metadata {
            publish_restore_object_budgeted(
                directory,
                *hash,
                &mut std::io::Cursor::new(&bytes),
                bytes.len() as u64,
                budget,
                publication,
            )?;
        }
    }
    let private_bytes = &metadata
        .iter()
        .find(|(hash, _)| *hash == selected.private_closure)
        .ok_or(WalletError::Artifact)?
        .1;
    let private: RootedPrivateSelection =
        serde_json::from_slice(private_bytes).map_err(|_| WalletError::Artifact)?;
    if private.wallet != wallet
        || private.context != *context
        || private.generation != selected.generation
        || private.manifest_cipher_len == 0
        || private.manifest_cipher_len > MAX_CIPHER as u64
    {
        return Err(WalletError::JournalRollback);
    }
    read_public_history_with_extension(input, &history, target, extension.as_ref())?;
    let anchor_bytes = read_bounded_bytes(input, 2048)?;
    let anchor: Anchor = serde_json::from_slice(
        anchor_bytes
            .strip_prefix(HEAD)
            .ok_or(WalletError::Artifact)?,
    )
    .map_err(|_| WalletError::Artifact)?;
    if anchor.schema != SCHEMA
        || anchor.wallet != wallet
        || anchor.context != context_digest(context)?
        || anchor.generation != selected.generation
        || anchor.manifest != private.manifest_cipher_sha
        || digest(&anchor_bytes) != private.rooted_manifest_commitment
    {
        return Err(WalletError::JournalRollback);
    }
    let mut manifest = None;
    loop {
        let hash = read_hash(input)?;
        let length = read_u32(input)? as usize;
        if hash == [0; 32] && length == 0 {
            break;
        }
        if hash == [0; 32] || length == 0 || length > MAX_CIPHER {
            return Err(WalletError::Artifact);
        }
        let mut bytes = vec![0; length];
        input
            .read_exact(&mut bytes)
            .map_err(|_| WalletError::Artifact)?;
        if digest(&bytes) != hash {
            return Err(WalletError::Artifact);
        }
        if hash == private.manifest_cipher_sha {
            if manifest.is_some() || length as u64 != private.manifest_cipher_len {
                return Err(WalletError::Artifact);
            }
            manifest = Some(bytes.clone());
        }
        if let Some((directory, budget, publication)) = target {
            publish_restore_object_budgeted(
                directory,
                hash,
                &mut std::io::Cursor::new(&bytes),
                length as u64,
                budget,
                publication,
            )?;
        }
    }
    let mut tail = [0];
    if input.read(&mut tail).map_err(|_| WalletError::Artifact)? != 0 {
        return Err(WalletError::Artifact);
    }
    let manifest = manifest.ok_or_else(|| {
        #[cfg(all(test, feature = "pndr-recovery-candidate"))]
        pndr_native::record_missing_manifest(private.manifest_cipher_sha);
        WalletError::Artifact
    })?;
    let raw = decode_with_identity(identity, &manifest, MAX_OBJECT)?;
    let envelope: Envelope = serde_json::from_slice(&raw).map_err(|_| WalletError::Artifact)?;
    if envelope.schema != SCHEMA || envelope.wallet != wallet || envelope.context != anchor.context
    {
        return Err(WalletError::JournalRollback);
    }
    let Object::Manifest {
        generation,
        previous,
        metadata,
        ..
    } = envelope.object
    else {
        return Err(WalletError::Artifact);
    };
    let metadata = Zeroizing::new(metadata);
    if generation != selected.generation
        || (generation == 0) != previous.is_none()
        || metadata.len() > MAX_METADATA
    {
        return Err(WalletError::Artifact);
    }
    let requirement = crate::wallet_store::maintenance_space_requirement(&metadata)?;
    Ok(CheckedArchive {
        anchor: anchor_bytes,
        requirement,
    })
}
fn restore_destination(directory: &Path) -> Result<PathBuf> {
    let parent = directory.parent().ok_or(WalletError::Io)?;
    private_dir(parent)?;
    let name = directory.file_name().ok_or(WalletError::Io)?;
    let path = fs::canonicalize(parent)
        .map_err(|_| WalletError::Io)?
        .join(name);
    if directory.exists() {
        private_dir(directory)?;
        if fs::canonicalize(directory).map_err(|_| WalletError::Io)? != path {
            return Err(WalletError::Permissions);
        }
    }
    Ok(path)
}
fn restore_stage_path(directory: &Path, keyring: &Path) -> Result<PathBuf> {
    use std::os::unix::ffi::OsStrExt;
    let path = restore_destination(directory)?;
    Ok(keyring.join(format!(
        ".llwr-restore-stage-{}.age",
        hex::encode(digest(path.as_os_str().as_bytes()))
    )))
}
#[cfg(test)]
fn publish_restore_stage(
    directory: &Path,
    final_path: &Path,
    cipher: &[u8],
    budget: &MaintenanceBudget,
) -> Result<()> {
    publish_restore_stage_budgeted(directory, final_path, cipher, budget, None)
}
fn publish_restore_stage_budgeted(
    directory: &Path,
    final_path: &Path,
    cipher: &[u8],
    budget: &MaintenanceBudget,
    publication: Option<&cec_ledger::page_store::PublicationBudget>,
) -> Result<()> {
    if cipher.is_empty() || cipher.len() > 16 * 1024 {
        return Err(WalletError::Limit);
    }
    publish_restore_new(
        directory,
        final_path,
        &mut std::io::Cursor::new(cipher),
        cipher.len() as u64,
        digest(cipher),
        budget,
        publication,
        false,
    )
}
fn verify_restore_stage(
    path: &Path,
    identity: &x25519::Identity,
    expected: &RestoreStage,
) -> Result<()> {
    let cipher = read_private(path, 16 * 1024)?;
    let raw = decode_with_identity(identity, &cipher, 4096)?;
    let actual: RestoreStage = serde_json::from_slice(&raw).map_err(|_| WalletError::Artifact)?;
    if actual != *expected {
        return Err(WalletError::JournalRollback);
    }
    Ok(())
}
fn publish_restore_object(
    directory: &Path,
    hash: Hash,
    input: &mut impl Read,
    length: u64,
    budget: &MaintenanceBudget,
) -> Result<()> {
    publish_restore_object_budgeted(directory, hash, input, length, budget, None)
}
fn publish_restore_object_budgeted(
    directory: &Path,
    hash: Hash,
    input: &mut impl Read,
    length: u64,
    budget: &MaintenanceBudget,
    publication: Option<&cec_ledger::page_store::PublicationBudget>,
) -> Result<()> {
    if length == 0 || length > MAX_ARCHIVE_OBJECT {
        return Err(WalletError::Limit);
    }
    let final_path = directory.join(hex::encode(hash));
    match fs::symlink_metadata(&final_path) {
        Ok(_) => {
            let mut existing = open_readonly_object(&final_path, MAX_ARCHIVE_OBJECT)?;
            if existing.metadata().map_err(|_| WalletError::Io)?.len() != length {
                return Err(WalletError::Artifact);
            }
            let mut left = [0; MAINTENANCE_QUANTUM];
            let mut right = [0; MAINTENANCE_QUANTUM];
            let mut remaining = length;
            let mut sha = Sha256::new();
            while remaining > 0 {
                if budget.control.as_ref().is_some_and(|(cancel, end)| {
                    cancel.load(Ordering::Acquire) || Instant::now() >= *end
                }) {
                    return Err(WalletError::Busy);
                }
                let take = remaining.min(left.len() as u64) as usize;
                input
                    .read_exact(&mut left[..take])
                    .map_err(|_| WalletError::Artifact)?;
                existing
                    .read_exact(&mut right[..take])
                    .map_err(|_| WalletError::Artifact)?;
                if left[..take] != right[..take] {
                    return Err(WalletError::Artifact);
                }
                sha.update(&left[..take]);
                remaining -= take as u64;
            }
            if <Hash>::from(sha.finalize()) != hash {
                return Err(WalletError::Artifact);
            }
            existing.sync_all().map_err(|_| WalletError::Io)?;
            sync_dir(directory)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => publish_restore_new(
            directory,
            &final_path,
            input,
            length,
            hash,
            budget,
            publication,
            true,
        ),
        Err(_) => Err(WalletError::Io),
    }
}
fn publish_restore_new(
    directory: &Path,
    final_path: &Path,
    input: &mut impl Read,
    length: u64,
    hash: Hash,
    budget: &MaintenanceBudget,
    publication: Option<&cec_ledger::page_store::PublicationBudget>,
    readonly: bool,
) -> Result<()> {
    let twice = length.checked_mul(2).ok_or(WalletError::Limit)?;
    let permit = publication
        .map(|callback| {
            callback(
                directory,
                cec_ledger::page_store::PublicationGrowth {
                    bytes: twice,
                    files: 2,
                    retained_bytes: i64::try_from(twice).map_err(|_| ())?,
                    retained_files: 2,
                    height: None,
                },
            )
        })
        .transpose()
        .map_err(|_| WalletError::Limit)?;
    let prefix = if readonly {
        ".llwr-restore"
    } else {
        ".llwr-restore-stage"
    };
    let temporary = directory.join(format!("{prefix}-{}.partial", random_name()?));
    let file = {
        let _guard = budget.metadata_guard(directory)?;
        if permit.is_some() {
            new_file_unobserved(&temporary)?
        } else {
            new_file(&temporary)?
        }
    };
    if let Some(p) = &permit {
        p.materialized(0, 1).map_err(|_| WalletError::Limit)?;
    }
    let mut writer = BudgetedWriter {
        file,
        budget: budget.clone(),
        observed_path: if permit.is_some() {
            None
        } else {
            Some(temporary.clone())
        },
        publication: permit,
        written: 0,
        materialized_files: 1,
    };
    copy_hashed_controlled(input, &mut writer, length, hash, budget.control.as_ref())?;
    writer.sync_all().map_err(|_| WalletError::Io)?;
    if readonly {
        writer
            .file
            .set_permissions(fs::Permissions::from_mode(0o400))
            .map_err(|_| WalletError::Io)?;
    }
    writer.sync_all().map_err(|_| WalletError::Io)?;
    sync_dir(directory)?;
    {
        let _guard = budget.metadata_guard(directory)?;
        if writer.publication.is_some() {
            fs::hard_link(&temporary, final_path)
        } else {
            observed_hard_link(&temporary, final_path)
        }
        .map_err(|_| WalletError::Io)?;
    }
    if let Some(p) = &writer.publication {
        p.materialized(i64::try_from(twice).map_err(|_| WalletError::Limit)?, 2)
            .map_err(|_| WalletError::Limit)?;
    }
    let mut final_file = if readonly {
        open_readonly_object(final_path, MAX_ARCHIVE_OBJECT)?
    } else {
        open_private_archive(final_path)?
    };
    copy_hashed_controlled(
        &mut final_file,
        &mut std::io::sink(),
        length,
        hash,
        budget.control.as_ref(),
    )?;
    if final_file.metadata().map_err(|_| WalletError::Io)?.len() != length {
        return Err(WalletError::Artifact);
    }
    final_file.sync_all().map_err(|_| WalletError::Io)?;
    sync_dir(directory)?;
    if let Some(p) = writer.publication.take() {
        p.published().map_err(|_| WalletError::Limit)?;
    }
    Ok(())
}
fn remove_publication_file(
    path: &Path,
    publication: Option<&cec_ledger::page_store::PublicationBudget>,
) -> Result<()> {
    let permit = publication
        .map(|callback| {
            let bytes =
                i64::try_from(fs::symlink_metadata(path).map_err(|_| ())?.len()).map_err(|_| ())?;
            callback(
                path.parent().ok_or(())?,
                cec_ledger::page_store::PublicationGrowth {
                    bytes: 0,
                    files: 0,
                    retained_bytes: -bytes,
                    retained_files: -1,
                    height: None,
                },
            )
        })
        .transpose()
        .map_err(|_| WalletError::Limit)?;
    if permit.is_some() {
        fs::remove_file(path)
    } else {
        observed_remove_file(path)
    }
    .map_err(|_| WalletError::Io)?;
    sync_dir(path.parent().ok_or(WalletError::Io)?)?;
    if let Some(p) = permit {
        p.published().map_err(|_| WalletError::Limit)?;
    }
    Ok(())
}
/// Finite buffer for an exact ciphertext frame. There is no aggregate archive
/// byte/record ceiling. Truncation, overlong frames and changed bytes fail closed.
fn copy_hashed(
    input: &mut impl Read,
    output: &mut impl Write,
    length: u64,
    expected: Hash,
) -> Result<()> {
    copy_hashed_controlled(input, output, length, expected, None)
}
fn copy_hashed_controlled(
    input: &mut impl Read,
    output: &mut impl Write,
    length: u64,
    expected: Hash,
    control: Option<&(Arc<AtomicBool>, Instant)>,
) -> Result<()> {
    let mut remaining = length;
    let mut digest = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    while remaining > 0 {
        if control.is_some_and(|(cancel, deadline)| {
            cancel.load(Ordering::Acquire) || Instant::now() >= *deadline
        }) {
            return Err(WalletError::Busy);
        }
        let take =
            usize::try_from(remaining.min(buffer.len() as u64)).map_err(|_| WalletError::Limit)?;
        input
            .read_exact(&mut buffer[..take])
            .map_err(|_| WalletError::Artifact)?;
        digest.update(&buffer[..take]);
        output
            .write_all(&buffer[..take])
            .map_err(|_| WalletError::Io)?;
        remaining -= take as u64;
    }
    let actual: Hash = digest.finalize().into();
    if actual != expected {
        return Err(WalletError::Artifact);
    }
    Ok(())
}
fn writer_lock_error(error: std::fs::TryLockError) -> WalletError {
    match error {
        std::fs::TryLockError::WouldBlock => WalletError::Busy,
        std::fs::TryLockError::Error(_) => WalletError::Io,
    }
}
fn lock(keyring: &Path, create: bool) -> Result<WriterLock> {
    let path = keyring.join("writer.lock");
    let mut options = OpenOptions::new();
    options
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    if create {
        options.create_new(true).mode(0o600);
    }
    #[cfg(feature = "local-fault-tests")]
    let measurement = if create {
        Some(
            cec_swap_core::store::retention_measurement::PathMutation::begin(&[&path])
                .map_err(|_| WalletError::Io)?,
        )
    } else {
        None
    };
    let file = options.open(&path).map_err(|_| WalletError::Io)?;
    #[cfg(feature = "local-fault-tests")]
    drop(measurement);
    let metadata = file.metadata().map_err(|_| WalletError::Io)?;
    if !metadata.is_file()
        || metadata.mode() & 0o077 != 0
        || metadata.uid() != unsafe { libc::geteuid() }
    {
        return Err(WalletError::Permissions);
    }
    file.try_lock().map_err(writer_lock_error)?;
    // Failed acquisitions never construct a guard and cannot release another
    // writer's lease. Provisioning failures after acquisition still drop it.
    let lock = WriterLock {
        file,
        creator_pid: unsafe { libc::getpid() },
    };
    if create {
        lock.file.sync_all().map_err(|_| WalletError::Io)?;
        sync_dir(keyring)?;
    }
    Ok(lock)
}
fn read_private(path: &Path, max: usize) -> Result<Vec<u8>> {
    cec_swap_core::private_io::read_private(path, max).map_err(WalletError::from)
}
fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = new_file(path)?;
    #[cfg(feature = "local-fault-tests")]
    let _measurement = cec_swap_core::store::retention_measurement::PathMutation::begin(&[path])
        .map_err(|_| WalletError::Io)?;
    file.write_all(bytes).map_err(|_| WalletError::Io)?;
    file.sync_all().map_err(|_| WalletError::Io)?;
    sync_dir(path.parent().ok_or(WalletError::Io)?)
}
fn sync_dir(path: &Path) -> Result<()> {
    File::open(path)
        .and_then(|file| file.sync_all())
        .map_err(|_| WalletError::Io)
}
fn random_name() -> Result<String> {
    let mut bytes = [0; 16];
    OsRng
        .try_fill_bytes(&mut bytes)
        .map_err(|_| WalletError::Entropy)?;
    Ok(hex::encode(bytes))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    // Current typed DATA with real bounded PageStore descriptors. No native
    // signatures, money, wallet selection or replay capability is fabricated.
    fn large_metadata_fixture() -> (PathBuf, Vec<u8>, Vec<(Hash, Vec<u8>)>) {
        use cec_ledger::page_store::{Budget, Change, Coverage, PageStore};
        #[derive(Serialize)]
        struct StateRoot {
            namespace: String,
            root: Hash,
            count: u64,
        }
        let directory = fixture();
        let context = JointContext {
            network: [1; 32],
            config: [2; 32],
            genesis: [3; 32],
            profile: [4; 32],
        };
        let wallet = [5; 32];
        let tree = cec_crypto::tree_pages::TreePageDescriptor::empty();
        let tree_root = tree.root().unwrap().to_bytes();
        let mut roots = vec![StateRoot {
            namespace: "commitment_tree".into(),
            root: tree_root,
            count: 0,
        }];
        let mut indexes = Vec::new();
        let mut evidence = Vec::new();
        for name in cec_ledger::paged_state::PagedStateDescriptor::index_names()
            .iter()
            .copied()
            .chain(std::iter::once("block_evidence"))
        {
            let mut pages = PageStore::open(
                &directory.join(name),
                [9; 32],
                cec_ledger::page_store::Context {
                    network: context.network,
                    config: context.config,
                    profile: context.profile,
                    genesis: context.genesis,
                },
                name,
                Coverage::Sparse,
            )
            .unwrap();
            let root = if matches!(name, "root_membership" | "root_history") {
                pages
                    .apply(
                        &pages.empty_root(),
                        &[Change::Put(vec![1], vec![1])],
                        Budget::default(),
                    )
                    .unwrap()
            } else {
                pages.empty_root()
            };
            roots.push(StateRoot {
                namespace: name.into(),
                root: root.commitment(),
                count: root.count(),
            });
            if name == "block_evidence" {
                evidence = root.encode();
            } else {
                indexes.push(hex::encode(root.encode()));
            }
        }
        let native = cec_nam::supply::NativeSupply {
            precision: 0,
            genesis_issued: cec_nam::supply::GENESIS_CEC,
            future_issued: 0,
            burned: 0,
            eligible_rewards: 0,
        };
        let mut registry = b"NAM-LIVE1".to_vec();
        registry.extend([1; 128]);
        registry.extend(
            hex::decode("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
                .unwrap(),
        );
        let records = cec_nam::supply::encode_registry(&native, &[]).unwrap();
        registry.extend((records.len() as u32).to_le_bytes());
        registry.extend(records);
        registry.extend(0u16.to_le_bytes());
        let registry_digest = cec_nam::registry::Registry::decode(&registry)
            .unwrap()
            .digest()
            .unwrap();
        let rights = vec![0x55; 200 * 1024];
        let descriptor = cec_core::cj::encode(&serde_json::json!({
            "schema":"cec-paged-ledger-nam-v4", "registry":hex::encode(registry), "registry_digest":hex::encode(registry_digest),
            "nam_genesis":hex::encode(b"NAMI2-structural-DATA-only"), "genesis_rights":hex::encode(&rights),
            "genesis_rights_digest":hex::encode(cec_nam::genesis_partition::state_digest(&rights)),
            "context":{"network":hex::encode(context.network), "config":hex::encode(context.config), "profile":hex::encode(context.profile)},
            "genesis":hex::encode(context.genesis), "height":0, "root":hex::encode(tree_root), "tree_size":0,
            "history":hex::encode([0;32]), "state_hash":hex::encode([13;32]),
            "issued":cec_nam::supply::GENESIS_CEC.to_string(), "fees":"0", "fee_digest":hex::encode(cec_ledger::empty_fee_digest()),
            "spent_count":0, "applied_count":0, "root_count":1, "genesis_leaves":0,
            "tree":hex::encode(tree.encode()), "indexes":indexes, "block_context":{"height":0,"time":null,"engine_hash":null}
        })).unwrap();
        cec_ledger::paged_state::PagedStateDescriptor::decode(&descriptor).unwrap();
        let history = cec_abci::recovery_history::Manifest {
            context: context.clone(),
            engine_genesis: [6; 32],
            height: 0,
            evidence: evidence.clone(),
            objects: Vec::new(),
        }
        .encode()
        .unwrap();
        // Preserve ReplayRecord's canonical struct-field order, including its
        // nested context and roots, rather than a sorted generic JSON object.
        let object = |fields: Vec<(&str, String)>| {
            format!(
                "{{{}}}",
                fields
                    .into_iter()
                    .map(|(key, value)| format!("\"{key}\":{value}"))
                    .collect::<Vec<_>>()
                    .join(",")
            )
            .into_bytes()
        };
        let mut fields = Vec::new();
        macro_rules! field {
            ($name:ident, $value:expr) => {
                fields.push((stringify!($name), serde_json::to_string(&$value).unwrap()));
            };
        }
        field!(version, 6u32);
        field!(context, context);
        field!(wallet, wallet);
        field!(height, 0u64);
        field!(engine_genesis_sha, [6u8; 32]);
        field!(chain_id, "DATA-only");
        field!(validators_hash, [7u8; 32]);
        field!(current_powers, vec![10u64]);
        field!(next_powers, vec![10u64]);
        field!(next_validators_hash, [7u8; 32]);
        field!(consensus_hash, [8u8; 32]);
        field!(block_version, 11u64);
        field!(app_version, 1u64);
        field!(native_block_hash, [0u8; 32]);
        field!(native_part_set_total, 0u32);
        field!(native_part_set_hash, [0u8; 32]);
        field!(header_time_seconds, 0i64);
        field!(header_time_nanos, 0u32);
        field!(results_hash, [11u8; 32]);
        field!(header_previous_app_hash, [12u8; 32]);
        field!(app_hash, [13u8; 32]);
        field!(paged_descriptor, descriptor);
        field!(paged_descriptor_sha, digest(&descriptor));
        field!(state_roots, roots);
        field!(closure, digest(&descriptor));
        field!(public_kind, 2u8);
        field!(block_evidence_descriptor, evidence);
        field!(public_history, digest(&history));
        let record = object(fields);
        assert!(record.len() > 1024 * 1024);
        let private = serde_json::to_vec(&RootedPrivateSelection {
            source_selection_sha: [21; 32],
            manifest_cipher_sha: [22; 32],
            manifest_cipher_len: 100,
            generation: 1,
            wallet,
            context: context.clone(),
            rooted_manifest_commitment: [23; 32],
        })
        .unwrap();
        let fields = vec![
            ("version", serde_json::to_string(&2u32).unwrap()),
            ("context", serde_json::to_string(&context).unwrap()),
            ("wallet", serde_json::to_string(&wallet).unwrap()),
            ("generation", serde_json::to_string(&1u64).unwrap()),
            ("previous_head", serde_json::to_string(&[21u8; 32]).unwrap()),
            (
                "private_closure",
                serde_json::to_string(&digest(&private)).unwrap(),
            ),
            ("private_kind", serde_json::to_string(&2u8).unwrap()),
            (
                "public_record",
                serde_json::to_string(&digest(&record)).unwrap(),
            ),
        ];
        let mut head = b"CEC-WALLET-JOINT-HEAD-v2\n".to_vec();
        head.extend(object(fields));
        let metadata = [private, record, descriptor, history]
            .into_iter()
            .map(|bytes| (digest(&bytes), bytes))
            .collect();
        (directory, head, metadata)
    }

    #[test]
    fn typed_metadata_large_record_frame_roundtrip_and_bounded_refusals() {
        let (directory, head, metadata) = large_metadata_fixture();
        let mut encoded = Vec::new();
        let (history, extension) = write_archive_metadata(&mut encoded, &head, &metadata).unwrap();
        assert!(extension.is_none());
        let mut canonical_wire = 4u32.to_le_bytes().to_vec();
        for (id, bytes) in &metadata {
            canonical_wire.extend(id);
            canonical_wire.extend((bytes.len() as u32).to_le_bytes());
            canonical_wire.extend(bytes);
        }
        assert_eq!(encoded, canonical_wire);
        let mut input = std::io::Cursor::new(&encoded);
        let (decoded, restored_history, extension) =
            read_archive_metadata(&mut input, &head).unwrap();
        assert!(extension.is_none());
        assert_eq!(decoded, metadata);
        assert_eq!(restored_history, history);
        assert_eq!(input.position(), encoded.len() as u64);
        let layout = archive_metadata_layout(&head, &metadata).unwrap();
        let mut at = 4;
        for (index, (_, bytes)) in metadata.iter().enumerate() {
            let frame = layout.frame(index).unwrap();
            let mut wrong_id = encoded[..at].to_vec();
            wrong_id.extend([0x99; 32]);
            // No body or length is needed: the typed ID refuses first.
            let mut refused = std::io::Cursor::new(wrong_id);
            assert!(matches!(
                read_archive_metadata(&mut refused, &head),
                Err(WalletError::Artifact)
            ));
            assert_eq!(refused.position(), (at + 32) as u64);
            let mut oversized = encoded[..at + 32].to_vec();
            oversized.extend((frame.max_bytes as u32 + 1).to_le_bytes());
            let mut refused = std::io::Cursor::new(oversized);
            assert!(matches!(
                read_archive_metadata(&mut refused, &head),
                Err(WalletError::Limit)
            ));
            assert_eq!(refused.position(), (at + 36) as u64);
            let mut corrupt = encoded.clone();
            corrupt[at + 36] ^= 1;
            assert!(read_archive_metadata(&mut std::io::Cursor::new(corrupt), &head).is_err());
            at += 36 + bytes.len();
        }
        for end in [0, 4, encoded.len() - 1] {
            assert!(
                read_archive_metadata(&mut std::io::Cursor::new(&encoded[..end]), &head).is_err()
            );
        }
        let mut reordered = metadata.clone();
        reordered.swap(0, 1);
        assert!(write_archive_metadata(&mut Vec::new(), &head, &reordered).is_err());
        let mut oversized = metadata.clone();
        oversized[0]
            .1
            .resize(layout.frame(0).unwrap().max_bytes + 1, 0);
        let mut output = Vec::new();
        assert!(matches!(
            write_archive_metadata(&mut output, &head, &oversized),
            Err(WalletError::Limit)
        ));
        assert!(output.is_empty());
        let foreign_head = std::str::from_utf8(&head)
            .unwrap()
            .replace(
                &format!("\"wallet\":{}", serde_json::to_string(&[5u8; 32]).unwrap()),
                &format!("\"wallet\":{}", serde_json::to_string(&[99u8; 32]).unwrap()),
            )
            .into_bytes();
        assert!(write_archive_metadata(&mut Vec::new(), &foreign_head, &metadata).is_err());
        fs::remove_dir_all(directory).unwrap();
    }

    /// Exercise the actual first restore pass with a genuine exported archive.
    /// All altered descriptor/record/head hashes are recomputed in memory; no
    /// keyring, archive or selected object is modified.
    pub(crate) fn unsupported_archive_descriptors_refuse_before_body(
        store: &IndexedStore,
        archive: &[u8],
    ) {
        let head = store.joint.as_ref().unwrap();
        let actual = head.selected_head_bytes().unwrap();
        let context = head.expected_context();
        let wallet = head.wallet_identity().unwrap();
        checked_restore_archive(
            &mut std::io::Cursor::new(archive),
            &actual,
            &context,
            wallet,
            &store.identity,
            None,
        )
        .unwrap();
        let selected: RestoreHead =
            serde_json::from_slice(actual.strip_prefix(b"CEC-WALLET-JOINT-HEAD-v2\n").unwrap())
                .unwrap();
        let mut input = std::io::Cursor::new(archive);
        let mut magic = vec![0; JOINT_EXPORT.len()];
        input.read_exact(&mut magic).unwrap();
        assert_eq!(read_bounded_bytes(&mut input, 4096).unwrap(), actual);
        let (metadata, _, _) = read_archive_metadata(&mut input, &actual).unwrap();
        let layout = archive_metadata_layout(&actual, &metadata).unwrap();
        let body = &archive[input.position() as usize..];
        let record = &metadata
            .iter()
            .find(|(id, _)| *id == selected.public_record)
            .unwrap()
            .1;
        let record_value: serde_json::Value = serde_json::from_slice(record).unwrap();
        let descriptor: Vec<u8> =
            serde_json::from_value(record_value["paged_descriptor"].clone()).unwrap();
        let old_descriptor_sha = digest(&descriptor);
        let value: serde_json::Value = serde_json::from_slice(&descriptor).unwrap();
        for schema in [
            "cec-paged-ledger-v1",
            "cec-paged-ledger-v2",
            "cec-paged-ledger-v3",
            "unknown",
            "removed-cutoff",
        ] {
            let mut changed = value.clone();
            if schema == "removed-cutoff" {
                changed["payment_binary_from"] = 0.into();
            } else {
                changed["schema"] = schema.into();
            }
            let changed = cec_core::cj::encode(&changed).unwrap();
            let changed_sha = digest(&changed);
            // Preserve ReplayRecord's exact struct-field order, so refusal is
            // from the unsupported descriptor, not noncanonical outer JSON.
            let record_text = std::str::from_utf8(record)
                .unwrap()
                .replace(
                    &serde_json::to_string(&descriptor).unwrap(),
                    &serde_json::to_string(&changed).unwrap(),
                )
                .replace(
                    &serde_json::to_string(&old_descriptor_sha).unwrap(),
                    &serde_json::to_string(&changed_sha).unwrap(),
                );
            let record_raw = record_text.as_bytes();
            let record_sha = digest(record_raw);
            let actual = std::str::from_utf8(&actual)
                .unwrap()
                .replace(
                    &serde_json::to_string(&selected.public_record).unwrap(),
                    &serde_json::to_string(&record_sha).unwrap(),
                )
                .into_bytes();
            let mut altered = Zeroizing::new(JOINT_EXPORT.to_vec());
            write_bounded_bytes(&mut *altered, &actual, 4096).unwrap();
            altered.extend(4u32.to_le_bytes());
            for (index, (id, bytes)) in metadata.iter().enumerate() {
                let (id, bytes) = if *id == selected.public_record {
                    (record_sha, record_raw)
                } else if *id == old_descriptor_sha {
                    (changed_sha, changed.as_slice())
                } else {
                    (*id, bytes.as_slice())
                };
                altered.extend(id);
                write_bounded_bytes(&mut *altered, bytes, layout.frame(index).unwrap().max_bytes)
                    .unwrap();
            }
            let body_start = altered.len();
            altered.extend(body);
            let mut rejected = std::io::Cursor::new(altered.as_slice());
            assert!(matches!(
                checked_restore_archive(
                    &mut rejected,
                    &actual,
                    &context,
                    wallet,
                    &store.identity,
                    None
                ),
                Err(WalletError::Artifact)
            ));
            assert!(
                rejected.position() <= body_start as u64,
                "descriptor rejected before private archive decoding or live installation"
            );
            // The real restore entry point must refuse before creating its
            // destination or encrypted resume sidecar. Use a fresh unrelated
            // disposable identity: no selected wallet's signing/wrapping key is
            // copied, and unsupported schema must fail before decryption.
            let scratch = fixture();
            let keyring = scratch.join("keyring");
            make_dir(&keyring).unwrap();
            let fresh_identity = x25519::Identity::generate().to_string();
            let write = |path: &Path, bytes: &[u8]| {
                let mut file = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(path)
                    .unwrap();
                file.write_all(bytes).unwrap();
                file.sync_all().unwrap();
            };
            write(
                &keyring.join("identity.txt"),
                fresh_identity.expose_secret().as_bytes(),
            );
            write(&keyring.join("current-head"), &actual);
            write(&keyring.join("writer.lock"), &[]);
            let archive_path = scratch.join("unsupported.archive");
            write(&archive_path, &altered);
            let destination = scratch.join("restored");
            let sidecar = restore_stage_path(&destination, &keyring).unwrap();
            assert!(
                matches!(
                    IndexedStore::restore_joint_with_control(
                        &destination,
                        &keyring,
                        &archive_path,
                        context.clone(),
                        wallet,
                        Arc::new(AtomicBool::new(false)),
                        Instant::now() + std::time::Duration::from_secs(30),
                    ),
                    Err(WalletError::Artifact)
                ),
                "unsupported restore fixture retained at {}",
                scratch.display()
            );
            assert!(!destination.exists());
            assert!(!sidecar.exists());
            assert_eq!(
                read_private(&keyring.join("current-head"), 4096).unwrap(),
                actual
            );
            fs::remove_dir_all(scratch).unwrap();
        }
        assert_eq!(head.selected_head_bytes().unwrap(), actual);
    }
    #[test]
    fn i5_export_keeps_the_same_finite_archive_and_generation_limits() {
        let mut output = ExportStream::count(s28_export_limits());
        output
            .select_capacity(PublicationCapacity::DposI5LocalV1, 95)
            .unwrap();
        output
            .account_frame((S28Local::CIPHERTEXT_ANCESTRY_BYTES - 36) as usize)
            .unwrap();
        assert!(matches!(output.account_frame(0), Err(WalletError::Limit)));
        let mut final_generation = ExportStream::count(s28_export_limits());
        assert!(matches!(
            final_generation.select_capacity(
                PublicationCapacity::DposI5LocalV1,
                S28Local::MAX_PRIVATE_GENERATIONS as u64,
            ),
            Err(WalletError::Limit)
        ));
    }

    #[test]
    fn s28_exact_framed_ancestry_and_finite_completion_reserve() {
        let mut output = ExportStream::count(s28_export_limits());
        output
            .select_capacity(PublicationCapacity::S28LocalV1, 95)
            .unwrap();
        output
            .account_frame((S28Local::CIPHERTEXT_ANCESTRY_BYTES - 36) as usize)
            .unwrap();
        assert_eq!(
            output.usage().ciphertext_ancestry_bytes,
            S28Local::CIPHERTEXT_ANCESTRY_BYTES
        );
        assert!(matches!(output.account_frame(0), Err(WalletError::Limit)));
        assert_eq!(
            output.usage().ciphertext_ancestry_bytes,
            S28Local::CIPHERTEXT_ANCESTRY_BYTES
        );
        let usage = ArchiveExportUsage {
            archive_bytes: S28Local::RAW_ARCHIVE_BYTES,
            seen_files: S28Local::MAX_EXPORT_MARKS as u64,
            stream_sha256: [1; 32],
            ciphertext_ancestry_bytes: S28Local::CIPHERTEXT_ANCESTRY_BYTES,
        };
        assert!(check_s28_reserve(95, usage, 0, 0).is_ok());
        assert!(matches!(
            check_s28_reserve(95, usage, 1, 0),
            Err(WalletError::Limit)
        ));
        assert!(matches!(
            check_s28_reserve(95, usage, 0, 1),
            Err(WalletError::Limit)
        ));
        assert!(matches!(
            check_s28_reserve(0, usage, u64::MAX, 0),
            Err(WalletError::Limit)
        ));
        let initial = ArchiveExportUsage {
            archive_bytes: S28Local::INITIAL_CIPHERTEXT_BYTES + 4096,
            seen_files: S28Local::INITIAL_CIPHERTEXT_OBJECTS,
            stream_sha256: [2; 32],
            ciphertext_ancestry_bytes: S28Local::INITIAL_CIPHERTEXT_BYTES,
        };
        assert!(check_s28_initial_usage(initial).is_ok());
        assert!(matches!(
            check_s28_initial_usage(ArchiveExportUsage {
                seen_files: initial.seen_files + 1,
                ..initial
            }),
            Err(WalletError::Limit)
        ));
        assert!(
            check_s28_generation_growth(
                4096,
                4096 + S28Local::GENERATION_GROWTH_BYTES,
                S28Local::GENERATION_GROWTH_OBJECTS,
            )
            .is_ok()
        );
        assert!(matches!(
            check_s28_generation_growth(4096, 4096, S28Local::GENERATION_GROWTH_OBJECTS + 1),
            Err(WalletError::Limit)
        ));
        assert!(matches!(
            check_s28_generation_growth(4096, 4096 + S28Local::GENERATION_GROWTH_BYTES + 1, 0),
            Err(WalletError::Limit)
        ));
        // Genuine exact-contact acceptance added 276011 bytes in seven
        // objects. It fits the already authenticated 4-MiB initial allowance,
        // even after a smaller initial provider publication.
        assert!(check_s28_history_growth(69025, 345036, 32, 7).is_ok());
        assert!(matches!(
            check_s28_history_growth(345036, 69025, 32, 0),
            Err(WalletError::JournalRollback)
        ));
        assert!(matches!(
            check_s28_history_growth(
                S28Local::INITIAL_CIPHERTEXT_BYTES,
                S28Local::INITIAL_CIPHERTEXT_BYTES + S28Local::GENERATION_GROWTH_BYTES + 1,
                32,
                7,
            ),
            Err(WalletError::Limit)
        ));
        assert!(matches!(
            check_s28_history_growth(
                69025,
                345036,
                S28Local::INITIAL_CIPHERTEXT_OBJECTS + 1,
                S28Local::GENERATION_GROWTH_OBJECTS + 1,
            ),
            Err(WalletError::Limit)
        ));
        let send_objects = S28Local::MAX_SEND_GENERATIONS * S28Local::GENERATION_GROWTH_OBJECTS;
        assert!(
            check_s28_reserve(0, initial, S28Local::MAX_SEND_GENERATIONS, send_objects).is_ok()
        );
        assert!(matches!(
            check_s28_reserve(0, initial, S28Local::MAX_SEND_GENERATIONS, send_objects - 1),
            Err(WalletError::Limit)
        ));
        // Metadata is role-bounded; the stream counts its actual bytes against
        // the same aggregate cap instead of assuming three 1 MiB objects.
        assert!(
            S28Local::INITIAL_CIPHERTEXT_BYTES
                + S28Local::MAX_PRIVATE_GENERATIONS as u64 * S28Local::GENERATION_GROWTH_BYTES
                <= S28Local::CIPHERTEXT_ANCESTRY_BYTES
        );
        assert_eq!(
            S28Local::INITIAL_CIPHERTEXT_OBJECTS
                + S28Local::MAX_PRIVATE_GENERATIONS as u64 * S28Local::GENERATION_GROWTH_OBJECTS,
            S28Local::MAX_EXPORT_MARKS as u64
        );
        assert!(matches!(
            output.select_capacity(
                PublicationCapacity::S28LocalV1,
                S28Local::MAX_PRIVATE_GENERATIONS as u64
            ),
            Err(WalletError::Limit)
        ));
    }

    fn ciphertext_snapshot_fixture(
        metadata: Vec<u8>,
        wallet: Hash,
        context: Hash,
    ) -> (PathBuf, IndexedStore) {
        let directory = fixture();
        make_dir(&directory.join("objects")).unwrap();
        let store = IndexedStore {
            keyring: directory.clone(),
            directory: directory.clone(),
            identity: x25519::Identity::generate(),
            joint: None,
            native_publication_budget: None,
            local_capacity_installed: None,
            export_snapshot: Some(ExportSelection {
                capacity: Some(PublicationCapacity::S28LocalV1),
                selected_head: b"synthetic private-store unit-test DATA".to_vec(),
                metadata_objects: (0u8..3)
                    .map(|v| {
                        let b = vec![v];
                        (digest(&b), b)
                    })
                    .collect(),
            }),
            export_control: None,
            exact_history_resume: None,
            history_overlay: None,
            maintenance_space: Arc::new(Mutex::new(0)),
            initializing: false,
            staging_source: None,
            staging_parent: None,
            staging_generation: None,
            anchor: Anchor {
                schema: SCHEMA.into(),
                wallet,
                context,
                generation: 0,
                manifest: [0; 32],
            },
            root: None,
            metadata: Zeroizing::new(metadata),
            poisoned: false,
            archive_audit_objects: None,
            work: Work::default(),
            failpoint: None,
            fixture_export_hook: None,
            #[cfg(all(test, feature = "pndr-local-network-candidate"))]
            component_data: None,
        };
        (directory, store)
    }
    #[test]
    fn retained_job_data_roundtrip_after_cutoff_keeps_head_and_refuses_crossed_local_context() {
        // Existing typed public DATA plus genuine age-encrypted private
        // objects. This exercises the actual local writer lock and auxiliary
        // persistence; it grants no native history or financial authority.
        let (public_fixture, original_head, metadata) = large_metadata_fixture();
        let context = JointContext {
            network: [1; 32],
            config: [2; 32],
            genesis: [3; 32],
            profile: [4; 32],
        };
        let wallet = [5; 32];
        let (detached_directory, mut store) =
            ciphertext_snapshot_fixture(Vec::new(), wallet, context_digest(&context).unwrap());
        // Normal reopen requires a private parent for restore-stage checks,
        // and the keyring is separate from the indexed object directory.
        let private_root = fixture();
        let directory = private_root.join("store");
        fs::rename(&detached_directory, &directory).unwrap();
        store.directory = directory.clone();
        store.keyring = directory.clone();
        let prior = store
            .write_object(Object::Manifest {
                generation: 0,
                previous: None,
                root: None,
                metadata: Vec::new(),
            })
            .unwrap();
        store.anchor.generation = 1;
        store.anchor.manifest = store
            .write_object(Object::Manifest {
                generation: 1,
                previous: Some(prior),
                root: None,
                metadata: Vec::new(),
            })
            .unwrap();
        // Detached encrypted DATA uses0600 files; actual JointHead objects are
        // immutable0400. Enroll the fresh fixture in that real storage contract.
        for manifest in [prior, store.anchor.manifest] {
            fs::set_permissions(store.path(manifest), fs::Permissions::from_mode(0o400)).unwrap();
        }
        let private = serde_json::to_vec(&RootedPrivateSelection {
            source_selection_sha: [21; 32],
            manifest_cipher_sha: store.anchor.manifest,
            manifest_cipher_len: fs::metadata(store.path(store.anchor.manifest))
                .unwrap()
                .len(),
            generation: 1,
            wallet,
            context: context.clone(),
            rooted_manifest_commitment: digest(&encode_anchor(&store.anchor).unwrap()),
        })
        .unwrap();
        let old_private = serde_json::to_string(&metadata[0].0).unwrap();
        let new_private = serde_json::to_string(&digest(&private)).unwrap();
        let head = String::from_utf8(original_head)
            .unwrap()
            .replacen(&old_private, &new_private, 1)
            .into_bytes();
        assert!(
            head.windows(new_private.len())
                .any(|bytes| bytes == new_private.as_bytes())
        );
        for (id, bytes) in metadata
            .into_iter()
            .skip(1)
            .chain(std::iter::once((digest(&private), private)))
        {
            let mut file = new_file(&store.path(id)).unwrap();
            file.write_all(&bytes).unwrap();
            file.sync_all().unwrap();
            fs::set_permissions(store.path(id), fs::Permissions::from_mode(0o400)).unwrap();
        }
        let keyring = private_root.join("keyring");
        make_dir(&keyring).unwrap();
        let identity = store.identity.to_string();
        for (name, bytes) in [
            ("identity.txt", identity.expose_secret().as_bytes()),
            ("writer.lock", &[]),
            ("current-head", head.as_slice()),
        ] {
            let mut file = new_file(&keyring.join(name)).unwrap();
            file.write_all(bytes).unwrap();
            file.sync_all().unwrap();
        }
        let mut joint = OpenedJointHead::open(
            &keyring,
            &directory.join("objects"),
            context.clone(),
            wallet,
        )
        .unwrap();
        joint.mark_recovery_guarded().unwrap();
        store.keyring = keyring.clone();
        store.joint = Some(joint);
        let detached = store.export_snapshot.take();
        #[cfg(feature = "pndr-send-candidate")]
        {
            let mut selected = pndr_native::capture_joint(&mut store).unwrap();
            selected.context[0] ^= 1;
            assert!(pndr_native::guarded_archive_reader(&mut store, &selected).is_err());
            selected.context[0] ^= 1;
            let mut reader = pndr_native::guarded_archive_reader(&mut store, &selected).unwrap();
            assert!(matches!(
                reader.check_native_writable(),
                Err(WalletError::Permissions)
            ));
            assert!(matches!(
                reader.transaction(),
                Err(WalletError::Permissions)
            ));
            assert!(matches!(
                reader.export_capacity(),
                Err(WalletError::Permissions)
            ));
            let mut output = ExportStream::count(s28_export_limits());
            assert!(matches!(
                reader.stream_export(&mut output),
                Err(WalletError::Permissions)
            ));
            assert_eq!(output.usage().archive_bytes, 0);
            let manifest = reader.anchor.manifest;
            reader.read_object(manifest).unwrap();
            reader.read_object(manifest).unwrap();
            assert_eq!(reader.archive_audit_work().1, 1);
            let path = store.path(manifest);
            let before = fs::metadata(&path).unwrap();
            let cipher = read_private(&path, MAX_CIPHER).unwrap();
            let mut changed = cipher.clone();
            changed[0] ^= 1;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
            fs::write(&path, &changed).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
            let times = std::fs::FileTimes::new().set_modified(before.modified().unwrap());
            File::open(&path).unwrap().set_times(times).unwrap();
            assert!(matches!(
                reader.read_object(manifest),
                Err(WalletError::Artifact)
            ));
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
            fs::write(&path, &cipher).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
            // Restoring bytes cannot resurrect a completed cache stamp.
            assert!(matches!(
                reader.read_object(manifest),
                Err(WalletError::Artifact)
            ));
            drop(reader);
            assert!(
                pndr_native::capture_joint(&mut store)
                    .unwrap()
                    .same(&selected)
            );
        }
        let record = [91; 32];
        let payload = b"completed exact selected result: encrypted DATA only";
        {
            let _expired = cec_abci::pndr_transport::request_deadline_scope(
                Instant::now() - std::time::Duration::from_secs(1),
            );
            assert!(store.check_native_writable().is_err());
            store.runtime_retained_job_write(record, payload).unwrap();
            assert_eq!(
                store
                    .runtime_retained_job_record(record)
                    .unwrap()
                    .unwrap()
                    .as_slice(),
                payload
            );
        }
        assert_eq!(
            read_private(&keyring.join("current-head"), 4096).unwrap(),
            head
        );
        assert!(
            store
                .job_active_ids(&keyring.join("export-jobs-v1/active"))
                .unwrap()
                .is_empty()
        );
        let ciphertext = read_private(
            &keyring
                .join("export-jobs-v1/records")
                .join(hex::encode(record)),
            MAX_JOB_BYTES,
        )
        .unwrap();
        assert!(ciphertext.starts_with(b"age-encryption.org/v1\n"));
        assert!(
            !ciphertext
                .windows(payload.len())
                .any(|bytes| bytes == payload)
        );
        drop(store);
        let joint = OpenedJointHead::open_guarded(
            &keyring,
            &directory.join("objects"),
            context.clone(),
            wallet,
        )
        .unwrap();
        let mut reopened = IndexedStore::open_joint(&directory, joint).unwrap();
        assert_eq!(
            reopened
                .runtime_retained_job_record(record)
                .unwrap()
                .unwrap()
                .as_slice(),
            payload
        );
        let original_context = reopened.anchor.context;
        reopened.anchor.context[0] ^= 1;
        assert!(
            reopened
                .runtime_retained_job_write([92; 32], payload)
                .is_err()
        );
        reopened.anchor.context = original_context;
        reopened.export_snapshot = detached;
        assert!(
            reopened
                .runtime_retained_job_write([92; 32], payload)
                .is_err()
        );
        reopened.export_snapshot = None;
        reopened.export_control = Some((
            Arc::new(AtomicBool::new(false)),
            Instant::now() + std::time::Duration::from_secs(1),
        ));
        assert!(
            reopened
                .runtime_retained_job_write([92; 32], payload)
                .is_err()
        );
        reopened.export_control = None;
        #[cfg(feature = "pndr-send-candidate")]
        let archive_reader = {
            let selection = pndr_native::capture_joint(&mut reopened).unwrap();
            pndr_native::guarded_archive_reader(&mut reopened, &selection).unwrap()
        };
        let mut crossed = head.clone();
        crossed[0] ^= 1;
        fs::write(keyring.join("current-head"), crossed).unwrap();
        #[cfg(feature = "pndr-send-candidate")]
        {
            // Same final selected-head recheck used by the publication audit.
            assert!(pndr_native::capture_joint(&mut reopened).is_err());
            drop(archive_reader);
        }
        assert!(
            reopened
                .runtime_retained_job_write([92; 32], payload)
                .is_err()
        );
        assert!(
            !keyring
                .join("export-jobs-v1/records")
                .join(hex::encode([92; 32]))
                .exists()
        );
        fs::write(keyring.join("current-head"), &head).unwrap();
        assert_eq!(reopened.work().job_files_written, 0);
        drop(reopened);
        fs::remove_dir_all(private_root).unwrap();
        fs::remove_dir_all(public_fixture).unwrap();
    }
    #[test]
    fn typed_public_source_stream_round_trip_and_incomplete_frames_refuse() {
        use cec_abci::recovery_history::{Kind, Manifest, Object as PublicObject};
        use cec_ledger::page_store::{Budget, Change, Coverage, PageStore};
        let (directory, mut store) = ciphertext_snapshot_fixture(Vec::new(), [1; 32], [2; 32]);
        let context = JointContext {
            network: [1; 32],
            config: [2; 32],
            profile: [3; 32],
            genesis: [4; 32],
        };
        let mut pages = PageStore::open(
            &directory.join("evidence"),
            [9; 32],
            cec_ledger::page_store::Context {
                network: context.network,
                config: context.config,
                profile: context.profile,
                genesis: context.genesis,
            },
            "block_evidence",
            Coverage::DenseU64 { first: 1 },
        )
        .unwrap();
        let evidence = pages
            .apply(
                &pages.empty_root(),
                &[Change::Put(
                    1u64.to_be_bytes().to_vec(),
                    b"structural-DATA-only".to_vec(),
                )],
                Budget::default(),
            )
            .unwrap()
            .encode();
        let mut objects = Vec::new();
        let mut expected = PUBLIC_HISTORY.to_vec();
        expected.extend(2u32.to_le_bytes());
        for (kind, bytes) in [
            (Kind::Block, b"original-public-block".as_slice()),
            (Kind::Commit, b"original-public-commit".as_slice()),
        ] {
            let item = PublicObject {
                kind,
                height: 1,
                length: bytes.len() as u64,
                sha256: digest(bytes),
            };
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o400)
                .open(store.path(item.sha256))
                .unwrap();
            file.write_all(bytes).unwrap();
            file.sync_all().unwrap();
            expected.extend(item.encode());
            expected.extend(bytes);
            objects.push(item);
        }
        let manifest = Manifest {
            context,
            engine_genesis: [5; 32],
            height: 1,
            evidence,
            objects,
        };
        let path = directory.join("public-wire");
        let marker = directory.join("marks");
        make_dir(&marker).unwrap();
        let writer = BudgetedWriter {
            file: new_file(&path).unwrap(),
            budget: maintenance_fixture(&directory),
            observed_path: Some(path.clone()),
            publication: None,
            written: 0,
            materialized_files: 1,
        };
        let mut output = ExportStream::output(writer, marker, s28_export_limits());
        output
            .select_capacity(PublicationCapacity::DposI5LocalV1, 0)
            .unwrap();
        store.stream_public_history(&mut output, &manifest).unwrap();
        let usage = output.usage();
        output.writer.as_ref().unwrap().sync_all().unwrap();
        drop(output);
        assert_eq!(fs::read(&path).unwrap(), expected);
        assert_eq!(usage.archive_bytes, expected.len() as u64);
        assert_eq!(usage.seen_files, 2);
        assert_eq!(usage.ciphertext_ancestry_bytes, 0);
        assert_eq!(usage.stream_sha256, digest(&expected));
        read_public_history(&mut std::io::Cursor::new(&expected), &manifest, None).unwrap();
        let restored = directory.join("restored-public-objects");
        make_dir(&restored).unwrap();
        let budget = maintenance_fixture(&directory);
        assert!(
            read_public_history(
                &mut std::io::Cursor::new(&expected[..expected.len() - 1]),
                &manifest,
                Some((&restored, &budget, None))
            )
            .is_err()
        );
        assert!(
            restored
                .join(hex::encode(manifest.objects[0].sha256))
                .exists()
        );
        assert!(
            !restored
                .join(hex::encode(manifest.objects[1].sha256))
                .exists()
        );
        read_public_history(
            &mut std::io::Cursor::new(&expected),
            &manifest,
            Some((&restored, &budget, None)),
        )
        .unwrap();
        for change in 0..4 {
            let mut altered = expected.clone();
            let last = altered.len() - 1;
            match change {
                0 => {
                    altered.pop();
                }
                1 => altered[last] ^= 1,
                2 => altered[PUBLIC_HISTORY.len() + 4 + 8] ^= 1,
                _ => altered[0] ^= 1,
            }
            assert!(
                read_public_history(&mut std::io::Cursor::new(altered), &manifest, None).is_err()
            );
        }
        let mut missing = manifest.clone();
        missing.objects.pop();
        assert!(missing.validate().is_err());
        let mut over = manifest.clone();
        over.objects[0].length = Kind::Block.limit() + 1;
        assert!(
            store
                .stream_public_history(&mut ExportStream::count(s28_export_limits()), &over)
                .is_err()
        );
        fs::remove_file(store.path(manifest.objects[1].sha256)).unwrap();
        assert!(
            store
                .stream_public_history(&mut ExportStream::count(s28_export_limits()), &manifest)
                .is_err()
        );
        fs::remove_dir_all(directory).unwrap();
    }
    /// Actual encrypted record/tree reader, with DATA-only export context and
    /// no Joint writer. It creates no financial history or replay capability.
    #[cfg(feature = "pndr-send-candidate")]
    pub(crate) fn workflow_audit_snapshot(
        metadata: Vec<u8>,
        wallet: Hash,
        context: Hash,
        mut rows: Vec<(Vec<u8>, Vec<u8>)>,
    ) -> (PathBuf, IndexedStore) {
        let (directory, mut store) = ciphertext_snapshot_fixture(metadata, wallet, context);
        rows.sort_by(|a, b| a.0.cmp(&b.0));
        assert!(!rows.is_empty() && rows.len() <= 8192);
        assert!(rows.windows(2).all(|pair| pair[0].0 != pair[1].0));
        let mut leaf_rows = Vec::new();
        for (key, value) in rows {
            let record = store
                .write_object(Object::Record {
                    key: key.clone(),
                    value,
                })
                .unwrap();
            leaf_rows.push(Row { key, record });
        }
        let mut level = leaf_rows
            .chunks(FANOUT)
            .map(|rows| {
                store
                    .write_page(Object::Leaf {
                        rows: rows.to_vec(),
                    })
                    .unwrap()
            })
            .collect::<Vec<_>>();
        while level.len() > 1 {
            level = level
                .chunks(FANOUT)
                .map(|children| {
                    store
                        .write_page(Object::Branch {
                            children: children.to_vec(),
                        })
                        .unwrap()
                })
                .collect();
        }
        let root = level.pop().unwrap();
        store.anchor.manifest = store
            .write_object(Object::Manifest {
                generation: 0,
                previous: None,
                root: Some(root.clone()),
                metadata: store.metadata.to_vec(),
            })
            .unwrap();
        store.root = Some(root);
        (directory, store)
    }

    #[cfg(feature = "pndr-send-candidate")]
    pub(crate) fn send_audit_frozen_snapshot(reader: IndexedStore) -> FrozenExport {
        assert!(reader.joint.is_none() && reader.history_overlay.is_none());
        let selected = &reader.export_snapshot.as_ref().unwrap().selected_head;
        FrozenExport {
            selection_hash: digest(selected),
            reader,
        }
    }

    #[test]
    fn recovered_runtime_census_checks_encrypted_records_active_markers_and_complete_directories() {
        // Component encrypted scanner only: the production public entry still
        // requires its real current writer before reaching these exact readers.
        for case in 0..7 {
            let (directory, mut store) = workflow_audit_snapshot(
                vec![1],
                [2; 32],
                [3; 32],
                vec![(b"p/component-record".to_vec(), vec![4])],
            );
            let base = directory.join("export-jobs-v1");
            make_dir(&base).unwrap();
            let records = base.join("records");
            make_dir(&records).unwrap();
            let active = base.join("active");
            make_dir(&active).unwrap();
            let policy = [5; 32];
            let envelope = JobEnvelope {
                schema: JOB_SCHEMA.into(),
                wallet: store.anchor.wallet,
                context: store.anchor.context,
                id: policy,
                payload: b"exact inactive owner policy".to_vec(),
            };
            let plaintext = serde_json::to_vec(&envelope).unwrap();
            let encrypted = age::encrypt(&store.identity.to_public(), &plaintext).unwrap();
            write_new(&records.join(hex::encode(policy)), &encrypted).unwrap();
            let before = fs::read(records.join(hex::encode(policy))).unwrap();
            match case {
                0 => (),
                1 => write_new(&records.join(hex::encode([6; 32])), &encrypted).unwrap(),
                2 => write_new(&active.join(hex::encode([6; 32])), &[1]).unwrap(),
                3 => fs::remove_dir(&active).unwrap(),
                4 => {
                    fs::remove_file(records.join(hex::encode(policy))).unwrap();
                    fs::remove_dir(&records).unwrap();
                }
                5 => write_new(&base.join("unrecognized-job"), &[1]).unwrap(),
                _ => {
                    fs::write(records.join(hex::encode(policy)), b"not an age envelope").unwrap();
                }
            }
            let observed = store.recovered_runtime_inventory_at(policy, &records, &active);
            if case == 0 {
                let digest = observed.unwrap();
                assert_eq!(
                    digest,
                    store
                        .recovered_runtime_inventory_at(policy, &records, &active)
                        .unwrap()
                );
            } else {
                assert!(observed.is_err(), "case {case}");
            }
            if case != 4 && case != 6 {
                assert_eq!(before, fs::read(records.join(hex::encode(policy))).unwrap());
            }
            drop(store);
            fs::remove_dir_all(directory).unwrap();
        }
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    #[test]
    fn b04_recovered_runtime_census_accepts_only_exact_inactive_original_annotations() {
        // Encrypted record/envelope census, not a proof or admission fixture.
        // The full owning B04 audit independently verifies real candidate proofs.
        for case in 0..7 {
            let (directory, mut store) = workflow_audit_snapshot(
                vec![1],
                [2; 32],
                [3; 32],
                vec![(b"p/component-record".to_vec(), vec![4])],
            );
            let base = directory.join("export-jobs-v1");
            make_dir(&base).unwrap();
            let records = base.join("records");
            make_dir(&records).unwrap();
            let active = base.join("active");
            make_dir(&active).unwrap();
            let policy = [5; 32];
            let proof = [6; 32];
            let candidate = b"selected original candidate bytes";
            let expected =
                crate::dpos_owner::B04InactiveRuntimeCensus::test_records(&[(proof, candidate)]);
            let write = |id, bytes: &[u8]| {
                let envelope = JobEnvelope {
                    schema: JOB_SCHEMA.into(),
                    wallet: store.anchor.wallet,
                    context: store.anchor.context,
                    id,
                    payload: bytes.to_vec(),
                };
                let encrypted = age::encrypt(
                    &store.identity.to_public(),
                    &serde_json::to_vec(&envelope).unwrap(),
                )
                .unwrap();
                write_new(&records.join(hex::encode(id)), &encrypted).unwrap();
            };
            // Create in opposite order; the digest still uses sorted IDs.
            write(proof, candidate);
            write(policy, b"exact inactive owner policy");
            let before = fs::read(records.join(hex::encode(proof))).unwrap();
            match case {
                0 => (),
                1 => {
                    fs::remove_file(records.join(hex::encode(proof))).unwrap();
                    write(proof, b"altered candidate");
                }
                2 => write([7; 32], b"orphan original"),
                3 => write_new(&active.join(hex::encode(proof)), &[1]).unwrap(),
                4 => fs::remove_file(records.join(hex::encode(proof))).unwrap(),
                5 => write_new(&base.join("unrecognized-job"), &[1]).unwrap(),
                _ => {
                    fs::remove_file(records.join(hex::encode(proof))).unwrap();
                    write_new(&records.join(hex::encode(proof)), b"not an age envelope").unwrap();
                }
            }
            if case == 0 {
                // The shared payload primitive used by the bounded batch keeps
                // the same exact encrypted envelope/anchor validation.
                assert_eq!(
                    store
                        .runtime_job_payload_at(&records, proof)
                        .unwrap()
                        .unwrap()
                        .as_slice(),
                    candidate,
                );
                // Historical admission remains policy-only for the same data.
                assert!(
                    store
                        .recovered_runtime_inventory_at(policy, &records, &active)
                        .is_err()
                );
                let digest = store
                    .recovered_b04_runtime_inventory_at(policy, &expected, &records, &active)
                    .unwrap();
                assert_eq!(
                    digest,
                    store
                        .recovered_b04_runtime_inventory_at(policy, &expected, &records, &active)
                        .unwrap()
                );
                // A changed expected record set cannot treat an existing proof as absent.
                let empty = crate::dpos_owner::B04InactiveRuntimeCensus::test_records(&[]);
                assert!(
                    store
                        .recovered_b04_runtime_inventory_at(policy, &empty, &records, &active)
                        .is_err()
                );
            } else {
                assert!(
                    store
                        .recovered_b04_runtime_inventory_at(policy, &expected, &records, &active)
                        .is_err(),
                    "case {case}"
                );
            }
            if matches!(case, 0 | 2 | 3 | 5) {
                assert_eq!(before, fs::read(records.join(hex::encode(proof))).unwrap());
            }
            drop(store);
            fs::remove_dir_all(directory).unwrap();
        }
    }

    #[test]
    fn unselected_private_store_cannot_infer_publication_export_capacity() {
        let (directory, mut store) = ciphertext_snapshot_fixture(Vec::new(), [1; 32], [2; 32]);
        assert_eq!(
            store.export_capacity().unwrap(),
            PublicationCapacity::S28LocalV1
        );
        store.export_snapshot = None;
        assert!(matches!(
            store.export_capacity(),
            Err(WalletError::NotSynchronized)
        ));
        // The outer live-head guard refuses even before export-capacity lookup.
        assert!(matches!(
            store.prepare_export(),
            Err(WalletError::Permissions)
        ));
        assert!(store.local_capacity_installed.is_none());
        assert_eq!(store.anchor.generation, 0);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn current_row_audit_refuses_bitrot_and_missing_referenced_ciphertext() {
        // Physical encrypted-row integrity only: this DATA snapshot grants no
        // provider currentness, selected-wallet or financial authority.
        let (directory, mut store) = ciphertext_snapshot_fixture(Vec::new(), [1; 32], [2; 32]);
        let key = b"p/current-row".to_vec();
        let record = store
            .write_object(Object::Record {
                key: key.clone(),
                value: b"actual encrypted row".to_vec(),
            })
            .unwrap();
        let leaf = store
            .write_object(Object::Leaf {
                rows: vec![Row {
                    key: key.clone(),
                    record,
                }],
            })
            .unwrap();
        let root = Reference {
            hash: leaf,
            min: key.clone(),
            max: key,
            count: 1,
        };
        let manifest = store
            .write_object(Object::Manifest {
                generation: 0,
                previous: None,
                root: Some(root.clone()),
                metadata: Vec::new(),
            })
            .unwrap();
        store.anchor.manifest = manifest;
        store.root = Some(root.clone());
        let anchor = encode_anchor(&store.anchor).unwrap();
        let manifest_bytes = fs::read(store.path(manifest)).unwrap();
        let leaf_bytes = fs::read(store.path(leaf)).unwrap();
        let record_path = store.path(record);
        let valid = fs::read(&record_path).unwrap();
        // Keep the audited object mode immutable even during deliberate bitrot.
        let mut damaged_file = OpenOptions::new().write(true).open(&record_path).unwrap();
        for hash in [record, leaf, manifest] {
            fs::set_permissions(store.path(hash), fs::Permissions::from_mode(0o400)).unwrap();
        }
        assert_eq!(store.audit().unwrap(), 1);

        let mut damaged = valid.clone();
        *damaged.last_mut().unwrap() ^= 1;
        damaged_file.write_all(&damaged).unwrap();
        damaged_file.sync_all().unwrap();
        assert_eq!(fs::metadata(&record_path).unwrap().mode() & 0o777, 0o400);
        assert!(matches!(store.audit(), Err(WalletError::Artifact)));

        damaged_file.seek(SeekFrom::Start(0)).unwrap();
        damaged_file.write_all(&valid).unwrap();
        damaged_file.sync_all().unwrap();
        drop(damaged_file);
        assert_eq!(store.audit().unwrap(), 1);
        fs::remove_file(&record_path).unwrap();
        assert!(matches!(store.audit(), Err(WalletError::Io)));

        assert_eq!(fs::read(store.path(manifest)).unwrap(), manifest_bytes);
        assert_eq!(fs::read(store.path(leaf)).unwrap(), leaf_bytes);
        assert_eq!(encode_anchor(&store.anchor).unwrap(), anchor);
        assert_eq!(store.root.as_ref(), Some(&root));
        drop(store);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn s28_real_ciphertext_walker_retains_replaced_roots_and_deduplicates() {
        let (directory, mut store) = ciphertext_snapshot_fixture(Vec::new(), [1; 32], [2; 32]);
        let mut previous = None;
        let mut expected_objects = BTreeSet::new();
        for generation in 0..2 {
            let key = b"p/same-key".to_vec();
            let record = store
                .write_object(Object::Record {
                    key: key.clone(),
                    value: vec![generation as u8; 256],
                })
                .unwrap();
            let leaf = store
                .write_object(Object::Leaf {
                    rows: vec![Row {
                        key: key.clone(),
                        record,
                    }],
                })
                .unwrap();
            let root = Reference {
                hash: leaf,
                min: key.clone(),
                max: key,
                count: 1,
            };
            let manifest = store
                .write_object(Object::Manifest {
                    generation,
                    previous,
                    root: Some(root.clone()),
                    metadata: Vec::new(),
                })
                .unwrap();
            expected_objects.extend([record, leaf, manifest]);
            store.anchor.generation = generation;
            store.anchor.manifest = manifest;
            store.root = Some(root);
            previous = Some(manifest);
        }
        let mut output = ExportStream::count(s28_export_limits());
        output
            .select_capacity(store.export_capacity().unwrap(), store.anchor.generation)
            .unwrap();
        store.stream_export_ancestry(&mut output).unwrap();
        let usage = output.usage();
        let seen = output.seen;
        assert_eq!(store.count(), 1);
        assert_eq!(seen, expected_objects);
        assert_eq!(usage.seen_files, 6);
        let framed = seen
            .iter()
            .map(|h| store.read_cipher(*h).unwrap().len() as u64 + 36)
            .sum::<u64>();
        assert_eq!(usage.ciphertext_ancestry_bytes, framed);
        store.audit_s28_retained_growth().unwrap();
        // Reusing the exact old root in generation two must not recount its
        // record/leaf; every immutable manifest remains a distinct frame.
        let manifest = store
            .write_object(Object::Manifest {
                generation: 2,
                previous,
                root: store.root.clone(),
                metadata: Vec::new(),
            })
            .unwrap();
        store.anchor.generation = 2;
        store.anchor.manifest = manifest;
        let mut output = ExportStream::count(s28_export_limits());
        output
            .select_capacity(store.export_capacity().unwrap(), store.anchor.generation)
            .unwrap();
        store.stream_export_ancestry(&mut output).unwrap();
        let next = output.usage();
        assert_eq!(next.seen_files, 7);
        assert_eq!(
            next.ciphertext_ancestry_bytes - framed,
            store.read_cipher(manifest).unwrap().len() as u64 + 36
        );
        fs::remove_dir_all(directory).unwrap();
    }
    fn fixture() -> PathBuf {
        let root = std::env::temp_dir().join(format!("cec-llwr-store-{}", random_name().unwrap()));
        make_dir(&root).unwrap();
        root
    }
    fn maintenance_fixture(root: &Path) -> MaintenanceBudget {
        let dev = fs::metadata(root).unwrap().dev();
        MaintenanceBudget {
            requirement: Arc::new(Mutex::new(0)),
            protected_devices: [dev, dev],
            control: None,
        }
    }
    struct InterruptedFrame {
        bytes: std::io::Cursor<Vec<u8>>,
        calls: usize,
        cancel: Option<Arc<AtomicBool>>,
    }
    impl Read for InterruptedFrame {
        fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
            self.calls += 1;
            if self.calls == 2 {
                if let Some(cancel) = &self.cancel {
                    cancel.store(true, Ordering::Release);
                } else {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "FIXTURE_TRUNCATED_FRAME",
                    ));
                }
            }
            self.bytes.read(output)
        }
    }

    #[test]
    fn public_restore_publisher_refuses_before_stage_or_object_path() {
        let root = fixture();
        let budget = maintenance_fixture(&root);
        let bytes = b"public synthetic restore frame";
        let refuse: cec_ledger::page_store::PublicationBudget = Arc::new(|_, _| Err(()));
        let target = root.join("stage.age");
        assert!(matches!(
            publish_restore_stage_budgeted(&root, &target, bytes, &budget, Some(&refuse)),
            Err(WalletError::Limit)
        ));
        assert!(matches!(
            publish_restore_object_budgeted(
                &root,
                digest(bytes),
                &mut std::io::Cursor::new(bytes),
                bytes.len() as u64,
                &budget,
                Some(&refuse)
            ),
            Err(WalletError::Limit)
        ));
        assert_eq!(fs::read_dir(&root).unwrap().count(), 0);
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn public_restore_stream_failure_retains_partial_and_alias_reuse_has_no_new_charge() {
        type Event = (u8, i64, i64);
        struct Permit(Arc<Mutex<Vec<Event>>>);
        impl cec_ledger::page_store::PublicationPermit for Permit {
            fn materialized(&self, bytes: i64, files: i64) -> std::result::Result<(), ()> {
                self.0.lock().unwrap().push((1, bytes, files));
                Ok(())
            }
            fn published(self: Box<Self>) -> std::result::Result<(), ()> {
                self.0.lock().unwrap().push((2, 0, 0));
                Ok(())
            }
        }
        let root = fixture();
        let budget = maintenance_fixture(&root);
        let bytes = vec![19; MAINTENANCE_QUANTUM * 3 + 11];
        let hash = digest(&bytes);
        let events = Arc::new(Mutex::new(Vec::<Event>::new()));
        let retained_events = events.clone();
        let publication: cec_ledger::page_store::PublicationBudget = Arc::new(move |_, growth| {
            assert_eq!(growth.retained_bytes, growth.bytes as i64);
            assert_eq!((growth.files, growth.retained_files), (2, 2));
            retained_events
                .lock()
                .unwrap()
                .push((0, growth.bytes as i64, growth.files as i64));
            Ok(Box::new(Permit(retained_events.clone())))
        });
        let mut interrupted = InterruptedFrame {
            bytes: std::io::Cursor::new(bytes.clone()),
            calls: 0,
            cancel: None,
        };
        assert!(
            publish_restore_object_budgeted(
                &root,
                hash,
                &mut interrupted,
                bytes.len() as u64,
                &budget,
                Some(&publication)
            )
            .is_err()
        );
        assert!(!root.join(hex::encode(hash)).exists());
        let partials: Vec<_> = fs::read_dir(&root)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        assert_eq!(partials.len(), 1);
        assert!(fs::metadata(&partials[0]).unwrap().len() > 0);
        assert!(events.lock().unwrap().iter().all(|e| e.0 != 2));
        publish_restore_object_budgeted(
            &root,
            hash,
            &mut std::io::Cursor::new(&bytes),
            bytes.len() as u64,
            &budget,
            Some(&publication),
        )
        .unwrap();
        let events_before_reuse = events.lock().unwrap().clone();
        let final_path = root.join(hex::encode(hash));
        let final_inode = fs::metadata(&final_path).unwrap().ino();
        assert!(fs::read_dir(&root).unwrap().any(|e| {
            let path = e.unwrap().path();
            path != final_path && fs::metadata(path).unwrap().ino() == final_inode
        }));
        assert_eq!(events_before_reuse.iter().filter(|e| e.0 == 0).count(), 2);
        assert_eq!(events_before_reuse.iter().filter(|e| e.0 == 2).count(), 1);
        assert!(events_before_reuse.contains(&(1, (bytes.len() * 2) as i64, 2)));
        let refuse: cec_ledger::page_store::PublicationBudget = Arc::new(|_, _| Err(()));
        publish_restore_object_budgeted(
            &root,
            hash,
            &mut std::io::Cursor::new(&bytes),
            bytes.len() as u64,
            &budget,
            Some(&refuse),
        )
        .unwrap();
        assert_eq!(*events.lock().unwrap(), events_before_reuse);
        assert_eq!(fs::metadata(final_path).unwrap().ino(), final_inode);
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn maintenance_restore_truncated_frame_resumes_same_destination_without_overwrite() {
        let root = fixture();
        let objects = root.join("objects");
        make_dir(&objects).unwrap();
        let budget = maintenance_fixture(&root);
        let bytes = vec![29u8; MAINTENANCE_QUANTUM * 3 + 17];
        let hash = digest(&bytes);
        let mut interrupted = InterruptedFrame {
            bytes: std::io::Cursor::new(bytes.clone()),
            calls: 0,
            cancel: None,
        };
        assert!(
            publish_restore_object(
                &objects,
                hash,
                &mut interrupted,
                bytes.len() as u64,
                &budget
            )
            .is_err()
        );
        assert!(!objects.join(hex::encode(hash)).exists());
        assert!(fs::read_dir(&objects).unwrap().any(|entry| {
            entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .ends_with(".partial")
        }));
        publish_restore_object(
            &objects,
            hash,
            &mut std::io::Cursor::new(&bytes),
            bytes.len() as u64,
            &budget,
        )
        .unwrap();
        let final_path = objects.join(hex::encode(hash));
        let inode = fs::metadata(&final_path).unwrap().ino();
        assert_eq!(fs::metadata(&final_path).unwrap().mode() & 0o777, 0o400);
        publish_restore_object(
            &objects,
            hash,
            &mut std::io::Cursor::new(&bytes),
            bytes.len() as u64,
            &budget,
        )
        .unwrap();
        assert_eq!(fs::metadata(&final_path).unwrap().ino(), inode);
        let mut changed = bytes.clone();
        changed[MAINTENANCE_QUANTUM + 3] ^= 1;
        assert!(matches!(
            publish_restore_object(
                &objects,
                hash,
                &mut std::io::Cursor::new(changed),
                bytes.len() as u64,
                &budget
            ),
            Err(WalletError::Artifact)
        ));
        assert_eq!(fs::read(&final_path).unwrap(), bytes);
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn maintenance_restore_cancelled_frame_retains_partial_and_resumes_exact_source() {
        let root = fixture();
        let objects = root.join("objects");
        make_dir(&objects).unwrap();
        let mut budget = maintenance_fixture(&root);
        let cancel = Arc::new(AtomicBool::new(false));
        budget.control = Some((
            cancel.clone(),
            Instant::now() + std::time::Duration::from_secs(30),
        ));
        let bytes = vec![37u8; MAINTENANCE_QUANTUM * 3];
        let hash = digest(&bytes);
        let mut interrupted = InterruptedFrame {
            bytes: std::io::Cursor::new(bytes.clone()),
            calls: 0,
            cancel: Some(cancel.clone()),
        };
        assert!(
            publish_restore_object(
                &objects,
                hash,
                &mut interrupted,
                bytes.len() as u64,
                &budget
            )
            .is_err()
        );
        assert!(!objects.join(hex::encode(hash)).exists());
        cancel.store(false, Ordering::Release);
        publish_restore_object(
            &objects,
            hash,
            &mut std::io::Cursor::new(&bytes),
            bytes.len() as u64,
            &budget,
        )
        .unwrap();
        assert_eq!(fs::read(objects.join(hex::encode(hash))).unwrap(), bytes);
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn maintenance_restore_encrypted_resume_stage_refuses_changed_archive_or_head() {
        let root = fixture();
        let budget = maintenance_fixture(&root);
        let identity = x25519::Identity::generate();
        let mut stage = RestoreStage {
            version: 1,
            selected_head_sha: [2; 32],
            archive_sha: [3; 32],
            archive_length: 512,
            wallet: [4; 32],
            context: [5; 32],
            destination: root.join("restored"),
        };
        let raw = Zeroizing::new(serde_json::to_vec(&stage).unwrap());
        let cipher = age::encrypt(&identity.to_public(), &raw).unwrap();
        let path = root.join(RESTORE_STAGE);
        publish_restore_stage(&root, &path, &cipher, &budget).unwrap();
        verify_restore_stage(&path, &identity, &stage).unwrap();
        stage.archive_sha[0] ^= 1;
        assert!(matches!(
            verify_restore_stage(&path, &identity, &stage),
            Err(WalletError::JournalRollback)
        ));
        stage.archive_sha[0] ^= 1;
        stage.selected_head_sha[0] ^= 1;
        assert!(matches!(
            verify_restore_stage(&path, &identity, &stage),
            Err(WalletError::JournalRollback)
        ));
        stage.selected_head_sha[0] ^= 1;
        stage.destination = root.join("foreign");
        assert!(matches!(
            verify_restore_stage(&path, &identity, &stage),
            Err(WalletError::JournalRollback)
        ));
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn maintenance_frozen_budget_observes_live_raise_and_quantum_bound() {
        let root = fixture();
        let budget = maintenance_fixture(&root);
        let inherited = budget.clone();
        let file = new_file(&root.join("backup.partial")).unwrap();
        let mut writer = BudgetedWriter {
            file,
            budget: inherited,
            observed_path: Some(root.join("backup.partial")),
            publication: None,
            written: 0,
            materialized_files: 1,
        };
        let payload = vec![7u8; MAINTENANCE_QUANTUM * 2];
        assert_eq!(writer.write(&payload).unwrap(), MAINTENANCE_QUANTUM);
        *budget.requirement.lock().unwrap() = u64::MAX;
        assert!(writer.write(&payload).is_err());
        assert_eq!(
            writer.file.metadata().unwrap().len(),
            MAINTENANCE_QUANTUM as u64
        );
        drop(writer);
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn injected_writer_lock_io_errors_are_not_contention() {
        // These are injected classification cases, not observed OS failures.
        for errno in [libc::ENOLCK, libc::EIO, libc::EINTR, libc::EBADF] {
            assert!(
                matches!(
                    writer_lock_error(std::fs::TryLockError::Error(
                        std::io::Error::from_raw_os_error(errno)
                    )),
                    WalletError::Io
                ),
                "INJECTED_IO_ERROR_CLASSIFICATION"
            );
        }
        assert!(
            matches!(
                writer_lock_error(std::fs::TryLockError::Error(std::io::Error::from(
                    std::io::ErrorKind::Unsupported
                ))),
                WalletError::Io
            ),
            "INJECTED_UNSUPPORTED_CLASSIFICATION"
        );
        assert!(
            matches!(
                writer_lock_error(std::fs::TryLockError::WouldBlock),
                WalletError::Busy
            ),
            "CONTENTION_CLASSIFICATION"
        );
    }
    #[test]
    fn public_export_future_capture_rejects_missing_grandparent_and_malformed_paths() {
        let root = fixture();
        for path in [
            root.join("missing-grandparent/capture/native.age"),
            root.join("capture/../capture/native.age"),
            root.join("capture/./native.age"),
            PathBuf::from(format!("{}//capture/native.age", root.display())),
            PathBuf::from("relative/capture/native.age"),
        ] {
            assert!(ExportParentBinding::prepare(&path).is_err());
        }
        assert_eq!(fs::read_dir(&root).unwrap().count(), 0);
        let anchor = root.join("anchor");
        make_dir(&anchor).unwrap();
        fs::set_permissions(&anchor, fs::Permissions::from_mode(0o750)).unwrap();
        assert!(ExportParentBinding::prepare(&anchor.join("future/native.age")).is_err());
        fs::set_permissions(&anchor, fs::Permissions::from_mode(0o700)).unwrap();
        let alias = root.join("alias");
        std::os::unix::fs::symlink(&anchor, &alias).unwrap();
        assert!(ExportParentBinding::prepare(&alias.join("native.age")).is_err());
        assert!(ExportParentBinding::prepare(&alias.join("future/native.age")).is_err());
        assert!(!anchor.join("future").exists());
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn public_export_capture_binding_rejects_anchor_replacement_and_parent_symlink() {
        let root = fixture();
        let anchor = root.join("anchor");
        make_dir(&anchor).unwrap();
        let parent = anchor.join("capture");
        let binding = ExportParentBinding::prepare(&parent.join("native.age")).unwrap();
        make_dir(&parent).unwrap();
        binding.check_current().unwrap();
        fs::rename(&anchor, root.join("retained-original-anchor")).unwrap();
        make_dir(&anchor).unwrap();
        make_dir(&parent).unwrap();
        assert!(binding.check_current().is_err());
        // Existing-parent plans bind the original inode too.
        let existing = ExportParentBinding::prepare(&parent.join("native.age")).unwrap();
        assert!(!existing.future);
        existing.check_current().unwrap();
        fs::rename(&parent, anchor.join("retained-original-parent")).unwrap();
        std::os::unix::fs::symlink(anchor.join("retained-original-parent"), &parent).unwrap();
        assert!(existing.check_current().is_err());
        fs::remove_dir_all(root).unwrap();
    }
}

pub(crate) fn joint_error(error: cec_abci::joint_head::Error) -> WalletError {
    use cec_abci::joint_head::Error;
    match error {
        Error::Busy => WalletError::Busy,
        Error::Permissions => WalletError::Permissions,
        Error::Foreign => WalletError::Network,
        Error::Stale => WalletError::JournalRollback,
        Error::Poisoned => WalletError::PersistenceUncertain,
        Error::Limit => WalletError::Limit,
        Error::Io => WalletError::Io,
        _ => WalletError::Artifact,
    }
}
fn validate_initialization_stage(
    stage: &InitializationStage,
    source: Hash,
    anchor: &Anchor,
) -> Result<()> {
    if stage.version != 1
        || stage.source_selection != source
        || stage.anchor.schema != SCHEMA
        || stage.anchor.wallet != anchor.wallet
        || stage.anchor.context != anchor.context
        || stage.anchor.generation != 0
        || stage.anchor.manifest == [0; 32]
    {
        return Err(WalletError::JournalRollback);
    }
    Ok(())
}

fn manifest_parts(
    object: Object,
    expected_generation: u64,
) -> Result<(Option<Reference>, Vec<u8>)> {
    match object {
        Object::Manifest {
            generation,
            previous,
            root,
            metadata,
        } if generation == expected_generation
            && (generation == 0) == previous.is_none()
            && metadata.len() <= MAX_METADATA =>
        {
            Ok((root, metadata))
        }
        _ => Err(WalletError::Artifact),
    }
}

fn decode_envelope(
    identity: &x25519::Identity,
    anchor: &Anchor,
    ciphertext: &[u8],
) -> Result<(Object, u64)> {
    let decryptor =
        age::Decryptor::new_buffered(ciphertext).map_err(|_| WalletError::Encryption)?;
    let mut reader = decryptor
        .decrypt(std::iter::once(identity as &dyn age::Identity))
        .map_err(|_| WalletError::Encryption)?;
    let mut raw = Zeroizing::new(Vec::new());
    (&mut reader)
        .take((MAX_OBJECT + 1) as u64)
        .read_to_end(&mut raw)
        .map_err(|_| WalletError::Encryption)?;
    drop(reader);
    if raw.len() > MAX_OBJECT {
        return Err(WalletError::Limit);
    }
    let envelope: Envelope = serde_json::from_slice(&raw).map_err(|_| WalletError::Artifact)?;
    if envelope.schema != SCHEMA
        || envelope.wallet != anchor.wallet
        || envelope.context != anchor.context
    {
        return Err(WalletError::Artifact);
    }
    Ok((envelope.object, raw.len() as u64))
}

fn context_digest(context: &JointContext) -> Result<Hash> {
    let raw = serde_json::to_vec(context).map_err(|_| WalletError::Artifact)?;
    Ok(digest(&raw))
}
fn established_identity(head: &OpenedJointHead) -> Result<x25519::Identity> {
    head.with_identity_reader(parse_identity_reader)
        .map_err(joint_error)
}
fn parse_identity_reader(file: &mut dyn Read) -> cec_abci::joint_head::Result<x25519::Identity> {
    let mut raw = Zeroizing::new(Vec::new());
    file.take(257)
        .read_to_end(&mut raw)
        .map_err(|_| cec_abci::joint_head::Error::Io)?;
    if raw.is_empty() || raw.len() > 256 {
        return Err(cec_abci::joint_head::Error::Corrupt);
    }
    std::str::from_utf8(&raw)
        .map_err(|_| cec_abci::joint_head::Error::Corrupt)?
        .parse()
        .map_err(|_| cec_abci::joint_head::Error::Corrupt)
}

/// Exact retained S01B source observation after fencing. It grants no writer,
/// current-authority status, replay completion, or publication capability.
#[cfg(all(test, feature = "pndr-local-network-candidate"))]
impl IndexedStore {
    pub(crate) fn s01b_retained_source_data(
        directory: &Path,
        keyring: &Path,
        context: JointContext,
        wallet: Hash,
        identity: &x25519::Identity,
    ) -> Result<(Self, File, u64)> {
        use std::os::fd::AsRawFd;
        let owner = Path::new(cec_core::pndr_wallet_s01b_binding::OWNER_ROOT);
        if directory != owner.join("wallet/indexed-objects-v2") || keyring != owner.join("keyring")
        {
            return Err(WalletError::Permissions);
        }
        for path in [directory, keyring, &directory.join("objects")] {
            private_dir(path)?;
            if path.canonicalize().map_err(|_| WalletError::Io)? != path {
                return Err(WalletError::Permissions);
            }
        }
        let lock_path = keyring.join("writer.lock");
        let lock = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(&lock_path)
            .map_err(|_| WalletError::Io)?;
        let lock_before = lock.metadata().map_err(|_| WalletError::Io)?;
        let valid_private = |m: &fs::Metadata| {
            m.is_file()
                && m.nlink() == 1
                && m.uid() == unsafe { libc::geteuid() }
                && m.mode() & 0o7777 == 0o600
        };
        if !valid_private(&lock_before) {
            return Err(WalletError::Permissions);
        }
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) } != 0 {
            return Err(WalletError::Busy);
        }
        let head_path = keyring.join("current-head");
        let mut head_file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(&head_path)
            .map_err(|_| WalletError::Io)?;
        let head_before = head_file.metadata().map_err(|_| WalletError::Io)?;
        if !valid_private(&head_before) || head_before.len() == 0 || head_before.len() > 4096 {
            return Err(WalletError::Permissions);
        }
        let mut selected = Vec::new();
        (&mut head_file)
            .take(4097)
            .read_to_end(&mut selected)
            .map_err(|_| WalletError::Io)?;
        if selected.len() != head_before.len() as usize {
            return Err(WalletError::JournalRollback);
        }
        let mut layout = ArchiveMetadataLayout::new(&selected).map_err(joint_error)?;
        let mut metadata_objects = Vec::with_capacity(ArchiveMetadataLayout::FRAMES);
        for index in 0..ArchiveMetadataLayout::FRAMES {
            let frame = layout.frame(index).map_err(joint_error)?;
            let mut file = open_readonly_object(
                &directory.join("objects").join(hex::encode(frame.sha256)),
                frame.max_bytes as u64,
            )?;
            let mut raw = Vec::new();
            (&mut file)
                .take(frame.max_bytes as u64 + 1)
                .read_to_end(&mut raw)
                .map_err(|_| WalletError::Io)?;
            layout
                .accept(index, frame.sha256, &raw)
                .map_err(joint_error)?;
            metadata_objects.push((frame.sha256, raw));
        }
        let height = layout.history().map_err(joint_error)?.height;
        let private = cec_abci::joint_head::validate_rooted_private_data(
            &selected,
            &metadata_objects[0].1,
            &context,
            wallet,
        )
        .map_err(joint_error)?;
        let mut reader = Self {
            directory: directory.to_owned(),
            keyring: keyring.to_owned(),
            identity: identity.clone(),
            joint: None,
            native_publication_budget: None,
            local_capacity_installed: None,
            export_snapshot: Some(ExportSelection {
                capacity: Some(PublicationCapacity::DposI5LocalV1),
                selected_head: selected.clone(),
                metadata_objects,
            }),
            export_control: None,
            exact_history_resume: None,
            history_overlay: None,
            maintenance_space: Arc::new(Mutex::new(0)),
            initializing: false,
            staging_source: None,
            staging_parent: None,
            staging_generation: None,
            anchor: Anchor {
                schema: SCHEMA.into(),
                wallet,
                context: context_digest(&context)?,
                generation: private.generation,
                manifest: private.manifest_cipher_sha,
            },
            root: None,
            metadata: Zeroizing::new(Vec::new()),
            poisoned: false,
            archive_audit_objects: None,
            work: Work::default(),
            failpoint: None,
            fixture_export_hook: None,
            component_data: None,
        };
        if private.rooted_manifest_commitment != digest(&encode_anchor(&reader.anchor)?)
            || reader.read_cipher(private.manifest_cipher_sha)?.len() as u64
                != private.manifest_cipher_len
        {
            return Err(WalletError::JournalRollback);
        }
        reader.load_joint_manifest()?;
        let reader = crate::wallet_store::WalletStore::audit_publication_candidate(
            reader, &context, wallet,
        )?;
        let lock_after = fs::symlink_metadata(&lock_path).map_err(|_| WalletError::Io)?;
        let head_after = fs::symlink_metadata(&head_path).map_err(|_| WalletError::Io)?;
        if !valid_private(&lock_after)
            || !valid_private(&head_after)
            || lock_after.dev() != lock_before.dev()
            || lock_after.ino() != lock_before.ino()
            || head_after.dev() != head_before.dev()
            || head_after.ino() != head_before.ino()
            || read_private(&head_path, 4096)? != selected
        {
            return Err(WalletError::JournalRollback);
        }
        Ok((reader, lock, height))
    }

    pub(crate) fn s01b_source_policy(&self, id: Hash) -> Result<Zeroizing<Vec<u8>>> {
        let owner = Path::new(cec_core::pndr_wallet_s01b_binding::OWNER_ROOT);
        if self.directory != owner.join("wallet/indexed-objects-v2")
            || self.keyring != owner.join("keyring")
            || self.joint.is_some()
        {
            return Err(WalletError::Permissions);
        }
        let selected = &self
            .export_snapshot
            .as_ref()
            .ok_or(WalletError::Permissions)?
            .selected_head;
        if read_private(&self.keyring.join("current-head"), 4096)? != *selected {
            return Err(WalletError::JournalRollback);
        }
        let path = self
            .keyring
            .join("export-jobs-v1/records")
            .join(hex::encode(id));
        let cipher = read_private(&path, MAX_JOB_BYTES + 64 * 1024)?;
        let payload = decode_job_payload(&self.identity, &self.anchor, id, &cipher)?;
        if read_private(&self.keyring.join("current-head"), 4096)? != *selected {
            return Err(WalletError::JournalRollback);
        }
        Ok(payload)
    }
}

#[cfg(test)]
type RuntimeExportHook = Arc<dyn Fn(&Path, u64) -> Result<()> + Send + Sync>;

/// Test-only read-only DATA census. It cannot open a writer, install a head,
/// restore a wallet or confer native/public verification authority.
#[cfg(test)]
#[derive(PartialEq, Eq)]
pub(crate) struct RuntimeExportCensus {
    pub generation: u64,
    pub head: Zeroizing<Vec<u8>>,
    metadata: Zeroizing<Vec<u8>>,
    rows: Vec<(Vec<u8>, Zeroizing<Vec<u8>>)>,
}
#[cfg(test)]
impl FrozenExport {
    /// Detached encrypted DATA checks for P10's zero-ordinary-state guard.
    /// This never constructs a P10 genesis, native replay or writable restore.
    #[cfg(feature = "pndr-local-network-candidate")]
    pub(crate) fn dpos_fixture_zero_ordinary_audit(
        self,
        context: &JointContext,
        wallet: Hash,
        forbidden: &[(Vec<u8>, serde_json::Value)],
    ) -> Result<()> {
        let mut reader = crate::wallet_store::WalletStore::audit_publication_candidate(
            self.reader,
            context,
            wallet,
        )?;
        let page = reader.page(None, FANOUT)?;
        if page.next.is_some() || page.rows.len() >= FANOUT {
            return Err(WalletError::Limit);
        }
        let rows = page
            .rows
            .into_iter()
            .map(|(key, value)| (key, value.to_vec()))
            .collect::<Vec<_>>();
        let metadata = reader.metadata()?.to_vec();
        let mut intact = crate::wallet_store::pndr_recovery::retained_projection_store(reader)?;
        intact.audit_p10_empty_ordinary_rows()?;
        drop(intact);
        for (key, value) in forbidden {
            if rows.iter().any(|(old, _)| old == key) {
                return Err(WalletError::Artifact);
            }
            let mut altered = rows.clone();
            altered.push((
                key.clone(),
                serde_json::to_vec(&serde_json::json!({
                    "schema":crate::wallet_store::DOMAIN,"data":value,
                }))
                .map_err(|_| WalletError::Artifact)?,
            ));
            let (directory, reader) = tests::workflow_audit_snapshot(
                metadata.clone(),
                wallet,
                context_digest(context)?,
                altered,
            );
            let mut data = crate::wallet_store::pndr_recovery::retained_projection_store(reader)?;
            let refused = data.audit_p10_empty_ordinary_rows().is_err();
            drop(data);
            fs::remove_dir_all(directory).map_err(|_| WalletError::Io)?;
            if !refused {
                return Err(WalletError::Artifact);
            }
        }
        Ok(())
    }
    /// Exercise the unchanged publication audit on a real frozen selection,
    /// then read every archive dependency and the complete expected private
    /// records. The malformed copies below are disposable encrypted DATA;
    /// neither their head label nor this helper grants publication authority.
    #[cfg(all(feature = "pndr-recovery-candidate", feature = "pndr-send-candidate"))]
    pub(crate) fn dpos_fixture_publication_audit(
        self,
        context: &JointContext,
        wallet: Hash,
        expected: &[(Vec<u8>, serde_json::Value)],
        missing_candidate: &[u8],
    ) -> Result<()> {
        self.dpos_fixture_publication_audit_selected(
            context,
            wallet,
            expected,
            missing_candidate,
            false,
            &[],
        )
    }
    #[cfg(all(feature = "pndr-recovery-candidate", feature = "pndr-send-candidate"))]
    pub(crate) fn dpos_share_fixture_publication_audit(
        self,
        context: &JointContext,
        wallet: Hash,
        expected: &[(Vec<u8>, serde_json::Value)],
        missing: &[u8],
        altered: &[(Vec<u8>, serde_json::Value)],
    ) -> Result<()> {
        self.dpos_fixture_publication_audit_selected(
            context, wallet, expected, missing, true, altered,
        )
    }
    #[cfg(all(feature = "pndr-recovery-candidate", feature = "pndr-send-candidate"))]
    fn dpos_fixture_publication_audit_selected(
        self,
        context: &JointContext,
        wallet: Hash,
        expected: &[(Vec<u8>, serde_json::Value)],
        missing_candidate: &[u8],
        shares: bool,
        altered: &[(Vec<u8>, serde_json::Value)],
    ) -> Result<()> {
        let mut reader = crate::wallet_store::WalletStore::audit_publication_candidate(
            self.reader,
            context,
            wallet,
        )?;
        let closure = reader.count_export(ArchiveExportLimits {
            max_archive_bytes: 64 * 1024 * 1024,
            max_seen_files: 8192,
        })?;
        if closure.archive_bytes == 0 || closure.seen_files == 0 {
            return Err(WalletError::Artifact);
        }
        if shares {
            let directory =
                std::env::temp_dir().join(format!("cec-p11-share-archive-{}", random_name()?));
            make_dir(&directory)?;
            let archive = directory.join("materialized-share.age-archive");
            let head = reader
                .export_snapshot
                .as_ref()
                .ok_or(WalletError::Artifact)?
                .selected_head
                .clone();
            reader.export(&archive)?;
            let census = runtime_fixture_archive_census(
                &archive,
                &reader.keyring,
                context.clone(),
                wallet,
                &head,
            )?;
            for (key, expected_value) in expected {
                let (_, raw) = census
                    .rows
                    .iter()
                    .find(|(row, _)| row == key)
                    .ok_or(WalletError::Artifact)?;
                let actual: serde_json::Value =
                    serde_json::from_slice(raw).map_err(|_| WalletError::Artifact)?;
                if actual
                    != serde_json::json!({"schema":crate::wallet_store::DOMAIN,"data":expected_value})
                {
                    return Err(WalletError::Artifact);
                }
            }
            // The complete archive parser also rejects a real truncated stream.
            let truncated = directory.join("truncated.age-archive");
            let mut bytes = fs::read(&archive).map_err(|_| WalletError::Io)?;
            bytes.pop().ok_or(WalletError::Artifact)?;
            fs::write(&truncated, bytes).map_err(|_| WalletError::Io)?;
            fs::set_permissions(&truncated, fs::Permissions::from_mode(0o600))
                .map_err(|_| WalletError::Io)?;
            if runtime_fixture_archive_census(
                &truncated,
                &reader.keyring,
                context.clone(),
                wallet,
                &head,
            )
            .is_ok()
            {
                return Err(WalletError::Artifact);
            }
            fs::remove_dir_all(directory).map_err(|_| WalletError::Io)?;
        }
        for (key, value) in expected {
            let raw = reader.read(key)?.ok_or(WalletError::Artifact)?;
            let actual: serde_json::Value =
                serde_json::from_slice(&raw).map_err(|_| WalletError::Artifact)?;
            if actual != serde_json::json!({"schema":crate::wallet_store::DOMAIN,"data":value}) {
                return Err(WalletError::Artifact);
            }
        }
        if reader
            .prefix(b"p/dpos-claim/", None, 1, MAX_PAGE_BYTES)?
            .rows
            .is_empty()
            == shares
        {
            return Err(WalletError::Artifact);
        }
        let page = reader.page(None, FANOUT)?;
        if page.next.is_some() || !page.rows.iter().any(|(key, _)| key == missing_candidate) {
            return Err(WalletError::Limit);
        }
        let rows = page
            .rows
            .iter()
            .map(|(key, value)| (key.clone(), value.to_vec()))
            .collect::<Vec<_>>();
        let metadata = reader.metadata()?.to_vec();
        // First establish that copying these exact current rows preserves the
        // complete owning audit; only then remove the real candidate dependency.
        let (intact_dir, intact) = tests::workflow_audit_snapshot(
            metadata.clone(),
            wallet,
            context_digest(context)?,
            rows.clone(),
        );
        let intact =
            crate::wallet_store::WalletStore::audit_publication_candidate(intact, context, wallet)?;
        drop(intact);
        fs::remove_dir_all(intact_dir).map_err(|_| WalletError::Io)?;
        // A valid metadata record carrying a different financial seed must not
        // authenticate the retained genuine owner's plan/proof. This is a
        // cryptographic ownership refusal, not a malformed-JSON fixture.
        let mut wrong_owner: serde_json::Value =
            serde_json::from_slice(&metadata).map_err(|_| WalletError::Artifact)?;
        let seed = wrong_owner
            .pointer_mut("/data/seed")
            .ok_or(WalletError::Artifact)?;
        let original_seed = seed.as_array().ok_or(WalletError::Artifact)?;
        if original_seed.len() != 32 {
            return Err(WalletError::Artifact);
        }
        let mut changed = original_seed.clone();
        changed[0] = serde_json::json!(changed[0].as_u64().ok_or(WalletError::Artifact)? ^ 1);
        *seed = serde_json::Value::Array(changed);
        let (wrong_dir, wrong) = tests::workflow_audit_snapshot(
            serde_json::to_vec(&wrong_owner).map_err(|_| WalletError::Artifact)?,
            wallet,
            context_digest(context)?,
            rows.clone(),
        );
        let owner_refused =
            crate::wallet_store::WalletStore::audit_publication_candidate(wrong, context, wallet)
                .is_err();
        fs::remove_dir_all(wrong_dir).map_err(|_| WalletError::Io)?;
        if !owner_refused {
            return Err(WalletError::Artifact);
        }
        for (altered_key, altered_value) in altered {
            let mut changed = rows.clone();
            let (_, value) = changed
                .iter_mut()
                .find(|(key, _)| key == altered_key)
                .ok_or(WalletError::Artifact)?;
            let replacement = serde_json::to_vec(&serde_json::json!({
                "schema":crate::wallet_store::DOMAIN,"data":altered_value,
            }))
            .map_err(|_| WalletError::Artifact)?;
            if *value == replacement {
                return Err(WalletError::Artifact);
            }
            *value = replacement;
            let (changed_dir, changed) = tests::workflow_audit_snapshot(
                metadata.clone(),
                wallet,
                context_digest(context)?,
                changed,
            );
            let refused = crate::wallet_store::WalletStore::audit_publication_candidate(
                changed, context, wallet,
            )
            .is_err();
            fs::remove_dir_all(changed_dir).map_err(|_| WalletError::Io)?;
            if !refused {
                return Err(WalletError::Artifact);
            }
        }
        let sparse = rows
            .into_iter()
            .filter(|(key, _)| key != missing_candidate)
            .collect();
        let (sparse_dir, sparse) =
            tests::workflow_audit_snapshot(metadata, wallet, context_digest(context)?, sparse);
        let refused =
            crate::wallet_store::WalletStore::audit_publication_candidate(sparse, context, wallet)
                .is_err();
        fs::remove_dir_all(sparse_dir).map_err(|_| WalletError::Io)?;
        if !refused {
            return Err(WalletError::Artifact);
        }
        Ok(())
    }
    /// Copy only encrypted detached DATA. The live selected store/head and
    /// genuine observer stay unchanged; a fabricated copy selector grants no
    /// writer or replay authority. Native semantics are checked by the same
    /// production audit helpers after a positive exact-copy case.
    #[cfg(all(
        feature = "pndr-local-network-candidate",
        feature = "pndr-recovery-candidate"
    ))]
    pub(crate) fn dpos_share_native_fixture_audit(
        mut self,
        view: &mut cec_abci::incremental::VerifiedIncremental,
        genesis: &cec_abci::genesis::ApplicationGenesis,
    ) -> Result<()> {
        let head = view.selection_hash();
        if head != self.selection_hash {
            return Err(WalletError::History);
        }
        let context = genesis.ledger().context();
        let joint = JointContext {
            network: context.network,
            config: context.config,
            genesis: genesis.ledger().genesis_hash(),
            profile: context.profile,
        };
        let wallet = self.reader.anchor.wallet;
        let metadata = self.reader.metadata()?.to_vec();
        let mut rows = Vec::new();
        let mut cursor = None;
        loop {
            let page = self.reader.page(cursor.as_ref(), MAX_PAGE_ROWS)?;
            rows.extend(
                page.rows
                    .into_iter()
                    .map(|(key, value)| (key, value.to_vec())),
            );
            cursor = page.next;
            if rows.len() > 8192 {
                return Err(WalletError::Limit);
            }
            if cursor.is_none() {
                break;
            }
        }
        let claim_prefix = b"p/dpos-claim/";
        let source_prefix = crate::indexed_store::CurrentIndexKey::new(b"dpos-adopt/")?;
        let position_prefix = crate::indexed_store::CurrentIndexKey::new(b"public-payment/")?;
        let status_prefix = crate::indexed_store::CurrentIndexKey::new(b"dpos-status/")?;
        let claim_key = rows
            .iter()
            .find(|(key, _)| key.starts_with(claim_prefix))
            .ok_or(WalletError::Artifact)?
            .0
            .clone();
        let candidate_key = rows
            .iter()
            .find(|(key, _)| key.starts_with(b"p/dpos-candidate/"))
            .ok_or(WalletError::Artifact)?
            .0
            .clone();
        let source_key = rows
            .iter()
            .find(|(key, _)| key.starts_with(source_prefix.as_bytes()))
            .ok_or(WalletError::Artifact)?
            .0
            .clone();
        let position_key = rows
            .iter()
            .find(|(key, _)| key.starts_with(position_prefix.as_bytes()))
            .ok_or(WalletError::Artifact)?
            .0
            .clone();
        let status_key = rows
            .iter()
            .find(|(key, _)| key.starts_with(status_prefix.as_bytes()))
            .ok_or(WalletError::Artifact)?
            .0
            .clone();
        let other_opening: serde_json::Value = serde_json::from_slice(
            &rows
                .iter()
                .find(|(key, _)| key.starts_with(claim_prefix) && key != &claim_key)
                .ok_or(WalletError::Artifact)?
                .1,
        )
        .map_err(|_| WalletError::Artifact)?;
        let mut cases = Vec::new();
        for (label, removed) in [
            ("missing-opening", claim_key.clone()),
            ("missing-candidate", candidate_key),
            ("missing-source-lock", source_key),
        ] {
            cases.push((
                label,
                rows.iter()
                    .filter(|(key, _)| key != &removed)
                    .cloned()
                    .collect::<Vec<_>>(),
            ));
        }
        let mut changed_opening = rows.clone();
        let (_, raw) = changed_opening
            .iter_mut()
            .find(|(key, _)| key == &claim_key)
            .ok_or(WalletError::Artifact)?;
        let mut row: serde_json::Value =
            serde_json::from_slice(raw).map_err(|_| WalletError::Artifact)?;
        row["data"]["claim"] = other_opening["data"]["claim"].clone();
        *raw = serde_json::to_vec(&row).map_err(|_| WalletError::Artifact)?;
        cases.push(("changed-opening", changed_opening));
        for (label, key, field) in [
            ("wrong-native-position", position_key, "index"),
            ("wrong-signed-inclusion", status_key, "confirmed"),
        ] {
            let mut altered = rows.clone();
            let (_, raw) = altered
                .iter_mut()
                .find(|(row, _)| row == &key)
                .ok_or(WalletError::Artifact)?;
            let mut value: serde_json::Value =
                serde_json::from_slice(raw).map_err(|_| WalletError::Artifact)?;
            if field == "confirmed" {
                value["data"][field][0] = serde_json::json!(
                    value["data"][field][0]
                        .as_u64()
                        .ok_or(WalletError::Artifact)?
                        + 1
                );
            } else {
                value["data"][field] = serde_json::json!(
                    value["data"][field].as_u64().ok_or(WalletError::Artifact)? + 1
                );
            }
            *raw = serde_json::to_vec(&value).map_err(|_| WalletError::Artifact)?;
            cases.push((label, altered));
        }
        // Roll back only C2's private lineage, retaining an internally valid
        // nonempty C1 inventory/cursor. The native accountant still consumes
        // C2, so a restored stale cursor cannot authorize another prefix.
        let mut plans = rows
            .iter()
            .filter(|(key, _)| key.starts_with(b"p/dpos-plan/"))
            .map(|(_, raw)| {
                let value: serde_json::Value =
                    serde_json::from_slice(raw).map_err(|_| WalletError::Artifact)?;
                let plan: crate::wallet_store::dpos_owner_store::PlanData =
                    serde_json::from_value(value["data"].clone())
                        .map_err(|_| WalletError::Artifact)?;
                let through = plan
                    .public()?
                    .commission_selection
                    .ok_or(WalletError::Artifact)?
                    .through_height;
                Ok((through, plan))
            })
            .collect::<Result<Vec<_>>>()?;
        plans.sort_by_key(|(through, _)| *through);
        if plans.len() != 2 {
            return Err(WalletError::Artifact);
        }
        let (_, latest) = plans.pop().ok_or(WalletError::Artifact)?;
        let statement = latest.public()?;
        let mut removed = vec![
            [b"p/dpos-plan/".as_slice(), latest.id.as_slice()].concat(),
            [b"p/dpos-candidate/".as_slice(), latest.id.as_slice()].concat(),
            CurrentIndexKey::new(&[b"dpos-status/".as_slice(), latest.id.as_slice()].concat())?
                .as_bytes()
                .to_vec(),
        ];
        for (cm, _) in &statement.outputs {
            removed.push([b"p/dpos-claim/".as_slice(), cm.bytes().as_slice()].concat());
        }
        let source = crate::wallet_store::dpos_owner_store::financial_source(&statement)?
            .ok_or(WalletError::Artifact)?;
        removed.push(
            CurrentIndexKey::new(&[b"dpos-adopt/".as_slice(), source.as_slice()].concat())?
                .as_bytes()
                .to_vec(),
        );
        let reset = rows
            .iter()
            .filter(|(key, _)| !removed.contains(key))
            .cloned()
            .collect::<Vec<_>>();
        cases.push(("native-consumed-cursor-reset", reset));
        for (label, copy) in std::iter::once(("positive-exact-copy", rows)).chain(cases) {
            let (directory, reader) = tests::workflow_audit_snapshot(
                metadata.clone(),
                wallet,
                context_digest(&joint)?,
                copy,
            );
            let mut data = crate::wallet_store::pndr_recovery::retained_projection_store(reader)?;
            if label == "native-consumed-cursor-reset" {
                data.audit_dpos_owner()?;
                if data.dpos_claims()?.len() != 1 || data.dpos_plans()?.len() != 1 {
                    return Err(WalletError::Artifact);
                }
            }
            let result = crate::wallet_store::pndr_recovery::audit_p11_share_native_projection(
                &mut data, view, genesis,
            );
            drop(data);
            fs::remove_dir_all(directory).map_err(|_| WalletError::Io)?;
            if (label == "positive-exact-copy") != result.is_ok() {
                return Err(WalletError::Artifact);
            }
        }
        if view.selection_hash() != head {
            return Err(WalletError::History);
        }
        Ok(())
    }
    pub(crate) fn runtime_fixture_stream_hook(&mut self, hook: RuntimeExportHook) {
        self.reader.fixture_export_hook = Some(hook);
    }
    pub(crate) fn runtime_fixture_census(&mut self) -> Result<RuntimeExportCensus> {
        let head = Zeroizing::new(
            self.reader
                .export_snapshot
                .as_ref()
                .ok_or(WalletError::Artifact)?
                .selected_head
                .clone(),
        );
        let mut rows = Vec::new();
        let mut cursor = None;
        loop {
            let page = self.reader.page(cursor.as_ref(), MAX_PAGE_ROWS)?;
            rows.extend(page.rows);
            cursor = page.next;
            if cursor.is_none() {
                break;
            }
            if rows.len() > 8192 {
                return Err(WalletError::Limit);
            }
        }
        Ok(RuntimeExportCensus {
            generation: self.generation(),
            head,
            metadata: self.reader.metadata.clone(),
            rows,
        })
    }
}
#[cfg(test)]
pub(crate) fn runtime_fixture_archive_census(
    archive: &Path,
    keyring: &Path,
    context: JointContext,
    wallet: Hash,
    expected_head: &[u8],
) -> Result<RuntimeExportCensus> {
    crate::secret_store::refuse_managed(keyring)?;
    let raw_identity = Zeroizing::new(read_private(&keyring.join("identity.txt"), 256)?);
    let identity: x25519::Identity = std::str::from_utf8(&raw_identity)
        .map_err(|_| WalletError::Encryption)?
        .parse()
        .map_err(|_| WalletError::Encryption)?;
    runtime_fixture_archive_census_with_identity(archive, context, wallet, expected_head, &identity)
}

#[cfg(test)]
pub(crate) fn runtime_fixture_archive_census_with_identity(
    archive: &Path,
    context: JointContext,
    wallet: Hash,
    expected_head: &[u8],
    identity: &x25519::Identity,
) -> Result<RuntimeExportCensus> {
    // First pass is the unchanged production complete archive validator,
    // bound to the independently captured protected head, with NO destination.
    let mut input = open_private_archive(archive)?;
    if input.metadata().map_err(|_| WalletError::Io)?.len() > 64 * 1024 * 1024 {
        return Err(WalletError::Limit);
    }
    let checked =
        checked_restore_archive(&mut input, expected_head, &context, wallet, &identity, None)?;
    let anchor: Anchor = serde_json::from_slice(
        checked
            .anchor
            .strip_prefix(HEAD)
            .ok_or(WalletError::Artifact)?,
    )
    .map_err(|_| WalletError::Artifact)?;
    input.rewind().map_err(|_| WalletError::Io)?;
    let mut magic = vec![0; JOINT_EXPORT.len()];
    input
        .read_exact(&mut magic)
        .map_err(|_| WalletError::Artifact)?;
    let head = Zeroizing::new(read_bounded_bytes(&mut input, 4096)?);
    let (_, history, extension) = read_archive_metadata(&mut input, &head)?;
    read_public_history_with_extension(&mut input, &history, None, extension.as_ref())?;
    let _ = read_bounded_bytes(&mut input, 2048)?;
    let mut objects = std::collections::BTreeMap::new();
    loop {
        let hash = read_hash(&mut input)?;
        let length = read_u32(&mut input)? as usize;
        if hash == [0; 32] && length == 0 {
            break;
        }
        if length > MAX_CIPHER || objects.len() > 8192 {
            return Err(WalletError::Limit);
        }
        let mut cipher = vec![0; length];
        input
            .read_exact(&mut cipher)
            .map_err(|_| WalletError::Artifact)?;
        let raw = decode_with_identity(&identity, &cipher, MAX_OBJECT)?;
        let envelope: Envelope = serde_json::from_slice(&raw).map_err(|_| WalletError::Artifact)?;
        if envelope.schema != SCHEMA
            || envelope.wallet != wallet
            || envelope.context != anchor.context
            || objects.insert(hash, envelope.object).is_some()
        {
            return Err(WalletError::Artifact);
        }
    }
    let Object::Manifest {
        generation,
        root,
        metadata,
        ..
    } = objects.get(&anchor.manifest).ok_or(WalletError::Artifact)?
    else {
        return Err(WalletError::Artifact);
    };
    let mut rows = Vec::new();
    let mut pending = Vec::new();
    if let Some(root) = root {
        pending.push((root, 0));
    }
    while let Some((reference, depth)) = pending.pop() {
        if depth >= MAX_DEPTH || rows.len() > 8192 {
            return Err(WalletError::Limit);
        }
        match objects.get(&reference.hash).ok_or(WalletError::Artifact)? {
            Object::Leaf { rows: leaf } => {
                validate_leaf(leaf)?;
                for row in leaf {
                    let Object::Record { key, value } =
                        objects.get(&row.record).ok_or(WalletError::Artifact)?
                    else {
                        return Err(WalletError::Artifact);
                    };
                    if key != &row.key {
                        return Err(WalletError::Artifact);
                    }
                    rows.push((key.clone(), Zeroizing::new(value.clone())));
                }
            }
            Object::Branch { children } => {
                for child in children.iter().rev() {
                    pending.push((child, depth + 1));
                }
            }
            _ => return Err(WalletError::Artifact),
        }
    }
    rows.sort_by(|a, b| a.0.cmp(&b.0));
    if rows.windows(2).any(|r| r[0].0 == r[1].0)
        || root.as_ref().is_some_and(|r| r.count != rows.len() as u64)
    {
        return Err(WalletError::Artifact);
    }
    Ok(RuntimeExportCensus {
        generation: *generation,
        head,
        metadata: Zeroizing::new(metadata.clone()),
        rows,
    })
}

/// Inactive PNDR DATA-only capture and quarantine validation. No source write,
/// joint head, identity generation, selector replacement or financial authority.
#[cfg(feature = "pndr-recovery-candidate")]
pub(crate) mod pndr_native {
    use super::*;
    pub(crate) const CAP: u64 = 128 * 1024 * 1024;
    #[cfg(test)]
    std::thread_local! {
        static DEPENDENCY: std::cell::Cell<(u64, Option<Hash>)> = const { std::cell::Cell::new((0, None)) };
    }
    #[cfg(test)]
    pub(crate) struct DependencyPosition(u64);
    #[cfg(test)]
    pub(crate) fn dependency_position() -> Result<DependencyPosition> {
        DEPENDENCY.with(|d| {
            let (sequence, _) = d.get();
            if sequence == u64::MAX {
                Err(WalletError::Artifact)
            } else {
                Ok(DependencyPosition(sequence))
            }
        })
    }
    #[cfg(test)]
    pub(super) fn record_missing_manifest(hash: Hash) {
        DEPENDENCY.with(|d| {
            let (sequence, _) = d.get();
            match sequence.checked_add(1) {
                Some(next) => d.set((next, Some(hash))),
                None => d.set((u64::MAX, None)),
            }
        });
    }
    #[cfg(test)]
    pub(crate) fn missing_manifest_since(before: DependencyPosition) -> Result<Option<Hash>> {
        DEPENDENCY.with(|d| {
            let (sequence, hash) = d.get();
            if sequence == before.0 {
                return Ok(None);
            }
            if sequence == u64::MAX || before.0.checked_add(1) != Some(sequence) {
                return Err(WalletError::Artifact);
            }
            Ok(hash)
        })
    }
    #[cfg(test)]
    pub(crate) fn selected_parent_manifest(store: &mut IndexedStore) -> Result<Option<Hash>> {
        store.check_current()?;
        match store.read_object(store.anchor.manifest)? {
            Object::Manifest {
                generation,
                previous,
                ..
            } if generation == store.anchor.generation => Ok(previous),
            _ => Err(WalletError::Artifact),
        }
    }
    /// DATA-only malformed fixture. Caller first holds a genuinely history-bound
    /// guarded import; no publication or writer capability is returned here.
    #[cfg(test)]
    pub(crate) fn omit_selected_manifest_frame(
        store: &mut IndexedStore,
        archive: &[u8],
    ) -> Result<(Zeroizing<Vec<u8>>, u64, u64)> {
        let selection = capture_joint(store)?;
        let mut input = std::io::Cursor::new(archive);
        let mut magic = vec![0; JOINT_EXPORT.len()];
        input
            .read_exact(&mut magic)
            .map_err(|_| WalletError::Artifact)?;
        if magic != JOINT_EXPORT || read_bounded_bytes(&mut input, 4096)? != *selection.head {
            return Err(WalletError::Artifact);
        }
        let (_, history, extension) = read_archive_metadata(&mut input, &selection.head)?;
        read_public_history_with_extension(&mut input, &history, None, extension.as_ref())?;
        read_bounded_bytes(&mut input, 2048)?;
        let mut removed = None;
        loop {
            let begin = input.position();
            let hash = read_hash(&mut input)?;
            let length = read_u32(&mut input)? as usize;
            if hash == [0; 32] && length == 0 {
                break;
            }
            if hash == [0; 32] || length == 0 || length > MAX_CIPHER {
                return Err(WalletError::Artifact);
            }
            let mut bytes = Zeroizing::new(vec![0; length]);
            input
                .read_exact(&mut bytes)
                .map_err(|_| WalletError::Artifact)?;
            if digest(&bytes) != hash {
                return Err(WalletError::Artifact);
            }
            if hash == store.anchor.manifest {
                if removed.is_some() {
                    return Err(WalletError::Artifact);
                }
                removed = Some((begin, input.position()));
            }
        }
        if input.position() != archive.len() as u64 {
            return Err(WalletError::Artifact);
        }
        let (begin, end) = removed.ok_or(WalletError::Artifact)?;
        let mut altered =
            Zeroizing::new(Vec::with_capacity(archive.len() - (end - begin) as usize));
        altered.extend_from_slice(&archive[..begin as usize]);
        altered.extend_from_slice(&archive[end as usize..]);
        Ok((altered, begin, end - begin))
    }
    pub(crate) struct Selection {
        pub wallet: Hash,
        pub context: Hash,
        pub generation: u64,
        pub head: Zeroizing<Vec<u8>>,
        pub identity: Zeroizing<Vec<u8>>,
    }
    impl Selection {
        pub(crate) fn same(&self, other: &Self) -> bool {
            self.wallet == other.wallet
                && self.context == other.context
                && self.generation == other.generation
                && self.head == other.head
                && self.identity == other.identity
        }
    }
    /// Joint recovery material is captured under the actual owned head. It is
    /// DATA for the owner-authenticated recovery capsule, never a replay seal.
    pub(crate) fn capture_joint(store: &mut IndexedStore) -> Result<Selection> {
        store.check_current()?;
        if store.coherent_update_pending() || store.export_snapshot.is_some() {
            return Err(WalletError::RecoveryGuarded);
        }
        let head = store.joint_head()?;
        let selected = Zeroizing::new(head.selected_head_bytes().map_err(joint_error)?);
        let identity = head
            .with_identity_reader(|file| {
                let mut raw = Zeroizing::new(Vec::new());
                file.take(257)
                    .read_to_end(&mut raw)
                    .map_err(|_| cec_abci::joint_head::Error::Io)?;
                if raw.is_empty() || raw.len() > 256 {
                    return Err(cec_abci::joint_head::Error::Corrupt);
                }
                Ok(raw)
            })
            .map_err(joint_error)?;
        if identity.as_slice() != store.identity.to_string().expose_secret().as_bytes() {
            return Err(WalletError::Encryption);
        }
        let result = Selection {
            wallet: head.wallet_identity().map_err(joint_error)?,
            context: store.anchor.context,
            generation: head.generation().map_err(joint_error)?,
            head: selected,
            identity,
        };
        if result.generation != store.anchor.generation {
            return Err(WalletError::JournalRollback);
        }
        store.check_current()?;
        Ok(result)
    }
    /// Scratch DATA successor only. The caller owns a freshly guarded import;
    /// no original wallet/path, live writer or publication completion is used.
    #[cfg(all(test, feature = "pndr-send-candidate"))]
    pub(crate) fn fixture_append_guarded_archive_rows(
        source: &mut IndexedStore,
        additions: Vec<(Vec<u8>, Vec<u8>)>,
        destination: &Path,
    ) -> Result<(Selection, Vec<u8>)> {
        let before = capture_joint(source)?;
        if !matches!(
            source.check_native_writable(),
            Err(WalletError::PersistenceUncertain)
        ) {
            return Err(WalletError::Permissions);
        }
        let head = source.joint_head()?;
        let context = head.expected_context().clone();
        let mut metadata_objects = head.selected_backup_objects().map_err(joint_error)?;
        let mut reader = source.history_comparison_reader(
            source.anchor.clone(),
            source.root.clone(),
            source.metadata.clone(),
            ExportSelection {
                capacity: Some(PublicationCapacity::DposI5LocalV1),
                selected_head: before.head.to_vec(),
                metadata_objects: metadata_objects.clone(),
            },
        );
        // Only add absent keys; no retained consumption can be replaced, even
        // in this disposable fixture. Existing ciphertext/ancestry is retained.
        for (key, value) in additions {
            if reader.read(&key)?.is_some() {
                return Err(WalletError::RecoveryGuarded);
            }
            let record = reader.write_object(Object::Record {
                key: key.clone(),
                value,
            })?;
            let row = Row { key, record };
            let roots = match reader.root.clone() {
                Some(root) => reader.insert(&root, row, 0)?,
                None => vec![reader.write_page(Object::Leaf { rows: vec![row] })?],
            };
            reader.root = Some(if roots.len() == 1 {
                roots[0].clone()
            } else {
                reader.write_page(Object::Branch { children: roots })?
            });
        }
        let previous = reader.anchor.manifest;
        reader.anchor.generation = reader
            .anchor
            .generation
            .checked_add(1)
            .ok_or(WalletError::Limit)?;
        reader.anchor.manifest = reader.write_object(Object::Manifest {
            generation: reader.anchor.generation,
            previous: Some(previous),
            root: reader.root.clone(),
            metadata: reader.metadata.to_vec(),
        })?;
        let private = serde_json::to_vec(&RootedPrivateSelection {
            source_selection_sha: digest(&before.head),
            manifest_cipher_sha: reader.anchor.manifest,
            manifest_cipher_len: fs::metadata(reader.path(reader.anchor.manifest))
                .map_err(|_| WalletError::Io)?
                .len(),
            generation: reader.anchor.generation,
            wallet: before.wallet,
            context,
            rooted_manifest_commitment: digest(&encode_anchor(&reader.anchor)?),
        })
        .map_err(|_| WalletError::Artifact)?;
        let mut head: RestoreHead = serde_json::from_slice(
            before
                .head
                .strip_prefix(b"CEC-WALLET-JOINT-HEAD-v2\n")
                .ok_or(WalletError::Artifact)?,
        )
        .map_err(|_| WalletError::Artifact)?;
        head.generation = reader.anchor.generation;
        head.previous_head = digest(&before.head);
        head.private_closure = digest(&private);
        let mut encoded = b"CEC-WALLET-JOINT-HEAD-v2\n".to_vec();
        encoded.extend(serde_json::to_vec(&head).map_err(|_| WalletError::Artifact)?);
        metadata_objects[0] = (digest(&private), private.clone());
        reader.export_snapshot = Some(ExportSelection {
            capacity: Some(PublicationCapacity::DposI5LocalV1),
            selected_head: encoded.clone(),
            metadata_objects,
        });
        reader.export(destination)?;
        if !capture_joint(source)?.same(&before) {
            return Err(WalletError::JournalRollback);
        }
        Ok((
            Selection {
                wallet: before.wallet,
                context: before.context,
                generation: reader.anchor.generation,
                head: Zeroizing::new(encoded),
                identity: before.identity,
            },
            private,
        ))
    }

    /// New lost-device destination only. No original source path or current
    /// keyring is an input. The maintained two-pass joint grammar and durable
    /// restore journal remain responsible for the complete archive closure.
    pub(crate) fn reconstruct_joint(
        root: &Path,
        archive: &Path,
        selection: &Selection,
        context: JointContext,
    ) -> Result<IndexedStore> {
        // Retained file-only destinations use the original exact age identity.
        // Any new-format ancestry (including explicit unprotected mode) must
        // use supplied custody instead; this wrapper cannot migrate or bypass it.
        crate::secret_store::refuse_managed(root)?;
        crate::secret_store::refuse_managed(archive)?;
        require_absent(root)?;
        let parent = root.parent().ok_or(WalletError::Permissions)?;
        private_dir(parent)?;
        restore_destination(root)?;
        make_dir(root)?;
        sync_dir(parent)?;
        let keyring = root.join("keyring");
        make_dir(&keyring)?;
        let owner = lock(&keyring, true)?;
        OpenedJointHead::initialize_recovery_guard(&keyring).map_err(joint_error)?;
        write_new(&keyring.join("identity.txt"), &selection.identity)?;
        write_new(&keyring.join("current-head"), &selection.head)?;
        sync_dir(&keyring)?;
        sync_dir(root)?;
        drop(owner);
        let mut store = IndexedStore::restore_joint_with_control_inner(
            &root.join("data"),
            &keyring,
            archive,
            context,
            selection.wallet,
            Arc::new(AtomicBool::new(false)),
            Instant::now() + std::time::Duration::from_secs(480),
            None,
            true,
            None,
        )?;
        if !capture_joint(&mut store)?.same(selection) {
            return Err(WalletError::JournalRollback);
        }
        Ok(store)
    }

    pub(crate) fn reconstruct_joint_with_identity(
        root: &Path,
        archive: &Path,
        selection: &Selection,
        context: JointContext,
        identity: &x25519::Identity,
    ) -> Result<IndexedStore> {
        // Refuse a substituted custody key/context before creating destination
        // state. Archive bytes and their separately captured identity stay exact.
        if identity.to_string().expose_secret().as_bytes() != selection.identity.as_slice()
            || context_digest(&context)? != selection.context
        {
            return Err(WalletError::Encryption);
        }
        require_absent(root)?;
        let parent = root.parent().ok_or(WalletError::Permissions)?;
        private_dir(parent)?;
        restore_destination(root)?;
        // The protected destination's opaque account marker comes only from
        // the selected target parent. Archive bytes cannot claim managed scope.
        let custody = cec_abci::local_custody::read_marker(parent).map_err(joint_error)?;
        make_dir(root)?;
        if let Some(id) = custody {
            write_new(
                &root.join(cec_abci::local_custody::MARKER),
                &cec_abci::local_custody::marker_bytes(id),
            )?;
        }
        sync_dir(parent)?;
        let keyring = root.join("keyring");
        make_dir(&keyring)?;
        if let Some(id) = custody {
            write_new(
                &keyring.join(cec_abci::local_custody::MARKER),
                &cec_abci::local_custody::marker_bytes(id),
            )?;
        }
        let owner = lock(&keyring, true)?;
        OpenedJointHead::initialize_recovery_guard(&keyring).map_err(joint_error)?;
        write_new(&keyring.join("current-head"), &selection.head)?;
        sync_dir(&keyring)?;
        sync_dir(root)?;
        drop(owner);
        let mut store = IndexedStore::restore_joint_with_identity(
            &root.join("data"),
            &keyring,
            archive,
            context,
            selection.wallet,
            identity,
            Arc::new(AtomicBool::new(false)),
            Instant::now() + std::time::Duration::from_secs(480),
            None,
            true,
        )?;
        if !capture_joint(&mut store)?.same(selection) {
            return Err(WalletError::JournalRollback);
        }
        Ok(store)
    }
    /// Continue only an already guarded exact import whose encrypted sidecar
    /// records the same archive and destination. Missing/corrupt selected state
    /// cannot be regenerated, and a completed unrelated directory is refused.
    pub(crate) fn resume_reconstruct_joint_with_identity(
        root: &Path,
        archive: &Path,
        selection: &Selection,
        context: JointContext,
        identity: &x25519::Identity,
    ) -> Result<IndexedStore> {
        if identity.to_string().expose_secret().as_bytes() != selection.identity.as_slice()
            || context_digest(&context)? != selection.context
        {
            return Err(WalletError::Encryption);
        }
        private_dir(root)?;
        let keyring = root.join("keyring");
        private_dir(&keyring)?;
        let owner = lock(&keyring, false)?;
        let parent_marker =
            cec_abci::local_custody::read_marker(root.parent().ok_or(WalletError::Permissions)?)
                .map_err(joint_error)?;
        if cec_abci::local_custody::read_marker(root).map_err(joint_error)? != parent_marker
            || cec_abci::local_custody::read_marker(&keyring).map_err(joint_error)? != parent_marker
            || read_private(&keyring.join("current-head"), 4096)? != *selection.head
        {
            return Err(WalletError::JournalRollback);
        }
        OpenedJointHead::validate_recovery_guard(&keyring).map_err(joint_error)?;
        drop(owner);
        let mut store = IndexedStore::restore_joint_with_identity(
            &root.join("data"),
            &keyring,
            archive,
            context,
            selection.wallet,
            identity,
            Arc::new(AtomicBool::new(false)),
            Instant::now() + std::time::Duration::from_secs(480),
            None,
            true,
        )?;
        if !capture_joint(&mut store)?.same(selection) {
            return Err(WalletError::JournalRollback);
        }
        Ok(store)
    }

    /// Native fixture interruption after the first authenticated archive pass
    /// and durable journal, before object creation. The stable child mount path
    /// is part of the real production import/resume ABI.
    #[cfg(test)]
    pub(crate) fn prepare_interrupted_child_import_fixture(
        source: &mut IndexedStore,
        archive: &Path,
        target_parent: &Path,
    ) -> Result<()> {
        let selection = capture_joint(source)?;
        let context = source.joint_head()?.expected_context().clone();
        let identity = source.identity.clone();
        private_dir(target_parent)?;
        let marker = cec_abci::local_custody::read_marker(target_parent)
            .map_err(joint_error)?
            .ok_or(WalletError::RecoveryGuarded)?;
        let mut input = open_private_archive(archive)?;
        checked_restore_archive(
            &mut input,
            &selection.head,
            &context,
            selection.wallet,
            &identity,
            None,
        )?;
        let (archive_sha, archive_length) = archive_digest(archive)?;
        let root = target_parent.join("restored");
        require_absent(&root)?;
        make_dir(&root)?;
        write_new(
            &root.join(cec_abci::local_custody::MARKER),
            &cec_abci::local_custody::marker_bytes(marker),
        )?;
        let keyring = root.join("keyring");
        make_dir(&keyring)?;
        write_new(
            &keyring.join(cec_abci::local_custody::MARKER),
            &cec_abci::local_custody::marker_bytes(marker),
        )?;
        let owner = lock(&keyring, true)?;
        OpenedJointHead::initialize_recovery_guard(&keyring).map_err(joint_error)?;
        write_new(&keyring.join("current-head"), &selection.head)?;
        let stage = RestoreStage {
            version: 1,
            selected_head_sha: digest(&selection.head),
            archive_sha,
            archive_length,
            wallet: selection.wallet,
            context: selection.context,
            destination: PathBuf::from("/target/restored/data"),
        };
        let path = keyring.join(format!(
            ".llwr-restore-stage-{}.age",
            hex::encode(digest(b"/target/restored/data"))
        ));
        let raw = Zeroizing::new(serde_json::to_vec(&stage).map_err(|_| WalletError::Artifact)?);
        let cipher =
            age::encrypt(&identity.to_public(), &raw).map_err(|_| WalletError::Encryption)?;
        write_new(&path, &cipher)?;
        verify_restore_stage(&path, &identity, &stage)?;
        sync_dir(&keyring)?;
        sync_dir(&root)?;
        sync_dir(target_parent)?;
        drop(owner);
        source.check_current()
    }

    /// Exercise the real current encrypted archive/journal using a genuinely
    /// initialized source supplied by the native integration fixture. No replay
    /// completion is manufactured here and the imported data stays guarded.
    #[cfg(test)]
    pub(crate) fn supplied_reconstruction_regression(
        source: &mut IndexedStore,
        root: &Path,
    ) -> Result<()> {
        fn census(store: &mut IndexedStore) -> Result<RuntimeExportCensus> {
            store.check_current()?;
            let head = Zeroizing::new(
                store
                    .joint_head()?
                    .selected_head_bytes()
                    .map_err(joint_error)?,
            );
            let metadata = Zeroizing::new(store.metadata()?.to_vec());
            let mut rows = Vec::new();
            let mut cursor = None;
            loop {
                let page = store.page(cursor.as_ref(), MAX_PAGE_ROWS)?;
                rows.extend(page.rows);
                cursor = page.next;
                if rows.len() > 8192 {
                    return Err(WalletError::Limit);
                }
                if cursor.is_none() {
                    break;
                }
            }
            store.check_current()?;
            Ok(RuntimeExportCensus {
                generation: store.generation(),
                head,
                metadata,
                rows,
            })
        }
        private_dir(root)?;
        let selected = capture_joint(source)?;
        let context = source.joint_head()?.expected_context().clone();
        let expected = census(source)?;
        let archive = root.join("selected.native");
        export_joint_bounded(source, &archive)?;
        let identity = source.identity.clone();
        let wrong = x25519::Identity::generate();
        let absent = root.join("wrong-key");
        if reconstruct_joint_with_identity(&absent, &archive, &selected, context.clone(), &wrong)
            .is_ok()
            || absent.exists()
        {
            return Err(WalletError::Artifact);
        }
        let mut wrong_context = context.clone();
        wrong_context.network[0] ^= 1;
        let absent = root.join("wrong-context");
        if reconstruct_joint_with_identity(&absent, &archive, &selected, wrong_context, &identity)
            .is_ok()
            || absent.exists()
        {
            return Err(WalletError::Artifact);
        }
        let destination = root.join("reconstructed");
        let mut restored = reconstruct_joint_with_identity(
            &destination,
            &archive,
            &selected,
            context.clone(),
            &identity,
        )?;
        if census(&mut restored)? != expected || destination.join("keyring/identity.txt").exists() {
            return Err(WalletError::JournalRollback);
        }
        drop(restored);

        // The unchanged file-only route still retains its exact archived key
        // and can normally reopen. Its raw key is confined to test tmpfs.
        let legacy_memory = crate::protected_worker::MemoryWorkspace::new()?;
        let legacy_archive = legacy_memory.path().join("selected.native");
        fs::copy(&archive, &legacy_archive).map_err(|_| WalletError::Io)?;
        fs::set_permissions(&legacy_archive, fs::Permissions::from_mode(0o600))
            .map_err(|_| WalletError::Io)?;
        let legacy_root = legacy_memory.path().join("legacy");
        let mut legacy =
            reconstruct_joint(&legacy_root, &legacy_archive, &selected, context.clone())?;
        if census(&mut legacy)? != expected
            || read_private(&legacy_root.join("keyring/identity.txt"), 256)? != *selected.identity
        {
            return Err(WalletError::JournalRollback);
        }
        drop(legacy);
        let legacy_head = OpenedJointHead::open_guarded(
            &legacy_root.join("keyring"),
            &legacy_root.join("data/objects"),
            context.clone(),
            selected.wallet,
        )
        .map_err(joint_error)?;
        let mut legacy = IndexedStore::open_joint(&legacy_root.join("data"), legacy_head)?;
        if census(&mut legacy)? != expected {
            return Err(WalletError::JournalRollback);
        }
        drop(legacy);

        // A correct archived key cannot admit a file-only route beneath any
        // selected new-format marker, regardless of protection mode.
        let managed = legacy_memory.path().join("managed");
        make_dir(&managed)?;
        write_new(
            &managed.join(cec_abci::local_custody::MARKER),
            &cec_abci::local_custody::marker_bytes([73; 32]),
        )?;
        let refused = managed.join("restored");
        if reconstruct_joint(&refused, &legacy_archive, &selected, context.clone()).is_ok()
            || refused.exists()
        {
            return Err(WalletError::RecoveryGuarded);
        }

        // Reproduce interruption after the exact encrypted sidecar is durable,
        // before destination creation. Retry uses the same archive/key/head.
        let interrupted = root.join("interrupted");
        make_dir(&interrupted)?;
        let custody = cec_abci::local_custody::read_marker(root).map_err(joint_error)?;
        if let Some(id) = custody {
            write_new(
                &interrupted.join(cec_abci::local_custody::MARKER),
                &cec_abci::local_custody::marker_bytes(id),
            )?;
        }
        let keyring = interrupted.join("keyring");
        make_dir(&keyring)?;
        if let Some(id) = custody {
            write_new(
                &keyring.join(cec_abci::local_custody::MARKER),
                &cec_abci::local_custody::marker_bytes(id),
            )?;
        }
        let owner = lock(&keyring, true)?;
        OpenedJointHead::initialize_recovery_guard(&keyring).map_err(joint_error)?;
        write_new(&keyring.join("current-head"), &selected.head)?;
        let directory = interrupted.join("data");
        let (archive_sha, archive_length) = archive_digest(&archive)?;
        let stage = RestoreStage {
            version: 1,
            selected_head_sha: digest(&selected.head),
            archive_sha,
            archive_length,
            wallet: selected.wallet,
            context: selected.context,
            destination: restore_destination(&directory)?,
        };
        let stage_path = restore_stage_path(&directory, &keyring)?;
        let raw = Zeroizing::new(serde_json::to_vec(&stage).map_err(|_| WalletError::Artifact)?);
        let cipher =
            age::encrypt(&identity.to_public(), &raw).map_err(|_| WalletError::Encryption)?;
        write_new(&stage_path, &cipher)?;
        sync_dir(&keyring)?;
        drop(owner);
        let restore = |identity: &x25519::Identity| {
            resume_reconstruct_joint_with_identity(
                &interrupted,
                &archive,
                &selected,
                context.clone(),
                identity,
            )
        };
        if restore(&wrong).is_ok()
            || directory.exists()
            || read_private(&stage_path, 16384)? != cipher
        {
            return Err(WalletError::Artifact);
        }
        let mut resumed = restore(&identity)?;
        if census(&mut resumed)? != expected
            || keyring.join("identity.txt").exists()
            || stage_path.exists()
        {
            return Err(WalletError::JournalRollback);
        }
        Ok(())
    }

    /// Borrow the already authenticated, permanently guarded archive selection.
    /// The owning Joint lease stays alive in the caller. First reads authenticate
    /// ciphertext; reuse checks immutable file stamps. The caller rechecks the selection after
    /// the closed domain audit. This reader has no writer or export capacity.
    #[cfg(feature = "pndr-send-candidate")]
    pub(crate) fn guarded_archive_reader(
        store: &mut IndexedStore,
        selection: &Selection,
    ) -> Result<IndexedStore> {
        if !capture_joint(store)?.same(selection)
            || !matches!(
                store.check_native_writable(),
                Err(WalletError::PersistenceUncertain)
            )
        {
            return Err(WalletError::Permissions);
        }
        let mut reader = store.history_comparison_reader(
            store.anchor.clone(),
            store.root.clone(),
            store.metadata.clone(),
            ExportSelection {
                capacity: None,
                selected_head: selection.head.to_vec(),
                metadata_objects: Vec::new(),
            },
        );
        reader.archive_audit_objects = Some(ArchiveAuditObjects::default());
        Ok(reader)
    }
    pub(crate) fn ancestry(store: &mut IndexedStore) -> Result<()> {
        store.audit_retained_ancestry()
    }
    pub(crate) fn publication_retention(store: &mut IndexedStore) -> Result<()> {
        store.audit_retained_ancestry_inner(true)
    }
    /// Bind the decrypted candidate's actual manifest edge to the private
    /// descriptor captured by the parent's already owned native head. A valid
    /// unrelated generation chain is not an authorized parent transition.
    pub(crate) fn publication_parent(
        store: &mut IndexedStore,
        source: &RootedPrivateSelection,
        bootstrap: bool,
    ) -> Result<()> {
        store.check_current()?;
        let source_anchor = Anchor {
            schema: SCHEMA.into(),
            wallet: source.wallet,
            context: context_digest(&source.context)?,
            generation: source.generation,
            manifest: source.manifest_cipher_sha,
        };
        if source.wallet != store.anchor.wallet
            || source_anchor.context != store.anchor.context
            || digest(&encode_anchor(&source_anchor)?) != source.rooted_manifest_commitment
            || store.read_cipher(source.manifest_cipher_sha)?.len() as u64
                != source.manifest_cipher_len
        {
            return Err(WalletError::JournalRollback);
        }
        let Object::Manifest { generation, .. } = store.read_object(source.manifest_cipher_sha)?
        else {
            return Err(WalletError::Artifact);
        };
        if generation != source.generation {
            return Err(WalletError::JournalRollback);
        }
        let Object::Manifest {
            generation,
            previous,
            ..
        } = store.read_object(store.anchor.manifest)?
        else {
            return Err(WalletError::Artifact);
        };
        if bootstrap {
            if store.anchor.manifest != source.manifest_cipher_sha
                || generation != source.generation
            {
                return Err(WalletError::JournalRollback);
            }
        } else if generation != source.generation.checked_add(1).ok_or(WalletError::Limit)?
            || previous != Some(source.manifest_cipher_sha)
        {
            return Err(WalletError::JournalRollback);
        }
        store.check_current()
    }
    pub(crate) fn archive_digest(path: &Path) -> Result<(Hash, u64)> {
        let mut file = open_private_archive(path)?;
        let length = file.metadata().map_err(|_| WalletError::Io)?.len();
        if length == 0 || length > CAP {
            return Err(WalletError::Limit);
        }
        let mut hash = Sha256::new();
        let mut total = 0u64;
        let mut buffer = Zeroizing::new([0; 65536]);
        loop {
            let n = file.read(&mut *buffer).map_err(|_| WalletError::Io)?;
            if n == 0 {
                break;
            }
            total = total.checked_add(n as u64).ok_or(WalletError::Limit)?;
            if total > CAP {
                return Err(WalletError::Limit);
            }
            hash.update(&buffer[..n]);
        }
        if total != length {
            return Err(WalletError::Artifact);
        }
        Ok((hash.finalize().into(), total))
    }
    pub(crate) fn export_joint_bounded(store: &mut IndexedStore, destination: &Path) -> Result<()> {
        let selected = capture_joint(store)?;
        export_bounded_inner(store, destination, selected)
    }
    fn export_bounded_inner(
        store: &mut IndexedStore,
        destination: &Path,
        selected: Selection,
    ) -> Result<()> {
        let parent = destination.parent().ok_or(WalletError::Permissions)?;
        private_dir(parent)?;
        require_absent(destination)?;
        let budget = store.maintenance_budget()?;
        let temporary = parent.join(format!(".pndr-native-{}.partial", random_name()?));
        let marker = parent.join(format!(".pndr-native-seen-{}", random_name()?));
        let file = {
            let _guard = budget.metadata_guard(parent)?;
            make_dir(&marker)?;
            new_file(&temporary)?
        };
        let writer = BudgetedWriter {
            file,
            budget: budget.clone(),
            observed_path: Some(temporary.clone()),
            publication: None,
            written: 0,
            materialized_files: 1,
        };
        // On-disk deduplication; no history-sized count-pass collection.
        let mut output = ExportStream::output(
            writer,
            marker.clone(),
            ArchiveExportLimits {
                max_archive_bytes: CAP,
                max_seen_files: CAP / 36,
            },
        );
        if store.stream_export(&mut output)?.is_none() {
            return Err(WalletError::Artifact);
        }
        let writer = output.writer.take().ok_or(WalletError::Artifact)?;
        writer.sync_all().map_err(|_| WalletError::Io)?;
        drop(writer);
        let current = capture_joint(store)?;
        if !current.same(&selected) {
            return Err(WalletError::JournalRollback);
        }
        {
            let _guard = budget.metadata_guard(parent)?;
            observed_hard_link(&temporary, destination).map_err(|_| WalletError::Io)?;
        }
        sync_dir(parent)?;
        for entry in fs::read_dir(&marker).map_err(|_| WalletError::Io)? {
            observed_remove_file(entry.map_err(|_| WalletError::Io)?.path())
                .map_err(|_| WalletError::Io)?;
        }
        fs::remove_dir(marker).map_err(|_| WalletError::Io)?;
        Ok(())
    }
}

/// Fixed labels only, at the test executable's existing private-capture boundary.
/// Preserve the typed product result, including the original failure if a later
/// conservative abort also fails. Never format an error payload or private DATA.
pub(crate) fn history_stage<T>(stage: &'static str, result: Result<T>) -> Result<T> {
    if let Err(error) = &result {
        history_failure(stage, error);
    }
    result
}

pub(crate) fn history_failure(stage: &'static str, error: &WalletError) {
    #[cfg(any(
        feature = "pndr-local-network-candidate",
        all(test, feature = "pndr-send-candidate")
    ))]
    {
        let class = match error {
            WalletError::History => "HISTORY",
            WalletError::JournalRollback => "JOURNAL",
            WalletError::RecoveryGuarded => "GUARDED",
            WalletError::PersistenceUncertain => "PERSISTENCE",
            WalletError::Limit => "CAPACITY",
            WalletError::Io => "IO",
            WalletError::Permissions => "PERMISSIONS",
            WalletError::Artifact => "ARTIFACT",
            WalletError::NotSynchronized => "NOT_SYNCHRONIZED",
            WalletError::Busy => "BUSY",
            WalletError::Note => "NOTE",
            WalletError::Network => "NETWORK",
            WalletError::Crypto => "CRYPTO",
            _ => "OTHER",
        };
        eprintln!("S23_HISTORY_STAGE stage={stage} class={class}");
    }
    #[cfg(not(any(
        feature = "pndr-local-network-candidate",
        all(test, feature = "pndr-send-candidate")
    )))]
    let _ = (stage, error);
}

// Calling-thread work accounting at both synchronous private archive constructors.
// This attributes work to the observation without conflating unrelated wallets on
// other threads. Counts attempted work, including failure; establishes no authority.
std::thread_local! {
    static OBSERVATION_ARCHIVE_BUILDS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}
pub(crate) fn record_observation_archive_build() {
    OBSERVATION_ARCHIVE_BUILDS.with(|count| count.set(count.get().saturating_add(1)));
}
pub(crate) fn observation_archive_build_count() -> u64 {
    OBSERVATION_ARCHIVE_BUILDS.with(std::cell::Cell::get)
}

#[cfg(test)]
#[test]
fn observation_archive_work_excludes_other_wallet_threads() {
    let before = observation_archive_build_count();
    std::thread::spawn(|| {
        assert_eq!(observation_archive_build_count(), 0);
        record_observation_archive_build();
        assert_eq!(observation_archive_build_count(), 1);
    })
    .join()
    .unwrap();
    assert_eq!(observation_archive_build_count(), before);
    record_observation_archive_build();
    assert_eq!(observation_archive_build_count(), before + 1);
}

pub(crate) struct HistoryTiming {
    stage: &'static str,
    started: std::time::Instant,
}
impl HistoryTiming {
    pub(crate) fn new(stage: &'static str) -> Self {
        Self {
            stage,
            started: std::time::Instant::now(),
        }
    }
}
impl Drop for HistoryTiming {
    fn drop(&mut self) {
        #[cfg(all(test, feature = "pndr-send-candidate"))]
        {
            let now = std::time::Instant::now();
            let deadline = cec_abci::pndr_transport::current_request_deadline();
            eprintln!(
                "S23_HISTORY_BUDGET stage={} elapsed_ms={} scoped={} remaining_ms={}",
                self.stage,
                now.duration_since(self.started).as_millis(),
                deadline.is_some(),
                deadline
                    .map(|end| end.saturating_duration_since(now).as_millis())
                    .unwrap_or(0)
            );
        }
        #[cfg(not(all(test, feature = "pndr-send-candidate")))]
        let _ = (self.stage, self.started);
    }
}

fn history_joint_error(error: cec_abci::joint_head::Error) -> WalletError {
    // The joint error enum has unit variants only; never format private data.
    #[cfg(all(test, feature = "pndr-send-candidate"))]
    eprintln!("S23_HISTORY_JOINT class={error:?}");
    joint_error(error)
}
