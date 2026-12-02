//! Current protected Joint DATA recovery. Complete secrets are spending-
//! equivalent; guarded archive inspection does not revoke key-holder authority.
use super::*;
use crate::indexed_store::pndr_native::{self, Selection};
use std::{fs::File, path::Path};
#[cfg(feature = "pndr-send-candidate")]
#[path = "pndr_archive_order.rs"]
mod archive_order;
#[cfg(feature = "pndr-local-network-candidate")]
#[path = "dpos_inventory.rs"]
mod dpos_inventory;
#[cfg(all(test, feature = "pndr-local-network-candidate"))]
pub(crate) use dpos_inventory::audit_sender_frame_inventory;
#[cfg(feature = "pndr-local-network-candidate")]
pub use dpos_inventory::StakingActionExclusionReason;
#[cfg(feature = "pndr-local-network-candidate")]
pub(crate) use dpos_inventory::{
    InventoryCompletion, StakingActionCensus, StakingActionCut, audit_commission_inventory,
    collect_staking_action_census, collect_staking_holdings, collect_staking_inventory,
    staking_position_id,
};
pub(crate) const DESCRIPTOR_CAP: usize = 4096;

/// Independently retained original enrollment, not an archive-supplied flag.
pub(crate) struct Original(pub [u8; 160]);
pub(crate) struct Inspection {
    pub metadata: Id,
    pub rows: Id,
    pub archive: Id,
    pub generation: u64,
    pub row_count: u64,
}
fn hash_frame(hash: &mut Sha256, bytes: &[u8]) {
    hash.update((bytes.len() as u64).to_be_bytes());
    hash.update(bytes);
}
fn put(out: &mut Vec<u8>, bytes: &[u8]) -> Result<()> {
    out.extend(
        u32::try_from(bytes.len())
            .map_err(|_| WalletError::Limit)?
            .to_be_bytes(),
    );
    out.extend(bytes);
    Ok(())
}
pub(crate) struct Decoder<'a> {
    raw: &'a [u8],
    at: usize,
}
impl<'a> Decoder<'a> {
    pub fn new(raw: &'a [u8]) -> Self {
        Self { raw, at: 0 }
    }
    pub fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.at.checked_add(n).ok_or(WalletError::Limit)?;
        let result = self.raw.get(self.at..end).ok_or(WalletError::Artifact)?;
        self.at = end;
        Ok(result)
    }
    pub fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.take(N)?.try_into().map_err(|_| WalletError::Artifact)
    }
    pub fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.array()?))
    }
    pub fn blob(&mut self, cap: usize) -> Result<&'a [u8]> {
        let n = u32::from_be_bytes(self.array()?) as usize;
        if n > cap {
            return Err(WalletError::Limit);
        }
        self.take(n)
    }
    pub fn end(&self) -> Result<()> {
        if self.at == self.raw.len() {
            Ok(())
        } else {
            Err(WalletError::Artifact)
        }
    }
}
fn selected_row_digest(store: &mut WalletStore) -> Result<(Id, Id, u64)> {
    let metadata = Sha256::digest(store.engine.metadata()?).into();
    let mut rows = Sha256::new();
    rows.update(b"CEC-PNDR-S12B-PRIVATE-ROWS\x01");
    let mut cursor = None;
    let mut count = 0u64;
    loop {
        let page = store.engine.page(cursor.as_ref(), 32)?;
        for (key, value) in page.rows {
            count = count.checked_add(1).ok_or(WalletError::Limit)?;
            hash_frame(&mut rows, &key);
            hash_frame(&mut rows, &value);
        }
        cursor = page.next;
        if cursor.is_none() {
            break;
        }
    }
    Ok((metadata, rows.finalize().into(), count))
}
fn inspection(store: &mut WalletStore, archive: &Path) -> Result<Inspection> {
    let timer = crate::pndr_archive_verifier::Stage::start("inspection_store_audit");
    store.audit()?;
    drop(timer);
    let timer = crate::pndr_archive_verifier::Stage::start("inspection_export_audit");
    audit_export_engine(&mut store.engine)?;
    drop(timer);
    let timer = crate::pndr_archive_verifier::Stage::start("inspection_ancestry");
    pndr_native::ancestry(&mut store.engine)?;
    drop(timer);
    let timer = crate::pndr_archive_verifier::Stage::start("inspection_row_digest");
    let (metadata, rows, count) = selected_row_digest(store)?;
    drop(timer);
    let _timer = crate::pndr_archive_verifier::Stage::start("inspection_archive_hash");
    let mut file = File::open(archive).map_err(|_| WalletError::Io)?;
    let mut hash = Sha256::new();
    let mut b = Zeroizing::new([0; 65536]);
    let mut total = 0u64;
    loop {
        let n = file.read(&mut *b).map_err(|_| WalletError::Io)?;
        if n == 0 {
            break;
        }
        total = total.checked_add(n as u64).ok_or(WalletError::Limit)?;
        if total > pndr_native::CAP {
            return Err(WalletError::Limit);
        }
        hash.update(&b[..n]);
    }
    Ok(Inspection {
        metadata,
        rows,
        archive: hash.finalize().into(),
        generation: store.engine.generation(),
        row_count: count,
    })
}
/// Actual selected DATA for a bounded fixture comparison; never a writer or
/// replay permit. Blob closure is audited before hashing every selected row.
#[cfg(test)]
#[derive(PartialEq, Eq)]
pub(crate) struct NativeFinancialData {
    pub(crate) head: Id,
    pub(crate) generation: u64,
    metadata: Id,
    rows: Id,
    row_count: u64,
}
#[cfg(test)]
pub(crate) fn selected_financial_data(store: &mut WalletStore) -> Result<NativeFinancialData> {
    store.ensure_committed()?;
    store.audit()?;
    audit_export_engine(&mut store.engine)?;
    pndr_native::ancestry(&mut store.engine)?;
    audit_joint_runtime(store)?;
    let (metadata, rows, row_count) = selected_row_digest(store)?;
    let head = store
        .joint_head()?
        .selection_hash()
        .map_err(|_| WalletError::History)?;
    Ok(NativeFinancialData {
        head,
        generation: store.generation(),
        metadata,
        rows,
        row_count,
    })
}
#[cfg(test)]
pub(crate) fn selected_native_data(store: &mut WalletStore) -> Result<Selection> {
    pndr_native::capture_joint(&mut store.engine)
}
/// DATA-only copy-on-write successor of a freshly guarded disposable import.
#[cfg(all(test, feature = "pndr-send-candidate"))]
pub(crate) fn fixture_append_guarded_archive_rows(
    store: &mut WalletStore,
    rows: Vec<(Vec<u8>, Vec<u8>)>,
    destination: &Path,
) -> Result<(Selection, Vec<u8>)> {
    pndr_native::fixture_append_guarded_archive_rows(&mut store.engine, rows, destination)
}
#[cfg(test)]
pub(crate) fn audit_materialized_parent(
    store: &mut WalletStore,
    source: &cec_abci::joint_head::RootedPrivateSelection,
) -> Result<()> {
    pndr_native::publication_parent(&mut store.engine, source, false)?;
    pndr_native::publication_retention(&mut store.engine)
}
// Owner-authenticated current Joint DATA protocol.
const JOINT_TAG: &[u8] = b"P4-JOINT-DATA-v2\0";
pub(crate) struct JointDescriptor {
    original: Original,
    selection: Selection,
    inspection: Inspection,
    archive_length: u64,
}
fn joint_context(original: &Original) -> cec_abci::joint_head::Context {
    cec_abci::joint_head::Context {
        network: original.0[..32].try_into().expect("fixed enrollment"),
        config: original.0[32..64].try_into().expect("fixed enrollment"),
        profile: original.0[64..96].try_into().expect("fixed enrollment"),
        genesis: original.0[96..128].try_into().expect("fixed enrollment"),
    }
}
fn joint_context_hash(original: &Original) -> Result<Id> {
    Ok(Sha256::digest(
        serde_json::to_vec(&joint_context(original)).map_err(|_| WalletError::Artifact)?,
    )
    .into())
}
impl JointDescriptor {
    #[cfg(test)]
    pub(crate) fn selected_wallet_data(&self) -> Id {
        self.selection.wallet
    }
    #[cfg(test)]
    pub(crate) fn selected_head_data(&self) -> &[u8] {
        &self.selection.head
    }
    #[cfg(test)]
    pub(crate) fn selected_generation_data(&self) -> u64 {
        self.selection.generation
    }
    /// Deliberately malformed fixture DATA. Keep every semantic field and
    /// original identity unchanged; bind only actual altered stream bytes.
    #[cfg(test)]
    fn rebind_archive_data(&mut self, archive: &[u8]) -> Result<()> {
        if archive.is_empty() || archive.len() as u64 > crate::pndr_archive_verifier::ARCHIVE_CAP {
            return Err(WalletError::Limit);
        }
        self.inspection.archive = Sha256::digest(archive).into();
        self.archive_length = archive.len() as u64;
        Ok(())
    }
    pub(crate) fn encode(&self) -> Result<Zeroizing<Vec<u8>>> {
        let mut b = Zeroizing::new(JOINT_TAG.to_vec());
        b.extend(self.original.0);
        b.extend(self.selection.generation.to_be_bytes());
        b.extend(self.selection.context);
        put(&mut b, &self.selection.head)?;
        put(&mut b, &self.selection.identity)?;
        b.extend(self.inspection.metadata);
        b.extend(self.inspection.rows);
        b.extend(self.inspection.archive);
        b.extend(self.inspection.row_count.to_be_bytes());
        b.extend(self.archive_length.to_be_bytes());
        if b.len() > DESCRIPTOR_CAP {
            return Err(WalletError::Limit);
        }
        Ok(b)
    }
    // This privileged seam consumes bytes after owner-envelope authentication.
    // The backend's archive never supplies original enrollment or a replay token.
    pub(crate) fn decode(raw: &[u8], original: &Original) -> Result<Self> {
        if raw.len() > DESCRIPTOR_CAP {
            return Err(WalletError::Limit);
        }
        let mut r = Decoder::new(raw);
        if r.take(JOINT_TAG.len())? != JOINT_TAG {
            return Err(WalletError::Artifact);
        }
        let retained = r.array::<160>()?;
        if retained != original.0 {
            return Err(WalletError::Network);
        }
        let generation = r.u64()?;
        let context = r.array()?;
        if context != joint_context_hash(original)? {
            return Err(WalletError::Network);
        }
        let head = Zeroizing::new(r.blob(4096)?.to_vec());
        let identity = Zeroizing::new(r.blob(256)?.to_vec());
        // Identity must be the original recovered age identity, never replaced.
        let _: age::x25519::Identity = std::str::from_utf8(&identity)
            .map_err(|_| WalletError::Encryption)?
            .parse()
            .map_err(|_| WalletError::Encryption)?;
        let inspection = Inspection {
            metadata: r.array()?,
            rows: r.array()?,
            archive: r.array()?,
            generation,
            row_count: r.u64()?,
        };
        let archive_length = r.u64()?;
        r.end()?;
        if head.is_empty() || archive_length == 0 || archive_length > pndr_native::CAP {
            return Err(WalletError::Limit);
        }
        Ok(Self {
            original: Original(retained),
            selection: Selection {
                wallet: retained[128..].try_into().expect("fixed enrollment"),
                context,
                generation,
                head,
                identity,
            },
            inspection,
            archive_length,
        })
    }
    fn check_store(&self, store: &mut WalletStore) -> Result<()> {
        store.check_recovered_joint_binding(&joint_context(&self.original))?;
        if !pndr_native::capture_joint(&mut store.engine)?.same(&self.selection) {
            return Err(WalletError::JournalRollback);
        }
        Ok(())
    }
}
pub(crate) fn joint_enrollment(store: &mut WalletStore) -> Result<Original> {
    let selection = pndr_native::capture_joint(&mut store.engine)?;
    let m = store.metadata()?;
    let b = m.binding.as_ref().ok_or(WalletError::Network)?;
    let mut original = [0; 160];
    for (slot, data) in original.chunks_exact_mut(32).zip([
        m.network,
        b.config,
        m.profile,
        b.genesis,
        selection.wallet,
    ]) {
        slot.copy_from_slice(&data);
    }
    Ok(Original(original))
}
pub(crate) fn export_joint(
    store: &mut WalletStore,
    original: &Original,
    path: &Path,
) -> Result<JointDescriptor> {
    export_joint_staged(store, original, path, &mut "START")
}
#[cfg(all(test, feature = "pndr-local-network-candidate"))]
pub(crate) fn diagnose_joint_export(
    store: &mut WalletStore,
    original: &Original,
    path: &Path,
) -> (Result<JointDescriptor>, &'static str) {
    let mut stage = "START";
    let result = export_joint_staged(store, original, path, &mut stage);
    (result, stage)
}
fn export_joint_staged(
    store: &mut WalletStore,
    original: &Original,
    path: &Path,
    stage: &mut &'static str,
) -> Result<JointDescriptor> {
    crate::indexed_store::record_observation_archive_build();
    *stage = "ENSURE_COMMITTED";
    store.ensure_committed()?;
    *stage = "CAPTURE_JOINT";
    let selected = pndr_native::capture_joint(&mut store.engine)?;
    // Mutable actor backup jobs are outside the selected financial archive.
    // A live job must finish or remain explicitly guarded; it is never omitted
    // and silently promoted as a completed recovery closure.
    *stage = "CHECK_RUNTIME_JOBS";
    if !store.runtime_job_active(None, 1)?.is_empty() {
        return Err(WalletError::RecoveryGuarded);
    }
    *stage = "CHECK_RECOVERED_BINDING";
    store.check_recovered_joint_binding(&joint_context(original))?;
    *stage = "CHECK_ORIGINAL_CONTEXT";
    if selected.wallet != original.0[128..] || selected.context != joint_context_hash(original)? {
        return Err(WalletError::Network);
    }
    *stage = "AUDIT_STORE";
    store.audit()?;
    *stage = "AUDIT_EXPORT_ENGINE";
    audit_export_engine(&mut store.engine)?;
    *stage = "AUDIT_ANCESTRY";
    pndr_native::ancestry(&mut store.engine)?;
    *stage = "AUDIT_RUNTIME";
    audit_joint_runtime(store)?;
    *stage = "WRITE_BOUNDED_ARCHIVE";
    pndr_native::export_joint_bounded(&mut store.engine, path)?;
    describe_joint_archive_staged(store, original, path, stage)
}
/// Construct actual owner DATA from one already materialized native archive
/// and its owned store. No second export, source path or expected projection
/// participates. The verifier uses its fresh audited guarded import here.
pub(crate) fn describe_joint_archive(
    store: &mut WalletStore,
    original: &Original,
    path: &Path,
) -> Result<JointDescriptor> {
    describe_joint_archive_staged(store, original, path, &mut "START")
}
fn describe_joint_archive_staged(
    store: &mut WalletStore,
    original: &Original,
    path: &Path,
    stage: &mut &'static str,
) -> Result<JointDescriptor> {
    *stage = "DESCRIPTOR_ENSURE_COMMITTED";
    store.ensure_committed()?;
    *stage = "DESCRIPTOR_CAPTURE_JOINT";
    let selected = pndr_native::capture_joint(&mut store.engine)?;
    *stage = "DESCRIPTOR_RECOVERED_BINDING";
    store.check_recovered_joint_binding(&joint_context(original))?;
    *stage = "DESCRIPTOR_ORIGINAL_CONTEXT";
    if selected.wallet != original.0[128..] || selected.context != joint_context_hash(original)? {
        return Err(WalletError::Network);
    }
    *stage = "DESCRIPTOR_INSPECTION";
    let inspected = inspection(store, path)?;
    *stage = "DESCRIPTOR_ARCHIVE_DIGEST";
    let (archive, archive_length) = pndr_native::archive_digest(path)?;
    *stage = "DESCRIPTOR_ARCHIVE_MATCH";
    if archive != inspected.archive {
        return Err(WalletError::Artifact);
    }
    let d = JointDescriptor {
        original: Original(original.0),
        selection: selected,
        inspection: inspected,
        archive_length,
    };
    *stage = "DESCRIPTOR_CHECK_STORE";
    d.check_store(store)?;
    // A descriptor that cannot fit the versioned protocol is never published.
    *stage = "DESCRIPTOR_ENCODE";
    let _ = d.encode()?;
    *stage = "COMPLETE";
    Ok(d)
}
fn equal_inspection(a: &Inspection, b: &Inspection) -> bool {
    a.metadata == b.metadata
        && a.rows == b.rows
        && a.archive == b.archive
        && a.generation == b.generation
        && a.row_count == b.row_count
}
pub(crate) fn audit_joint_runtime(store: &mut WalletStore) -> Result<()> {
    #[cfg(feature = "pndr-send-candidate")]
    let (context, wallet) = {
        let head = store.joint_head()?;
        (
            head.expected_context().clone(),
            head.wallet_identity().map_err(|_| WalletError::History)?,
        )
    };
    audit_joint_runtime_data(
        store,
        #[cfg(feature = "pndr-send-candidate")]
        &context,
        #[cfg(feature = "pndr-send-candidate")]
        wallet,
    )
}
fn audit_joint_runtime_data(
    store: &mut WalletStore,
    #[cfg(feature = "pndr-send-candidate")] context: &cec_abci::joint_head::Context,
    #[cfg(feature = "pndr-send-candidate")] wallet: Id,
) -> Result<()> {
    {
        let _timer = crate::pndr_archive_verifier::Stage::start("runtime_keys");
        audit_joint_keys(store)?;
    }
    #[cfg(feature = "pndr-note-import-candidate")]
    {
        let _timer = crate::pndr_archive_verifier::Stage::start("runtime_deliveries");
        audit_joint_deliveries(store)?;
    }
    if !store.runtime_page(None, 1)?.is_empty() {
        return Err(WalletError::Artifact);
    }
    #[cfg(feature = "pndr-send-candidate")]
    {
        let _timer = crate::pndr_archive_verifier::Stage::start("runtime_send");
        store.audit_pndr_send()?;
    }
    #[cfg(feature = "pndr-send-candidate")]
    {
        let _timer = crate::pndr_archive_verifier::Stage::start("runtime_contacts");
        store.audit_pndr_contacts()?;
    }
    #[cfg(feature = "pndr-send-candidate")]
    {
        let _timer = crate::pndr_archive_verifier::Stage::start("runtime_workflow");
        store.audit_pndr_workflow_data(context, wallet)?;
    }
    #[cfg(feature = "pndr-send-candidate")]
    {
        let _timer = crate::pndr_archive_verifier::Stage::start("runtime_dpos");
        store.audit_dpos_owner()?;
    }
    #[cfg(feature = "pndr-send-candidate")]
    {
        let _timer = crate::pndr_archive_verifier::Stage::start("runtime_swaps");
        store.audit_swap_owner()?;
    }
    Ok(())
}
/// Validate the retained S16 domains with the normal archive import. This is a
/// closure audit, not envelope authentication or a replacement for genuine
/// history verification. Missing selected generations remain explicitly absent.
#[cfg(feature = "pndr-note-import-candidate")]
pub(crate) fn audit_joint_deliveries(store: &mut WalletStore) -> Result<()> {
    use crate::wallet_store::pndr_import::{
        DeliveryData, DeliveryState, ImportAssociation, ImportDisposition,
    };
    use cec_crypto::pndr_nd1::{self as nd1, Context, Purpose};
    let m = store.metadata()?.clone();
    let binding = m.binding.as_ref().ok_or(WalletError::Network)?;
    let progress = store.pndr_progress()?;
    if progress.reconciled > progress.delivered
        || progress.completed > progress.delivered
        || progress.cursor.len() > 512
    {
        return Err(WalletError::Artifact);
    }
    let mut seen = std::collections::BTreeSet::new();
    for grant in store.pndr_ring()? {
        let context = Context::decode(&grant.context).map_err(|_| WalletError::Artifact)?;
        if !seen.insert(grant.context.clone())
            || seen.len() > 128
            || context.network() != m.network
            || context.config() != binding.config
            || context.profile() != m.profile
            || context.genesis() != binding.genesis
        {
            return Err(WalletError::Artifact);
        }
        if let Some(seed) = grant.seed {
            let mut hash = Sha256::new();
            hash.update(b"CEC-NAM-LOCAL-GRANT-v1");
            hash.update(seed);
            hash.update(&grant.context);
            if <Id>::from(hash.finalize()) != grant.seed_commitment {
                return Err(WalletError::Note);
            }
        }
    }
    let mut cursor = None;
    let mut delivered = 0u64;
    let mut imported = 0u64;
    let mut last_cursor = Vec::new();
    loop {
        let page = store.engine.prefix(
            b"p/nam-delivery/",
            cursor.as_ref(),
            32,
            crate::indexed_store::MAX_PAGE_BYTES,
        )?;
        for (row, raw) in page.rows {
            delivered = delivered.checked_add(1).ok_or(WalletError::Limit)?;
            let delivery: DeliveryData = decode(&raw)?;
            let state = store.pndr_delivery_state(delivered)?;
            if row != sequence_key(b"p/nam-delivery/", delivered)
                || delivery.sequence != delivered
                || delivery.cursor.len() > 512
                || state.next_payment > m.public_scan_count
            {
                return Err(WalletError::Artifact);
            }
            nd1::parse_frame(&delivery.frame, Purpose::Delivery)
                .map_err(|_| WalletError::Artifact)?;
            if state.disposition == ImportDisposition::Imported {
                let nf = state.nullifier.ok_or(WalletError::Note)?;
                if store.pndr_association(&nf)?.is_none() || store.nam_note(&nf)?.is_none() {
                    return Err(WalletError::Note);
                }
                imported = imported.checked_add(1).ok_or(WalletError::Limit)?;
            } else if state.nullifier.is_some() {
                return Err(WalletError::Artifact);
            }
            last_cursor = delivery.cursor;
        }
        cursor = page.next;
        if cursor.is_none() {
            break;
        }
    }
    if delivered != progress.delivered
        || imported != progress.completed
        || last_cursor != progress.cursor
    {
        return Err(WalletError::Artifact);
    }
    // Reject orphan current-state records as well as missing states above.
    let mut cursor = None;
    let mut states = 0u64;
    let state_prefix = CurrentIndexKey::new(b"nam-delivery-state/")?;
    loop {
        let page = store.engine.prefix(
            state_prefix.as_bytes(),
            cursor.as_ref(),
            32,
            crate::indexed_store::MAX_PAGE_BYTES,
        )?;
        for (row, raw) in page.rows {
            states = states.checked_add(1).ok_or(WalletError::Limit)?;
            let _: DeliveryState = decode(&raw)?;
            if row
                != CurrentIndexKey::new(&sequence_key(b"nam-delivery-state/", states))?.as_bytes()
            {
                return Err(WalletError::Artifact);
            }
        }
        cursor = page.next;
        if cursor.is_none() {
            break;
        }
    }
    if states != delivered {
        return Err(WalletError::Artifact);
    }
    let mut cursor = None;
    loop {
        let page = store.engine.prefix(
            b"p/nam-note-association/",
            cursor.as_ref(),
            32,
            crate::indexed_store::MAX_PAGE_BYTES,
        )?;
        for (row, raw) in page.rows {
            let a: ImportAssociation = decode(&raw)?;
            let note = store.nam_note(&a.nullifier)?.ok_or(WalletError::Note)?;
            let indexed: Id = store.required(&sequence_key(b"p/nam-note-position/", a.position))?;
            if row != key(b"p/nam-note-association/", &a.nullifier)
                || indexed != a.nullifier
                || a.network != m.network
                || a.profile != m.profile
                || a.genesis != binding.genesis
                || (a.tid != binding.genesis
                    && usize::from(a.output_index) >= cec_nam::note::OUTPUTS)
                || note.origin != a.tid
                || note.output_index != a.output_index
                || note.commitment != a.commitment
                || note.position != a.position
            {
                return Err(WalletError::Note);
            }
        }
        cursor = page.next;
        if cursor.is_none() {
            break;
        }
    }
    Ok(())
}
/// Private native verifier seam. This returns no store, writer or replay token
/// and cannot substitute caller-supplied rows for the maintained import audit.
pub(crate) fn audit_publication_import_contents(
    store: &mut WalletStore,
    selection: &Selection,
    source: &cec_abci::joint_head::RootedPrivateSelection,
    bootstrap: bool,
) -> Result<()> {
    let timer = crate::pndr_archive_verifier::Stage::start("publication_store_audit");
    store.audit()?;
    drop(timer);
    let timer = crate::pndr_archive_verifier::Stage::start("publication_export_audit");
    audit_export_engine(&mut store.engine)?;
    drop(timer);
    let timer = crate::pndr_archive_verifier::Stage::start("publication_parent");
    pndr_native::publication_parent(&mut store.engine, source, bootstrap)?;
    drop(timer);
    let timer = crate::pndr_archive_verifier::Stage::start("publication_retention");
    pndr_native::publication_retention(&mut store.engine)?;
    drop(timer);
    let timer = crate::pndr_archive_verifier::Stage::start("publication_runtime");
    #[cfg(feature = "pndr-send-candidate")]
    {
        let context = store.joint_head()?.expected_context().clone();
        let reader = pndr_native::guarded_archive_reader(&mut store.engine, selection)?;
        let mut data = retained_projection_store(reader)?;
        audit_joint_runtime_data(&mut data, &context, selection.wallet)?;
        crate::pndr_archive_verifier::Stage::audit_work(data.engine.archive_audit_work());
        // DATA reader drops here. No checked fact or authority crosses requests.
    }
    #[cfg(not(feature = "pndr-send-candidate"))]
    audit_joint_runtime(store)?;
    drop(timer);
    let _timer = crate::pndr_archive_verifier::Stage::start("publication_selection_guard");
    if !pndr_native::capture_joint(&mut store.engine)?.same(selection) {
        return Err(WalletError::JournalRollback);
    }
    if !matches!(
        store.check_native_writable(),
        Err(WalletError::PersistenceUncertain)
    ) {
        return Err(WalletError::Permissions);
    }
    Ok(())
}
pub(crate) fn audit_joint_keys(store: &mut WalletStore) -> Result<()> {
    let seed = store.seed_copy()?;
    #[cfg(feature = "pndr-note-import-candidate")]
    {
        let secret = crate::nam_spending_secret(&seed)?;
        let mut after = None;
        loop {
            let notes = store.nam_notes(after, 32)?;
            for note in &notes {
                let opening =
                    cec_nam::note::Opening::decode(&note.opening).map_err(|_| WalletError::Note)?;
                let native_genesis = store
                    .metadata()?
                    .binding
                    .as_ref()
                    .ok_or(WalletError::Network)?
                    .genesis;
                let canonical: Id = store.required(&key(b"p/nam-commitment/", &note.commitment))?;
                if canonical != note.nullifier
                    || note.origin != native_genesis
                        && store.pndr_association(&note.nullifier)?.is_none()
                {
                    return Err(WalletError::Note);
                }
                if opening.commitment().map_err(|_| WalletError::Note)?.bytes() != note.commitment
                    || opening
                        .nullifier(secret.field())
                        .map_err(|_| WalletError::Note)?
                        .bytes()
                        != note.nullifier
                    || (note.origin
                        != store
                            .metadata()?
                            .binding
                            .as_ref()
                            .ok_or(WalletError::Network)?
                            .genesis
                        && usize::from(note.output_index) >= cec_nam::note::OUTPUTS)
                {
                    return Err(WalletError::Note);
                }
            }
            if notes.len() < 32 {
                break;
            }
            after = notes.last().map(|note| note.nullifier);
        }
    }
    // Current protected snapshots never accept predecessor monetary rows.
    // Historical stores are retained on disk; no reader converts their notes.
    let predecessor_note = CurrentIndexKey::new(b"note/")?;
    for prefix in [b"p/note/".as_slice(), predecessor_note.as_bytes()] {
        if !store
            .engine
            .prefix(prefix, None, 1, crate::indexed_store::MAX_PAGE_BYTES)?
            .rows
            .is_empty()
        {
            return Err(WalletError::Artifact);
        }
    }
    let intent_count = store.metadata()?.intent_count;
    for sequence in 1..=intent_count {
        let id: Id = decode(
            &store
                .engine
                .read(&sequence_key(b"p/intent-seq/", sequence))?
                .ok_or(WalletError::Artifact)?,
        )?;
        let intent = store.intent_data(&id)?;
        if matches!(store.intent_state(&id)?, Some(IntentState::Prepared)) && {
            #[cfg(feature = "pndr-send-candidate")]
            {
                !store.prepared_conditional_retired_binding(id)?
            }
            #[cfg(not(feature = "pndr-send-candidate"))]
            {
                true
            }
        } {
            for nf in &intent.inputs {
                let lock = store.lock_data(nf)?.ok_or(WalletError::RecoveryGuarded)?;
                if lock.original != id {
                    return Err(WalletError::RecoveryGuarded);
                }
            }
        }
    }
    Ok(())
}

#[cfg(feature = "pndr-send-candidate")]
pub(crate) fn audit_swap_native_history(
    store: &mut WalletStore,
    replay: &mut impl DposRecoveryView,
    descriptor: &cec_ledger::descriptor::NetworkDescriptor,
) -> Result<()> {
    let handoffs = store.swap_handoffs()?;
    if handoffs.is_empty() {
        return Ok(());
    }
    store.audit_swap_native_context(&crate::swap_owner::native_context_for_descriptor(
        descriptor,
    )?)?;
    let verifier = crate::wallet_v2::native_verifier(descriptor)?;
    for retained in handoffs {
        let trade = store.swap_trade(&retained.trade)?;
        let position = store
            .payment_position(&retained.tx)?
            .ok_or(WalletError::History)?;
        if position.global_index >= replay.payment_count()? {
            return Err(WalletError::History);
        }
        let actual = replay.payment(position.global_index)?;
        let stored = retained.funding()?;
        if actual.tx != stored.tx
            || actual.height != stored.height
            || actual.index != stored.index
            || actual.first_position != stored.first_position
            || actual.nullifiers != stored.nullifiers
            || actual.output_positions != stored.output_positions
            || actual.payment != stored.payment
            || replay.applied(&actual.tx)? != Some((actual.height, actual.index))
        {
            return Err(WalletError::History);
        }
        verifier
            .verify(&actual.payment)
            .map_err(|_| WalletError::History)?;
        let candidate = cec_nam::operation::Candidate::decode(&actual.payment)
            .map_err(|_| WalletError::History)?;
        if candidate.body.context != *descriptor.nam_context()
            || candidate.identity().map_err(|_| WalletError::History)? != actual.tx
            || candidate.body.outputs.first().map(|o| o.bytes()) != Some(trade.escrow)
            || candidate.body.outputs.len() != actual.output_positions.len()
        {
            return Err(WalletError::History);
        }
        for (index, commitment) in candidate.body.outputs.iter().enumerate() {
            let expected = actual
                .first_position
                .checked_add(index as u64)
                .ok_or(WalletError::Arithmetic)?;
            if actual.output_positions[index] != expected
                || replay.commitment(expected)? != commitment.bytes()
            {
                return Err(WalletError::History);
            }
        }
    }
    Ok(())
}

fn audit_joint_financial_history(
    store: &mut WalletStore,
    replay: &mut cec_abci::incremental::GuardedRecoveryReplay,
    genesis: &cec_abci::genesis::ApplicationGenesis,
) -> Result<()> {
    let descriptor = genesis.ledger().descriptor();
    #[cfg(feature = "pndr-send-candidate")]
    if descriptor.swaps_enabled() {
        store.audit_swap_native_context(&crate::swap_owner::native_context_for_descriptor(
            descriptor,
        )?)?;
        audit_swap_native_history(store, replay, descriptor)?;
    }
    let registry = replay.nam_registry().map_err(|_| WalletError::History)?;
    if registry.context() != descriptor.nam_context() {
        return Err(WalletError::Network);
    }
    #[cfg(feature = "pndr-send-candidate")]
    store.audit_contribution_budget_scope(descriptor, genesis.ledger().genesis_hash())?;
    let verifier = crate::wallet_v2::native_verifier(descriptor)?;
    for kind in [HistoryKind::Operations, HistoryKind::Receipts] {
        let mut cursor = None;
        loop {
            let page = store.history(kind, cursor.as_ref(), 32)?;
            for item in page.items {
                let (tx, scope, blob, owned) = match item {
                    HistoryItem::Operation(op) => {
                        (op.tx, op.candidate_scope, op.bytes, op.owned_real_inputs)
                    }
                    HistoryItem::Receipt(receipt) => (
                        receipt.tx,
                        receipt.candidate_scope,
                        receipt.bytes,
                        Vec::new(),
                    ),
                    _ => return Err(WalletError::Artifact),
                };
                let mut bytes = Zeroizing::new(Vec::new());
                store.stream_blob(&blob, &mut *bytes)?;
                let raw = if matches!(kind, HistoryKind::Receipts)
                    && cec_core::conditional::FeeGroup::is_group(&bytes)
                {
                    replay
                        .verify_fee_group_evidence(&bytes)
                        .map_err(|_| WalletError::History)?;
                    let group = cec_core::conditional::FeeGroup::decode(&bytes)
                        .map_err(|_| WalletError::Receipt)?;
                    let target = cec_nam::operation::Candidate::decode(&group.target)
                        .map_err(|_| WalletError::Receipt)?;
                    if target.identity().map_err(|_| WalletError::Receipt)? == tx {
                        group.target
                    } else {
                        let entry = group
                            .additions
                            .into_iter()
                            .find(|e| e.binding.contribution == tx)
                            .ok_or(WalletError::Receipt)?;
                        if cec_nam::operation::Candidate::decode(&entry.payment)
                            .map_err(|_| WalletError::Receipt)?
                            .identity()
                            .map_err(|_| WalletError::Receipt)?
                            != tx
                        {
                            return Err(WalletError::Receipt);
                        }
                        entry.payment
                    }
                } else if matches!(kind, HistoryKind::Receipts) {
                    cec_core::certificate::Receipt::decode_selected(
                        &bytes,
                        &genesis.ledger().context(),
                        descriptor.roster(),
                        descriptor.limits().max_transaction_bytes,
                        descriptor.receipt_profile(),
                    )
                    .map_err(|_| WalletError::Receipt)?
                    .payment
                    .to_vec()
                } else {
                    bytes.to_vec()
                };
                let candidate = cec_nam::operation::Candidate::decode(&raw)
                    .map_err(|_| WalletError::Artifact)?;
                if candidate.body.context != *descriptor.nam_context()
                    || candidate.identity().map_err(|_| WalletError::Artifact)? != tx
                    || candidate
                        .body
                        .nullifiers
                        .iter()
                        .map(|n| n.bytes())
                        .collect::<Vec<_>>()
                        != scope
                {
                    return Err(WalletError::Artifact);
                }
                let applied = replay.applied(&tx).map_err(|_| WalletError::History)?;
                if let Some(at) = applied {
                    // Native replay authenticated historical issuer keys/nonces.
                    // Rechecking an old mint against today's rotated key is wrong.
                    let row = recovered_payment(replay, &tx)?;
                    if (row.height, row.index) != at
                        || row.payment != raw
                        || row.nullifiers != scope
                    {
                        return Err(WalletError::History);
                    }
                } else {
                    // A retained uncertain candidate remains locked. Its proof
                    // and current authority are checked without applying it.
                    registry
                        .check(&candidate)
                        .map_err(|_| WalletError::Crypto)?;
                    if candidate.body.needs_proof() {
                        if !replay
                            .accepted_root(&candidate.body.root.bytes())
                            .map_err(|_| WalletError::History)?
                        {
                            return Err(WalletError::History);
                        }
                        verifier.verify(&raw).map_err(|_| WalletError::Crypto)?;
                    }
                }
                for nf in &owned {
                    #[cfg(feature = "pndr-note-import-candidate")]
                    let missing_note = store.nam_note(nf)?.is_none();
                    #[cfg(not(feature = "pndr-note-import-candidate"))]
                    let missing_note = true;
                    if !scope.contains(nf) || missing_note {
                        return Err(WalletError::Note);
                    }
                    if store.state_data(&tx)?.is_some_and(|state| {
                        matches!(state.state, CurrentState::Pending | CurrentState::Final)
                    }) && store.lock_data(nf)?.is_none_or(|lock| lock.original != tx)
                    {
                        return Err(WalletError::RecoveryGuarded);
                    }
                }
                if store
                    .state_data(&tx)?
                    .is_some_and(|state| state.state == CurrentState::Checkpointed)
                    && applied.is_none()
                {
                    return Err(WalletError::History);
                }
            }
            cursor = page.next;
            if cursor.is_none() {
                break;
            }
        }
    }
    #[cfg(feature = "pndr-send-candidate")]
    audit_joint_dpos_history(store, replay, genesis)?;
    #[cfg(feature = "pndr-send-candidate")]
    audit_conditional_send_history(store, replay)?;
    history_stage(71);
    #[cfg(feature = "pndr-local-network-candidate")]
    if descriptor.dpos_reserve_recovery() || descriptor.dpos_share_recovery() {
        history_stage(72);
        let (root, size) = replay.note_tree().map_err(|_| WalletError::History)?;
        history_stage(73);
        audit_transfer_free_dpos_native_positions(store, replay, genesis)?;
        if descriptor.dpos_share_recovery() {
            audit_p11_share_state(store, replay, genesis, false)?;
            store.audit_p11_zero_ordinary_state(genesis, root, size)?;
        } else {
            store.audit_p10_zero_ordinary_state(genesis, root, size)?;
        }
        history_stage(74);
    }
    Ok(())
}

fn recovered_payment(
    replay: &mut cec_abci::incremental::GuardedRecoveryReplay,
    tx: &Id,
) -> Result<cec_ledger::paged_state::PublicPaymentRow> {
    for index in 0..replay.payment_count().map_err(|_| WalletError::History)? {
        let row = replay.payment(index).map_err(|_| WalletError::History)?;
        if row.tx == *tx {
            return Ok(row);
        }
    }
    Err(WalletError::History)
}

#[cfg(feature = "pndr-note-import-candidate")]
fn audit_joint_nam_notes(
    store: &mut WalletStore,
    replay: &mut cec_abci::incremental::GuardedRecoveryReplay,
    genesis: &cec_abci::genesis::ApplicationGenesis,
) -> Result<()> {
    let mut after = None;
    loop {
        let notes = store.nam_notes(after, 32)?;
        for note in &notes {
            if replay
                .commitment(note.position)
                .map_err(|_| WalletError::Note)?
                != note.commitment
            {
                return Err(WalletError::Note);
            }
            let association = store
                .pndr_association(&note.nullifier)?
                .ok_or(WalletError::Note)?;
            let state = if note.origin == genesis.ledger().genesis_hash() {
                let position = usize::try_from(note.position).map_err(|_| WalletError::Note)?;
                if genesis
                    .ledger()
                    .descriptor()
                    .nam_genesis()
                    .opening(position)
                    .map_err(|_| WalletError::Note)?
                    .encode()
                    .map_err(|_| WalletError::Note)?
                    .as_slice()
                    != note.opening
                    || usize::from(note.output_index) != position
                    || note.internal
                    || association.accepted_height != 0
                {
                    return Err(WalletError::Note);
                }
                genesis.ledger().state_hash()
            } else {
                let row = recovered_payment(replay, &note.origin)?;
                validate_nam_note_inclusion(
                    note,
                    &association,
                    &row,
                    genesis.ledger().descriptor().nam_context(),
                )?;
                replay
                    .state_hash_at(row.height)
                    .map_err(|_| WalletError::History)?
            };
            if association.accepted_state != state {
                return Err(WalletError::History);
            }
        }
        if notes.len() < 32 {
            break;
        }
        after = notes.last().map(|note| note.nullifier);
    }
    Ok(())
}

#[cfg(feature = "pndr-note-import-candidate")]
pub(crate) fn validate_nam_note_inclusion(
    note: &NamNoteData,
    association: &crate::wallet_store::pndr_import::ImportAssociation,
    row: &cec_ledger::paged_state::PublicPaymentRow,
    context: &cec_nam::operation::Context,
) -> Result<()> {
    let candidate =
        cec_nam::operation::Candidate::decode(&row.payment).map_err(|_| WalletError::Artifact)?;
    let index = usize::from(note.output_index);
    crate::wallet_v2::require_ordinary_native_output(&candidate.body, index)?;
    if candidate.body.context != *context
        || row.tx != note.origin
        || candidate.identity().map_err(|_| WalletError::Artifact)? != row.tx
        || candidate.body.outputs.get(index).map(|cm| cm.bytes()) != Some(note.commitment)
        || row.first_position.checked_add(index as u64) != Some(note.position)
        || row.output_positions.get(index) != Some(&note.position)
        || association.accepted_height != row.height
    {
        return Err(WalletError::Note);
    }
    Ok(())
}

#[cfg(all(test, feature = "pndr-note-import-candidate"))]
mod nam_inclusion_tests {
    use super::*;

    #[test]
    fn recovered_nam_note_requires_exact_output_position_origin_and_context() {
        use cec_nam::{
            note::{FieldBytes, Opening},
            operation::{Body, Candidate, Context, Kind},
        };
        let context = Context {
            bootstrap: [4; 32],
            genesis: [5; 32],
            proof: [6; 32],
            policy: [7; 32],
        };
        let secret = FieldBytes::new([2; 32]).unwrap();
        let opening = Opening::new(
            [9; 32],
            123,
            FieldBytes::from_field(cec_nam::note::owner(secret.field()).unwrap()),
        )
        .unwrap();
        let cm = opening.commitment().unwrap();
        // Framed source DATA only: the enclosing genuine replay supplies proof
        // validity. This regression checks the private/native association join.
        let candidate = Candidate {
            body: Body {
                context: context.clone(),
                root: FieldBytes::new([1; 32]).unwrap(),
                nullifiers: vec![FieldBytes::new([3; 32]).unwrap()],
                outputs: vec![cm],
                fee: 0,
                admission: cec_nam::operation::AdmissionPolicy::HistoricalNam2,
                kind: Kind::Transfer,
            },
            proof: vec![1],
            signature: None,
        };
        let tx = candidate.identity().unwrap();
        let note = NamNoteData {
            origin: tx,
            output_index: 0,
            nullifier: opening.nullifier(secret.field()).unwrap().bytes(),
            commitment: cm.bytes(),
            opening: opening.encode().unwrap().to_vec(),
            internal: false,
            position: 42,
        };
        let association = crate::wallet_store::pndr_import::ImportAssociation {
            request: None,
            network: [10; 32],
            genesis: [11; 32],
            profile: context.proof,
            tid: tx,
            output_index: 0,
            commitment: note.commitment,
            nullifier: note.nullifier,
            position: 42,
            accepted_height: 8,
            accepted_state: [12; 32],
        };
        let mut row = cec_ledger::paged_state::PublicPaymentRow {
            height: 8,
            index: 0,
            first_position: 42,
            tx,
            nullifiers: vec![[3; 32]],
            output_positions: vec![42],
            payment: candidate.encode().unwrap(),
        };
        validate_nam_note_inclusion(&note, &association, &row, &context).unwrap();
        row.output_positions[0] = 43;
        assert!(validate_nam_note_inclusion(&note, &association, &row, &context).is_err());
        row.output_positions[0] = 42;
        row.first_position = 41;
        assert!(validate_nam_note_inclusion(&note, &association, &row, &context).is_err());
        row.first_position = 42;
        row.tx[0] ^= 1;
        assert!(validate_nam_note_inclusion(&note, &association, &row, &context).is_err());
        row.tx = tx;
        let mut changed = context;
        changed.policy[0] ^= 1;
        assert!(validate_nam_note_inclusion(&note, &association, &row, &changed).is_err());
        let mut changed = association;
        changed.accepted_height += 1;
        assert!(
            validate_nam_note_inclusion(&note, &changed, &row, &candidate.body.context).is_err()
        );
    }
}


#[cfg(feature = "pndr-send-candidate")]
mod checked_inventory {
    use super::{DposRecoveryView, Id, Result};

    /// A borrowed authenticated public owner. Only the checked replay implementations
    /// below can pair this private adapter with a native inventory checkpoint.
    pub(crate) struct CheckedDposInventoryView<'a> {
        owner: &'a mut dyn DposRecoveryView,
    }
    impl<'a> CheckedDposInventoryView<'a> {
        pub(super) fn incremental(owner: &'a mut cec_abci::incremental::VerifiedIncremental) -> Self {
            Self { owner }
        }
        pub(super) fn recovery(owner: &'a mut cec_abci::incremental::GuardedRecoveryReplay) -> Self {
            Self { owner }
        }
        #[cfg(feature = "pndr-local-network-candidate")]
        pub(super) fn stopped(owner: &'a mut cec_abci::client_trust::StoppedStakingInventory<'_>) -> Self {
            Self { owner }
        }
    }

    impl DposRecoveryView for CheckedDposInventoryView<'_> {
        fn checked_dpos_inventory(
            &self,
        ) -> Result<Option<cec_abci::incremental::CheckedDposInventory>> {
            self.owner.checked_dpos_inventory()
        }
        fn note_tree(&mut self) -> Result<(Id, u64)> {
            self.owner.note_tree()
        }
        fn commitment(&mut self, position: u64) -> Result<Id> {
            self.owner.commitment(position)
        }
        fn spend(&mut self, nullifier: &Id) -> Result<Option<Id>> {
            self.owner.spend(nullifier)
        }
        fn state_hash_at(&mut self, height: u64) -> Result<Id> {
            self.owner.state_hash_at(height)
        }
        fn staking(&mut self) -> Result<Option<cec_ledger::staking::State>> {
            self.owner.staking()
        }
        fn accepted_root(&mut self, root: &Id) -> Result<bool> {
            self.owner.accepted_root(root)
        }
        fn applied(&mut self, tx: &Id) -> Result<Option<(u64, u32)>> {
            self.owner.applied(tx)
        }
        fn payment_count(&self) -> Result<u64> {
            self.owner.payment_count()
        }
        fn payment(&mut self, index: u64) -> Result<cec_ledger::paged_state::PublicPaymentRow> {
            self.owner.payment(index)
        }
        fn verify_fee_group_evidence(&mut self, group: &[u8]) -> Result<()> {
            self.owner.verify_fee_group_evidence(group)
        }
    }
}
#[cfg(feature = "pndr-send-candidate")]
pub(crate) use checked_inventory::CheckedDposInventoryView;

// The same audit reads only the authenticated replay types selected here. Neither
// recovered DATA nor a caller readiness flag can implement this private port.
#[cfg(feature = "pndr-send-candidate")]
pub(crate) trait DposRecoveryView {
    fn owning_dpos_inventory(&mut self) -> Result<Option<CheckedDposInventoryView<'_>>> {
        Ok(None)
    }
    /// Only actual protected verified replay owners override this default.
    /// An archived DATA adapter cannot assert completion via a trusted flag.
    fn checked_dpos_inventory(
        &self,
    ) -> Result<Option<cec_abci::incremental::CheckedDposInventory>> {
        Ok(None)
    }
    fn note_tree(&mut self) -> Result<(Id, u64)>;
    fn commitment(&mut self, position: u64) -> Result<Id>;
    fn spend(&mut self, nullifier: &Id) -> Result<Option<Id>>;
    fn state_hash_at(&mut self, height: u64) -> Result<Id>;
    fn staking(&mut self) -> Result<Option<cec_ledger::staking::State>>;
    fn accepted_root(&mut self, root: &Id) -> Result<bool>;
    fn applied(&mut self, transaction: &Id) -> Result<Option<(u64, u32)>>;
    fn payment_count(&self) -> Result<u64>;
    fn payment(&mut self, index: u64) -> Result<cec_ledger::paged_state::PublicPaymentRow>;
    fn verify_fee_group_evidence(&mut self, _group: &[u8]) -> Result<()> {
        Err(WalletError::History)
    }
}
#[cfg(feature = "pndr-send-candidate")]
impl DposRecoveryView for cec_abci::incremental::GuardedRecoveryReplay {
    fn owning_dpos_inventory(&mut self) -> Result<Option<CheckedDposInventoryView<'_>>> {
        Ok(Some(CheckedDposInventoryView::recovery(self)))
    }
    fn checked_dpos_inventory(
        &self,
    ) -> Result<Option<cec_abci::incremental::CheckedDposInventory>> {
        cec_abci::incremental::GuardedRecoveryReplay::checked_dpos_inventory(self)
            .map_err(|_| WalletError::History)
    }
    fn verify_fee_group_evidence(&mut self, group: &[u8]) -> Result<()> {
        cec_abci::incremental::GuardedRecoveryReplay::verify_fee_group_evidence(self, group)
            .map(|_| ())
            .map_err(|_| WalletError::History)
    }

    fn note_tree(&mut self) -> Result<(Id, u64)> {
        cec_abci::incremental::GuardedRecoveryReplay::note_tree(self)
            .map_err(|_| WalletError::History)
    }
    fn commitment(&mut self, position: u64) -> Result<Id> {
        self.commitment(position).map_err(|_| WalletError::History)
    }
    fn spend(&mut self, nullifier: &Id) -> Result<Option<Id>> {
        self.spend(nullifier).map_err(|_| WalletError::History)
    }
    fn state_hash_at(&mut self, height: u64) -> Result<Id> {
        self.state_hash_at(height).map_err(|_| WalletError::History)
    }
    fn staking(&mut self) -> Result<Option<cec_ledger::staking::State>> {
        self.staking().map_err(|_| WalletError::History)
    }
    fn accepted_root(&mut self, root: &Id) -> Result<bool> {
        self.accepted_root(root).map_err(|_| WalletError::History)
    }
    fn applied(&mut self, transaction: &Id) -> Result<Option<(u64, u32)>> {
        self.applied(transaction).map_err(|_| WalletError::History)
    }
    fn payment_count(&self) -> Result<u64> {
        self.payment_count().map_err(|_| WalletError::History)
    }
    fn payment(&mut self, index: u64) -> Result<cec_ledger::paged_state::PublicPaymentRow> {
        self.payment(index).map_err(|_| WalletError::History)
    }
}
#[cfg(feature = "pndr-send-candidate")]
impl DposRecoveryView for cec_abci::incremental::VerifiedIncremental {
    fn owning_dpos_inventory(&mut self) -> Result<Option<CheckedDposInventoryView<'_>>> {
        Ok(Some(CheckedDposInventoryView::incremental(self)))
    }
    fn checked_dpos_inventory(
        &self,
    ) -> Result<Option<cec_abci::incremental::CheckedDposInventory>> {
        cec_abci::incremental::VerifiedIncremental::checked_dpos_inventory(self)
            .map_err(|_| WalletError::History)
    }
    fn verify_fee_group_evidence(&mut self, group: &[u8]) -> Result<()> {
        cec_abci::incremental::VerifiedIncremental::verify_fee_group_evidence(self, group)
            .map(|_| ())
            .map_err(|_| WalletError::History)
    }

    fn note_tree(&mut self) -> Result<(Id, u64)> {
        Ok((self.root(), self.tree_size()))
    }
    fn commitment(&mut self, position: u64) -> Result<Id> {
        self.commitment(position).map_err(|_| WalletError::History)
    }
    fn spend(&mut self, nullifier: &Id) -> Result<Option<Id>> {
        self.spend(nullifier).map_err(|_| WalletError::History)
    }
    fn state_hash_at(&mut self, height: u64) -> Result<Id> {
        self.state_hash_at(height).map_err(|_| WalletError::History)
    }
    fn staking(&mut self) -> Result<Option<cec_ledger::staking::State>> {
        self.staking().map_err(|_| WalletError::History)
    }
    fn accepted_root(&mut self, root: &Id) -> Result<bool> {
        self.accepted_root(root).map_err(|_| WalletError::History)
    }
    fn applied(&mut self, transaction: &Id) -> Result<Option<(u64, u32)>> {
        self.applied(transaction).map_err(|_| WalletError::History)
    }
    fn payment_count(&self) -> Result<u64> {
        Ok(self.payment_count())
    }
    fn payment(&mut self, index: u64) -> Result<cec_ledger::paged_state::PublicPaymentRow> {
        self.payment(index).map_err(|_| WalletError::History)
    }
}

#[cfg(feature = "pndr-local-network-candidate")]
impl DposRecoveryView for cec_abci::client_trust::StoppedStakingInventory<'_> {
    fn owning_dpos_inventory(&mut self) -> Result<Option<CheckedDposInventoryView<'_>>> {
        Ok(Some(CheckedDposInventoryView::stopped(self)))
    }
    fn checked_dpos_inventory(
        &self,
    ) -> Result<Option<cec_abci::incremental::CheckedDposInventory>> {
        self.checked_dpos_inventory().map(Some).map_err(|_| WalletError::History)
    }
    fn note_tree(&mut self) -> Result<(Id, u64)> {
        cec_abci::client_trust::StoppedStakingInventory::note_tree(self)
            .map_err(|_| WalletError::History)
    }
    fn commitment(&mut self, position: u64) -> Result<Id> {
        cec_abci::client_trust::StoppedStakingInventory::commitment(self, position)
            .map_err(|_| WalletError::History)
    }
    fn spend(&mut self, nullifier: &Id) -> Result<Option<Id>> {
        cec_abci::client_trust::StoppedStakingInventory::spend(self, nullifier)
            .map_err(|_| WalletError::History)
    }
    fn state_hash_at(&mut self, height: u64) -> Result<Id> {
        cec_abci::client_trust::StoppedStakingInventory::state_hash_at(self, height)
            .map_err(|_| WalletError::History)
    }
    fn staking(&mut self) -> Result<Option<cec_ledger::staking::State>> {
        cec_abci::client_trust::StoppedStakingInventory::staking(self)
            .map_err(|_| WalletError::History)
    }
    fn accepted_root(&mut self, root: &Id) -> Result<bool> {
        cec_abci::client_trust::StoppedStakingInventory::accepted_root(self, root)
            .map_err(|_| WalletError::History)
    }
    fn applied(&mut self, tx: &Id) -> Result<Option<(u64, u32)>> {
        cec_abci::client_trust::StoppedStakingInventory::applied(self, tx)
            .map_err(|_| WalletError::History)
    }
    fn payment_count(&self) -> Result<u64> {
        self.payment_count().map_err(|_| WalletError::History)
    }
    fn payment(&mut self, index: u64) -> Result<cec_ledger::paged_state::PublicPaymentRow> {
        cec_abci::client_trust::StoppedStakingInventory::payment(self, index)
            .map_err(|_| WalletError::History)
    }
}

/// The native scan stores inclusion positions for every C01 candidate too.
/// These are authenticated positions, not ordinary notes or payment intents.
#[cfg(feature = "pndr-local-network-candidate")]
fn check_transfer_free_dpos_native_position(
    replay: &mut impl DposRecoveryView,
    key: &[u8],
    position: &PaymentPositionData,
    genesis: &cec_abci::genesis::ApplicationGenesis,
) -> Result<()> {
    let native = replay.payment(position.global_index)?;
    check_transfer_free_dpos_native_position_row(key, position, &native, genesis)?;
    if replay.applied(&native.tx)? != Some((native.height, native.index)) {
        return Err(WalletError::History);
    }
    Ok(())
}
#[cfg(feature = "pndr-local-network-candidate")]
fn check_transfer_free_dpos_native_position_row(
    key: &[u8],
    position: &PaymentPositionData,
    native: &cec_ledger::paged_state::PublicPaymentRow,
    genesis: &cec_abci::genesis::ApplicationGenesis,
) -> Result<()> {
    let descriptor = genesis.ledger().descriptor();
    if !(descriptor.dpos_reserve_recovery() || descriptor.dpos_share_recovery())
        || current_key(b"public-payment/", &native.tx)?.as_bytes() != key
        || (position.height, position.index, position.first_position)
            != (native.height, native.index, native.first_position)
        || !native.nullifiers.is_empty()
        || !native.output_positions.is_empty()
    {
        return Err(WalletError::History);
    }
    // Native replay already verified the committed proof and operation class.
    // Decode the exact authenticated row for identity/shape/context binding;
    // another proof verification here would not own a distinct trust boundary.
    let candidate = cec_nam::operation::Candidate::decode(&native.payment)
        .map_err(|_| WalletError::Artifact)?;
    if candidate.identity().map_err(|_| WalletError::Artifact)? != native.tx
        || &candidate.body.context != descriptor.nam_context()
        || candidate.body.fee != 0
        || !candidate.body.nullifiers.is_empty()
        || !candidate.body.outputs.is_empty()
    {
        return Err(WalletError::History);
    }
    let cec_nam::operation::Kind::DposClaim { statement } = &candidate.body.kind else {
        return Err(WalletError::History);
    };
    let statement =
        cec_nam::dpos::Statement::decode(statement).map_err(|_| WalletError::Artifact)?;
    let allowed = if descriptor.dpos_share_recovery() {
        statement.action == cec_nam::dpos::Action::Adopt
            && statement.commission_selection.is_some()
            && statement.reserve_selection.is_none()
            && statement.outputs.len() == 1
    } else {
        matches!(
            statement.action,
            cec_nam::dpos::Action::CaptureReserve | cec_nam::dpos::Action::RealizeReserve
        )
    };
    if !allowed
        || statement.payout_atoms != 0
        || statement.payout_commitment.is_some()
        || statement.nam_context != descriptor.nam_context().identity()
    {
        return Err(WalletError::History);
    }
    Ok(())
}
#[cfg(feature = "pndr-local-network-candidate")]
fn audit_transfer_free_dpos_native_positions(
    store: &mut WalletStore,
    replay: &mut impl DposRecoveryView,
    genesis: &cec_abci::genesis::ApplicationGenesis,
) -> Result<()> {
    if !(genesis.ledger().descriptor().dpos_reserve_recovery()
        || genesis.ledger().descriptor().dpos_share_recovery())
    {
        return Err(WalletError::Network);
    }
    let count = replay.payment_count()?;
    if store.metadata()?.public_scan_count != count {
        return Err(WalletError::History);
    }
    let prefix = CurrentIndexKey::new(b"public-payment/")?;
    let mut cursor = None;
    let mut covered = std::collections::BTreeSet::new();
    loop {
        let page = store.engine.prefix(
            prefix.as_bytes(),
            cursor.as_ref(),
            32,
            crate::indexed_store::MAX_PAGE_BYTES,
        )?;
        for (key, raw) in page.rows {
            let position: PaymentPositionData = decode(&raw)?;
            if position.global_index >= count || !covered.insert(position.global_index) {
                return Err(WalletError::History);
            }
            check_transfer_free_dpos_native_position(replay, &key, &position, genesis)?;
        }
        cursor = page.next;
        if cursor.is_none() {
            break;
        }
    }
    if u64::try_from(covered.len()).map_err(|_| WalletError::Limit)? != count {
        return Err(WalletError::History);
    }
    Ok(())
}

/// The protected owner can have a positive pending Reserve and no liquid note
/// or claim output. Authenticate that ownership against the exact native replay
/// before recovery can acquire a writable successor.
#[cfg(feature = "pndr-send-candidate")]
fn audit_conditional_send_history(
    store: &mut WalletStore,
    replay: &mut impl DposRecoveryView,
) -> Result<()> {
    for command in store.pndr_send_commands(256)? {
        let request = store
            .pndr_send_request(&command)?
            .ok_or(WalletError::Artifact)?;
        let Some(approval) = &request.contribution else {
            continue;
        };
        let outbox = store.pndr_outbox(&command)?;
        let state = outbox
            .as_ref()
            .map(|o| store.state_data(&o.tx)?.ok_or(WalletError::Artifact))
            .transpose()?;
        if let Some(evidence) = store.pndr_fee_release_evidence(&command)? {
            let bytes = cec_api::decode(
                evidence.group_b64.as_deref().ok_or(WalletError::Artifact)?,
                cec_core::conditional::MAX_GROUP_BYTES,
            )
            .map_err(|_| WalletError::Artifact)?;
            replay.verify_fee_group_evidence(&bytes)?;
        }
        let target = approval.request.target()?;
        let target_id = target.identity().map_err(|_| WalletError::Artifact)?;
        let terminal = store.conditional_retirement(command)?;
        if let Some(terminal) = terminal {
            if let Some(outbox) = &outbox {
                if replay.applied(&outbox.tx)?.is_some() {
                    return Err(WalletError::History);
                }
            }
            if terminal.target != target_id
                || replay.state_hash_at(terminal.observed_height)? != terminal.observed_state
                || state
                    .as_ref()
                    .is_some_and(|s| s.state != CurrentState::ConditionalRetired)
            {
                return Err(WalletError::History);
            }
            if let Some(height) = terminal.included_height {
                if replay.applied(&target_id)?.is_none_or(|at| at.0 != height) {
                    return Err(WalletError::History);
                }
            } else if let Some(winner) = terminal.invalidating_winner {
                if replay
                    .applied(&winner)?
                    .is_none_or(|at| at.0 > terminal.observed_height)
                {
                    return Err(WalletError::History);
                }
                let mut authenticated = false;
                for nf in &target.body.nullifiers {
                    authenticated |= replay.spend(&nf.bytes())? == Some(winner);
                }
                if !authenticated {
                    return Err(WalletError::History);
                }
            } else {
                return Err(WalletError::History);
            }
            for nf in &store.intent_data(&command)?.inputs {
                if let Some(winner) = replay.spend(nf)? {
                    if replay
                        .applied(&winner)?
                        .is_none_or(|at| at.0 <= terminal.observed_height)
                    {
                        return Err(WalletError::History);
                    }
                }
            }
        } else if state.is_some_and(|s| s.state == CurrentState::ConditionalRetired) {
            return Err(WalletError::History);
        }
        // A recovered old pending copy is deliberately left locked even when a
        // later target result is visible. Only ordinary current reconciliation
        // may write the terminal tombstone and release its own guards.
    }
    Ok(())
}

/// Exercise the same complete private-domain audit and conditional native
/// semantic audit on encrypted component imports. Component block inputs do not
/// create a native replay token or a writable recovery capability.
#[cfg(all(test, feature = "pndr-local-network-candidate"))]
pub(crate) fn audit_conditional_archive_component(
    store: &mut WalletStore,
    replay: &mut impl DposRecoveryView,
) -> Result<()> {
    audit_joint_runtime(store)?;
    audit_conditional_send_history(store, replay)
}

#[cfg(feature = "pndr-send-candidate")]
fn audit_joint_dpos_history(
    store: &mut WalletStore,
    replay: &mut impl DposRecoveryView,
    genesis: &cec_abci::genesis::ApplicationGenesis,
) -> Result<()> {
    store.check_dpos_owner_format(genesis)?;
    store.audit_dpos_owner()?;
    #[cfg(feature = "pndr-local-network-candidate")]
    if dpos_inventory::supports(genesis.ledger().descriptor()) {
        audit_commission_inventory(store, replay, genesis.ledger(), InventoryCompletion::Retain)?;
        return Ok(());
    }
    let mut page = store.dpos_history_page(None, 32)?;
    if page.plans.is_empty() {
        return Ok(());
    }
    let state = replay
        .staking()
        .map_err(|_| WalletError::History)?
        .ok_or(WalletError::Network)?;
    let descriptor = genesis.ledger().descriptor();
    let verifier = crate::wallet_v2::native_verifier(descriptor)?;
    loop {
        for plan in page.plans {
            let statement = plan.public()?;
            if statement.binding != state.binding()
                || statement.profile != cec_nam::dpos::Artifacts::profile()
                || statement.nam_context != descriptor.nam_context().identity()
                || !replay
                    .accepted_root(&plan.native_root)
                    .map_err(|_| WalletError::History)?
            {
                return Err(WalletError::History);
            }
            let status = store.dpos_status(&plan.id)?;
            if let Some(candidate) = store.dpos_candidate(&plan.id)? {
                let bytes = cec_api::decode(&candidate.bytes, cec_nam::operation::MAX_CANDIDATE)
                    .map_err(|_| WalletError::Artifact)?;
                let checked = verifier.verify(&bytes).map_err(|_| WalletError::Crypto)?;
                let parsed = cec_nam::operation::Candidate::decode(&bytes)
                    .map_err(|_| WalletError::Artifact)?;
                plan.check_candidate(&parsed)?;
                for nf in &plan.funding {
                    let spent = replay.spend(nf)?;
                    if status.confirmed.is_some() {
                        if spent != Some(candidate.id) {
                            return Err(WalletError::History);
                        }
                    } else if spent.is_some_and(|tx| tx != candidate.id)
                        || store.lock_data(nf)?.is_none_or(|l| l.original != plan.id)
                    {
                        return Err(WalletError::RecoveryGuarded);
                    }
                }
                if checked.identity() != candidate.id
                    || checked
                        .dpos_claim()
                        .is_none_or(|claim| claim.statement() != &statement)
                    || status
                        .confirmed
                        .is_some_and(|at| replay.applied(&candidate.id).ok().flatten() != Some(at))
                {
                    return Err(WalletError::History);
                }
            }
            if status.confirmed.is_some() {
                for (commitment, _) in &statement.outputs {
                    if state
                        .claim_position(*commitment)
                        .map_err(|_| WalletError::History)?
                        .is_none()
                    {
                        return Err(WalletError::History);
                    }
                }
                if statement.action == cec_nam::dpos::Action::RealizeReserve {
                    let result = state
                        .reserve_result_by_identity(statement.entitlement)
                        .map_err(|_| WalletError::History)?;
                    if result.realized_height != status.confirmed.map(|at| at.0)
                        || statement
                            .outputs
                            .iter()
                            .map(|(_, metadata)| metadata.clone())
                            .collect::<Vec<_>>()
                            != vec![result.metadata().map_err(|_| WalletError::History)?]
                    {
                        return Err(WalletError::History);
                    }
                }
            }
        }
        match page.next {
            Some(cursor) => {
                page = store.dpos_history_page(Some(&cursor), 32)?;
            }
            None => break,
        }
    }
    let mut cursor = None;
    loop {
        let (rows, next) = store.dpos_results_page(cursor.as_ref(), 32)?;
        for row in rows {
            let result = state
                .reserve_result_by_identity(row.identity)
                .map_err(|_| WalletError::History)?;
            if !row.matches(&result)
                || row.binding != state.binding()
                || row.profile != cec_nam::dpos::Artifacts::profile()
                || row.nam_context != descriptor.nam_context().identity()
                || replay
                    .applied(&row.transaction)
                    .map_err(|_| WalletError::History)?
                    != Some((row.applied_height, row.index))
            {
                return Err(WalletError::History);
            }
        }
        cursor = next;
        if cursor.is_none() {
            break;
        }
    }
    Ok(())
}

#[cfg(feature = "pndr-local-network-candidate")]
impl WalletStore {
    /// P10 has no ordinary monetary workflow. Check both the maintained
    /// inventory APIs and one-row namespace probes so orphan rows cannot hide
    /// behind zero counters. Enrolled receive-key grants remain retained.
    pub(crate) fn audit_p10_empty_ordinary_rows(&mut self) -> Result<()> {
        self.ensure_committed()?;
        let metadata = self.metadata()?;
        if metadata.operation_count != 0
            || metadata.receipt_count != 0
            || metadata.intent_count != 0
            || metadata.active_ordinary != 0
            || metadata.seed_only_guard
            || metadata.contradiction_guard
            || metadata.completion.ordinary_open != 0
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let progress = self.pndr_progress()?;
        if progress.delivered != 0
            || progress.reconciled != 0
            || progress.completed != 0
            || !progress.cursor.is_empty()
            || !self.nam_notes(None, 1)?.is_empty()
            || !self.pndr_imported_nullifiers(None, 1)?.is_empty()
            || !self.pndr_send_commands(1)?.is_empty()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        for prefix in [
            b"p/nam-note".as_slice(),
            b"p/nam-commitment/",
            b"p/nam-delivery/",
            b"p/nam-send-",
            b"p/nam-authority/",
            b"p/nam-authority-sequence/",
            b"p/nam-owner-authorized-proof-recovery/",
            b"p/intent",
            b"p/op/",
            b"p/op-seq/",
            b"p/receipt",
            b"p/note",
            b"p/swap-",
            b"p/s25-workflow/",
            b"p/child/",
            b"p/candidate/",
            b"p/receiver-command/",
            b"p/invalidation/",
            b"p/terminal-",
            b"p/credit-",
            b"p/recovery-budget",
            b"p/native-control-event/",
        ] {
            let page = self
                .engine
                .prefix(prefix, None, 1, crate::indexed_store::MAX_PAGE_BYTES)?;
            if !page.rows.is_empty() || page.next.is_some() {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        for prefix in [
            b"note/".as_slice(),
            b"note-event/",
            b"lock/",
            b"state/",
            b"nam-delivery-state/",
            b"active/",
            b"active-intent/",
            b"original/",
            b"lineage/",
            b"candidate/",
            b"receipt-final/",
            b"proof-intent/",
            b"swap-",
            b"s25-",
            b"completion/",
            b"recovery-budget/",
            b"invalidation/",
            b"native-control-budget/",
        ] {
            let prefix = CurrentIndexKey::new(prefix)?;
            let page = self.engine.prefix(
                prefix.as_bytes(),
                None,
                1,
                crate::indexed_store::MAX_PAGE_BYTES,
            )?;
            if !page.rows.is_empty() || page.next.is_some() {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        Ok(())
    }

    /// A closed P10-only ordinary-state guard. It cannot authorize a restore;
    /// callers separately retain full native DPoS and private ownership audits.
    pub(crate) fn audit_p10_zero_ordinary_state(
        &mut self,
        genesis: &cec_abci::genesis::ApplicationGenesis,
        ordinary_root: Id,
        ordinary_size: u64,
    ) -> Result<()> {
        let descriptor = genesis.ledger().descriptor();
        if !descriptor.dpos_reserve_recovery()
            || !descriptor.network_admission_allowed()
            || ordinary_root != genesis.ledger().root()
            || ordinary_size != genesis.ledger().tree_size()
        {
            return Err(WalletError::Network);
        }
        let permit = descriptor
            .local_pndr_authorization()
            .ok_or(WalletError::Network)?;
        let binding = cec_core::pndr_p10_binding::verify(&permit.manifest()["pndr_binding"])
            .map_err(|_| WalletError::Network)?;
        if self.dpos_results()?.iter().filter(|r| r.amount > 0).count() != 1 {
            return Err(WalletError::RecoveryGuarded);
        }
        self.audit_transfer_free_owner_binding(genesis, &binding)
    }

    pub(crate) fn audit_p11_zero_ordinary_state(
        &mut self,
        genesis: &cec_abci::genesis::ApplicationGenesis,
        ordinary_root: Id,
        ordinary_size: u64,
    ) -> Result<()> {
        let descriptor = genesis.ledger().descriptor();
        if !descriptor.dpos_share_recovery()
            || !descriptor.network_admission_allowed()
            || ordinary_root != genesis.ledger().root()
            || ordinary_size != genesis.ledger().tree_size()
            || !self.dpos_results()?.is_empty()
        {
            return Err(WalletError::Network);
        }
        let permit = descriptor
            .local_pndr_authorization()
            .ok_or(WalletError::Network)?;
        let binding = cec_core::pndr_p11_binding::verify(&permit.manifest()["pndr_binding"])
            .map_err(|_| WalletError::Network)?;
        self.audit_transfer_free_owner_binding(genesis, &binding)
    }

    fn audit_transfer_free_owner_binding(
        &mut self,
        genesis: &cec_abci::genesis::ApplicationGenesis,
        binding: &cec_core::pndr_p6_binding::Binding,
    ) -> Result<()> {
        let descriptor = genesis.ledger().descriptor();
        let secret = crate::nam_spending_secret(&*self.seed_copy()?)?;
        let owner = cec_nam::note::owner(secret.field())
            .map(cec_nam::note::FieldBytes::from_field)
            .map_err(|_| WalletError::Crypto)?;
        let metadata = self.metadata()?;
        let native = genesis.ledger().context();
        let private_binding = metadata.binding.as_ref().ok_or(WalletError::Network)?;
        if binding.owners.len() != 1
            || binding.owners[0].owner_key != owner.bytes()
            || metadata.network != native.network
            || metadata.profile != native.profile
            || private_binding.config != native.config
            || private_binding.genesis != genesis.ledger().genesis_hash()
            || descriptor
                .nam_genesis()
                .partition()
                .liquid_allocations()
                .iter()
                .any(|a| a.owner == owner)
        {
            return Err(WalletError::RecoveryGuarded);
        }
        self.audit_dpos_owner()?;
        self.audit_p10_empty_ordinary_rows()
    }
}

/// Recheck the exact current selected native view after fresh suffix progress
/// and normal successor reopen. Downloaded bytes themselves grant no authority.
#[cfg(feature = "pndr-local-network-candidate")]
pub(crate) fn audit_p10_reserve_recovery(
    store: &mut WalletStore,
    view: &mut cec_abci::incremental::VerifiedIncremental,
    genesis: &cec_abci::genesis::ApplicationGenesis,
) -> Result<()> {
    if !genesis.ledger().descriptor().dpos_reserve_recovery()
        || view.network_descriptor().bytes() != genesis.ledger().descriptor().bytes()
        || view.context() != genesis.ledger().context()
        || view.genesis_hash() != genesis.ledger().genesis_hash()
    {
        return Err(WalletError::Network);
    }
    store.check_joint_selection(view.selection_hash())?;
    audit_joint_dpos_history(store, view, genesis)?;
    audit_transfer_free_dpos_native_positions(store, view, genesis)?;
    audit_commission_inventory(store, view, genesis.ledger(), InventoryCompletion::Complete)?;
    store.audit_p10_zero_ordinary_state(genesis, view.root(), view.tree_size())?;
    store.check_joint_selection(view.selection_hash())
}
/// S06 and B04 keep the complete mixed monetary and staking inventory. Full native
/// replay and ordinary private-note reconciliation precede this audit; neither
/// the transfer-free nor zero-ordinary P10/P11 shortcut applies.
#[cfg(feature = "pndr-local-network-candidate")]
pub(crate) fn audit_s06_mixed_recovery(
    store: &mut WalletStore,
    view: &mut cec_abci::incremental::VerifiedIncremental,
    genesis: &cec_abci::genesis::ApplicationGenesis,
) -> Result<dpos_inventory::InventorySummary> {
    if !(genesis.ledger().descriptor().dpos_s06_local()
        || genesis.ledger().descriptor().dpos_b04_local())
        || view.network_descriptor().bytes() != genesis.ledger().descriptor().bytes()
        || view.context() != genesis.ledger().context()
        || view.genesis_hash() != genesis.ledger().genesis_hash()
    {
        return Err(WalletError::Network);
    }
    store.check_joint_selection(view.selection_hash())?;
    // This is the same full authenticated inventory used by the current
    // audit_joint_dpos_history dispatch. Its S06 ordinary join also owns the
    // conditional, delivery and uncertain-lock audits for this selected view.
    let summary =
        audit_commission_inventory(store, view, genesis.ledger(), InventoryCompletion::Retain)?;
    store.check_joint_selection(view.selection_hash())?;
    Ok(summary)
}

/// The P11 audit is selected by original admitted trust, never by recovered
/// rows. This summary exposes public claim facts and one-way private digests;
/// it cannot supply an opening or a claim selector to restoration.
#[cfg(feature = "pndr-local-network-candidate")]
pub(crate) fn audit_p11_share_recovery_summary(
    store: &mut WalletStore,
    view: &mut cec_abci::incremental::VerifiedIncremental,
    genesis: &cec_abci::genesis::ApplicationGenesis,
) -> Result<serde_json::Value> {
    if !genesis.ledger().descriptor().dpos_share_recovery()
        || view.network_descriptor().bytes() != genesis.ledger().descriptor().bytes()
        || view.context() != genesis.ledger().context()
        || view.genesis_hash() != genesis.ledger().genesis_hash()
    {
        return Err(WalletError::Network);
    }
    store.check_joint_selection(view.selection_hash())?;
    audit_joint_dpos_history(store, view, genesis)?;
    audit_transfer_free_dpos_native_positions(store, view, genesis)?;
    let summary = audit_p11_share_state(store, view, genesis, true)?;
    store.audit_p11_zero_ordinary_state(genesis, view.root(), view.tree_size())?;
    store.check_joint_selection(view.selection_hash())?;
    Ok(summary)
}
#[cfg(feature = "pndr-local-network-candidate")]
pub(crate) fn audit_p11_share_recovery(
    store: &mut WalletStore,
    view: &mut cec_abci::incremental::VerifiedIncremental,
    genesis: &cec_abci::genesis::ApplicationGenesis,
) -> Result<()> {
    audit_p11_share_recovery_summary(store, view, genesis).map(|_| ())
}

#[cfg(feature = "pndr-local-network-candidate")]
fn audit_p11_share_state(
    store: &mut WalletStore,
    view: &mut impl DposRecoveryView,
    genesis: &cec_abci::genesis::ApplicationGenesis,
    require_complete: bool,
) -> Result<serde_json::Value> {
    if !genesis.ledger().descriptor().dpos_share_recovery() {
        return Err(WalletError::Network);
    }
    // Preserve the original narrow live profile; the shared semantic audit
    // does not select or widen admission from recovered data.
    let plans = store.dpos_plans()?;
    if plans.len() > 2 || !store.dpos_results()?.is_empty() {
        return Err(WalletError::RecoveryGuarded);
    }
    let mut pending = 0usize;
    for plan in &plans {
        let inclusion = match store.dpos_candidate(&plan.id)? {
            Some(candidate) => view.applied(&candidate.id)?,
            None => None,
        };
        if inclusion.is_none() {
            pending += 1;
        }
    }
    if pending > 1 {
        return Err(WalletError::RecoveryGuarded);
    }
    let summary = audit_commission_inventory(
        store,
        view,
        genesis.ledger(),
        if require_complete {
            InventoryCompletion::Complete
        } else {
            InventoryCompletion::Retain
        },
    )?;
    if require_complete && summary.claims.is_empty() {
        return Err(WalletError::RecoveryGuarded);
    }
    // Preserve P11's original single-owner/global shape restriction. The core
    // audit's owner-scoped coverage does not broaden this live wrapper.
    let state = view.staking()?.ok_or(WalletError::Network)?;
    if state.commitments().len() != summary.claims.len()
        || view.payment_count()? != summary.claims.len() as u64
    {
        return Err(WalletError::RecoveryGuarded);
    }
    serde_json::to_value(summary).map_err(|_| WalletError::Artifact)
}

/// Test-only detached encrypted DATA audit against a genuine selected native
/// view. Its synthetic private selector is intentionally never writer authority.
#[cfg(all(test, feature = "pndr-local-network-candidate"))]
pub(crate) fn audit_p11_share_native_projection(
    store: &mut WalletStore,
    view: &mut cec_abci::incremental::VerifiedIncremental,
    genesis: &cec_abci::genesis::ApplicationGenesis,
) -> Result<()> {
    audit_joint_dpos_history(store, view, genesis)?;
    audit_transfer_free_dpos_native_positions(store, view, genesis)?;
    audit_p11_share_state(store, view, genesis, true)?;
    store.audit_p11_zero_ordinary_state(genesis, view.root(), view.tree_size())
}

/// Actual recovered store remains private to the recovery coordinator. DATA
/// audits do not expose a writer, selected view or a public replay capability.
pub(crate) struct GuardedJointRecovery {
    store: WalletStore,
    inspection: Inspection,
}
impl GuardedJointRecovery {
    fn shared_archive_opening(&mut self) -> Result<age::x25519::Identity> {
        let selected = pndr_native::capture_joint(&mut self.store.engine)?;
        std::str::from_utf8(&selected.identity)
            .map_err(|_| WalletError::Encryption)?
            .parse()
            .map_err(|_| WalletError::Encryption)
    }
}
pub(crate) struct HistoryBoundJointRecovery {
    guarded: GuardedJointRecovery,
    replay: cec_abci::incremental::GuardedRecoveryReplay,
}
pub(crate) struct JointHistoryFailure {
    error: WalletError,
    replay: Option<cec_abci::incremental::JointRecoveryFailure>,
}
#[cfg(test)]
pub(crate) struct MissingDependencyData {
    pub(crate) descriptor: Zeroizing<Vec<u8>>,
    pub(crate) archive: Zeroizing<Vec<u8>>,
    pub(crate) receipt: Zeroizing<Vec<u8>>,
    pub(crate) helper_request: Zeroizing<Vec<u8>>,
    pub(crate) valid_helper_request: Zeroizing<Vec<u8>>,
}
impl From<WalletError> for JointHistoryFailure {
    fn from(error: WalletError) -> Self {
        Self {
            error,
            replay: None,
        }
    }
}
impl JointHistoryFailure {
    #[cfg(test)]
    pub(crate) fn evidence_root_mismatch(&self) -> bool {
        matches!(self.error, WalletError::NotSynchronized)
            && self
                .replay
                .as_ref()
                .is_some_and(|r| r.stage_code() == 144 && r.source_class_code() == 2)
    }
}
/// Native DATA only. Both stores remain behind their persistent recovery
/// guards; this record cannot activate a writer or select a provider decision.
#[cfg(test)]
pub(crate) struct PreparedCompatibility {
    pub(crate) current_archive: Id,
    pub(crate) candidate_archive: Id,
    pub(crate) current_head: Id,
    pub(crate) candidate_head: Id,
    pub(crate) current_private: Id,
    pub(crate) candidate_private: Id,
    pub(crate) current_generation: u64,
    pub(crate) candidate_generation: u64,
    pub(crate) current_height: u64,
    pub(crate) candidate_height: u64,
}
/// The narrow prepared-adoption path does not infer legitimate runtime
/// transitions. Compare every actual selected runtime key and value, including
/// unknown future rows, across bounded pages; any change remains guarded.
#[cfg(test)]
fn audit_prepared_runtime_unchanged(
    current: &mut WalletStore,
    candidate: &mut WalletStore,
) -> Result<()> {
    let mut after: Option<Vec<u8>> = None;
    loop {
        let current_rows = current.runtime_page(after.as_deref(), 32)?;
        let candidate_rows = candidate.runtime_page(after.as_deref(), 32)?;
        if current_rows.len() != candidate_rows.len()
            || current_rows.iter().zip(&candidate_rows).any(|(old, new)| {
                old.0.as_slice() != new.0.as_slice() || old.1.as_slice() != new.1.as_slice()
            })
        {
            return Err(WalletError::JournalRollback);
        }
        let Some((last, _)) = current_rows.last() else {
            return Ok(());
        };
        if after.as_ref().is_some_and(|old| old >= last) {
            return Err(WalletError::Artifact);
        }
        after = Some(last.clone());
    }
}
impl GuardedJointRecovery {
    /// Compare the independently installed original wallet with authenticated
    /// candidate DATA. This never installs an archive or activates a writer.
    #[cfg(feature = "pndr-recovery-candidate")]
    pub(crate) fn audit_selected_history_candidate(
        mut self,
        actual: &mut WalletStore,
        original: &Original,
        descriptor: &[u8],
        archive: &Path,
        binding: &cec_core::pndr_publication::NativeBinding,
    ) -> Result<()> {
        let head = actual.joint_head()?;
        let private = head.private_selection().map_err(|_| WalletError::History)?;
        if binding.command_kind != 2
            || head.selection_hash().map_err(|_| WalletError::History)? != binding.head
            || private.source_selection_sha != binding.parent
            || private.manifest_cipher_sha != binding.private_manifest
            || head
                .public_record_hash()
                .map_err(|_| WalletError::History)?
                != binding.public_record
        {
            return Err(WalletError::JournalRollback);
        }
        let (_, source, _) = head
            .retained_private_backup(binding.parent)
            .map_err(|_| WalletError::History)?;
        if source.generation.checked_add(1) != Some(private.generation) {
            return Err(WalletError::JournalRollback);
        }
        let d = JointDescriptor::decode(descriptor, original)?;
        d.check_store(&mut self.store)?;
        d.check_store(actual)?;
        if !equal_inspection(&d.inspection, &self.inspection)
            || pndr_native::archive_digest(archive)?
                != (binding.archive_digest, binding.archive_length)
            || d.inspection.archive != binding.archive_digest
            || d.archive_length != binding.archive_length
        {
            return Err(WalletError::JournalRollback);
        }
        audit_publication_import_contents(&mut self.store, &d.selection, &source, false)?;
        // The full original archive traversal is count/hash only: no original
        // ancestry markers or temporary selection can be written by this audit.
        actual
            .engine
            .compare_selected_history_data(&mut self.store.engine, binding)?;
        actual.audit()?;
        audit_export_engine(&mut actual.engine)?;
        audit_joint_runtime(actual)?;
        // Describe the independently audited quarantine, never run the
        // marker-writing ancestry auditor against the read-only original.
        let described = describe_joint_archive(&mut self.store, original, archive)?.encode()?;
        if described.as_slice() != descriptor {
            return Err(WalletError::JournalRollback);
        }
        Ok(())
    }
    /// Owner-authenticated candidate DATA, still without history or current
    /// writer authority. The final commit independently compares the ordinary
    /// genuine replay's complete private effects before this DATA can be used.
    #[cfg(feature = "pndr-recovery-candidate")]
    pub(crate) fn retained_history_candidate(
        mut self,
        source: &mut WalletStore,
        original: &Original,
        descriptor: &[u8],
        archive: &Path,
        binding: cec_core::pndr_publication::NativeBinding,
    ) -> Result<crate::indexed_store::RetainedHistoryCandidate> {
        let source_head = source.joint_head()?;
        let source_private = source_head
            .private_selection()
            .map_err(|_| WalletError::History)?;
        if source_head
            .selection_hash()
            .map_err(|_| WalletError::History)?
            != binding.parent
        {
            return Err(WalletError::JournalRollback);
        }
        let d = JointDescriptor::decode(descriptor, original)?;
        d.check_store(&mut self.store)?;
        if !equal_inspection(&d.inspection, &self.inspection)
            || pndr_native::archive_digest(archive)?
                != (binding.archive_digest, binding.archive_length)
            || d.inspection.archive != binding.archive_digest
            || d.archive_length != binding.archive_length
            || d.selection.generation
                != source_private
                    .generation
                    .checked_add(1)
                    .ok_or(WalletError::Limit)?
        {
            return Err(WalletError::JournalRollback);
        }
        audit_publication_import_contents(&mut self.store, &d.selection, &source_private, false)?;
        let canonical = describe_joint_archive(&mut self.store, original, archive)?.encode()?;
        if canonical.as_slice() != descriptor {
            return Err(WalletError::Artifact);
        }
        // Freshness is intentionally not asserted by this DATA-only factory.
        // arm_exact_history_resume checks the original current Authority again.
        source
            .joint_head()?
            .selection_hash()
            .map_err(|_| WalletError::History)?;
        let bytes = Zeroizing::new(crate::secret_store::read_private(archive, 4 * 1024 * 1024)?);
        self.store
            .engine
            .retained_history_candidate(binding, canonical, bytes)
    }
    #[cfg(feature = "pndr-send-candidate")]
    pub(crate) fn pndr_sender_commands(&mut self, limit: usize) -> Result<Vec<Id>> {
        self.store.pndr_send_commands(limit)
    }
    pub(crate) fn inspection(&self) -> &Inspection {
        &self.inspection
    }
    /// Original archive restoration may reconcile authenticated possible
    /// exposure while remaining permanently guarded. An absent decision never
    /// becomes an inferred abort or supplies a writer/history capability.
    #[cfg(feature = "pndr-send-candidate")]
    pub(crate) fn pndr_recovered_exposure(
        &mut self,
        command: &Id,
        native: &cec_abci::pndr_publication::Authority,
    ) -> Result<crate::wallet_store::pndr_send_store::ExposureObservation> {
        self.store.pndr_recovered_exposure(command, native)
    }
    pub(crate) fn verify_history(
        self,
        genesis: &cec_abci::genesis::ApplicationGenesis,
        public_directory: &Path,
        helper: &Path,
        engine_genesis: &Path,
        blocks: &Path,
        cancel: std::sync::Arc<std::sync::atomic::AtomicBool>,
        deadline: std::time::Instant,
    ) -> Result<HistoryBoundJointRecovery> {
        self.verify_history_classified(
            genesis,
            public_directory,
            helper,
            engine_genesis,
            blocks,
            cancel,
            deadline,
        )
        .map_err(|failure| failure.error)
    }
    pub(crate) fn verify_history_classified(
        mut self,
        genesis: &cec_abci::genesis::ApplicationGenesis,
        public_directory: &Path,
        helper: &Path,
        engine_genesis: &Path,
        blocks: &Path,
        cancel: std::sync::Arc<std::sync::atomic::AtomicBool>,
        deadline: std::time::Instant,
    ) -> std::result::Result<HistoryBoundJointRecovery, JointHistoryFailure> {
        history_stage(10);
        let mut replay = cec_abci::incremental::recover_joint_with_cancel(
            genesis,
            self.store.joint_head()?,
            public_directory,
            helper,
            engine_genesis,
            blocks,
            cancel,
            deadline,
        )
        .map_err(|failure| {
            #[cfg(test)]
            {
                eprintln!("PNDR_NATIVE_HISTORY_FAILURE_STAGE={}", failure.stage_code());
                eprintln!(
                    "PNDR_NATIVE_HISTORY_FAILURE_CLASS={}",
                    failure.source_class_code()
                );
            }
            JointHistoryFailure {
                error: WalletError::NotSynchronized,
                replay: Some(failure),
            }
        })?;
        history_stage(20);
        let m = self.store.metadata()?;
        history_stage(30);
        history_stage(40);
        for floor in [&m.private_floor, &m.observed_floor].into_iter().flatten() {
            if floor.height > replay.height()
                || replay
                    .state_hash_at(floor.height)
                    .map_err(|_| WalletError::NotSynchronized)?
                    != floor.state_hash
            {
                return Err(WalletError::JournalRollback.into());
            }
        }
        history_stage(50);
        #[cfg(feature = "pndr-note-import-candidate")]
        audit_joint_nam_notes(&mut self.store, &mut replay, genesis)?;
        history_stage(60);
        replay
            .check_current(self.store.joint_head()?)
            .map_err(|_| WalletError::JournalRollback)?;
        history_stage(70);
        audit_joint_financial_history(&mut self.store, &mut replay, genesis)?;
        history_stage(100);
        Ok(HistoryBoundJointRecovery {
            guarded: self,
            replay,
        })
    }
}

pub(crate) fn arm_exact_history_resume(
    store: &mut WalletStore,
    target: crate::indexed_store::RetainedHistoryCandidate,
) -> Result<()> {
    let result = store.engine.arm_exact_history_resume(target);
    if result.is_err() {
        store.engine.disarm_exact_history_resume();
    }
    result
}
pub(crate) fn disarm_exact_history_resume(store: &mut WalletStore) -> bool {
    store.engine.disarm_exact_history_resume()
}

/// Historical protected DATA only. Return just the two bounded obligation
/// projections; no historical wallet handle or selection capability escapes.
#[cfg(feature = "pndr-send-candidate")]
pub(crate) fn retained_parent_projections(
    current: &mut WalletStore,
    parent: Id,
    generation: u64,
    archive_digest: Id,
    archive_length: u64,
    command: Id,
) -> Result<(Zeroizing<Vec<u8>>, Zeroizing<Vec<u8>>)> {
    let head = current.joint_head()?;
    let selected = head.selection_hash().map_err(|_| WalletError::History)?;
    let context = head.expected_context().clone();
    let wallet = head.wallet_identity().map_err(|_| WalletError::History)?;
    let mut frozen = current.engine.resume_export(parent, generation)?;
    frozen.check_archive_binding(archive_digest, archive_length)?;
    let result = frozen.retained_parent_projections(&context, wallet, command)?;
    current.engine.check_joint_selection(selected)?;
    Ok(result)
}

#[cfg(feature = "pndr-send-candidate")]
pub(crate) fn retained_parent_projections_from_data(
    reader: IndexedStore,
    command: Id,
) -> Result<(Zeroizing<Vec<u8>>, Zeroizing<Vec<u8>>)> {
    let mut data = retained_projection_store(reader)?;
    Ok((
        retained_signed_projection(&mut data, command)?,
        retained_pending_projection(&mut data, command)?,
    ))
}

/// Historical private DATA only. The authenticated snapshot supplies the local
/// state hash from before a later genuine history update changed scan metadata;
/// no historical wallet, view, writer or release authority leaves this helper.
#[cfg(all(feature = "pndr-recovery-candidate", feature = "pndr-send-candidate"))]
pub(crate) fn retained_escape_projection_from_data(
    reader: IndexedStore,
    operation: &pndr_workflow_store::WorkflowOperation,
) -> Result<(Id, Zeroizing<Vec<u8>>)> {
    let mut data = retained_projection_store(reader)?;
    if data.pndr_workflow_operation(&operation.command)?.as_ref() != Some(operation)
        || !data.pndr_workflow_initial_protection(&operation.native_command)?
        || !data.pndr_workflow_proof_dispatched(&operation.native_command)?
    {
        return Err(WalletError::RecoveryGuarded);
    }
    // The sole FrozenExport caller already performed audit_publication_candidate,
    // including the complete send audit on this same immutable reader.
    Ok((
        data.pndr_send_local_state(&operation.native_command)?,
        retained_pending_projection(&mut data, operation.native_command)?,
    ))
}

#[cfg(feature = "pndr-send-candidate")]
pub(crate) fn retained_projection_store(mut reader: IndexedStore) -> Result<WalletStore> {
    // Only an existing immutable FrozenExport reader may reach this helper.
    if !matches!(
        reader.check_native_writable(),
        Err(WalletError::Permissions)
    ) {
        return Err(WalletError::Permissions);
    }
    let metadata: Metadata = decode(reader.metadata()?)?;
    metadata.validate()?;
    Ok(WalletStore {
        committed_generation: reader.generation(),
        engine: reader,
        metadata,
        committed_metadata: None,
        #[cfg(feature = "pndr-send-candidate")]
        dpos_owner_checked_generation: None,
        #[cfg(test)]
        final_operation_failure: None,
        #[cfg(test)]
        intent_reservation_failure: None,
    })
}

#[cfg(feature = "pndr-send-candidate")]
pub(crate) fn retained_signed_projection_from_data(
    reader: IndexedStore,
    command: Id,
) -> std::result::Result<Zeroizing<Vec<u8>>, (&'static str, WalletError)> {
    let mut data = retained_projection_store(reader).map_err(|error| ("SNAPSHOT_AUDIT", error))?;
    retained_signed_projection_diagnosed(&mut data, command)
}

/// Compare complete immutable DATA at exactly the selected generation. The
/// original live handle keeps its lease and all writer/currentness checks;
/// the snapshot is not an authority capability and cannot escape this call.
#[cfg(feature = "pndr-send-candidate")]
pub(crate) fn selected_signed_projection_diagnosed(
    current: &mut WalletStore,
    selected: Id,
    generation: u64,
    command: Id,
) -> std::result::Result<Zeroizing<Vec<u8>>, (&'static str, WalletError)> {
    let snapshot = (|| -> Result<_> {
        current.ensure_committed()?;
        current.engine.check_joint_selection(selected)?;
        if current.generation() != generation {
            return Err(WalletError::JournalRollback);
        }
        let head = current.joint_head()?;
        let context = head.expected_context().clone();
        let wallet = head
            .wallet_identity()
            .map_err(crate::indexed_store::joint_error)?;
        let frozen = current.engine.prepare_export()?;
        if frozen.selection_hash() != selected || frozen.generation() != generation {
            return Err(WalletError::JournalRollback);
        }
        Ok((frozen, context, wallet))
    })()
    .map_err(|error| ("SNAPSHOT_SELECTION", error))?;
    let (frozen, context, wallet) = snapshot;
    let projection = frozen.retained_signed_projection_diagnosed(&context, wallet, command)?;
    current
        .engine
        .check_joint_selection(selected)
        .map_err(|error| ("SNAPSHOT_SELECTION_AFTER", error))?;
    if current.generation() != generation {
        return Err(("SNAPSHOT_SELECTION_AFTER", WalletError::JournalRollback));
    }
    Ok(projection)
}

#[cfg(feature = "pndr-send-candidate")]
pub(crate) fn retained_signed_projection(
    store: &mut WalletStore,
    command: Id,
) -> Result<Zeroizing<Vec<u8>>> {
    retained_signed_projection_diagnosed(store, command).map_err(|(_, error)| error)
}

/// Keep the exact typed failure and bounded access label until the private
/// caller captures it. No wallet DATA or debug formatting enters diagnostics.
#[cfg(feature = "pndr-send-candidate")]
pub(crate) fn retained_signed_projection_diagnosed(
    store: &mut WalletStore,
    command: Id,
) -> std::result::Result<Zeroizing<Vec<u8>>, (&'static str, WalletError)> {
    let request = store
        .pndr_send_request(&command)
        .and_then(|row| row.ok_or(WalletError::Artifact))
        .map_err(|error| ("REQUEST", error))?;
    let intent = store
        .intent_data(&command)
        .map_err(|error| ("INTENT", error))?;
    let outbox = store
        .pndr_outbox(&command)
        .and_then(|row| row.ok_or(WalletError::Artifact))
        .map_err(|error| ("OUTBOX", error))?;
    let frames = store
        .pndr_frames(&command)
        .and_then(|row| row.ok_or(WalletError::Artifact))
        .map_err(|error| ("FRAMES", error))?;
    let mut locks = Vec::new();
    for nf in &intent.inputs {
        let lock = store
            .lock_data(nf)
            .and_then(|row| row.ok_or(WalletError::Artifact))
            .map_err(|error| ("LOCKS", error))?;
        locks.push((*nf, lock));
    }
    let financial = store
        .financial_metadata_bytes()
        .map_err(|error| ("FINANCIAL_METADATA", error))?;
    Ok(Zeroizing::new(
        serde_json::to_vec(&(
            store.generation(),
            request,
            intent,
            outbox,
            frames,
            locks,
            financial.as_slice(),
        ))
        .map_err(|_| ("SERIALIZE", WalletError::Artifact))?,
    ))
}

/// Exact pending obligation DATA, excluding only generation and financial scan
/// metadata which genuine public-history advancement is allowed to change.
#[cfg(feature = "pndr-send-candidate")]
pub(crate) fn retained_pending_projection(
    store: &mut WalletStore,
    command: Id,
) -> Result<Zeroizing<Vec<u8>>> {
    let request = store
        .pndr_send_request(&command)?
        .ok_or(WalletError::Artifact)?;
    let intent = store.intent_data(&command)?;
    let outbox = store.pndr_outbox(&command)?.ok_or(WalletError::Artifact)?;
    let frames = store.pndr_frames(&command)?.ok_or(WalletError::Artifact)?;
    let mut locks = Vec::new();
    for nf in &intent.inputs {
        locks.push((*nf, store.lock_data(nf)?.ok_or(WalletError::Artifact)?));
    }
    Ok(Zeroizing::new(
        serde_json::to_vec(&(request, intent, outbox, frames, locks))
            .map_err(|_| WalletError::Artifact)?,
    ))
}
fn history_stage(_stage: u16) {
    #[cfg(test)]
    eprintln!("PNDR_NATIVE_HISTORY_AUDIT_STAGE={}", _stage);
}
impl HistoryBoundJointRecovery {
    /// After exact archive and history reconstruction, recover the immutable
    /// archive's inner key for destination-owned wrapping.
    pub(crate) fn shared_archive_opening(&mut self) -> Result<age::x25519::Identity> {
        self.check_current()?;
        self.guarded.shared_archive_opening()
    }

    #[cfg(test)]
    pub(crate) fn audit_sibling_refusal(&mut self, other: &mut Self) -> Result<()> {
        self.check_current()?;
        other.check_current()?;
        let a = pndr_native::capture_joint(&mut self.guarded.store.engine)?;
        let b = pndr_native::capture_joint(&mut other.guarded.store.engine)?;
        let ah = self.guarded.store.joint_head()?;
        let ap = ah.private_selection().map_err(|_| WalletError::History)?;
        let ahash = ah.selection_hash().map_err(|_| WalletError::History)?;
        let public = ah.public_record_hash().map_err(|_| WalletError::History)?;
        let bh = other.guarded.store.joint_head()?;
        let bp = bh.private_selection().map_err(|_| WalletError::History)?;
        let bhash = bh.selection_hash().map_err(|_| WalletError::History)?;
        if ahash == bhash
            || a.identity != b.identity
            || ap.generation != bp.generation
            || ap.generation == 0
            || ap.source_selection_sha != bp.source_selection_sha
            || public != bh.public_record_hash().map_err(|_| WalletError::History)?
            || self.height() != other.height()
        {
            return Err(WalletError::Artifact);
        }
        let parent_a = pndr_native::selected_parent_manifest(&mut self.guarded.store.engine)?;
        let parent_b = pndr_native::selected_parent_manifest(&mut other.guarded.store.engine)?;
        if parent_a.is_none() || parent_a != parent_b {
            return Err(WalletError::Artifact);
        }
        if !matches!(
            self.audit_prepared_successor(other),
            Err(WalletError::JournalRollback)
        ) {
            return Err(WalletError::Artifact);
        }
        self.check_current()?;
        other.check_current()?;
        if self
            .guarded
            .store
            .joint_head()?
            .selection_hash()
            .map_err(|_| WalletError::History)?
            != ahash
            || other
                .guarded
                .store
                .joint_head()?
                .selection_hash()
                .map_err(|_| WalletError::History)?
                != bhash
        {
            return Err(WalletError::Artifact);
        }
        Ok(())
    }
    #[cfg(test)]
    pub(crate) fn check_descriptor_data(
        &mut self,
        original: &Original,
        raw: &[u8],
        archive: &Path,
    ) -> Result<()> {
        self.check_current()?;
        let d = JointDescriptor::decode(raw, original)?;
        d.check_store(&mut self.guarded.store)?;
        if !equal_inspection(&d.inspection, &self.guarded.inspection)
            || pndr_native::archive_digest(archive)? != (d.inspection.archive, d.archive_length)
        {
            return Err(WalletError::Artifact);
        }
        Ok(())
    }
    #[cfg(test)]
    pub(crate) fn missing_dependency_data(
        &mut self,
        original: &Original,
        descriptor: &[u8],
        archive: &[u8],
    ) -> Result<MissingDependencyData> {
        self.check_current()?;
        let mut d = JointDescriptor::decode(descriptor, original)?;
        d.check_store(&mut self.guarded.store)?;
        if !equal_inspection(&d.inspection, &self.guarded.inspection)
            || d.archive_length != archive.len() as u64
            || d.inspection.archive != <Id>::from(Sha256::digest(archive))
        {
            return Err(WalletError::Artifact);
        }
        self.guarded.store.audit()?;
        audit_export_engine(&mut self.guarded.store.engine)?;
        audit_joint_runtime(&mut self.guarded.store)?;
        let (altered, offset, removed_length) =
            pndr_native::omit_selected_manifest_frame(&mut self.guarded.store.engine, archive)?;
        let head = self.guarded.store.joint_head()?;
        let private = head.private_selection().map_err(|_| WalletError::History)?;
        let public = head
            .public_record_hash()
            .map_err(|_| WalletError::History)?;
        let selected = head.selection_hash().map_err(|_| WalletError::History)?;
        let mut command = b"CEC-PNDR-NATIVE-SELECT-v1\0".to_vec();
        command.extend([0; 32]);
        command.extend(private.manifest_cipher_sha);
        command.extend(public);
        command.push(3);
        let native = cec_core::pndr_publication::NativeBinding {
            parent: [0; 32],
            head: selected,
            private_manifest: private.manifest_cipher_sha,
            public_record: public,
            command: Sha256::digest(&command).into(),
            command_kind: 3,
            archive_digest: Sha256::digest(&*altered).into(),
            archive_length: altered.len() as u64,
        };
        let source_private = serde_json::to_vec(&private).map_err(|_| WalletError::Artifact)?;
        let helper_request = crate::pndr_archive_verifier::fixture_request(
            &original.0,
            &native,
            &d.selection.head,
            &source_private,
            &d.selection.identity,
            &altered,
        )?;
        let mut valid_native = native.clone();
        valid_native.archive_digest = Sha256::digest(archive).into();
        valid_native.archive_length = archive.len() as u64;
        let valid_helper_request = crate::pndr_archive_verifier::fixture_request(
            &original.0,
            &valid_native,
            &d.selection.head,
            &source_private,
            &d.selection.identity,
            archive,
        )?;
        d.rebind_archive_data(&altered)?;
        let bad_descriptor = d.encode()?;
        let mut receipt = Zeroizing::new(b"PNDR-NATIVE-MISSING-DEPENDENCY-DATA-v1\n".to_vec());
        receipt.extend(original.0);
        for hash in [
            <Id>::from(Sha256::digest(descriptor)),
            <Id>::from(Sha256::digest(archive)),
            <Id>::from(Sha256::digest(&*bad_descriptor)),
            <Id>::from(Sha256::digest(&*altered)),
            selected,
            private.manifest_cipher_sha,
            <Id>::from(Sha256::digest(
                &archive[offset as usize..(offset + removed_length) as usize],
            )),
        ] {
            receipt.extend(hash);
        }
        for value in [
            offset,
            removed_length,
            archive.len() as u64,
            altered.len() as u64,
        ] {
            receipt.extend(value.to_be_bytes());
        }
        self.check_current()?;
        Ok(MissingDependencyData {
            descriptor: bad_descriptor,
            archive: altered,
            receipt,
            helper_request,
            valid_helper_request,
        })
    }
    #[cfg(test)]
    pub(crate) fn retained_selection_data(&mut self) -> Result<Selection> {
        self.check_current()?;
        pndr_native::capture_joint(&mut self.guarded.store.engine)
    }
    #[cfg(test)]
    pub(crate) fn guarded_data(&mut self) -> Result<&mut WalletStore> {
        self.check_current()?;
        Ok(&mut self.guarded.store)
    }
    /// Narrow private-only successor audit for the prepared-publication owner
    /// coordinator. Every projection comes from the maintained guarded imports
    /// and genuine history completions, never a caller's expected snapshot.
    #[cfg(test)]
    pub(crate) fn audit_prepared_successor(
        &mut self,
        candidate: &mut Self,
    ) -> Result<PreparedCompatibility> {
        self.check_current()?;
        candidate.check_current()?;
        let current_selection = pndr_native::capture_joint(&mut self.guarded.store.engine)?;
        let candidate_selection = pndr_native::capture_joint(&mut candidate.guarded.store.engine)?;
        let current_head = self
            .guarded
            .store
            .joint_head()?
            .selection_hash()
            .map_err(|_| WalletError::History)?;
        let candidate_head = candidate
            .guarded
            .store
            .joint_head()?
            .selection_hash()
            .map_err(|_| WalletError::History)?;
        let current_private = self
            .guarded
            .store
            .joint_head()?
            .private_selection()
            .map_err(|_| WalletError::History)?;
        let candidate_private = candidate
            .guarded
            .store
            .joint_head()?
            .private_selection()
            .map_err(|_| WalletError::History)?;
        if current_selection.identity.as_slice() != candidate_selection.identity.as_slice()
            || candidate_private.source_selection_sha != current_head
            || candidate_private.generation
                != current_private
                    .generation
                    .checked_add(1)
                    .ok_or(WalletError::Limit)?
        {
            return Err(WalletError::JournalRollback);
        }
        // This bounded adoption seam deliberately supports private advances.
        // A different public selection needs an additional exact prefix proof
        // and remains guarded rather than being inferred from equal app hashes.
        let current_public = self
            .guarded
            .store
            .joint_head()?
            .public_record_hash()
            .map_err(|_| WalletError::History)?;
        let candidate_public = candidate
            .guarded
            .store
            .joint_head()?
            .public_record_hash()
            .map_err(|_| WalletError::History)?;
        if current_public != candidate_public || self.height() != candidate.height() {
            return Err(WalletError::History);
        }
        audit_prepared_runtime_unchanged(&mut self.guarded.store, &mut candidate.guarded.store)?;
        audit_publication_import_contents(
            &mut self.guarded.store,
            &current_selection,
            &current_private,
            true,
        )?;
        audit_publication_import_contents(
            &mut candidate.guarded.store,
            &candidate_selection,
            &current_private,
            false,
        )?;
        self.check_current()?;
        candidate.check_current()?;
        Ok(PreparedCompatibility {
            current_archive: self.guarded.inspection.archive,
            candidate_archive: candidate.guarded.inspection.archive,
            current_head,
            candidate_head,
            current_private: current_private.manifest_cipher_sha,
            candidate_private: candidate_private.manifest_cipher_sha,
            current_generation: current_private.generation,
            candidate_generation: candidate_private.generation,
            current_height: self.height(),
            candidate_height: candidate.height(),
        })
    }
    pub(crate) fn inspection(&self) -> &Inspection {
        &self.guarded.inspection
    }
    pub(crate) fn height(&self) -> u64 {
        self.replay.height()
    }
    pub(crate) fn check_current(&self) -> Result<()> {
        self.replay
            .check_current(self.guarded.store.joint_head()?)
            .map_err(|_| WalletError::JournalRollback)
    }
    /// Consumes both the genuine history completion and the reconciled signed
    /// publication authority. Raw recovered DATA has no equivalent conversion.
    pub(crate) fn into_authorized(
        mut self,
        authority: std::sync::Arc<cec_abci::pndr_publication::Authority>,
        genesis: &cec_abci::genesis::ApplicationGenesis,
        public_directory: &Path,
    ) -> Result<(WalletStore, cec_abci::incremental::VerifiedIncremental)> {
        self.check_current()?;
        // Retention is intentionally permissive for uncertain protected work.
        // Recovery completion must establish the stricter supported inventory
        // before activating any publication/writer authority.
        #[cfg(feature = "pndr-local-network-candidate")]
        if genesis.ledger().descriptor().dpos_share_recovery() {
            audit_p11_share_state(&mut self.guarded.store, &mut self.replay, genesis, true)?;
        } else if dpos_inventory::supports(genesis.ledger().descriptor()) {
            audit_commission_inventory(
                &mut self.guarded.store,
                &mut self.replay,
                genesis.ledger(),
                if genesis.ledger().descriptor().dpos_b04_local() {
                    InventoryCompletion::PreserveOriginals
                } else {
                    InventoryCompletion::Complete
                },
            )?;
        }

        self.guarded
            .store
            .engine
            .activate_pndr_publication(authority)?;
        self.check_current()?;
        let view = self
            .replay
            .into_view(genesis, self.guarded.store.joint_head()?, public_directory)
            .map_err(|_| WalletError::History)?;
        self.guarded.store.check_native_writable()?;
        Ok((self.guarded.store, view))
    }
    /// Producer fixture construction only: independently enroll the exact
    /// already history-verified snapshot into a previously empty provider pair.
    /// A normal fresh restorer must reconcile the existing pair instead.
    #[cfg(test)]
    pub(crate) fn bootstrap_authorized(
        mut self,
        authority: std::sync::Arc<cec_abci::pndr_publication::Authority>,
        genesis: &cec_abci::genesis::ApplicationGenesis,
        public_directory: &Path,
        archive: Vec<u8>,
    ) -> Result<(WalletStore, cec_abci::incremental::VerifiedIncremental)> {
        self.check_current()?;
        self.guarded
            .store
            .bootstrap_pndr_publication(authority, archive)?;
        self.check_current()?;
        let view = self
            .replay
            .into_view(genesis, self.guarded.store.joint_head()?, public_directory)
            .map_err(|_| WalletError::History)?;
        self.guarded.store.check_native_writable()?;
        Ok((self.guarded.store, view))
    }
}
pub(crate) fn import_joint(
    original: &Original,
    raw: &[u8],
    archive: &Path,
    absent_quarantine: &Path,
    known: Option<(u64, &[u8])>,
) -> Result<GuardedJointRecovery> {
    import_joint_mode(
        original,
        raw,
        archive,
        absent_quarantine,
        known,
        false,
        None,
    )
}
fn import_joint_mode(
    original: &Original,
    raw: &[u8],
    archive: &Path,
    absent_quarantine: &Path,
    known: Option<(u64, &[u8])>,
    resume: bool,
    supplied: Option<&age::x25519::Identity>,
) -> Result<GuardedJointRecovery> {
    // Fixed test-only boundary labels; never include original identities,
    // descriptors, archive contents, paths or recovered material in diagnostics.
    macro_rules! import_stage {
        ($stage:literal, $result:expr) => {
            $result.map_err(|error| {
                #[cfg(test)]
                eprintln!(concat!("PNDR_JOINT_IMPORT_FAILED stage=", $stage));
                error
            })?
        };
    }
    let d = import_stage!("DESCRIPTOR", JointDescriptor::decode(raw, original));
    if let Some((generation, head)) = known {
        if d.selection.generation < generation
            || (d.selection.generation == generation && d.selection.head.as_slice() != head)
        {
            return Err(WalletError::JournalRollback);
        }
    }
    if import_stage!("ARCHIVE_DIGEST", pndr_native::archive_digest(archive))
        != (d.inspection.archive, d.archive_length)
    {
        #[cfg(test)]
        eprintln!("PNDR_JOINT_IMPORT_FAILED stage=ARCHIVE_DIGEST_EQUAL");
        return Err(WalletError::Artifact);
    }
    let engine = match (resume, supplied) {
        (true, Some(identity)) => import_stage!(
            "RECONSTRUCT_RESUME",
            pndr_native::resume_reconstruct_joint_with_identity(
                absent_quarantine,
                archive,
                &d.selection,
                joint_context(original),
                identity,
            )
        ),
        (false, Some(identity)) => import_stage!(
            "RECONSTRUCT_SUPPLIED",
            pndr_native::reconstruct_joint_with_identity(
                absent_quarantine,
                archive,
                &d.selection,
                joint_context(original),
                identity,
            )
        ),
        (false, None) => import_stage!(
            "RECONSTRUCT",
            pndr_native::reconstruct_joint(
                absent_quarantine,
                archive,
                &d.selection,
                joint_context(original),
            )
        ),
        (true, None) => return Err(WalletError::RecoveryGuarded),
    };
    let mut store = import_stage!("FROM_ENGINE", WalletStore::from_joint_engine(engine));
    import_stage!("BINDING", d.check_store(&mut store));
    import_stage!("RUNTIME", audit_joint_runtime(&mut store));
    let inspected = import_stage!("INSPECTION", inspection(&mut store, archive));
    if !equal_inspection(&inspected, &d.inspection) {
        #[cfg(test)]
        eprintln!("PNDR_JOINT_IMPORT_FAILED stage=INSPECTION_EQUAL");
        return Err(WalletError::Artifact);
    }
    import_stage!("BINDING_FINAL", d.check_store(&mut store));
    Ok(GuardedJointRecovery {
        store,
        inspection: inspected,
    })
}

/// Diagnostic reimport of an actual retained native archive and its canonical
/// owner-produced descriptor. The fresh destination remains guarded; success
/// drops the recovered store without verifying history or activating a writer.
/// This does not resume, rebuild or reconfirm the original financial command.
#[cfg(test)]
pub(crate) fn diagnose_existing_joint_archive(
    original: &Original,
    descriptor: &[u8],
    archive: &Path,
    absent_quarantine: &Path,
) -> Result<()> {
    let recovered = import_joint(original, descriptor, archive, absent_quarantine, None)?;
    drop(recovered);
    Ok(())
}
/// Nonempty current-format archive boundary before primary enrollment. Full
/// native replay uses only this archive's protected exact public source closure;
/// the imported copy never gains a writer or supplies another owner's funds.
#[cfg(all(test, feature = "pndr-local-network-candidate"))]
pub(crate) fn frozen_nonempty_nam_archive_preflight(
    source: &mut WalletStore,
    verifier: &Path,
    root: &Path,
    genesis: &cec_abci::genesis::ApplicationGenesis,
    native_helper: &Path,
    engine_genesis: &Path,
    cancel: std::sync::Arc<std::sync::atomic::AtomicBool>,
    deadline: std::time::Instant,
) -> Result<serde_json::Value> {
    if source.nam_notes(None, 1)?.is_empty() {
        return Err(WalletError::Note);
    }
    let before = selected_financial_data(source)?;
    let mut result =
        frozen_nam_archive_preflight_inner(source, verifier, root, cancel.clone(), deadline)?;
    let original = joint_enrollment(source)?;
    let descriptor = crate::secret_store::read_private(&root.join("descriptor"), 32768)?;
    let mut guarded = import_joint(
        &original,
        &descriptor,
        &root.join("archive"),
        &root.join("guarded"),
        None,
    )?;
    if selected_financial_data(&mut guarded.store)? != before
        || !matches!(
            guarded.store.check_native_writable(),
            Err(WalletError::PersistenceUncertain)
        )
    {
        return Err(WalletError::RecoveryGuarded);
    }
    let mut verified = guarded.verify_history(
        genesis,
        &root.join("public"),
        native_helper,
        engine_genesis,
        &root.join("no-external-history"),
        cancel,
        deadline,
    )?;
    let height = verified.height();
    let imported = verified.guarded_data()?;
    if selected_financial_data(imported)? != before
        || !matches!(
            imported.check_native_writable(),
            Err(WalletError::PersistenceUncertain)
        )
        || selected_financial_data(source)? != before
    {
        return Err(WalletError::RecoveryGuarded);
    }
    result["scope"] = "frozen-nonempty-native-archive-pre-enrollment".into();
    result["exact_all_private_rows"] = true.into();
    result["exact_archive_public_source_replay"] = true.into();
    result["guarded_writer_refused"] = true.into();
    result["height"] = height.into();
    Ok(result)
}

#[cfg(all(test, feature = "pndr-local-network-candidate"))]
fn frozen_nam_archive_preflight_inner(
    source: &mut WalletStore,
    verifier: &Path,
    root: &Path,
    cancel: std::sync::Arc<std::sync::atomic::AtomicBool>,
    deadline: std::time::Instant,
) -> Result<serde_json::Value> {
    use std::{
        io::{Read, Write},
        os::unix::fs::{DirBuilderExt, OpenOptionsExt},
        process::{Command, Stdio},
    };
    fn write(path: &Path, bytes: &[u8]) -> Result<()> {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(|_| WalletError::Io)?;
        file.write_all(bytes)
            .and_then(|_| file.sync_all())
            .map_err(|_| WalletError::Io)
    }
    fn run(
        verifier: &Path,
        root: &Path,
        request: &[u8],
        cancel: &std::sync::atomic::AtomicBool,
        deadline: std::time::Instant,
    ) -> Result<(bool, Vec<u8>, Vec<u8>)> {
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(root)
            .map_err(|_| WalletError::Io)?;
        write(&root.join("request"), request)?;
        write(&root.join("stdout"), &[])?;
        write(&root.join("stderr"), &[])?;
        let mut child = Command::new(verifier)
            .arg("--private-root")
            .arg(root)
            .stdin(Stdio::from(
                File::open(root.join("request")).map_err(|_| WalletError::Io)?,
            ))
            .stdout(Stdio::from(
                std::fs::OpenOptions::new()
                    .write(true)
                    .open(root.join("stdout"))
                    .map_err(|_| WalletError::Io)?,
            ))
            .stderr(Stdio::from(
                std::fs::OpenOptions::new()
                    .write(true)
                    .open(root.join("stderr"))
                    .map_err(|_| WalletError::Io)?,
            ))
            .spawn()
            .map_err(|_| WalletError::Io)?;
        let status = loop {
            if cancel.load(std::sync::atomic::Ordering::Relaxed)
                || std::time::Instant::now() >= deadline
            {
                let _ = child.kill();
                let _ = child.wait();
                return Err(WalletError::History);
            }
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) => std::thread::sleep(std::time::Duration::from_millis(10)),
                Err(_) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(WalletError::Io);
                }
            }
        };
        Ok((
            status.success(),
            crate::secret_store::read_private(&root.join("stdout"), 32768)?,
            crate::secret_store::read_private(&root.join("stderr"), 4096)?,
        ))
    }
    fn u32(input: &mut std::io::Cursor<&[u8]>) -> Result<usize> {
        let mut raw = [0; 4];
        input
            .read_exact(&mut raw)
            .map_err(|_| WalletError::Artifact)?;
        Ok(u32::from_le_bytes(raw) as usize)
    }
    fn skip(input: &mut std::io::Cursor<&[u8]>, length: usize) -> Result<()> {
        let end = input
            .position()
            .checked_add(length as u64)
            .ok_or(WalletError::Limit)?;
        if end > input.get_ref().len() as u64 {
            return Err(WalletError::Artifact);
        }
        input.set_position(end);
        Ok(())
    }
    let before = selected_financial_data(source)?;
    let original = joint_enrollment(source)?;
    let archive_path = root.join("archive");
    let descriptor = export_joint(source, &original, &archive_path)?.encode()?;
    write(&root.join("descriptor"), &descriptor)?;
    let archive = Zeroizing::new(crate::secret_store::read_private(
        &archive_path,
        crate::pndr_archive_verifier::ARCHIVE_CAP as usize,
    )?);
    let selection = pndr_native::capture_joint(&mut source.engine)?;
    let head = source.joint_head()?;
    let private = head.private_selection().map_err(|_| WalletError::History)?;
    let public = head
        .public_record_hash()
        .map_err(|_| WalletError::History)?;
    let mut command = b"CEC-PNDR-NATIVE-SELECT-v1\0".to_vec();
    command.extend([0; 32]);
    command.extend(private.manifest_cipher_sha);
    command.extend(public);
    command.push(3);
    let mut binding = cec_core::pndr_publication::NativeBinding {
        parent: [0; 32],
        head: head.selection_hash().map_err(|_| WalletError::History)?,
        private_manifest: private.manifest_cipher_sha,
        public_record: public,
        command: Sha256::digest(command).into(),
        command_kind: 3,
        archive_digest: Sha256::digest(&*archive).into(),
        archive_length: archive.len() as u64,
    };
    let private = serde_json::to_vec(&private).map_err(|_| WalletError::Artifact)?;
    let request = crate::pndr_archive_verifier::fixture_request(
        &original.0,
        &binding,
        &selection.head,
        &private,
        &selection.identity,
        &archive,
    )?;
    let (success, output, error) = run(
        verifier,
        &root.join("positive"),
        &request,
        &cancel,
        deadline,
    )?;
    let mut expected = b"PNDR-NATIVE-ARCHIVE-VERIFIED-v1\n".to_vec();
    expected.extend(original.0);
    expected.extend(binding.encode());
    expected.extend((descriptor.len() as u32).to_be_bytes());
    expected.extend_from_slice(&descriptor);
    if !success || output != expected || !error.is_empty() {
        return Err(WalletError::Artifact);
    }

    // Preserve the complete framing and rebind the outer archive identity. A
    // substituted exact source must fail inside the protected source closure.
    let mut input = std::io::Cursor::new(archive.as_slice());
    let tag = b"CEC-WALLET-JOINT-EXPORT-v3\n";
    if !archive.starts_with(tag) {
        return Err(WalletError::Artifact);
    }
    skip(&mut input, tag.len())?;
    let length = u32(&mut input)?;
    skip(&mut input, length)?;
    if u32(&mut input)? != cec_abci::joint_head::ArchiveMetadataLayout::FRAMES {
        return Err(WalletError::Artifact);
    }
    for _ in 0..cec_abci::joint_head::ArchiveMetadataLayout::FRAMES {
        skip(&mut input, 32)?;
        let length = u32(&mut input)?;
        skip(&mut input, length)?;
    }
    let tag = b"CEC-PUBLIC-HISTORY-FRAMES-v1\n";
    let mut actual = vec![0; tag.len()];
    input
        .read_exact(&mut actual)
        .map_err(|_| WalletError::Artifact)?;
    if actual != tag || u32(&mut input)? == 0 {
        return Err(WalletError::Artifact);
    }
    let mut frame = [0; 49];
    input
        .read_exact(&mut frame)
        .map_err(|_| WalletError::Artifact)?;
    let object =
        cec_abci::recovery_history::Object::decode(&frame).map_err(|_| WalletError::Artifact)?;
    if object.kind != cec_abci::recovery_history::Kind::Block {
        return Err(WalletError::Artifact);
    }
    let at = usize::try_from(input.position()).map_err(|_| WalletError::Limit)?;
    let end = at
        .checked_add(usize::try_from(object.length).map_err(|_| WalletError::Limit)?)
        .ok_or(WalletError::Limit)?;
    let body = archive.get(at..end).ok_or(WalletError::Artifact)?;
    let _: serde_json::Value = serde_json::from_slice(body).map_err(|_| WalletError::Artifact)?;
    let mut altered = Zeroizing::new(archive.to_vec());
    if let Some(position) = body.iter().position(|byte| *byte == b' ' || *byte == b'\n') {
        altered[at + position] = if body[position] == b' ' { b'\n' } else { b' ' };
    } else {
        // Compact input has no interchangeable whitespace; change one key
        // character while retaining valid JSON, complete framing and lengths.
        let position = body
            .iter()
            .position(u8::is_ascii_alphabetic)
            .ok_or(WalletError::Artifact)?;
        altered[at + position] = if body[position] == b'a' { b'b' } else { b'a' };
    }
    let _: serde_json::Value =
        serde_json::from_slice(&altered[at..end]).map_err(|_| WalletError::Artifact)?;
    binding.archive_digest = Sha256::digest(&*altered).into();
    let request = crate::pndr_archive_verifier::fixture_request(
        &original.0,
        &binding,
        &selection.head,
        &private,
        &selection.identity,
        &altered,
    )?;
    let (success, output, error) = run(
        verifier,
        &root.join("wrong-exact-source"),
        &request,
        &cancel,
        deadline,
    )?;
    if success || !output.is_empty() || error != b"PNDR_NATIVE_ARCHIVE_VERIFY_ARCHIVE\n" {
        return Err(WalletError::Artifact);
    }
    if selected_financial_data(source)? != before {
        return Err(WalletError::JournalRollback);
    }
    Ok(
        serde_json::json!({"scope":"frozen-native-archive-pre-enrollment", "status":"PASS",
        "actual_frozen_worker_accepted_current_nam_archive":true,
        "fully_framed_substituted_public_source_refused":true,
        "refusal":"PNDR_NATIVE_ARCHIVE_VERIFY_ARCHIVE", "source_unchanged":true,
        "provider_enrollment":false, "monetary_proofs":0, "writer_activated_from_copy":false}),
    )
}

/// Actual pending native owner DATA roundtrip for the maintained S09 adapter.
/// The copy is audited against its own protected exact public sources and is
/// deliberately never granted publication authority or a successor writer.
#[cfg(all(test, feature = "pndr-local-network-candidate"))]
pub(crate) fn audit_pending_nam_archive(
    source: &mut WalletStore,
    original: &Original,
    native_command: &Id,
    local_command: &[u8; 16],
    root: &Path,
    genesis: &cec_abci::genesis::ApplicationGenesis,
    native_helper: &Path,
    engine_genesis: &Path,
    cancel: std::sync::Arc<std::sync::atomic::AtomicBool>,
    deadline: std::time::Instant,
) -> Result<serde_json::Value> {
    use std::{io::Write, os::unix::fs::OpenOptionsExt};
    let operation = source
        .pndr_workflow_operation(local_command)?
        .ok_or(WalletError::Artifact)?;
    if operation.native_command != *native_command
        || !source.pndr_workflow_proof_dispatched(native_command)?
    {
        return Err(WalletError::RecoveryGuarded);
    }
    let outbox = source
        .pndr_outbox(native_command)?
        .ok_or(WalletError::Artifact)?;
    let request = source
        .pndr_send_request(native_command)?
        .ok_or(WalletError::Artifact)?;
    let frames = source
        .pndr_frames(native_command)?
        .ok_or(WalletError::Artifact)?;
    if frames.len() != outbox.outputs.len() || request.command != *native_command {
        return Err(WalletError::Artifact);
    }
    let before = selected_financial_data(source)?;
    let retained = source.pndr_send_local_state(native_command)?;
    let archive = root.join("archive");
    let descriptor = export_joint(source, original, &archive)?.encode()?;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(root.join("descriptor"))
        .map_err(|_| WalletError::Io)?;
    file.write_all(&descriptor)
        .and_then(|_| file.sync_all())
        .map_err(|_| WalletError::Io)?;
    let mut guarded = import_joint(original, &descriptor, &archive, &root.join("guarded"), None)?;
    if selected_financial_data(&mut guarded.store)? != before
        || guarded.store.pndr_send_local_state(native_command)? != retained
        || !guarded
            .store
            .pndr_workflow_proof_dispatched(native_command)?
        || guarded
            .store
            .pndr_workflow_operation(local_command)?
            .is_none_or(|row| row.native_command != *native_command)
        || !matches!(
            guarded.store.check_native_writable(),
            Err(WalletError::PersistenceUncertain)
        )
    {
        return Err(WalletError::RecoveryGuarded);
    }
    // The ordinary source cache is intentionally not an input. verify_history
    // reconstructs the protected raw-source closure imported in this archive.
    let mut verified = guarded.verify_history(
        genesis,
        &root.join("public"),
        native_helper,
        engine_genesis,
        &root.join("no-external-history"),
        cancel,
        deadline,
    )?;
    let height = verified.height();
    let data = verified.guarded_data()?;
    if selected_financial_data(data)? != before
        || data.pndr_send_local_state(native_command)? != retained
        || !matches!(
            data.check_native_writable(),
            Err(WalletError::PersistenceUncertain)
        )
    {
        return Err(WalletError::RecoveryGuarded);
    }
    if selected_financial_data(source)? != before {
        return Err(WalletError::JournalRollback);
    }
    Ok(serde_json::json!({
        "scope":"actual-pending-native-guarded-archive", "status":"PASS", "height":height,
        "exact_all_private_rows":true, "exact_command_approval_candidate_proof_frames_locks_counters":true,
        "retained_workflow_proof_dispatch":true, "exact_archive_public_source_replay":true,
        "guarded_writer_refused":true, "ordinary_source_unchanged":true,
        "archive_sha256":hex::encode(pndr_native::archive_digest(&archive)?.0),
        "private_rows_sha256":hex::encode(before.rows),
        "metadata_sha256":hex::encode(before.metadata),
    }))
}

/// Reopen the same stale-private archive after its exact candidate settles.
/// Authenticated later spends do not supply writer authority to this copy.
#[cfg(all(test, feature = "pndr-local-network-candidate"))]
pub(crate) fn audit_settled_pending_nam_archive(
    original: &Original,
    native_command: &Id,
    root: &Path,
    current: &mut cec_abci::incremental::VerifiedIncremental,
) -> Result<serde_json::Value> {
    let descriptor = crate::secret_store::read_private(&root.join("descriptor"), DESCRIPTOR_CAP)?;
    let mut guarded = reopen_guarded_joint(
        original,
        &descriptor,
        &root.join("archive"),
        &root.join("guarded"),
    )?;
    let outbox = guarded
        .store
        .pndr_outbox(native_command)?
        .ok_or(WalletError::Artifact)?;
    let intent = guarded.store.intent_data(native_command)?;
    if current
        .applied(&outbox.tx)
        .map_err(|_| WalletError::History)?
        .is_none()
        || intent.inputs.is_empty()
    {
        return Err(WalletError::History);
    }
    for nf in &intent.inputs {
        if current.spend(nf).map_err(|_| WalletError::History)? != Some(outbox.tx)
            || guarded
                .store
                .lock_data(nf)?
                .is_none_or(|lock| lock.original != outbox.tx)
        {
            return Err(WalletError::RecoveryGuarded);
        }
    }
    if !matches!(
        guarded.store.check_native_writable(),
        Err(WalletError::PersistenceUncertain)
    ) {
        return Err(WalletError::RecoveryGuarded);
    }
    Ok(
        serde_json::json!({"scope":"same-stale-private-archive-after-native-spend", "status":"PASS",
        "height":current.height(), "all_original_inputs_authentically_spent_by_exact_candidate":true,
        "original_private_locks_retained":true, "guarded_writer_refused":true,
        "no_credit_or_writer_created":true}),
    )
}

/// Reopen an original pending addition after authenticated target terminality.
/// This old private copy keeps its original locks and never acquires a writer.
#[cfg(all(test, feature = "pndr-local-network-candidate"))]
pub(crate) fn audit_retired_pending_nam_archive(
    original: &Original,
    native_command: &Id,
    root: &Path,
    current: &mut cec_abci::incremental::VerifiedIncremental,
) -> Result<serde_json::Value> {
    let descriptor = crate::secret_store::read_private(&root.join("descriptor"), DESCRIPTOR_CAP)?;
    let mut guarded = reopen_guarded_joint(
        original,
        &descriptor,
        &root.join("archive"),
        &root.join("guarded"),
    )?;
    let request = guarded
        .store
        .pndr_send_request(native_command)?
        .ok_or(WalletError::Artifact)?;
    let approval = request.contribution.as_ref().ok_or(WalletError::Request)?;
    let target = cec_api::decode(
        &approval.request.target_b64,
        cec_nam::operation::MAX_CANDIDATE,
    )
    .map_err(|_| WalletError::Artifact)?;
    let outbox = guarded
        .store
        .pndr_outbox(native_command)?
        .ok_or(WalletError::Artifact)?;
    let intent = guarded.store.intent_data(native_command)?;
    if current
        .applied(&outbox.tx)
        .map_err(|_| WalletError::History)?
        .is_some()
        || matches!(
            current
                .fee_target_state(&target)
                .map_err(|_| WalletError::History)?,
            cec_ledger::fee_market::TargetState::Pending
        )
        || intent.inputs.is_empty()
        || guarded
            .store
            .conditional_retirement(*native_command)?
            .is_some()
    {
        return Err(WalletError::History);
    }
    for nf in &intent.inputs {
        if current
            .spend(nf)
            .map_err(|_| WalletError::History)?
            .is_some()
            || guarded
                .store
                .lock_data(nf)?
                .is_none_or(|lock| lock.original != outbox.tx)
        {
            return Err(WalletError::RecoveryGuarded);
        }
    }
    let evidence = guarded.store.pndr_fee_release_evidence(native_command)?;
    if let Some(e) = &evidence {
        let group = cec_api::decode(
            e.group_b64.as_deref().ok_or(WalletError::Artifact)?,
            cec_core::conditional::MAX_GROUP_BYTES,
        )
        .map_err(|_| WalletError::Artifact)?;
        current
            .verify_fee_group_evidence(&group)
            .map_err(|_| WalletError::History)?;
    }
    let candidate =
        cec_nam::operation::Candidate::decode(&outbox.bytes).map_err(|_| WalletError::Artifact)?;
    if current.tree_size() > 4096 {
        return Err(WalletError::Limit);
    }
    for index in 0..current.tree_size() {
        let committed = current
            .commitment(index)
            .map_err(|_| WalletError::History)?;
        if candidate
            .body
            .outputs
            .iter()
            .any(|cm| committed == cm.bytes())
        {
            return Err(WalletError::History);
        }
    }
    if !matches!(
        guarded.store.check_native_writable(),
        Err(WalletError::PersistenceUncertain)
    ) {
        return Err(WalletError::RecoveryGuarded);
    }
    Ok(
        serde_json::json!({"scope":"same-stale-pending-addition-after-target-terminal", "status":"PASS", "height":current.height(),
        "addition_unapplied":true,"all_original_funding_unspent":true,"retired_change_absent":true,
        "original_private_locks_retained":true,"conditional_certificate_retained":evidence.is_some(),
        "guarded_writer_refused":true,"no_credit_or_writer_created":true}),
    )
}

/// Production child import: supplied selected custody is checked before the
/// native destination changes. Complete reconstruction and audits stay in the
/// same maintained import engine; successful reply follows released locks.
pub(crate) fn import_joint_in_worker(
    original: &Original,
    raw: &[u8],
    archive: &Path,
    target: &Path,
    identity: &age::x25519::Identity,
    resume: bool,
) -> Result<Id> {
    use age::secrecy::ExposeSecret;
    let descriptor = JointDescriptor::decode(raw, original)?;
    if identity.to_string().expose_secret().as_bytes() != descriptor.selection.identity.as_slice() {
        return Err(WalletError::Encryption);
    }
    let recovered =
        import_joint_mode(original, raw, archive, target, None, resume, Some(identity))?;
    let selected = recovered
        .store
        .joint_head()?
        .selection_hash()
        .map_err(|_| WalletError::History)?;
    drop(recovered);
    Ok(selected)
}

/// S13's fresh guarded import binds the authenticated movement's exact native
/// effect before native reconstruction. Neither the selected service arrangement
/// nor this successful import supplies genuine public-history completion or a
/// current owner writer. Those remain the separate verify_history/into_authorized
/// path and the selected pair's actual owner RECOVERY fence.
pub(crate) fn import_successor_joint(
    anchor: &cec_core::pndr_arrangement::NativeAnchor,
    raw: &[u8],
    archive: &Path,
    absent_quarantine: &Path,
    known: Option<(u64, &[u8])>,
) -> Result<GuardedJointRecovery> {
    anchor
        .activation_state()
        .map_err(|_| WalletError::JournalRollback)?;
    let original = Original(*anchor.original());
    let descriptor = JointDescriptor::decode(raw, &original)?;
    let native = anchor.native_binding();
    if Sha256::digest(&descriptor.selection.head).as_slice() != native.head
        || descriptor.inspection.archive != native.archive_digest
        || descriptor.archive_length != native.archive_length
    {
        return Err(WalletError::JournalRollback);
    }
    import_joint(&original, raw, archive, absent_quarantine, known)
}
/// Resume only this goal's already recovered quarantine. Exact original owner
/// descriptor/archive and all audits remain mandatory; no lost-device source
/// keyring, replacement identity or deserialized history capability is used.
pub(crate) fn reopen_guarded_joint(
    original: &Original,
    raw: &[u8],
    archive: &Path,
    quarantine: &Path,
) -> Result<GuardedJointRecovery> {
    reopen_guarded_joint_mode(original, raw, archive, quarantine, None)
}
fn reopen_guarded_joint_with_identity(
    original: &Original,
    raw: &[u8],
    archive: &Path,
    quarantine: &Path,
    identity: &age::x25519::Identity,
) -> Result<GuardedJointRecovery> {
    reopen_guarded_joint_mode(original, raw, archive, quarantine, Some(identity))
}
fn reopen_guarded_joint_mode(
    original: &Original,
    raw: &[u8],
    archive: &Path,
    quarantine: &Path,
    supplied: Option<&age::x25519::Identity>,
) -> Result<GuardedJointRecovery> {
    use age::secrecy::ExposeSecret;
    let d = JointDescriptor::decode(raw, original)?;
    if pndr_native::archive_digest(archive)? != (d.inspection.archive, d.archive_length) {
        return Err(WalletError::Artifact);
    }
    let head = match supplied {
        Some(identity) => {
            if identity.to_string().expose_secret().as_bytes() != d.selection.identity.as_slice() {
                return Err(WalletError::Encryption);
            }
            cec_abci::joint_head::OpenedJointHead::open_guarded_custodied(
                &quarantine.join("keyring"),
                &quarantine.join("data/objects"),
                joint_context(original),
                d.selection.wallet,
                identity.clone(),
                |selection, material| {
                    crate::indexed_store::IndexedStore::authenticate_opening(selection, material)
                        .map_err(|_| cec_abci::joint_head::Error::Corrupt)
                },
            )
        }
        None => cec_abci::joint_head::OpenedJointHead::open_guarded(
            &quarantine.join("keyring"),
            &quarantine.join("data/objects"),
            joint_context(original),
            d.selection.wallet,
        ),
    }
    .map_err(|error| match error {
        cec_abci::joint_head::Error::Busy => WalletError::Busy,
        cec_abci::joint_head::Error::Poisoned => WalletError::PersistenceUncertain,
        _ => WalletError::Artifact,
    })?;
    let mut store = WalletStore::open_joint(&quarantine.join("data"), head)?;
    d.check_store(&mut store)?;
    pndr_native::ancestry(&mut store.engine)?;
    audit_joint_runtime(&mut store)?;
    let inspected = inspection(&mut store, archive)?;
    if !equal_inspection(&inspected, &d.inspection) {
        return Err(WalletError::Artifact);
    }
    d.check_store(&mut store)?;
    if !matches!(
        store.check_native_writable(),
        Err(WalletError::PersistenceUncertain)
    ) {
        return Err(WalletError::Permissions);
    }
    Ok(GuardedJointRecovery {
        store,
        inspection: inspected,
    })
}

/// Exact owner ciphertext coverage obtained only after a source-bound hybrid
/// sealing/opening round trip and the maintained native archive import. No DATA
/// decoder or public status flag constructs this value.
#[cfg(feature = "pndr-send-candidate")]
#[derive(Clone)]
pub(crate) struct CheckedSenderArchive {
    command: Id,
    candidate: Id,
    local_state: Id,
    objects: Vec<Vec<u8>>,
    digests: Vec<Id>,
}
/// Receiver-side original enrollment result. Its ciphertext digest is placed
/// in the independently authenticated S08 locator before payment preparation.
#[cfg(feature = "pndr-send-candidate")]
pub(crate) struct CheckedRecoveryKey {
    ciphertext: Vec<u8>,
    delivery_public: Vec<u8>,
    recovery_public: Vec<u8>,
}
/// Intended receiver's restored scoped ND1 authority. No raw-seed accessor,
/// serialization or conversion into a sender/public-history capability exists.
#[cfg(feature = "pndr-send-candidate")]
pub(crate) struct RecoveredDeliveryKey {
    seed: Zeroizing<[u8; 32]>,
    note: cec_crypto::pndr_nd1::Context,
    owner: Id,
    public: Vec<u8>,
    recovery_public: Vec<u8>,
}
#[cfg(feature = "pndr-send-candidate")]
impl RecoveredDeliveryKey {
    pub(crate) fn grant(&self) -> crate::pndr_envelope::DeliveryGrant {
        crate::pndr_envelope::DeliveryGrant::new(
            *self.seed,
            self.note.clone(),
            cec_nam::private::Association {
                recipient: self.owner,
                delivery_key: cec_crypto::pndr_nd1::key_id(&self.public)
                    .expect("validated delivery key"),
                recovery_key: cec_crypto::pndr_nd1::key_id(&self.recovery_public)
                    .expect("validated recovery key"),
                generation: self.note.generation(),
                purpose: cec_nam::private::KeyPurpose::Delivery,
            },
        )
    }
    pub(crate) fn delivery_public(&self) -> &[u8] {
        &self.public
    }
}
#[cfg(feature = "pndr-send-candidate")]
impl CheckedRecoveryKey {
    pub(crate) fn ciphertext(&self) -> &[u8] {
        &self.ciphertext
    }
    pub(crate) fn digest(&self) -> Id {
        Sha256::digest(&self.ciphertext).into()
    }
    pub(crate) fn delivery_public(&self) -> &[u8] {
        &self.delivery_public
    }
    pub(crate) fn recovery_public(&self) -> &[u8] {
        &self.recovery_public
    }
}
#[cfg(feature = "pndr-send-candidate")]
impl CheckedSenderArchive {
    pub(crate) fn command(&self) -> Id {
        self.command
    }
    pub(crate) fn candidate(&self) -> Id {
        self.candidate
    }
    pub(crate) fn local_state(&self) -> Id {
        self.local_state
    }
    pub(crate) fn objects(&self) -> &[Vec<u8>] {
        &self.objects
    }
    pub(crate) fn archive_digests(&self) -> &[Id] {
        &self.digests
    }
}

/// Reviewed immutable original-kit owner executable. It has no provider
/// credentials or network transport. Each invocation has a private capture and
/// finite deadline; all children are reaped even when the protocol fails.
#[cfg(feature = "pndr-send-candidate")]
pub(crate) struct PinnedArchiveWorker {
    executable: File,
    protected: bool,
    original_check_only: bool,
    credential: Option<crate::protected_worker::OriginalBackendCredential>,
    authority_root: Option<std::path::PathBuf>,
    archive_identity: Option<age::x25519::Identity>,
    import_verifier: Option<std::sync::Arc<cec_abci::pndr_archive::Verifier>>,
    custody_marker: Option<Id>,
    runtime_files: std::collections::BTreeMap<std::path::PathBuf, std::sync::Arc<File>>,
    component: Option<cec_core::pndr_in_process::ComponentScope>,
    receiver_evidence: Option<crate::receiver_endpoint::Evidence>,
    gui_s25_restore_opener: bool,
    gui_s25_sender_opener: Option<Box<Self>>,
}
#[cfg(feature = "pndr-send-candidate")]
impl PinnedArchiveWorker {
    pub(crate) fn pin(path: &Path, expected: Id) -> Result<Self> {
        use std::{
            io::Read,
            os::unix::fs::{MetadataExt, OpenOptionsExt},
        };
        let mut executable = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .map_err(|_| WalletError::Permissions)?;
        let m = executable.metadata().map_err(|_| WalletError::Io)?;
        if !m.is_file()
            || m.uid() != unsafe { libc::geteuid() }
            || m.mode() & 0o222 != 0
            || m.mode() & 0o111 == 0
            || m.mode() & 0o7000 != 0
            || m.len() == 0
            || m.len() > 2 * 1024 * 1024 * 1024
        {
            return Err(WalletError::Permissions);
        }
        let mut hash = Sha256::new();
        let mut buffer = [0; 65536];
        loop {
            let n = executable.read(&mut buffer).map_err(|_| WalletError::Io)?;
            if n == 0 {
                break;
            }
            hash.update(&buffer[..n]);
        }
        if <Id>::from(hash.finalize()) != expected {
            return Err(WalletError::Artifact);
        }
        Ok(Self {
            executable,
            component: None,
            receiver_evidence: None,
            gui_s25_restore_opener: false,
            gui_s25_sender_opener: None,
            protected: false,
            original_check_only: false,
            credential: None,
            authority_root: None,
            archive_identity: None,
            import_verifier: None,
            custody_marker: None,
            runtime_files: std::collections::BTreeMap::new(),
        })
    }
    /// Read-only original-factor validation from the authenticated kit's own
    /// backend. Reuses the closed worker namespace, never a source account tree.
    pub(crate) fn pin_original_checker(
        path: &Path,
        expected: Id,
        credential: crate::protected_worker::OriginalBackendCredential,
    ) -> Result<Self> {
        let mut worker = Self::pin(path, expected)?;
        worker.runtime_files = cec_abci::pndr_archive::pinned_runtime_libraries(&worker.executable)
            .map_err(|_| WalletError::Artifact)?;
        worker.protected = true;
        worker.original_check_only = true;
        worker.credential = Some(credential);
        Ok(worker)
    }
    /// Explicit protected route, constructed only after selected-account checks.
    pub(crate) fn pin_protected(path: &Path, expected: Id, authority_root: &Path) -> Result<Self> {
        let fixture = Path::new(crate::protected_worker::WORKER_NAMESPACE)
            .parent()
            .ok_or(WalletError::Permissions)?;
        if !(authority_root.starts_with(fixture)
            || authority_root == Path::new(cec_core::pndr_wallet_s08_binding::OWNER_ROOT)
            || cec_core::pndr_wallet_s08_binding::is_destination(authority_root)
            || authority_root == Path::new(cec_core::pndr_wallet_s08_binding::RUN_ROOT).join("p")
            || s09_protected_authority_scope(authority_root))
            || authority_root
                .canonicalize()
                .map_err(|_| WalletError::Permissions)?
                != authority_root
        {
            return Err(WalletError::Permissions);
        }
        let mut worker = Self::pin(path, expected)?;
        worker.runtime_files = cec_abci::pndr_archive::pinned_runtime_libraries(&worker.executable)
            .map_err(|_| WalletError::Artifact)?;
        worker.protected = true;
        worker.authority_root = Some(authority_root.to_path_buf());
        Ok(worker)
    }
    /// Fresh offline component route. The caller supplies the actual original
    /// from authenticated selected custody, never a pathname-derived identity.
    pub(crate) fn pin_protected_selected(
        path: &Path,
        expected: Id,
        authority_root: &Path,
        original: &Original,
    ) -> Result<Self> {
        let Some(route) =
            cec_core::pndr_in_process::OrdinaryBalanceRoute::for_authority(authority_root)
        else {
            return Self::pin_protected(path, expected, authority_root);
        };
        crate::pndr_owner_setup::private_directory(authority_root)?;
        let scope = cec_core::pndr_in_process::ComponentScope::open_bound_original(
            Path::new(route.component),
            original.0,
        )
        .map_err(|_| WalletError::Permissions)?;
        let mut worker = Self::pin(path, expected)?;
        worker.runtime_files = cec_abci::pndr_archive::pinned_runtime_libraries(&worker.executable)
            .map_err(|_| WalletError::Artifact)?;
        worker.protected = true;
        worker.authority_root = Some(authority_root.to_path_buf());
        worker.component = Some(scope);
        Ok(worker)
    }
    fn protected_namespace(&self) -> Result<&Path> {
        if let Some(sandbox) = self
            .authority_root
            .as_deref()
            .and_then(w16_w20_protected_scope)
        {
            return Ok(Path::new(sandbox));
        }
        if let Some(scope) = self.component.as_ref().filter(|_| self.protected) {
            return cec_core::pndr_in_process::ORDINARY_BALANCE_ROUTES
                .into_iter()
                .find(|route| {
                    scope.root() == Path::new(route.component)
                        && self.authority_root.as_deref() == Some(Path::new(route.authority))
                })
                .map(|route| Path::new(route.worker))
                .ok_or(WalletError::Permissions);
        }
        Ok(Path::new(crate::protected_worker::WORKER_NAMESPACE))
    }
    pub(crate) fn select_receiver_endpoint_evidence(
        mut self,
        evidence: crate::receiver_endpoint::Evidence,
    ) -> Result<Self> {
        if !self.protected || self.original_check_only || self.receiver_evidence.is_some() {
            return Err(WalletError::RecoveryGuarded);
        }
        evidence.verify()?;
        self.receiver_evidence = Some(evidence);
        Ok(self)
    }
    /// Only the separately verified Restore opener uses these read-only roles.
    pub(crate) fn select_gui_s25_restore_opener(mut self) -> Result<Self> {
        if !self.protected
            || self.receiver_evidence.is_none()
            || !self.authority_root.as_deref()
                .is_some_and(cec_core::pndr_wallet_gui_s25_binding::is_restored_owner_root)
        {
            return Err(WalletError::RecoveryGuarded);
        }
        self.gui_s25_restore_opener = true;
        Ok(self)
    }
    /// The writer retains its ordinary archive roles. Only the sender archive
    /// read opens through the signed restored-owner reader and its own sandbox.
    #[cfg(feature = "pndr-local-network-candidate")]
    pub(crate) fn select_gui_s25_sender_opener(
        mut self,
        path: &Path,
        expected: Id,
        owner: &Path,
    ) -> Result<Self> {
        use cec_core::pndr_wallet_gui_s25_binding as s25;
        let endpoint = crate::receiver_endpoint::installed_recovery_endpoint(owner)
            .ok_or(WalletError::RecoveryGuarded)?;
        if !s25::is_restored_owner_root(owner)
            || self.authority_root.as_deref() != Some(endpoint.as_path())
            || self.gui_s25_sender_opener.is_some()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let evidence = self
            .receiver_evidence
            .clone()
            .ok_or(WalletError::RecoveryGuarded)?;
        let credential = self
            .credential
            .as_ref()
            .ok_or(WalletError::RecoveryGuarded)?;
        let reader = Self::pin_protected(path, expected, owner)?
            .select_protected_backend(credential.duplicate_for_worker())?
            .select_receiver_endpoint_evidence(evidence)?
            .select_gui_s25_restore_opener()?;
        self.gui_s25_sender_opener = Some(Box::new(reader));
        Ok(self)
    }
    pub(crate) fn select_protected_backend(
        mut self,
        credential: crate::protected_worker::OriginalBackendCredential,
    ) -> Result<Self> {
        if !self.protected || self.credential.is_some() {
            return Err(WalletError::RecoveryGuarded);
        }
        self.credential = Some(credential);
        Ok(self)
    }
    /// Same-account archive opening material, already durably selected before
    /// any financial destination depends on it. Never learned from the archive.
    pub(crate) fn select_protected_archive_identity(
        mut self,
        identity: age::x25519::Identity,
    ) -> Result<Self> {
        if !self.protected
            || self.original_check_only
            || self.credential.is_none()
            || self.archive_identity.is_some()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        self.archive_identity = Some(identity);
        Ok(self)
    }
    pub(crate) fn select_protected_custody_marker(mut self, vault_id: Id) -> Result<Self> {
        if !self.protected
            || self.original_check_only
            || vault_id == [0; 32]
            || self.custody_marker.is_some_and(|prior| prior != vault_id)
        {
            return Err(WalletError::RecoveryGuarded);
        }
        self.custody_marker = Some(vault_id);
        Ok(self)
    }
    pub(crate) fn select_protected_import_verifier(
        mut self,
        verifier: std::sync::Arc<cec_abci::pndr_archive::Verifier>,
        vault_id: Id,
    ) -> Result<Self> {
        if !self.protected
            || self.original_check_only
            || self.credential.is_none()
            || self.archive_identity.is_none()
            || self.import_verifier.is_some()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        self = self.select_protected_custody_marker(vault_id)?;
        self.import_verifier = Some(verifier);
        Ok(self)
    }
    fn import_recovered_archive(
        &self,
        original: &Original,
        raw: &[u8],
        archive: &Path,
        target: &Path,
        resume: bool,
    ) -> Result<GuardedJointRecovery> {
        self.import_recovered_archive_with_opening(original, raw, archive, target, resume, None)
    }

    fn import_recovered_archive_with_opening(
        &self,
        original: &Original,
        raw: &[u8],
        archive: &Path,
        target: &Path,
        resume: bool,
        archive_opening: Option<&age::x25519::Identity>,
    ) -> Result<GuardedJointRecovery> {
        if !self.protected {
            return import_joint(original, raw, archive, target, None);
        }
        use age::secrecy::ExposeSecret;
        let verifier = self
            .import_verifier
            .as_ref()
            .ok_or(WalletError::RecoveryGuarded)?;
        let identity = archive_opening
            .or(self.archive_identity.as_ref())
            .ok_or(WalletError::RecoveryGuarded)?;
        let descriptor = JointDescriptor::decode(raw, original)?;
        if identity.to_string().expose_secret().as_bytes()
            != descriptor.selection.identity.as_slice()
        {
            return Err(WalletError::Encryption);
        }
        let archive_bytes = Zeroizing::new(crate::secret_store::read_private(
            archive,
            crate::pndr_archive_verifier::ARCHIVE_CAP as usize,
        )?);
        let cancel = std::sync::atomic::AtomicBool::new(false);
        let phase = std::time::Instant::now() + std::time::Duration::from_secs(60);
        let deadline = cec_abci::pndr_transport::current_request_deadline()
            .map_or(phase, |parent| parent.min(phase));
        let parent = target.parent().ok_or(WalletError::Permissions)?;
        let marker =
            cec_abci::local_custody::read_marker(parent).map_err(|_| WalletError::Permissions)?;
        if marker != self.custody_marker || marker.is_none() {
            return Err(WalletError::RecoveryGuarded);
        }
        let secret = identity.to_string();
        let selected = if resume {
            verifier.resume_import_target(
                parent,
                original.0,
                raw,
                secret.expose_secret().as_bytes(),
                &archive_bytes,
                &cancel,
                deadline,
            )
        } else {
            verifier.import_target(
                parent,
                original.0,
                raw,
                secret.expose_secret().as_bytes(),
                &archive_bytes,
                &cancel,
                deadline,
            )
        }
        .map_err(|_| WalletError::RecoveryGuarded)?;
        if selected != <Id>::from(Sha256::digest(&descriptor.selection.head)) {
            return Err(WalletError::JournalRollback);
        }
        // Child completion is not authority. The parent independently acquires
        // the actual writer and authenticates the same ciphertext and audits.
        reopen_guarded_joint_with_identity(original, raw, archive, target, identity)
    }
    fn archive_authority_root<'a>(&'a self, fallback: &'a Path) -> &'a Path {
        self.authority_root.as_deref().unwrap_or(fallback)
    }
    fn check_protected_archive_identity(&self, descriptor: &JointDescriptor) -> Result<()> {
        use age::secrecy::ExposeSecret;
        if self.protected {
            let expected = self
                .archive_identity
                .as_ref()
                .ok_or(WalletError::RecoveryGuarded)?;
            if expected.to_string().expose_secret().as_bytes()
                != descriptor.selection.identity.as_slice()
            {
                return Err(WalletError::Encryption);
            }
        }
        Ok(())
    }
    pub(crate) fn enroll_protected_original(
        &self,
        original: &Original,
        private_root: &Path,
    ) -> Result<crate::protected_worker::OriginalBackendCandidate> {
        if !self.protected || self.credential.is_some() {
            return Err(WalletError::RecoveryGuarded);
        }
        let root = self.new_root(private_root)?;
        let original_path = root.join("original");
        let backend = root.join("software-backend");
        let public = root.join("recovery-public");
        self.write_private(&root, &original_path, &original.0)?;
        self.invoke(&root, 1, &[&original_path, &backend])?;
        self.invoke(&root, 6, &[&original_path, &backend, &public])?;
        let raw = Zeroizing::new(crate::secret_store::read_private(&backend, 234)?);
        crate::protected_worker::OriginalBackendCandidate::new(
            &raw,
            crate::secret_store::read_private(&public, 1216)?,
        )
    }
    pub(crate) fn pin_in_process(
        path: &Path,
        expected: Id,
        scope: cec_core::pndr_in_process::ComponentScope,
    ) -> Result<Self> {
        scope
            .check_current()
            .map_err(|_| WalletError::Permissions)?;
        let mut worker = Self::pin(path, expected)?;
        worker.component = Some(scope);
        Ok(worker)
    }

    pub(crate) fn verify_archive_authority(
        &self,
        path: &Path,
        original: &Original,
        capacity: cec_core::pndr_publication::Capacity,
    ) -> Result<()> {
        if let Some(evidence) = &self.receiver_evidence {
            if evidence.expected.original != original.0
                || capacity != cec_core::pndr_publication::Capacity::DposI5LocalV1
            {
                return Err(WalletError::RecoveryGuarded);
            }
            return evidence.verify();
        }
        self.archive_authority(path, original, capacity).map(|_| ())
    }
    fn archive_authority(
        &self,
        path: &Path,
        original: &Original,
        capacity: cec_core::pndr_publication::Capacity,
    ) -> Result<[std::path::PathBuf; 4]> {
        let Some(scope) = &self.component else {
            let path = self.archive_authority_root(path);
            if local_archive_capacity(path)? != capacity {
                return Err(WalletError::Artifact);
            }
            return s28_archive_authority(path, original);
        };
        scope
            .check_current()
            .map_err(|_| WalletError::Permissions)?;
        if !scope.contains(path)
            || scope.original() != original.0
            || capacity != cec_core::pndr_publication::Capacity::DposI5LocalV1
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let endpoint = scope.root().join("p");
        let paths = [
            endpoint.join("enrollment"),
            endpoint.join("original-recovery-kit"),
            endpoint.join("sa/config"),
            endpoint.join("sb/config"),
        ];
        let data = paths
            .iter()
            .map(|p| scope.read(p, 16384).map_err(|_| WalletError::Permissions))
            .collect::<Result<Vec<_>>>()?;
        cec_core::pndr_s28_grant::verify_local_archive_authority(
            &original.0,
            &data[0],
            &data[1],
            [&data[2], &data[3]],
            capacity.identity(),
        )
        .map_err(|_| WalletError::RecoveryGuarded)?;
        Ok(paths)
    }
    fn protected_command(
        &self,
        workspace: &File,
        namespace: &Path,
        scope: Option<&cec_core::pndr_in_process::ComponentScope>,
        marker: Option<&File>,
    ) -> Result<(std::process::Command, Vec<i32>)> {
        use std::os::fd::AsRawFd;
        use std::process::Command;
        let fd = self.executable.as_raw_fd();
        let mut inherited = vec![fd];
        let mut sandbox = Command::new("/usr/bin/bwrap");
        sandbox.args([
            "--unshare-all",
            "--die-with-parent",
            "--clearenv",
            "--tmpfs",
            "/",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--tmpfs",
            "/tmp",
        ]);
        // Exact independently opened loader/library FILES, never host
        // library trees; all inherited descriptors have one named mount.
        for (target, library) in &self.runtime_files {
            sandbox
                .arg("--ro-bind-fd")
                .arg(library.as_raw_fd().to_string())
                .arg(target);
            inherited.push(library.as_raw_fd());
        }
        sandbox
            .arg("--ro-bind-fd")
            .arg(fd.to_string())
            .arg("/archive-worker");
        if let Some(scope) = scope {
            let marker = marker.ok_or(WalletError::Permissions)?;
            sandbox
                .arg("--perms")
                .arg("0700")
                .arg("--dir")
                .arg(scope.root())
                .arg("--ro-bind-fd")
                .arg(marker.as_raw_fd().to_string())
                .arg(scope.marker_path());
            inherited.push(marker.as_raw_fd());
        }
        let workspace_fd = workspace.as_raw_fd();
        sandbox
            .arg("--bind-fd")
            .arg(workspace_fd.to_string())
            .arg(namespace);
        inherited.push(workspace_fd);
        sandbox.arg("--chdir").arg(namespace);
        Ok((sandbox, inherited))
    }
    /// Inert preflight: identical pinned executable/library/workspace mounts,
    /// with no original, backend, marker, enrollment or cryptographic operation.
    #[cfg(test)]
    pub(crate) fn probe_protected_component(
        path: &Path,
        expected: Id,
        authority_root: &Path,
    ) -> Result<()> {
        use std::os::unix::{fs::OpenOptionsExt, process::CommandExt};
        use std::{
            process::Stdio,
            time::{Duration, Instant},
        };
        let route = cec_core::pndr_in_process::OrdinaryBalanceRoute::for_authority(authority_root)
            .ok_or(WalletError::Permissions)?;
        let mut worker = Self::pin(path, expected)?;
        worker.runtime_files = cec_abci::pndr_archive::pinned_runtime_libraries(&worker.executable)
            .map_err(|_| WalletError::Artifact)?;
        // Exercise protected+component host staging with inert filesystem DATA.
        // This non-R1 scope cannot pass protected_namespace/new_root and is not
        // mounted into the worker or used for an enrollment request.
        let inert_scope_parent = crate::protected_worker::MemoryWorkspace::new()?;
        worker.component = Some(
            cec_core::pndr_in_process::ComponentScope::create(
                &inert_scope_parent.join("inert-scope"),
                [8; 32],
                [9; 160],
            )
            .map_err(|_| WalletError::Permissions)?,
        );
        worker.protected = true;
        let root = crate::protected_worker::WorkerRoot::Memory(
            crate::protected_worker::MemoryWorkspace::new()?,
        );
        worker.write_private(&root, &root.join("inert-staging"), b"inert staging DATA")?;
        let foreign = crate::protected_worker::MemoryWorkspace::new()?;
        if worker
            .write_private(
                &root,
                &foreign.path().join("foreign-staging"),
                b"inert DATA",
            )
            .is_ok()
        {
            return Err(WalletError::Permissions);
        }
        let workspace = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC)
            .open(&*root)
            .map_err(|_| WalletError::Permissions)?;
        let (mut command, inherited) =
            worker.protected_command(&workspace, Path::new(route.worker), None, None)?;
        let capture = |name| {
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(root.join(name))
                .map_err(|_| WalletError::Io)
        };
        command
            .arg("/archive-worker")
            .arg("--protected-component-isolation-probe")
            .arg(route.worker)
            .env_clear()
            .stdin(Stdio::null())
            .stdout(capture("stdout")?)
            .stderr(capture("stderr")?);
        unsafe {
            command.pre_exec(move || {
                if libc::setpgid(0, 0) != 0
                    || libc::close_range(3, u32::MAX, libc::CLOSE_RANGE_CLOEXEC as libc::c_int) != 0
                {
                    return Err(std::io::Error::last_os_error());
                }
                for fd in &inherited {
                    let flags = libc::fcntl(*fd, libc::F_GETFD);
                    if flags < 0 || libc::fcntl(*fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }
        let mut child = command.spawn().map_err(|_| WalletError::Io)?;
        let deadline = Instant::now() + Duration::from_secs(10);
        let status = loop {
            let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
            let observed = unsafe {
                libc::waitid(
                    libc::P_PID,
                    child.id(),
                    &mut info,
                    libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
                )
            };
            if observed == 0 && unsafe { info.si_pid() } != 0 {
                // Keep the leader unreaped until its group is stopped.
                unsafe {
                    libc::kill(-(child.id() as i32), libc::SIGKILL);
                }
                break child.wait().map_err(|_| WalletError::Io)?;
            }
            if observed != 0 || Instant::now() >= deadline {
                unsafe {
                    libc::kill(-(child.id() as i32), libc::SIGKILL);
                }
                let _ = child.kill();
                let _ = child.wait();
                return Err(WalletError::RecoveryGuarded);
            }
            std::thread::sleep(Duration::from_millis(5));
        };
        let output = crate::secret_store::read_private(&root.join("stdout"), 4096)?;
        let error = crate::secret_store::read_private(&root.join("stderr"), 4096)?;
        if !status.success()
            || output != b"S02_R1_PROTECTED_ISOLATION_OK\nS17_ARCHIVE_OWNER_COMPLETE=0\n"
            || !error.is_empty()
        {
            let diagnostic = String::from_utf8_lossy(&error)
                .chars()
                .filter(|ch| ch.is_ascii_graphic() || *ch == ' ' || *ch == '\n')
                .take(1024)
                .collect::<String>();
            eprintln!(
                "S02_R1_ISOLATION_REFUSED exit={:?} cause={} stderr={diagnostic}",
                status.code(),
                crate::protected_worker::sandbox_failure_class(&error)
            );
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(())
    }
    fn invoke(
        &self,
        root: &crate::protected_worker::WorkerRoot,
        role: u8,
        paths: &[&Path],
    ) -> Result<()> {
        if !matches!(role, 1 | 4 | 5 | 6 | 7 | 8) {
            return Err(WalletError::Artifact);
        }
        self.invoke_with_tag(root, role, paths, b"PNDRS17A\x01")
    }
    fn invoke_for_capacity(
        &self,
        root: &crate::protected_worker::WorkerRoot,
        role: u8,
        paths: &[&Path],
        capacity: cec_core::pndr_publication::Capacity,
    ) -> Result<()> {
        let request = match capacity {
            cec_core::pndr_publication::Capacity::S28LocalV1 if matches!(role, 4 | 5) => {
                b"PNDRS17A\x06".to_vec()
            }
            cec_core::pndr_publication::Capacity::DposI5LocalV1 if matches!(role, 4 | 5) => {
                b"PNDRS17A\x07".to_vec()
            }
            _ => return Err(WalletError::Artifact),
        };
        self.invoke_with_tag(root, role, paths, &request)
    }
    fn invoke_with_tag(
        &self,
        workspace_root: &crate::protected_worker::WorkerRoot,
        role: u8,
        paths: &[&Path],
        tag: &[u8],
    ) -> Result<()> {
        let root: &Path = workspace_root;
        workspace_root.check_private_path(&root.join("staging-check"))?;
        use std::{
            io::Write,
            os::{
                fd::AsRawFd,
                unix::{fs::OpenOptionsExt, process::CommandExt},
            },
            process::{Command, Stdio},
            time::{Duration, Instant},
        };
        // A package's included original backend permits only authenticated
        // opening/public derivation. It cannot enroll, seal, or enter archives.
        if self.original_check_only && (tag != b"PNDRS17A\x01" || !matches!(role, 5 | 6 | 8)) {
            return Err(WalletError::RecoveryGuarded);
        }
        let mut supplied_paths: Vec<std::path::PathBuf> =
            paths.iter().map(|p| p.to_path_buf()).collect();
        if self.protected {
            crate::protected_worker::require_tmpfs(root)?;
            if paths.len() < 2 || !paths[0].starts_with(root) {
                return Err(WalletError::Permissions);
            }
            if let Some(credential) = &self.credential {
                let backend = root.join("selected-backend");
                // Every invocation has its own input file; role roundtrips may
                // reuse the directory but never replace an existing secret.
                match crate::secret_store::read_private(&backend, 234) {
                    Ok(raw) => {
                        let raw = Zeroizing::new(raw);
                        if !credential.matches_staged(&raw) {
                            return Err(WalletError::Artifact);
                        }
                    }
                    Err(_) if !backend.exists() => credential.stage_new(&backend)?,
                    Err(error) => return Err(error),
                }
                supplied_paths[1] = backend;
            } else if !paths[1].starts_with(root) {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        let mut selected_paths = Vec::new();
        let receiver_route = tag == b"PNDRS17A\x07" && self.receiver_evidence.is_some();
        let operational_receiver = receiver_route && self.authority_root.as_deref().is_some_and(|path| {
            crate::receiver_endpoint::operational_endpoint(&path.join("c.sock"))
        });
        let receiver_archive = receiver_route && role == 3;
        let mut input = Stdio::null();
        let tag = if operational_receiver {
            b"PNDRS17A\x0B".as_slice()
        } else if receiver_route {
            b"PNDRS17A\x09".as_slice()
        } else {
            tag
        };
        if receiver_route {
            let selected_archive = receiver_archive
                && self
                    .authority_root
                    .as_deref()
                    .is_some_and(|path| crate::receiver_endpoint::installed_recovery_endpoint(path).is_some());
            if (!matches!(role, 4 | 5) && !selected_archive && !operational_receiver) || !self.protected {
                return Err(WalletError::RecoveryGuarded);
            }
            let evidence = self
                .receiver_evidence
                .as_ref()
                .ok_or(WalletError::RecoveryGuarded)?;
            evidence.verify()?;
            let original = crate::secret_store::read_private(paths[0], 160)?;
            if original.as_slice() != evidence.expected.original {
                return Err(WalletError::RecoveryGuarded);
            }
            selected_paths.extend_from_slice(&supplied_paths[..2]);
            let expectation_path = root.join(format!("receiver-expectations-{role}"));
            if operational_receiver {
                input = sealed_archive_receiver_input(&evidence.bytes)?;
            } else {
                let evidence_path = root.join(format!("receiver-evidence-{role}"));
                self.write_private(workspace_root, &evidence_path, &evidence.bytes)?;
                selected_paths.push(evidence_path);
            }
            self.write_private(
                workspace_root,
                &expectation_path,
                &evidence.expectations_bytes(),
            )?;
            selected_paths.push(expectation_path);
            selected_paths.extend_from_slice(&supplied_paths[2..]);
        } else if matches!(tag, b"PNDRS17A\x06" | b"PNDRS17A\x07") {
            if !matches!(role, 2..=5) || paths.len() < 2 {
                return Err(WalletError::Artifact);
            }
            let raw = crate::secret_store::read_private(paths[0], 160)?;
            let original = Original(raw.try_into().map_err(|_| WalletError::Artifact)?);
            let expected = if tag == b"PNDRS17A\x07" {
                cec_core::pndr_publication::Capacity::DposI5LocalV1
            } else {
                cec_core::pndr_publication::Capacity::S28LocalV1
            };
            let authority = self.archive_authority(root, &original, expected)?;
            selected_paths.extend_from_slice(&supplied_paths[..2]);
            for (index, path) in authority.iter().enumerate() {
                if self.protected {
                    let copy = root.join(format!("authority-{role}-{index}"));
                    let raw = s28_read_authority(path)?;
                    self.write_private(workspace_root, &copy, &raw)?;
                    selected_paths.push(copy);
                } else {
                    selected_paths.push(path.clone());
                }
            }
            selected_paths.extend_from_slice(&supplied_paths[2..]);
        } else {
            selected_paths.extend_from_slice(&supplied_paths);
        }
        let mut request = if let Some(scope) = &self.component {
            scope
                .check_current()
                .map_err(|_| WalletError::Permissions)?;
            let selected = if self.protected {
                // Only the disposable tmpfs graph is translated. The original
                // is rechecked by the worker against the sole mounted marker.
                selected_paths.iter().all(|p| p.starts_with(root))
                    && crate::secret_store::read_private(&selected_paths[0], 160)?
                        == scope.original()
            } else {
                scope.contains(root) && selected_paths.iter().all(|p| scope.contains(p))
            };
            if !selected
                || if self.protected {
                    tag != b"PNDRS17A\x01" || !matches!(role, 1 | 4 | 5 | 6 | 7 | 8)
                } else {
                    matches!(role, 2..=5) && !matches!(tag, b"PNDRS17A\x06" | b"PNDRS17A\x07")
                }
            {
                return Err(WalletError::Permissions);
            }
            // The protected enrollment dialect retains TAG's owner-record
            // roles 4/5; the existing in-process dialect uses those for archives.
            let mut raw = if self.protected {
                b"PNDRS17A\x0A"
            } else {
                b"PNDRS17A\x08"
            }
            .to_vec();
            let path = scope
                .root()
                .to_str()
                .ok_or(WalletError::Permissions)?
                .as_bytes();
            raw.extend((path.len() as u32).to_be_bytes());
            raw.extend(path);
            raw.extend(scope.session());
            raw
        } else {
            tag.to_vec()
        };
        let worker_namespace = if operational_receiver {
            Path::new(cec_core::pndr_s28_grant::WALLET_INSTALLED_PROTECTED_ARCHIVE_ROOT)
        } else if self.gui_s25_restore_opener {
            if !receiver_route || !matches!(role, 3 | 5) {
                return Err(WalletError::RecoveryGuarded);
            }
            Path::new(cec_core::pndr_s28_grant::WALLET_GUI_S25_PROTECTED_WORKER_ROOT)
        } else if receiver_archive {
            Path::new(cec_core::pndr_s28_grant::WALLET_GUI_S11_PROTECTED_WORKER_ROOT)
        } else {
            self.protected_namespace()?
        };
        request.push(role);
        for path in selected_paths {
            let translated;
            let path = if self.protected {
                translated = worker_namespace.join(
                    path.strip_prefix(root)
                        .map_err(|_| WalletError::Permissions)?,
                );
                translated.as_path()
            } else {
                path.as_path()
            };
            let raw = path.to_str().ok_or(WalletError::Permissions)?.as_bytes();
            if raw.len() > 1000 {
                return Err(WalletError::Limit);
            }
            request.extend((raw.len() as u32).to_be_bytes());
            request.extend(raw);
        }
        let prefix = format!("owner-role-{role}");
        let request_path = root.join(format!("{prefix}.request"));
        let stdout_path = root.join(format!("{prefix}.stdout"));
        let stderr_path = root.join(format!("{prefix}.stderr"));
        let new = |path: &Path| {
            workspace_root.check_private_path(path)?;
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(path)
                .map_err(|_| WalletError::Io)
        };
        let mut request_file = new(&request_path)?;
        request_file
            .write_all(&request)
            .and_then(|()| request_file.sync_all())
            .map_err(|_| WalletError::Io)?;
        let stdout = new(&stdout_path)?;
        let stderr = new(&stderr_path)?;
        let fd = self.executable.as_raw_fd();
        // Open the exact invocation directory before entering the sandbox;
        // bubblewrap mounts descriptors, never a /proc/self path alias.
        let workspace = if self.protected {
            Some(
                std::fs::OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC)
                    .open(root)
                    .map_err(|_| WalletError::Permissions)?,
            )
        } else {
            None
        };
        let mut inherited = vec![fd];
        let component_marker = self
            .component
            .as_ref()
            .filter(|_| self.protected)
            .map(|scope| {
                scope
                    .checked_marker_file()
                    .map_err(|_| WalletError::Permissions)
            })
            .transpose()?;
        let mut command = if self.protected {
            let (mut sandbox, descriptors) = self.protected_command(
                workspace.as_ref().ok_or(WalletError::Permissions)?,
                worker_namespace,
                self.component.as_ref(),
                component_marker.as_ref(),
            )?;
            inherited = descriptors;
            sandbox.arg("/archive-worker");
            if let Some(scope) = self.component.as_ref() {
                sandbox
                    .arg("--in-process")
                    .arg(scope.root())
                    .arg(hex::encode(scope.session()));
            }
            sandbox.arg(worker_namespace.join(format!("{prefix}.request")));
            sandbox
        } else {
            let mut command = Command::new(format!("/proc/self/fd/{fd}"));
            if let Some(scope) = &self.component {
                command
                    .arg("--in-process")
                    .arg(scope.root())
                    .arg(hex::encode(scope.session()));
            }
            command.arg(&request_path);
            command
        };
        command
            .env_clear()
            .stdin(input)
            .stdout(stdout)
            .stderr(stderr);
        let output_limit = if matches!(tag, b"PNDRS17A\x06" | b"PNDRS17A\x07" | b"PNDRS17A\x09" | b"PNDRS17A\x0B") {
            cec_core::pndr_publication::S28Local::SEALED_ARCHIVE_BYTES
        } else {
            2 * 1024 * 1024
        };
        unsafe {
            command.pre_exec(move || {
                if libc::setpgid(0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                libc::umask(0o077);
                let core = libc::rlimit {
                    rlim_cur: 0,
                    rlim_max: 0,
                };
                let output = libc::rlimit {
                    rlim_cur: output_limit,
                    rlim_max: output_limit,
                };
                if libc::setrlimit(libc::RLIMIT_CORE, &core) != 0
                    || libc::setrlimit(libc::RLIMIT_FSIZE, &output) != 0
                {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::close_range(3, u32::MAX, libc::CLOSE_RANGE_CLOEXEC as libc::c_int) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                for descriptor in &inherited {
                    let flags = libc::fcntl(*descriptor, libc::F_GETFD);
                    if flags < 0
                        || libc::fcntl(*descriptor, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0
                    {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }
        let phase_deadline = Instant::now() + Duration::from_secs(60);
        let deadline = cec_abci::pndr_transport::current_request_deadline()
            .map_or(phase_deadline, |parent| parent.min(phase_deadline));
        if Instant::now() >= deadline {
            return Err(WalletError::RecoveryGuarded);
        }
        let mut child = command.spawn().map_err(|_| {
            eprintln!("PNDR_ARCHIVE_WORKER_FAILURE role={role} exit=spawn cause=exec");
            WalletError::Io
        })?;
        let outcome = loop {
            let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
            let observed = unsafe {
                libc::waitid(
                    libc::P_PID,
                    child.id(),
                    &mut info,
                    libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
                )
            };
            if observed == 0 && unsafe { info.si_pid() } != 0 {
                // Keep the exited leader unreaped until descendant cleanup so
                // its process-group identity cannot be recycled under us.
                unsafe {
                    libc::kill(-(child.id() as i32), libc::SIGKILL);
                }
                break child.wait().map_err(|_| WalletError::Io);
            }
            if observed != 0 || Instant::now() >= deadline {
                unsafe {
                    libc::kill(-(child.id() as i32), libc::SIGKILL);
                }
                let _ = child.kill();
                let _ = child.wait();
                eprintln!("PNDR_ARCHIVE_WORKER_FAILURE role={role} exit=timeout cause=other");
                break Err(WalletError::RecoveryGuarded);
            }
            std::thread::sleep(Duration::from_millis(5));
        }?;
        let read_capture = |path: &Path| {
            crate::secret_store::read_private(path, 4096)
                .map(Zeroizing::new)
                .map_err(|error| {
                    eprintln!(
                        "PNDR_ARCHIVE_WORKER_FAILURE role={role} exit={} cause=other",
                        outcome.code().unwrap_or(-1)
                    );
                    error
                })
        };
        let stdout = read_capture(&stdout_path)?;
        let stderr = read_capture(&stderr_path)?;
        if outcome.code() != Some(0) {
            let cause = crate::protected_worker::sandbox_failure_class(&stderr);
            if let Some(class) = crate::protected_worker::worker_refusal_class(&stdout)
                .filter(|_| outcome.code() == Some(10))
            {
                eprintln!(
                    "PNDR_ARCHIVE_WORKER_FAILURE role={role} exit=10 cause={cause} worker_refusal_class={class}"
                );
            } else {
                eprintln!(
                    "PNDR_ARCHIVE_WORKER_FAILURE role={role} exit={} cause={cause}",
                    outcome.code().unwrap_or(-1)
                );
            }
        }
        if outcome.code() == Some(10)
            && stderr.is_empty()
            && stdout.as_slice() == b"S17_ARCHIVE_OWNER_REFUSED_CLASS=6\n"
        {
            return Err(WalletError::Encryption);
        }
        if outcome.code() != Some(0)
            || !stderr.is_empty()
            || stdout.as_slice() != format!("S17_ARCHIVE_OWNER_COMPLETE={role}\n").as_bytes()
        {
            if outcome.code() == Some(0) {
                eprintln!(
                    "PNDR_ARCHIVE_WORKER_FAILURE role={role} exit=0 cause={}",
                    crate::protected_worker::sandbox_failure_class(&stderr)
                );
            }
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(())
    }
    pub(crate) fn enroll_original(
        &self,
        original: &Original,
        backend: &Path,
        private_root: &Path,
    ) -> Result<()> {
        let root = self.new_root(private_root)?;
        let original_path = root.join("original");
        self.write_private(&root, &original_path, &original.0)?;
        self.invoke(&root, 1, &[&original_path, backend])
    }
    pub(crate) fn recovery_public_key(
        &self,
        original: &Original,
        backend: &Path,
        private_root: &Path,
    ) -> Result<Vec<u8>> {
        let root = self.new_root(private_root)?;
        let original_path = root.join("original");
        self.write_private(&root, &original_path, &original.0)?;
        let output = root.join("recovery-public");
        self.invoke(&root, 6, &[&original_path, backend, &output])?;
        let public = crate::secret_store::read_private(&output, 1216)?;
        if public.len() != 1216 {
            return Err(WalletError::Artifact);
        }
        Ok(public)
    }
    /// Seal and independently reopen the exact canonical owner control/data
    /// bytes. The publication protocol must still parse its own native Intent;
    /// this method authenticates transport, never supplies publication truth.
    pub(crate) fn protect_owner_record(
        &self,
        original: &Original,
        backend: &Path,
        plain: &[u8],
        private_root: &Path,
    ) -> Result<Vec<u8>> {
        if plain.is_empty() || plain.len() > 32768 {
            return Err(WalletError::Limit);
        }
        let root = self.new_root(private_root)?;
        let original_path = root.join("original");
        self.write_private(&root, &original_path, &original.0)?;
        let input = root.join("owner-plain");
        self.write_private(&root, &input, plain)?;
        let cipher = root.join("owner-cipher");
        self.invoke(&root, 4, &[&original_path, backend, &input, &cipher])?;
        let recovered = root.join("owner-recovered");
        self.invoke(&root, 5, &[&original_path, backend, &cipher, &recovered])?;
        let reopened = Zeroizing::new(crate::secret_store::read_private(&recovered, 32768)?);
        if reopened.as_slice() != plain {
            return Err(WalletError::Artifact);
        }
        crate::secret_store::read_private(&cipher, 65536)
    }
    pub(crate) fn protect_owner_record_for_capacity(
        &self,
        original: &Original,
        backend: &Path,
        plain: &[u8],
        private_root: &Path,
        capacity: cec_core::pndr_publication::Capacity,
    ) -> Result<Vec<u8>> {
        let limit = match capacity {
            cec_core::pndr_publication::Capacity::S28LocalV1
            | cec_core::pndr_publication::Capacity::DposI5LocalV1 => {
                self.verify_archive_authority(private_root, original, capacity)?;
                cec_core::pndr_publication::S28Local::CONTROL_PLAINTEXT_BYTES
            }
        };
        if plain.is_empty() || plain.len() > limit {
            return Err(WalletError::Limit);
        }
        let root = self.new_root(private_root)?;
        let original_path = root.join("original");
        self.write_private(&root, &original_path, &original.0)?;
        let input = root.join("owner-plain");
        self.write_private(&root, &input, plain)?;
        let cipher = root.join("owner-cipher");
        self.invoke_for_capacity(
            &root,
            4,
            &[&original_path, backend, &input, &cipher],
            capacity,
        )?;
        let recovered = root.join("owner-recovered");
        self.invoke_for_capacity(
            &root,
            5,
            &[&original_path, backend, &cipher, &recovered],
            capacity,
        )?;
        let reopened = Zeroizing::new(crate::secret_store::read_private(&recovered, limit)?);
        if reopened.as_slice() != plain {
            return Err(WalletError::Artifact);
        }
        crate::secret_store::read_private(&cipher, capacity.max_object())
    }
    pub(crate) fn open_owner_record(
        &self,
        original: &Original,
        backend: &Path,
        cipher: &[u8],
        private_root: &Path,
    ) -> Result<Zeroizing<Vec<u8>>> {
        if cipher.is_empty() || cipher.len() > 65536 {
            return Err(WalletError::Limit);
        }
        let root = self.new_root(private_root)?;
        let original_path = root.join("original");
        self.write_private(&root, &original_path, &original.0)?;
        let input = root.join("owner-cipher");
        self.write_private(&root, &input, cipher)?;
        let output = root.join("owner-recovered");
        self.invoke(&root, 5, &[&original_path, backend, &input, &output])?;
        Ok(Zeroizing::new(crate::secret_store::read_private(
            &output, 32768,
        )?))
    }
    pub(crate) fn open_owner_record_for_capacity(
        &self,
        original: &Original,
        backend: &Path,
        cipher: &[u8],
        private_root: &Path,
        capacity: cec_core::pndr_publication::Capacity,
    ) -> Result<Zeroizing<Vec<u8>>> {
        {
            self.verify_archive_authority(private_root, original, capacity)?;
        }
        if cipher.is_empty() || cipher.len() > capacity.max_object() {
            return Err(WalletError::Limit);
        }
        let root = self.new_root(private_root)?;
        let original_path = root.join("original");
        self.write_private(&root, &original_path, &original.0)?;
        let input = root.join("owner-cipher");
        self.write_private(&root, &input, cipher)?;
        let output = root.join("owner-recovered");
        self.invoke_for_capacity(
            &root,
            5,
            &[&original_path, backend, &input, &output],
            capacity,
        )?;
        let limit = match capacity {
            cec_core::pndr_publication::Capacity::S28LocalV1
            | cec_core::pndr_publication::Capacity::DposI5LocalV1 => {
                cec_core::pndr_publication::S28Local::CONTROL_PLAINTEXT_BYTES
            }
        };
        Ok(Zeroizing::new(crate::secret_store::read_private(
            &output, limit,
        )?))
    }
    /// Typed recipient-side provisioning. The isolated worker reconstructs the
    /// actual X-Wing delivery public key from the retained seed, checks both
    /// ND1 contexts against original owner enrollment, seals, then independently
    /// restores and rechecks the same material through the original backend.
    pub(crate) fn protect_delivery_key(
        &self,
        original: &Original,
        backend: &Path,
        note: &cec_crypto::pndr_nd1::Context,
        owner: Id,
        seed: &[u8; 32],
        private_root: &Path,
    ) -> Result<CheckedRecoveryKey> {
        let root = self.new_root(private_root)?;
        let original_path = root.join("original");
        self.write_private(&root, &original_path, &original.0)?;
        let mut plain = Zeroizing::new(b"PNDRNAMK\x01".to_vec());
        plain.extend_from_slice(&note.encode());
        cec_nam::note::FieldBytes::new(owner).map_err(|_| WalletError::Artifact)?;
        plain.extend(owner);
        plain.extend(seed);
        let input = root.join("delivery-key.source");
        self.write_private(&root, &input, &plain)?;
        let cipher = root.join("delivery-key.cipher");
        let public = root.join("delivery-key.public");
        self.invoke(
            &root,
            7,
            &[&original_path, backend, &input, &cipher, &public],
        )?;
        let recovered = root.join("delivery-key.recovered");
        let restored_public = root.join("delivery-key.restored-public");
        self.invoke(
            &root,
            8,
            &[
                &original_path,
                backend,
                &cipher,
                &recovered,
                &restored_public,
            ],
        )?;
        let restored = Zeroizing::new(crate::secret_store::read_private(&recovered, 1024)?);
        let delivery_public = crate::secret_store::read_private(&public, 1216)?;
        if restored.as_slice() != plain.as_slice()
            || delivery_public.len() != 1216
            || delivery_public != crate::secret_store::read_private(&restored_public, 1216)?
        {
            return Err(WalletError::Artifact);
        }
        let recovery_public = self.recovery_public_key(original, backend, private_root)?;
        let ciphertext = crate::secret_store::read_private(&cipher, 65536)?;
        Ok(CheckedRecoveryKey {
            ciphertext,
            delivery_public,
            recovery_public,
        })
    }
    pub(crate) fn recover_delivery_key(
        &self,
        original: &Original,
        backend: &Path,
        cipher: &[u8],
        private_root: &Path,
    ) -> Result<RecoveredDeliveryKey> {
        use cec_crypto::pndr_nd1::{Context, INFO_LEN, Purpose};
        if cipher.is_empty() || cipher.len() > 65536 {
            return Err(WalletError::Limit);
        }
        let root = self.new_root(private_root)?;
        let original_path = root.join("original");
        self.write_private(&root, &original_path, &original.0)?;
        let input = root.join("delivery-key.cipher");
        self.write_private(&root, &input, cipher)?;
        let record = root.join("delivery-key.recovered");
        let public = root.join("delivery-key.public");
        self.invoke(
            &root,
            8,
            &[&original_path, backend, &input, &record, &public],
        )?;
        let raw = Zeroizing::new(crate::secret_store::read_private(&record, 1024)?);
        if raw.len() != 9 + INFO_LEN + 64 || !raw.starts_with(b"PNDRNAMK\x01") {
            return Err(WalletError::Artifact);
        }
        let note = Context::decode(&raw[9..9 + INFO_LEN]).map_err(|_| WalletError::Artifact)?;
        if note.purpose() != Purpose::Delivery {
            return Err(WalletError::Artifact);
        }
        let owner: Id = raw[9 + INFO_LEN..9 + INFO_LEN + 32]
            .try_into()
            .map_err(|_| WalletError::Artifact)?;
        cec_nam::note::FieldBytes::new(owner).map_err(|_| WalletError::Artifact)?;
        let seed = Zeroizing::new(
            raw[9 + INFO_LEN + 32..]
                .try_into()
                .map_err(|_| WalletError::Artifact)?,
        );
        let public = crate::secret_store::read_private(&public, 1216)?;
        if public.len() != 1216 {
            return Err(WalletError::Artifact);
        }
        Ok(RecoveredDeliveryKey {
            seed,
            note,
            owner,
            public,
            recovery_public: self.recovery_public_key(original, backend, private_root)?,
        })
    }
    fn write_private(
        &self,
        root: &crate::protected_worker::WorkerRoot,
        path: &Path,
        raw: &[u8],
    ) -> Result<()> {
        use std::{io::Write, os::unix::fs::OpenOptionsExt};
        root.check_private_path(path)?;
        if let Some(scope) = &self.component {
            scope
                .check_current()
                .map_err(|_| WalletError::Permissions)?;
            if matches!(root, crate::protected_worker::WorkerRoot::Retained(_))
                && !scope.contains(path)
            {
                return Err(WalletError::Permissions);
            }
        }
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
            .map_err(|_| WalletError::Io)?;
        file.write_all(raw)
            .and_then(|_| file.sync_all())
            .map_err(|_| WalletError::Io)?;
        File::open(path.parent().ok_or(WalletError::Permissions)?)
            .and_then(|f| f.sync_all())
            .map_err(|_| WalletError::Io)
    }
    fn new_root(&self, parent: &Path) -> Result<crate::protected_worker::WorkerRoot> {
        if self.protected {
            if let Some(scope) = &self.component {
                scope
                    .check_current()
                    .map_err(|_| WalletError::Permissions)?;
                if self.authority_root.as_deref() != Some(parent) {
                    return Err(WalletError::Permissions);
                }
                self.protected_namespace()?;
            }
            return Ok(crate::protected_worker::WorkerRoot::Memory(
                crate::protected_worker::MemoryWorkspace::new()?,
            ));
        }
        use std::os::unix::fs::{DirBuilderExt, MetadataExt};
        if let Some(scope) = &self.component {
            scope
                .check_current()
                .map_err(|_| WalletError::Permissions)?;
            if !scope.contains(parent) {
                return Err(WalletError::Permissions);
            }
        }
        let m = std::fs::symlink_metadata(parent).map_err(|_| WalletError::Permissions)?;
        if !m.is_dir()
            || m.uid() != unsafe { libc::geteuid() }
            || m.mode() & 0o7777 != 0o700
            || parent
                .canonicalize()
                .map_err(|_| WalletError::Permissions)?
                != parent
        {
            return Err(WalletError::Permissions);
        }
        for _ in 0..8 {
            let mut nonce = [0; 16];
            OsRng
                .try_fill_bytes(&mut nonce)
                .map_err(|_| WalletError::Crypto)?;
            let path = parent.join(format!("archive-owner-{}", hex::encode(nonce)));
            match std::fs::DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => return Ok(crate::protected_worker::WorkerRoot::Retained(path)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (),
                Err(_) => return Err(WalletError::Io),
            }
        }
        Err(WalletError::Io)
    }

    /// Current archive selection never falls back after refusal.
    fn recover_sender_archive_bound_mode_for_codec(
        &self,
        original: &Original,
        backend: &Path,
        capsule: &[u8],
        stream_parts: &[Vec<u8>],
        private_root: &Path,
        quarantine: &Path,
        selected: Option<&cec_core::pndr_publication::NativeBinding>,
        resume_existing: bool,
        shared: bool,
        capacity: cec_core::pndr_publication::Capacity,
        archive_codec: cec_abci::pndr_transport::ArchiveCodec,
    ) -> Result<GuardedJointRecovery> {
        let reader_tag = archive_reader_tag(capacity, archive_codec)?;
        let stream_limit =
            usize::try_from(archive_codec.sealed_stream_limit()).map_err(|_| WalletError::Limit)?;
        let chunk_bytes = archive_chunk_bytes(capacity);
        let part_limit = stream_limit.div_ceil(chunk_bytes);
        {
            self.verify_archive_authority(private_root, original, capacity)?;
        }
        if selected.is_some_and(|native| {
            !matches!(native.command_kind, 1 | 2 | 3)
                || (native.command_kind == 3 && native.parent != [0; 32])
        }) {
            return Err(WalletError::Artifact);
        }
        if capsule.is_empty()
            || capsule.len() > 5623
            || stream_parts.is_empty()
            || stream_parts.len() > part_limit
        {
            return Err(WalletError::Limit);
        }
        let mut stream = Zeroizing::new(Vec::new());
        for (index, part) in stream_parts.iter().enumerate() {
            if part.is_empty()
                || part.len() > chunk_bytes
                || (index + 1 != stream_parts.len() && part.len() != chunk_bytes)
            {
                return Err(WalletError::Artifact);
            }
            if stream
                .len()
                .checked_add(part.len())
                .is_none_or(|n| n > stream_limit)
            {
                return Err(WalletError::Limit);
            }
            stream.extend_from_slice(part);
        }
        if stream.len() > stream_limit {
            return Err(WalletError::Limit);
        }
        let root = self.new_root(private_root)?;
        let original_path = root.join("original");
        self.write_private(&root, &original_path, &original.0)?;
        let capsule_path = root.join("capsule");
        self.write_private(&root, &capsule_path, capsule)?;
        let stream_path = root.join("stream");
        self.write_private(&root, &stream_path, &stream)?;
        let archive = root.join("native.recovered");
        let descriptor = root.join("descriptor.recovered");
        self.invoke_with_tag(
            &root,
            3,
            &[
                &original_path,
                backend,
                &capsule_path,
                &stream_path,
                &archive,
                &descriptor,
            ],
            reader_tag,
        )?;
        let raw = Zeroizing::new(crate::secret_store::read_private(
            &descriptor,
            DESCRIPTOR_CAP,
        )?);
        let authenticated_descriptor = JointDescriptor::decode(&raw, original)?;
        let archive_opening = if shared {
            if !self.protected || selected.is_none() {
                return Err(WalletError::RecoveryGuarded);
            }
            Some(
                std::str::from_utf8(&authenticated_descriptor.selection.identity)
                    .map_err(|_| WalletError::Encryption)?
                    .parse::<age::x25519::Identity>()
                    .map_err(|_| WalletError::Encryption)?,
            )
        } else {
            self.check_protected_archive_identity(&authenticated_descriptor)?;
            None
        };
        if let Some(native) = selected {
            let descriptor = &authenticated_descriptor;
            if Sha256::digest(&descriptor.selection.head).as_slice() != native.head
                || descriptor.inspection.archive != native.archive_digest
                || descriptor.archive_length != native.archive_length
            {
                return Err(WalletError::JournalRollback);
            }
        }
        let guarded = if resume_existing {
            // The caller authenticated this completed imported-guard phase;
            // fresh original decryption and descriptor/native checks above are
            // still mandatory. This resumes owner recovery, not an interrupted
            // low-level import journal: acquire and audit the exact retained
            // DATA instead of reconstructing over an existing destination.
            if self.protected {
                let identity = archive_opening
                    .as_ref()
                    .or(self.archive_identity.as_ref())
                    .ok_or(WalletError::RecoveryGuarded)?;
                let parent = quarantine.parent().ok_or(WalletError::Permissions)?;
                let marker = cec_abci::local_custody::read_marker(parent)
                    .map_err(|_| WalletError::Permissions)?;
                if self.import_verifier.is_none()
                    || marker.is_none()
                    || marker != self.custody_marker
                {
                    return Err(WalletError::RecoveryGuarded);
                }
                reopen_guarded_joint_with_identity(original, &raw, &archive, quarantine, identity)?
            } else {
                reopen_guarded_joint(original, &raw, &archive, quarantine)?
            }
        } else {
            self.import_recovered_archive_with_opening(
                original,
                &raw,
                &archive,
                quarantine,
                false,
                archive_opening.as_ref(),
            )?
        };
        if let Some(native) = selected {
            let head = guarded.store.joint_head()?;
            let private = head.private_selection().map_err(|_| WalletError::History)?;
            let mut command = b"CEC-PNDR-NATIVE-SELECT-v1\0".to_vec();
            command.extend(native.parent);
            command.extend(native.private_manifest);
            command.extend(native.public_record);
            command.push(native.command_kind);
            if head.selection_hash().map_err(|_| WalletError::History)? != native.head
                || head
                    .public_record_hash()
                    .map_err(|_| WalletError::History)?
                    != native.public_record
                || private.manifest_cipher_sha != native.private_manifest
                || (native.command_kind != 3 && private.source_selection_sha != native.parent)
                || <Id>::from(Sha256::digest(command)) != native.command
            {
                return Err(WalletError::JournalRollback);
            }
        }
        Ok(guarded)
    }

    /// Explicitly selected current capsule reader; a refusal never selects another codec.
    pub(crate) fn audit_existing_sender_archive_for_codec(
        &self,
        store: &mut WalletStore,
        original: &Original,
        backend: &Path,
        command: Id,
        capsule: &[u8],
        stream_parts: &[Vec<u8>],
        private_root: &Path,
        capacity: cec_core::pndr_publication::Capacity,
        archive_codec: cec_abci::pndr_transport::ArchiveCodec,
    ) -> Result<CheckedSenderArchive> {
        macro_rules! audit_stage {
            ($stage:literal, $result:expr) => {
                $result.map_err(|error| {
                    #[cfg(test)]
                    eprintln!(concat!("PNDR_SENDER_ARCHIVE_AUDIT_FAILED stage=", $stage));
                    error
                })?
            };
        }
        let reader_tag = archive_reader_tag(capacity, archive_codec)?;
        let stream_limit =
            usize::try_from(archive_codec.sealed_stream_limit()).map_err(|_| WalletError::Limit)?;
        let chunk_bytes = archive_chunk_bytes(capacity);
        let part_limit = stream_limit.div_ceil(chunk_bytes);
        {
            self.verify_archive_authority(private_root, original, capacity)?;
        }
        if capsule.is_empty()
            || capsule.len() > 5623
            || stream_parts.is_empty()
            || stream_parts.len() > part_limit
        {
            return Err(WalletError::Limit);
        }
        let local_state = store.pndr_send_local_state(&command)?;
        let outbox = store.pndr_outbox(&command)?.ok_or(WalletError::Artifact)?;
        let selected = pndr_native::capture_joint(&mut store.engine)?;
        let request = store
            .pndr_send_request(&command)?
            .ok_or(WalletError::Artifact)?;
        let change_context = cec_crypto::pndr_nd1::Context::decode(&request.change_context)
            .map_err(|_| WalletError::Artifact)?;
        let contact_root = request
            .sender_policy
            .get(11..43)
            .ok_or(WalletError::Artifact)?
            .try_into()
            .map_err(|_| WalletError::Artifact)?;
        use crate::pndr_send_contact::CheckedReceivingPolicy;
        let sender = CheckedReceivingPolicy::verify(
            &request.sender_policy,
            contact_root,
            &change_context,
            request.checked_at,
        );
        #[cfg(all(
            feature = "wallet-accounts-candidate",
            feature = "pndr-local-network-candidate",
            target_os = "linux"
        ))]
        let sender = if matches!(&sender, Err(WalletError::RecoveryGuarded))
            && self.protected
            && self.custody_marker.is_some()
            && capacity == cec_core::pndr_publication::Capacity::DposI5LocalV1
        {
            use cec_core::pndr_dpos_s06_binding as route;
            if [route::GUI_S18_R1_ROOT, cec_core::pndr_wallet_installed_binding::RUN_ROOT]
                .into_iter().any(|run| {
                    let run = Path::new(run);
                    let endpoint = run.join("q");
                    let owner = route::financial_owner_root(run, "q");
                    self.authority_root.as_deref().map(Path::as_os_str) == Some(endpoint.as_os_str())
                        && private_root.as_os_str() == owner.as_os_str()
                        && backend.as_os_str() == owner.join("recovery-backend").as_os_str()
                })
            {
                if selected.wallet != original.0[128..]
                    || selected.context != joint_context_hash(original)?
                {
                    return Err(WalletError::RecoveryGuarded);
                }
                let contact = store
                    .pndr_contact(&contact_root)?
                    .ok_or(WalletError::RecoveryGuarded)?;
                CheckedReceivingPolicy::verify_s18_archived_change(
                    &contact,
                    &request.sender_policy,
                    contact_root,
                    &change_context,
                    crate::nam_owner_from_seed(&*store.seed_copy()?)?,
                    request.checked_at,
                )
            } else {
                sender
            }
        } else {
            sender
        };
        let sender = sender?;
        if self
            .recovery_public_key(original, backend, private_root)?
            .as_slice()
            != sender.recovery_key()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let mut stream = Vec::new();
        for (index, part) in stream_parts.iter().enumerate() {
            if part.is_empty()
                || part.len() > chunk_bytes
                || (index + 1 != stream_parts.len() && part.len() != chunk_bytes)
            {
                return Err(WalletError::Artifact);
            }
            if stream
                .len()
                .checked_add(part.len())
                .is_none_or(|n| n > stream_limit)
            {
                return Err(WalletError::Limit);
            }
            stream.extend_from_slice(part);
        }
        if stream.len() > stream_limit {
            return Err(WalletError::Limit);
        }
        let root = self.new_root(private_root)?;
        let original_path = root.join("original");
        self.write_private(&root, &original_path, &original.0)?;
        let capsule_path = root.join("capsule");
        self.write_private(&root, &capsule_path, capsule)?;
        let stream_path = root.join("stream");
        self.write_private(&root, &stream_path, &stream)?;
        let archive_path = root.join("native.recovered");
        let descriptor_path = root.join("descriptor.recovered");
        let reader = self.gui_s25_sender_opener.as_deref().unwrap_or(self);
        audit_stage!(
            "WORKER",
            reader.invoke_with_tag(
                &root,
                3,
                &[
                    &original_path,
                    backend,
                    &capsule_path,
                    &stream_path,
                    &archive_path,
                    &descriptor_path,
                ],
                reader_tag,
            )
        );
        let descriptor = Zeroizing::new(audit_stage!(
            "DESCRIPTOR_READ",
            crate::secret_store::read_private(&descriptor_path, DESCRIPTOR_CAP,)
        ));
        let checked_descriptor = audit_stage!(
            "DESCRIPTOR_DECODE",
            JointDescriptor::decode(&descriptor, original)
        );
        self.check_protected_archive_identity(&checked_descriptor)?;
        if !checked_descriptor.selection.same(&selected) {
            #[cfg(test)]
            eprintln!("PNDR_SENDER_ARCHIVE_AUDIT_FAILED stage=DESCRIPTOR_SELECTION");
            return Err(WalletError::JournalRollback);
        }
        let audit_target = if self.protected {
            Some(crate::protected_worker::WorkerRoot::Memory(
                crate::protected_worker::MemoryWorkspace::new()?,
            ))
        } else {
            None
        };
        if let Some(scope) = audit_target.as_ref() {
            let marker = self.custody_marker.ok_or(WalletError::RecoveryGuarded)?;
            self.write_private(
                scope,
                &scope.join(cec_abci::local_custody::MARKER),
                &cec_abci::local_custody::marker_bytes(marker),
            )?;
        }
        let quarantine = audit_target
            .as_ref()
            .map_or_else(|| root.join("quarantine"), |scope| scope.join("restored"));
        let mut recovered = audit_stage!(
            "IMPORT",
            self.import_recovered_archive(original, &descriptor, &archive_path, &quarantine, false)
        );
        if audit_stage!(
            "RECOVERED_LOCAL_STATE_READ",
            recovered.store.pndr_send_local_state(&command)
        ) != local_state
        {
            #[cfg(test)]
            eprintln!("PNDR_SENDER_ARCHIVE_AUDIT_FAILED stage=RECOVERED_LOCAL_STATE_EQUAL");
            return Err(WalletError::JournalRollback);
        }
        if audit_stage!(
            "RECOVERED_OUTBOX_READ",
            recovered.store.pndr_outbox(&command)
        )
        .is_none_or(|r| r.tx != outbox.tx || r.bytes != outbox.bytes)
        {
            #[cfg(test)]
            eprintln!("PNDR_SENDER_ARCHIVE_AUDIT_FAILED stage=RECOVERED_OUTBOX_EQUAL");
            return Err(WalletError::JournalRollback);
        }
        if audit_stage!(
            "LIVE_LOCAL_STATE_READ",
            store.pndr_send_local_state(&command)
        ) != local_state
        {
            #[cfg(test)]
            eprintln!("PNDR_SENDER_ARCHIVE_AUDIT_FAILED stage=LIVE_LOCAL_STATE_EQUAL");
            return Err(WalletError::JournalRollback);
        }
        if !audit_stage!(
            "LIVE_SELECTION_READ",
            pndr_native::capture_joint(&mut store.engine)
        )
        .same(&selected)
        {
            #[cfg(test)]
            eprintln!("PNDR_SENDER_ARCHIVE_AUDIT_FAILED stage=LIVE_SELECTION_EQUAL");
            return Err(WalletError::JournalRollback);
        }
        let mut objects = vec![capsule.to_vec()];
        objects.extend_from_slice(stream_parts);
        let digests = objects.iter().map(|b| Sha256::digest(b).into()).collect();
        Ok(CheckedSenderArchive {
            command,
            candidate: Sha256::digest(&outbox.bytes).into(),
            local_state,
            objects,
            digests,
        })
    }
    /// Recover the selected outgoing archive from original-enrollment discovery
    /// readback. No local list of uploaded ciphertexts or latest private locator
    /// is accepted. The discovery worker must authenticate its original saved
    /// service/catalog/read contexts before handing these bounded GET results
    /// to this owner-side audit. Both domains independently supply every member.
    pub(crate) fn audit_discovered_sender_archive(
        &self,
        store: &mut WalletStore,
        original: &Original,
        backend: &Path,
        command: Id,
        pair: &cec_core::pndr_publication::Pair,
        providers: [&[([u8; 140], Vec<u8>)]; 2],
        private_root: &Path,
    ) -> Result<CheckedSenderArchive> {
        use cec_core::pndr_publication::{Intent, PUBLISH};
        if pair.original != original.0 {
            return Err(WalletError::Network);
        }
        if providers
            .iter()
            .any(|p| p.is_empty() || p.len() > pair.capacity.max_members())
        {
            return Err(WalletError::Limit);
        }
        let selected = store
            .joint_head()?
            .selection_hash()
            .map_err(|_| WalletError::History)?;
        let pair_identity = pair.identity().map_err(|_| WalletError::Network)?;
        let mut found: Option<Vec<Vec<u8>>> = None;
        let mut controls = 0usize;
        let mut seen_controls = std::collections::BTreeSet::new();
        for (_, cipher) in providers[0] {
            let control_tag: &[u8] = match pair.capacity {
                cec_core::pndr_publication::Capacity::S28LocalV1
                | cec_core::pndr_publication::Capacity::DposI5LocalV1 => S28_CONTROL_TAG,
            };
            if !cipher.starts_with(control_tag) {
                continue;
            }
            if !seen_controls.insert(<Id>::from(Sha256::digest(cipher))) {
                continue;
            }
            controls += 1;
            if controls > 64 {
                return Err(WalletError::Limit);
            }
            let plain = match self.open_owner_record_for_capacity(
                original,
                backend,
                cipher,
                private_root,
                pair.capacity,
            ) {
                Ok(plain) => plain,
                // Other authenticated owner domains and records do not become
                // publication controls by sharing an outer packet version.
                Err(WalletError::Encryption) => continue,
                Err(error) => return Err(error),
            };
            let intent = match Intent::parse_for_capacity(&plain, pair.capacity) {
                Ok(intent) => intent,
                Err(_) => continue,
            };
            let template = intent.template();
            if template.pair != pair_identity
                || template.kind != PUBLISH
                || template.native.head != selected
            {
                continue;
            }
            let objects = archive_order::ordered_archive_objects(
                pair.capacity,
                &template.closure,
                providers,
            )?;
            // The identical owner-authenticated control itself must also be
            // discoverable from the second original enrollment, not only A.
            if !providers[1].iter().any(|(_, bytes)| bytes == cipher) {
                return Err(WalletError::Artifact);
            }
            if found.as_ref().is_some_and(|old| old != &objects) {
                return Err(WalletError::JournalRollback);
            }
            found = Some(objects);
        }
        let objects = found.ok_or(WalletError::RecoveryGuarded)?;
        self.audit_existing_sender_archive_for_codec(
            store,
            original,
            backend,
            command,
            &objects[0],
            &objects[1..],
            private_root,
            pair.capacity,
            if pair.capacity == cec_core::pndr_publication::Capacity::DposI5LocalV1 {
                cec_abci::pndr_transport::ArchiveCodec::DposI5LocalV1
            } else {
                cec_abci::pndr_transport::ArchiveCodec::S28LocalV1
            },
        )
    }
}

#[cfg(feature = "pndr-send-candidate")]
const S28_CONTROL_TAG: &[u8] = b"PNDRS12V\x28";
#[cfg(feature = "pndr-send-candidate")]
const S28_CAPSULE_TAG: &[u8] = b"PNDRS12R\x28";

#[cfg(feature = "pndr-send-candidate")]
#[path = "pndr_sender_restore.rs"]
mod sender_restore;

#[cfg(test)]
mod descriptor_tests {
    use super::*;
    use age::secrecy::ExposeSecret;
    use std::fs;
    fn checked<T, E>(value: std::result::Result<T, E>) -> T {
        value.unwrap_or_else(|_| panic!("W03_COMPONENT_FAILURE"))
    }
    fn descriptor() -> JointDescriptor {
        let original = Original([7; 160]);
        let identity = age::x25519::Identity::generate();
        JointDescriptor {
            selection: Selection {
                wallet: [7; 32],
                context: checked(joint_context_hash(&original)),
                generation: 9,
                head: Zeroizing::new(b"synthetic component DATA".to_vec()),
                identity: Zeroizing::new(identity.to_string().expose_secret().as_bytes().to_vec()),
            },
            inspection: Inspection {
                metadata: [1; 32],
                rows: [2; 32],
                archive: [3; 32],
                generation: 9,
                row_count: 7,
            },
            archive_length: 11,
            original,
        }
    }
    #[test]
    fn distinct_joint_descriptor_roundtrip() {
        let d = descriptor();
        let raw = checked(d.encode());
        let decoded = checked(JointDescriptor::decode(&raw, &d.original));
        assert!(decoded.selection.same(&d.selection));
        assert!(equal_inspection(&decoded.inspection, &d.inspection));
        assert!(JointDescriptor::decode(b"PNDRS12N\x01", &d.original).is_err());
        let mut predecessor = raw.clone();
        predecessor[JOINT_TAG.len() - 2] = b'1';
        assert!(JointDescriptor::decode(&predecessor, &d.original).is_err());
    }
    #[test]
    fn outer_rebind_keeps_all_semantic_descriptor_bytes() {
        let mut d = descriptor();
        let before = checked(d.encode());
        let actual = b"structural malformed stream DATA";
        checked(d.rebind_archive_data(actual));
        let after = checked(d.encode());
        assert!(before[..before.len() - 48] == after[..after.len() - 48]);
        assert!(
            before[before.len() - 16..before.len() - 8] == after[after.len() - 16..after.len() - 8]
        );
        assert!(after[after.len() - 48..after.len() - 16] == Sha256::digest(actual)[..]);
        assert!(after[after.len() - 8..] == (actual.len() as u64).to_be_bytes());
    }
    #[test]
    fn empty_rebind_refuses_without_descriptor_change() {
        let mut d = descriptor();
        let before = checked(d.encode());
        assert!(matches!(
            d.rebind_archive_data(&[]),
            Err(WalletError::Limit)
        ));
        assert!(checked(d.encode()) == before);
    }
    #[test]
    fn independent_enrollment_binding() {
        let d = descriptor();
        let raw = checked(d.encode());
        for slot in 0..5 {
            let mut original = Original(d.original.0);
            original.0[slot * 32] ^= 1;
            assert!(matches!(
                JointDescriptor::decode(&raw, &original),
                Err(WalletError::Network)
            ));
        }
    }
    #[test]
    fn required_identity_refuses_invalid_material() {
        let mut d = descriptor();
        d.selection.identity = Zeroizing::new(b"not an age identity".to_vec());
        assert!(matches!(
            JointDescriptor::decode(&checked(d.encode()), &d.original),
            Err(WalletError::Encryption)
        ));
    }
    #[test]
    fn missing_and_extra_descriptor_bytes_refuse() {
        let d = descriptor();
        let mut raw = checked(d.encode());
        for size in [0, JOINT_TAG.len(), raw.len() - 1] {
            assert!(JointDescriptor::decode(&raw[..size], &d.original).is_err());
        }
        raw.push(0);
        assert!(JointDescriptor::decode(&raw, &d.original).is_err());
    }
    #[test]
    fn archive_has_no_history_authority() {
        let mut d = descriptor();
        // Even a well-shaped descriptor cannot turn a missing history/archive into
        // a completion. Its hashes are DATA; a genuine worker is separately required.
        d.archive_length = pndr_native::CAP + 1;
        assert!(JointDescriptor::decode(&checked(d.encode()), &d.original).is_err());
        assert!(pndr_native::archive_digest(Path::new("/nonexistent-w03-archive")).is_err());
    }
    #[test]
    fn anti_rewind_and_same_generation_equivocation() {
        let d = descriptor();
        let raw = checked(d.encode());
        for (generation, head) in [
            (10, d.selection.head.as_slice()),
            (9, b"other head".as_slice()),
        ] {
            assert!(matches!(
                import_joint(
                    &d.original,
                    &raw,
                    Path::new("/nonexistent-w03-archive"),
                    Path::new("/nonexistent-w03-quarantine"),
                    Some((generation, head))
                ),
                Err(WalletError::JournalRollback)
            ));
        }
    }
    #[test]
    fn missing_archive_never_creates_quarantine() {
        let d = descriptor();
        let root = std::env::temp_dir().join(format!("cec-w03-absent-{}", std::process::id()));
        assert!(!root.exists());
        assert!(
            import_joint(
                &d.original,
                &checked(d.encode()),
                Path::new("/nonexistent-w03-archive"),
                &root,
                None
            )
            .is_err()
        );
        assert!(!root.exists());
    }
    #[test]
    fn existing_destination_refuses_before_identity_install() {
        let d = descriptor();
        assert!(
            pndr_native::reconstruct_joint(
                Path::new("/tmp"),
                Path::new("/nonexistent-w03-archive"),
                &d.selection,
                joint_context(&d.original)
            )
            .is_err()
        );
        use std::os::unix::fs::DirBuilderExt;
        let root = std::env::temp_dir().join(format!("cec-w03-guard-{}", std::process::id()));
        checked(fs::DirBuilder::new().mode(0o700).create(&root));
        let keyring = root.join("keyring");
        let objects = root.join("objects");
        checked(fs::DirBuilder::new().mode(0o700).create(&keyring));
        checked(fs::DirBuilder::new().mode(0o700).create(&objects));
        checked(cec_abci::joint_head::OpenedJointHead::initialize_recovery_guard(&keyring));
        // A crash before identity/head publication still leaves a persistent gate.
        assert!(matches!(
            cec_abci::joint_head::OpenedJointHead::open(
                &keyring,
                &objects,
                joint_context(&d.original),
                d.selection.wallet
            ),
            Err(cec_abci::joint_head::Error::Poisoned)
        ));
        assert!(
            cec_abci::joint_head::OpenedJointHead::initialize_recovery_guard(&keyring).is_err()
        );
    }
}

#[cfg(feature = "pndr-send-candidate")]
fn w16_w20_protected_scope(path: &Path) -> Option<&'static str> {
    use cec_core::pndr_s28_grant::{W16_W20_FINANCIAL_ROOTS, W16_W20_FINANCIAL_WORKER_ROOTS};
    W16_W20_FINANCIAL_ROOTS
        .into_iter()
        .zip(W16_W20_FINANCIAL_WORKER_ROOTS)
        .find_map(|(root, sandbox)| {
            let root = Path::new(root);
            ["p", "q", "r"]
                .into_iter()
                .any(|role| {
                    path == root.join(role)
                        || path == root.join("custody").join(role).join("account")
                })
                .then_some(sandbox)
        })
}

/// Fresh S09 protected custody admits exactly the original account, recovered
/// account and provider endpoint. Its enclosing master/root is not authority.
#[cfg(feature = "pndr-send-candidate")]
fn s09_protected_authority_scope(path: &Path) -> bool {
    if cec_core::pndr_wallet_gui_s25_binding::is_restored_owner_root(path) {
        return true;
    }
    #[cfg(feature = "pndr-local-network-candidate")]
    if cec_core::pndr_dpos_s02_binding::run_for_owner(path).is_some()
        || cec_core::pndr_dpos_s02_binding::run_for_endpoint(path).is_some()
        || cec_core::pndr_dpos_s02_binding::run_for_restored(path).is_some()
    {
        return true;
    }
    #[cfg(feature = "pndr-local-network-candidate")]
    if path.parent().and_then(Path::parent).is_some_and(|root| {
        (cec_core::pndr_dpos_b10_a7_binding::checked_run_root(root)
            || cec_core::pndr_dpos_b10_a8_binding::checked_run_root(root)
            || cec_core::dpos_s01_candidate::checked_run_root(root))
            && path == root.join("owner/account")
    }) {
        return true;
    }
    if w16_w20_protected_scope(path).is_some() {
        return true;
    }
    if installed_archive_scope(path) {
        return true;
    }
    if cec_core::pndr_dpos_s06_binding::financial_fixture_roots().any(|root| {
        let root = Path::new(root);
        ["p", "q", "r"].into_iter().any(|role| {
            path == root.join(role)
                || path == cec_core::pndr_dpos_s06_binding::financial_owner_root(root, role)
        })
    }) {
        // Keep the frozen worker's generic isolated tmpfs mount name. It receives
        // staged exact original bytes, never the selected host account path.
        return true;
    }
    use cec_core::pndr_dpos_b04_binding as b04;
    use cec_core::pndr_dpos_b06_binding as b06;
    use cec_core::pndr_wallet_gui_s11_binding as s11;
    use cec_core::pndr_wallet_s05b_binding as s05b;
    use cec_core::pndr_wallet_s09_binding as s09;
    use cec_core::pndr_wallet_s10_binding as s10;
    use cec_core::pndr_wallet_w06_s06_binding as w06_s06;
    path == Path::new(b04::OWNER_ROOT)
        || path == Path::new(b04::RESTORED_OWNER_ROOT)
        || path == Path::new(b04::RECIPIENT_ROOT)
        || path == Path::new(b04::RUN_ROOT).join("p")
        || path == Path::new(b04::RUN_ROOT).join("q")
        || path.as_os_str() == Path::new(b06::OWNER_ROOT).as_os_str()
        || path.as_os_str() == Path::new(b06::RESTORED_OWNER_ROOT).as_os_str()
        || path.as_os_str() == Path::new(b06::RUN_ROOT).join("p").as_os_str()
        || path == Path::new(s09::OWNER_ROOT)
        || path == Path::new(s09::RESTORED_OWNER_ROOT)
        || path == Path::new(s09::RUN_ROOT).join("p")
        || path == Path::new(s10::OWNER_ROOT)
        || path == Path::new(s10::RESTORED_OWNER_ROOT)
        || path == Path::new(s10::RUN_ROOT).join("p")
        || path == Path::new(s05b::OWNER_ROOT)
        || path == Path::new(s11::OWNER_ROOT)
        || path == Path::new(s05b::RESTORED_OWNER_ROOT)
        || path == Path::new(s11::RESTORED_OWNER_ROOT)
        || path == Path::new(s05b::RUN_ROOT).join("p")
        || path == Path::new(s11::RUN_ROOT).join("p")
        || path.as_os_str()
            == Path::new(cec_core::pndr_wallet_s07r1_binding::OWNER_ROOT).as_os_str()
        || path.as_os_str()
            == Path::new(cec_core::pndr_wallet_s07r1_binding::RUN_ROOT)
                .join("p")
                .as_os_str()
        || path == Path::new(w06_s06::OWNER_ROOT)
        || path == Path::new(w06_s06::RESTORED_OWNER_ROOT)
        || path == Path::new(w06_s06::RUN_ROOT).join("p")
        || cec_core::pndr_wallet_w06_s06_r2_binding::is_authority_root(path)
        || cec_core::pndr_wallet_w06_s09_binding::is_authority_root(path)
        || cec_core::pndr_wallet_w06_s10_binding::is_authority_root(path)
        || cec_core::pndr_swaps_s09_binding::ROOTS.into_iter().any(|root| {
            let root = Path::new(root);
            ["p", "q", "r"].into_iter().any(|role| {
                path.as_os_str() == root.join(role).as_os_str()
                    || path.as_os_str() == root.join("w").join(role).join("account").as_os_str()
            })
        })
        || cec_core::pndr_swaps_s18_binding::ROUTES
            .into_iter()
            .any(|route| {
                let root = Path::new(route.root);
                path.as_os_str() == Path::new(route.restored).as_os_str()
                    || ["p", "q", "r", "validator3"].into_iter().any(|role| {
                        path.as_os_str() == root.join(role).as_os_str()
                            || path.as_os_str()
                                == root.join("w").join(role).join("account").as_os_str()
                    })
            })
}

#[cfg(feature = "pndr-send-candidate")]
fn installed_archive_scope(path: &Path) -> bool {
    use cec_core::pndr_dpos_s06_binding::financial_owner_root;
    let root = Path::new(cec_core::pndr_wallet_installed_binding::RUN_ROOT);
    ["p", "q", "r"].into_iter().any(|role| {
        path.as_os_str() == root.join(role).as_os_str()
            || path.as_os_str() == financial_owner_root(root, role).as_os_str()
    })
}

#[cfg(all(feature = "pndr-send-candidate", target_os = "linux"))]
fn sealed_archive_receiver_input(bytes: &[u8]) -> Result<std::process::Stdio> {
    use std::{
        fs::File,
        io::{Seek, Write},
        os::fd::{AsRawFd, FromRawFd},
        process::Stdio,
    };
    let descriptor = unsafe {
        libc::memfd_create(c"cec-archive-receiver-input".as_ptr(),
            libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING)
    };
    if descriptor < 0 {
        return Err(WalletError::Io);
    }
    let mut file = unsafe { File::from_raw_fd(descriptor) };
    file.write_all(bytes).and_then(|()| file.rewind()).map_err(|_| WalletError::Io)?;
    let seals = libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
    if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_ADD_SEALS, seals) } != 0 {
        return Err(WalletError::Permissions);
    }
    Ok(Stdio::from(file))
}

#[cfg(all(feature = "pndr-send-candidate", not(target_os = "linux")))]
fn sealed_archive_receiver_input(_: &[u8]) -> Result<std::process::Stdio> {
    Err(WalletError::Permissions)
}

/// Select only the maintained local contexts. A root selects candidate DATA;
/// the shared signature/configuration verifier supplies the parser authority.
#[cfg(feature = "pndr-send-candidate")]
fn s28_archive_run(path: &Path) -> Result<std::path::PathBuf> {
    if !path.is_absolute()
        || !path.to_str().is_some_and(|text| {
            text.split('/')
                .skip(1)
                .all(|part| !matches!(part, "" | "." | ".."))
        })
    {
        return Err(WalletError::Permissions);
    }
    if installed_archive_scope(path) {
        return Ok(cec_core::pndr_wallet_installed_binding::RUN_ROOT.into());
    }
    #[cfg(feature = "pndr-local-network-candidate")]
    if let Some(run) = path
        .ancestors()
        .take(3)
        .find(|run| cec_core::dpos_s02_candidate::checked_run_root(run))
    {
        use cec_core::pndr_dpos_s02_binding as s02;
        return if path == run
            || path == s02::owner_root(run)
            || path == s02::endpoint_root(run)
            || path == s02::restored_root(run)
        {
            Ok(run.to_owned())
        } else {
            Err(WalletError::Permissions)
        };
    }
    for route in cec_core::pndr_swaps_s18_binding::ROUTES {
        let swaps_s18 = Path::new(route.root);
        if path.starts_with(swaps_s18) {
            return if path == swaps_s18
                || path.starts_with(route.restored)
                || ["p", "q", "r", "validator3"].into_iter().any(|role| {
                    path.starts_with(swaps_s18.join(role))
                        || path.starts_with(swaps_s18.join("w").join(role).join("account"))
                }) {
                Ok(swaps_s18.to_owned())
            } else {
                Err(WalletError::Permissions)
            };
        }
    }
    if let Some(swaps_s09) = cec_core::pndr_swaps_s09_binding::ROOTS
        .into_iter()
        .map(Path::new)
        .find(|root| path.starts_with(root))
    {
        return if path == swaps_s09
            || ["p", "q", "r"].into_iter().any(|role| {
                path.starts_with(swaps_s09.join(role))
                    || path.starts_with(swaps_s09.join("w").join(role).join("account"))
            }) {
            Ok(swaps_s09.to_owned())
        } else {
            Err(WalletError::Permissions)
        };
    }
    if cec_core::pndr_dpos_b04_binding::is_fixture_root(path)
        || path == Path::new(cec_core::pndr_dpos_b04_binding::OWNER_ROOT)
        || path == Path::new(cec_core::pndr_dpos_b04_binding::RESTORED_OWNER_ROOT)
        || path == Path::new(cec_core::pndr_dpos_b04_binding::RECIPIENT_ROOT)
        || path == Path::new(cec_core::pndr_dpos_b04_binding::RUN_ROOT).join("p")
        || path == Path::new(cec_core::pndr_dpos_b04_binding::RUN_ROOT).join("q")
    {
        return Ok(std::path::PathBuf::from(
            cec_core::pndr_dpos_b04_binding::RUN_ROOT,
        ));
    }
    if cec_core::pndr_dpos_b06_binding::is_fixture_root(path)
        || path == Path::new(cec_core::pndr_dpos_b06_binding::OWNER_ROOT)
        || path == Path::new(cec_core::pndr_dpos_b06_binding::RESTORED_OWNER_ROOT)
        || path == Path::new(cec_core::pndr_dpos_b06_binding::RUN_ROOT).join("p")
    {
        return Ok(std::path::PathBuf::from(
            cec_core::pndr_dpos_b06_binding::RUN_ROOT,
        ));
    }
    [
        cec_core::pndr_wallet_s09_binding::RUN_ROOT,
        cec_core::pndr_wallet_s10_binding::RUN_ROOT,
        cec_core::pndr_wallet_s05b_binding::RUN_ROOT,
        cec_core::pndr_wallet_gui_s11_binding::RUN_ROOT,
        cec_core::pndr_wallet_s07r1_binding::RUN_ROOT,
        cec_core::pndr_wallet_w06_s06_binding::RUN_ROOT,
        cec_core::pndr_wallet_w06_s06_r2_binding::PRIMARY.root,
        cec_core::pndr_wallet_w06_s06_r2_binding::REPLACEMENT.root,
        cec_core::pndr_wallet_w06_s06_r2_binding::R3.root,
        cec_core::pndr_wallet_w06_s06_r2_binding::R5_PRIMARY.root,
        cec_core::pndr_wallet_w06_s06_r2_binding::R4_PRIMARY.root,
        cec_core::pndr_wallet_w06_s06_r2_binding::R5_REPLACEMENT.root,
        cec_core::pndr_wallet_w06_s06_r2_binding::R4_REPLACEMENT.root,
        cec_core::pndr_wallet_w06_s06_r2_binding::R5_FINAL.root,
        cec_core::pndr_wallet_w06_s06_r2_binding::R4_FINAL.root,
        cec_core::pndr_wallet_s08_binding::RUN_ROOT,
        "/media/echo/WD4TB1/privacy_coin/cec_subagents/wallet-w04-w05/cec/.local/w04-w05-s01b-native",
        "/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/CEC-DPoS/S04-I5/run-r3-01",
        cec_core::pndr_p6_binding::RUN_ROOT,
        cec_core::pndr_p7_binding::RUN_ROOT,
        cec_core::pndr_p9_binding::RUN_ROOT,
        cec_core::pndr_p10_binding::RUN_ROOT,
        cec_core::pndr_p11_binding::RUN_ROOT,
        cec_core::pndr_nam_binding::RUN_ROOT,
        cec_core::pndr_nam_s10_binding::RUN_ROOT,
        cec_core::pndr_nam_s10_binding::PREFLIGHT_ROOT,
        cec_core::pndr_nam_s12_binding::RUN_ROOT,
        cec_core::pndr_nam_s12_binding::PREFLIGHT_ROOT,
        cec_core::pndr_dpos_s06_binding::RUN_ROOT,
        cec_core::pndr_dpos_s06_binding::PREFLIGHT_ROOT,
        cec_core::pndr_dpos_s06_binding::VIEW_ROOTS[0],
        cec_core::pndr_dpos_s06_binding::VIEW_ROOTS[1],
        cec_core::pndr_dpos_s06_binding::VIEW_INTEGRATED_ROOTS[0],
        cec_core::pndr_dpos_s06_binding::VIEW_INTEGRATED_ROOTS[1],
            cec_core::pndr_dpos_s06_binding::WALLET_W03_ROOTS[0],
            cec_core::pndr_dpos_s06_binding::WALLET_W03_ROOTS[1],
            cec_core::pndr_dpos_s06_binding::WALLET_W03_S05_ROOTS[0],
            cec_core::pndr_dpos_s06_binding::WALLET_W03_S05_ROOTS[1],
            cec_core::pndr_dpos_s06_binding::WALLET_W03_S07_ROOTS[0],
            cec_core::pndr_dpos_s06_binding::WALLET_W03_S07_ROOTS[1],
            cec_core::pndr_dpos_s06_binding::WALLET_W03_S08_ROOTS[0],
        "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-NAM/S07/run-03",
        "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-s08-dpos-i1-source/.local/CEC-NAM/S08/integration-run-01",
        "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-s08-dpos-i1-source/.local/CEC-NAM/S08/integration-run-02",
        "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S28/run-03",
        "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S28/run-04",
        "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S28/capacity-recovery-01/offline",
        "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S29/run-01",
        "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S29/run-02",
        "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S30/run-01",
        "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S30/check-b-absent-02",
        "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S30/check-r2-01",
    ]
    .into_iter()
    .chain(cec_core::pndr_s28_grant::W16_W20_FINANCIAL_ROOTS)
    .chain(cec_core::pndr_dpos_s06_binding::financial_fixture_roots())
    .chain(cec_core::pndr_wallet_w06_s09_binding::ROUTES.map(|route| route.root))
        .chain(cec_core::pndr_wallet_w06_s10_binding::ROUTES.map(|route| route.root))
        .chain(cec_core::pndr_swaps_s04_binding::ROOTS)
        .chain(cec_core::pndr_swaps_s05_binding::ROOTS)
        .chain(cec_core::pndr_swaps_s06_binding::ROOTS)
        .chain(cec_core::pndr_swaps_s08_binding::ROOTS)
        .chain(cec_core::pndr_swaps_s07_binding::ROOTS)
    .map(std::path::PathBuf::from)
    .find(|root| path.starts_with(root))
    .ok_or(WalletError::Permissions)
}

#[cfg(feature = "pndr-send-candidate")]
fn local_archive_capacity(path: &Path) -> Result<cec_core::pndr_publication::Capacity> {
    let run = s28_archive_run(path)?;
    Ok(
        if run
            == Path::new(
                "/media/echo/WD4TB1/privacy_coin/cec_subagents/wallet-w04-w05/cec/.local/w04-w05-s01b-native",
            )
            || run == Path::new(cec_core::pndr_p6_binding::RUN_ROOT)
            || run == Path::new(cec_core::pndr_p7_binding::RUN_ROOT)
            || run == Path::new(cec_core::pndr_p9_binding::RUN_ROOT)
            || run == Path::new(cec_core::pndr_p10_binding::RUN_ROOT)
            || run == Path::new(cec_core::pndr_p11_binding::RUN_ROOT)
            || cec_core::pndr_nam_s10_binding::is_fixture_root(&run)
            || cec_core::pndr_nam_s12_binding::is_fixture_root(&run)
            || cec_core::pndr_dpos_s06_binding::is_fixture_root(&run)
            || cec_core::pndr_dpos_b06_binding::is_fixture_root(&run)
            || cec_core::dpos_s02_candidate::checked_run_root(&run)
            || cec_core::pndr_swaps_s04_binding::is_fixture_root(&run)
            || cec_core::pndr_swaps_s05_binding::is_fixture_root(&run)
            || cec_core::pndr_swaps_s06_binding::is_fixture_root(&run)
            || cec_core::pndr_swaps_s08_binding::is_fixture_root(&run)
            || cec_core::pndr_swaps_s07_binding::is_fixture_root(&run)
            || cec_core::pndr_swaps_s09_binding::is_fixture_root(&run)
            || cec_core::pndr_swaps_s18_binding::is_fixture_root(&run)
            || run
                == Path::new(
                    "/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/CEC-DPoS/S04-I5/run-r3-01",
                )
        {
            cec_core::pndr_publication::Capacity::DposI5LocalV1
        } else {
            cec_core::pndr_publication::Capacity::S28LocalV1
        },
    )
}

#[cfg(feature = "pndr-send-candidate")]
fn replacement_archive_projection(run: &Path) -> bool {
    run == Path::new(cec_core::pndr_nam_binding::RUN_ROOT)
        || run.parent().is_some_and(|parent| parent.ends_with("S30"))
}

#[cfg(feature = "pndr-send-candidate")]
fn s28_archive_roles(run: &Path, recovering: bool) -> &'static [&'static str] {
    if cec_core::pndr_swaps_s18_binding::is_fixture_root(run) {
        // S18 keeps all four original provider namespaces. Bob's FENCE changes
        // its selected writer, never its enrolled same-pair service location.
        return &["p", "q", "r", "validator3"];
    }
    if run == Path::new(cec_core::pndr_nam_binding::RUN_ROOT) {
        // Only Bob replaces his original pair. Alice and Carol retain their
        // original authority even after the recovery workspace is created.
        return if recovering {
            &["p", "recovery/q", "r"]
        } else {
            &["p", "q", "r"]
        };
    }
    if run == Path::new(cec_core::pndr_p7_binding::RUN_ROOT)
        || run == Path::new(cec_core::pndr_p9_binding::RUN_ROOT)
        || run == Path::new(cec_core::pndr_p10_binding::RUN_ROOT)
        || run == Path::new(cec_core::pndr_p11_binding::RUN_ROOT)
        || cec_core::pndr_dpos_b06_binding::is_fixture_root(run)
        || cec_core::dpos_s02_candidate::checked_run_root(run)
        || cec_core::pndr_wallet_s08_binding::is_fixture_root(run)
        || cec_core::pndr_wallet_s09_binding::is_fixture_root(run)
        || cec_core::pndr_wallet_s10_binding::is_fixture_root(run)
        || cec_core::pndr_wallet_s05b_binding::is_fixture_root(run)
        || cec_core::pndr_wallet_gui_s11_binding::is_fixture_root(run)
        || cec_core::pndr_wallet_w06_s10_binding::is_fixture_root(run)
        || cec_core::pndr_wallet_s07r1_binding::is_fixture_root(run)
        || cec_core::pndr_wallet_w06_s06_binding::is_fixture_root(run)
        || cec_core::pndr_wallet_w06_s06_r2_binding::is_fixture_root(run)
        || cec_core::pndr_wallet_w06_s09_binding::is_fixture_root(run)
    {
        &["p"]
    } else if recovering {
        &["q", "r"]
    } else {
        &["p", "q", "r"]
    }
}

#[cfg(feature = "pndr-send-candidate")]
fn s28_archive_authority(path: &Path, original: &Original) -> Result<[std::path::PathBuf; 4]> {
    let run = s28_archive_run(path)?;
    let expected_capacity = local_archive_capacity(path)?;
    if path.canonicalize().map_err(|_| WalletError::Permissions)? != path {
        return Err(WalletError::Permissions);
    }
    let recovery = run.join("recovery");
    // S30 replaces unavailable provider helpers. I5 keeps its original pair:
    // recovery of an owner does not move the enrolled provider grants/configs.
    let nam = run == Path::new(cec_core::pndr_nam_binding::RUN_ROOT);
    let recovering = if nam {
        // A recovery directory alone may contain only an original-kit checking
        // workspace. Select the new endpoint only once its retained enrollment
        // exists; signed original/context/config checks below remain required.
        match std::fs::symlink_metadata(recovery.join("q/enrollment")) {
            Ok(m) if m.is_file() && !m.file_type().is_symlink() => true,
            Ok(_) => return Err(WalletError::Permissions),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(_) => return Err(WalletError::Permissions),
        }
    } else {
        replacement_archive_projection(&run)
            && match std::fs::symlink_metadata(&recovery) {
                Ok(m) if m.is_dir() && !m.file_type().is_symlink() => true,
                Ok(_) => return Err(WalletError::Permissions),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
                Err(_) => return Err(WalletError::Permissions),
            }
    };
    let base = if recovering && !nam { &recovery } else { &run };
    let roles = s28_archive_roles(&run, recovering);
    let mut selected = None;
    for role in roles {
        let endpoint = base.join(role);
        let enrollment = endpoint.join("enrollment");
        let raw = match s28_read_authority(&enrollment) {
            Ok(raw) => raw,
            Err(_) => continue,
        };
        let (pair, _, _) = crate::pndr_send_protection::enrollment_context(&raw)
            .map_err(|_| WalletError::Artifact)?;
        if pair.original != original.0 {
            continue;
        }
        if pair.capacity != expected_capacity || selected.is_some() {
            return Err(WalletError::Artifact);
        }
        let paths = [
            enrollment,
            endpoint.join("original-recovery-kit"),
            endpoint.join("sa/config"),
            endpoint.join("sb/config"),
        ];
        let kit = s28_read_authority(&paths[1])?;
        let a = s28_read_authority(&paths[2])?;
        let b = s28_read_authority(&paths[3])?;
        cec_core::pndr_s28_grant::verify_local_archive_authority(
            &original.0,
            &raw,
            &kit,
            [&a, &b],
            expected_capacity.identity(),
        )
        .map_err(|_| WalletError::RecoveryGuarded)?;
        selected = Some(paths);
    }
    selected.ok_or(WalletError::RecoveryGuarded)
}

#[cfg(feature = "pndr-send-candidate")]
pub(crate) fn verify_s28_endpoint_authority(endpoint: &Path) -> Result<()> {
    let root = endpoint.parent().ok_or(WalletError::Permissions)?;
    let enrollment = s28_read_authority(&root.join("enrollment"))?;
    let (pair, _, _) = crate::pndr_send_protection::enrollment_context(&enrollment)
        .map_err(|_| WalletError::Artifact)?;
    if pair.capacity != local_archive_capacity(root)? {
        return Err(WalletError::Artifact);
    }
    let selected = s28_archive_authority(root, &Original(pair.original))?;
    if selected[0] != root.join("enrollment") {
        return Err(WalletError::Artifact);
    }
    Ok(())
}

#[cfg(feature = "pndr-send-candidate")]
fn s28_read_authority(path: &Path) -> Result<Vec<u8>> {
    use std::{io::Read, os::unix::fs::MetadataExt};
    if path.canonicalize().map_err(|_| WalletError::Permissions)? != path {
        return Err(WalletError::Permissions);
    }
    let file = crate::secret_store::open_private(path)?;
    let metadata = file.metadata().map_err(|_| WalletError::Io)?;
    if metadata.mode() & 0o7777 != 0o600 || metadata.nlink() != 1 {
        return Err(WalletError::Permissions);
    }
    if metadata.len() > 16384 {
        return Err(WalletError::Limit);
    }
    let mut bytes = Vec::new();
    file.take(16385)
        .read_to_end(&mut bytes)
        .map_err(|_| WalletError::Io)?;
    if bytes.len() > 16384 {
        return Err(WalletError::Limit);
    }
    Ok(bytes)
}

fn archive_chunk_bytes(capacity: cec_core::pndr_publication::Capacity) -> usize {
    match capacity {
        cec_core::pndr_publication::Capacity::S28LocalV1
        | cec_core::pndr_publication::Capacity::DposI5LocalV1 => {
            cec_core::pndr_publication::S28Local::ARCHIVE_CHUNK_BYTES
        }
    }
}

fn current_archive_codec(
    capacity: cec_core::pndr_publication::Capacity,
) -> cec_abci::pndr_transport::ArchiveCodec {
    match capacity {
        cec_core::pndr_publication::Capacity::S28LocalV1 => {
            cec_abci::pndr_transport::ArchiveCodec::S28LocalV1
        }
        cec_core::pndr_publication::Capacity::DposI5LocalV1 => {
            cec_abci::pndr_transport::ArchiveCodec::DposI5LocalV1
        }
    }
}
#[cfg(feature = "pndr-send-candidate")]
fn archive_reader_tag(
    capacity: cec_core::pndr_publication::Capacity,
    codec: cec_abci::pndr_transport::ArchiveCodec,
) -> Result<&'static [u8]> {
    use cec_abci::pndr_transport::ArchiveCodec;
    use cec_core::pndr_publication::Capacity;
    match (capacity, codec) {
        (Capacity::S28LocalV1, ArchiveCodec::S28LocalV1) => Ok(b"PNDRS17A\x06"),
        (Capacity::DposI5LocalV1, ArchiveCodec::DposI5LocalV1) => Ok(b"PNDRS17A\x07"),
        _ => Err(WalletError::Artifact),
    }
}
#[cfg(test)]
mod archive_reader_codec_tests {
    use super::*;
    #[cfg(feature = "pndr-send-candidate")]
    #[test]
    fn current_nam_archive_scope_selects_only_bound_roots_and_i5_capacity() {
        use cec_core::pndr_publication::Capacity;
        for selected in [
            cec_core::pndr_nam_s10_binding::RUN_ROOT,
            cec_core::pndr_nam_s10_binding::PREFLIGHT_ROOT,
            cec_core::pndr_nam_s12_binding::RUN_ROOT,
            cec_core::pndr_nam_s12_binding::PREFLIGHT_ROOT,
            cec_core::pndr_dpos_s06_binding::RUN_ROOT,
            cec_core::pndr_dpos_s06_binding::PREFLIGHT_ROOT,
            cec_core::pndr_dpos_s06_binding::VIEW_ROOTS[0],
            cec_core::pndr_dpos_s06_binding::VIEW_ROOTS[1],
            cec_core::pndr_dpos_s06_binding::VIEW_INTEGRATED_ROOTS[0],
            cec_core::pndr_dpos_s06_binding::VIEW_INTEGRATED_ROOTS[1],
            cec_core::pndr_dpos_s06_binding::WALLET_W03_ROOTS[0],
            cec_core::pndr_dpos_s06_binding::WALLET_W03_ROOTS[1],
            cec_core::pndr_dpos_s06_binding::WALLET_W03_S05_ROOTS[0],
            cec_core::pndr_dpos_s06_binding::WALLET_W03_S05_ROOTS[1],
            cec_core::pndr_dpos_s06_binding::WALLET_W03_S07_ROOTS[0],
            cec_core::pndr_dpos_s06_binding::WALLET_W03_S07_ROOTS[1],
            cec_core::pndr_dpos_s06_binding::WALLET_W03_S08_ROOTS[0],
        ]
        .into_iter()
        .chain(cec_core::pndr_swaps_s04_binding::ROOTS)
        .chain(cec_core::pndr_swaps_s05_binding::ROOTS)
        .chain(cec_core::pndr_swaps_s06_binding::ROOTS)
        .chain(cec_core::pndr_swaps_s08_binding::ROOTS)
        .chain(cec_core::pndr_swaps_s07_binding::ROOTS)
        {
            let root = Path::new(selected);
            for child in [
                "p/c.sock",
                "q/c.sock",
                "r/c.sock",
                "w/p/original",
                "restored/bob/archive-work/input",
            ] {
                let path = root.join(child);
                assert_eq!(s28_archive_run(&path).unwrap(), root);
                assert_eq!(
                    local_archive_capacity(&path).unwrap(),
                    Capacity::DposI5LocalV1
                );
            }
            assert_eq!(s28_archive_roles(root, false), &["p", "q", "r"]);
            assert!(!replacement_archive_projection(root));
            // Run numbers can be explicitly admitted later; this sibling stays
            // outside every selected fixture while preserving the refusal check.
            assert!(
                s28_archive_run(
                    &root
                        .parent()
                        .unwrap()
                        .join("unselected-current-run/p/c.sock")
                )
                .is_err()
            );
            for invalid in [
                std::path::PathBuf::from(format!("{selected}-other/p/c.sock")),
                root.join("../foreign/p/c.sock"),
            ] {
                assert!(s28_archive_run(&invalid).is_err());
            }
        }
        for name in ["preflight-01", "preflight-02", "preflight-04", "run-02"] {
            assert!(
                local_archive_capacity(
                    &Path::new(cec_core::pndr_nam_s10_binding::RUN_ROOT)
                        .parent()
                        .unwrap()
                        .join(name)
                        .join("p/c.sock")
                )
                .is_err()
            );
        }
    }

    #[cfg(feature = "pndr-send-candidate")]
    #[test]
    #[ignore = "read-only verification of explicitly selected retained S10 enrollment/grants"]
    fn nam_s10_retained_enrollment_authority_files_verify() {
        let root = std::path::PathBuf::from(
            std::env::var("CEC_S10_AUTHORITY_READBACK_ROOT").expect("explicit retained root"),
        );
        assert!(cec_core::pndr_nam_s10_binding::is_fixture_root(&root));
        for role in ["p", "q", "r"] {
            verify_s28_endpoint_authority(&root.join(role).join("c.sock")).unwrap();
        }
    }

    #[cfg(feature = "pndr-send-candidate")]
    #[test]
    #[ignore = "read-only signed authority verification at the shared transport boundary"]
    fn nam_s10_transport_retained_authority_files_verify() {
        let root = std::path::PathBuf::from(
            std::env::var("CEC_S10_AUTHORITY_READBACK_ROOT").expect("explicit retained root"),
        );
        assert!(cec_core::pndr_nam_s10_binding::is_fixture_root(&root));
        for role in ["p", "q", "r"] {
            let endpoint = root.join(role).join("c.sock");
            cec_core::pndr_s28_grant::verify_local_endpoint_files(
                &endpoint,
                cec_core::pndr_publication::Capacity::DposI5LocalV1.identity(),
            )
            .unwrap();
            assert!(
                cec_core::pndr_s28_grant::verify_local_endpoint_files(
                    &endpoint,
                    cec_core::pndr_publication::Capacity::S28LocalV1.identity(),
                )
                .is_err()
            );
        }
    }

    #[cfg(feature = "pndr-send-candidate")]
    #[test]
    #[ignore = "read-only verification of explicitly selected retained S04 original signed grants"]
    fn swaps_s04_retained_original_authority_files_verify() {
        let root = std::path::PathBuf::from(
            std::env::var("CEC_SWAPS_S04_AUTHORITY_READBACK_ROOT").expect("explicit retained root"),
        );
        assert!(cec_core::pndr_swaps_s04_binding::is_fixture_root(&root));
        for role in ["p", "q", "r"] {
            let endpoint = root.join(role).join("c.sock");
            verify_s28_endpoint_authority(&endpoint).unwrap();
            cec_core::pndr_s28_grant::verify_local_endpoint_files(
                &endpoint,
                cec_core::pndr_publication::Capacity::DposI5LocalV1.identity(),
            )
            .unwrap();
            assert!(
                cec_core::pndr_s28_grant::verify_local_endpoint_files(
                    &endpoint,
                    cec_core::pndr_publication::Capacity::S28LocalV1.identity(),
                )
                .is_err()
            );
        }
    }

    #[cfg(feature = "pndr-send-candidate")]
    #[test]
    fn current_nam_archive_root_selection_is_exact_and_does_not_mix_runs() {
        let selected = Path::new(
            "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-s08-dpos-i1-source/.local/CEC-NAM/S08/integration-run-01",
        );
        let s07 = Path::new("/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-NAM/S07/run-03");
        let fresh = selected.parent().unwrap().join("integration-run-02");
        for root in [selected, fresh.as_path(), s07] {
            assert_eq!(
                s28_archive_run(&root.join("issuer/original")).unwrap(),
                root
            );
        }
        for foreign in [
            selected
                .parent()
                .unwrap()
                .join("integration-run-03/issuer/original"),
            selected.parent().unwrap().join("issuer/original"),
            std::path::PathBuf::from(format!("{}-other/issuer/original", selected.display())),
            Path::new("/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-NAM/S08/integration-run-01")
                .join("issuer/original"),
            selected.join("../../../S07/run-03/issuer/original"),
            s07.join("../S08/integration-run-01/issuer/original"),
        ] {
            assert!(s28_archive_run(&foreign).is_err());
        }
    }

    #[cfg(feature = "pndr-send-candidate")]
    #[test]
    fn operational_installed_sender_archive_uses_the_bound_dpos_capacity() {
        use cec_core::{
            pndr_dpos_s06_binding::financial_owner_root, pndr_publication::Capacity,
            pndr_wallet_installed_binding::RUN_ROOT,
        };
        let root = Path::new(RUN_ROOT);
        for role in ["p", "q", "r"] {
            for selected in [root.join(role), financial_owner_root(root, role)] {
                assert_eq!(s28_archive_run(&selected).unwrap(), root);
                assert_eq!(local_archive_capacity(&selected).unwrap(), Capacity::DposI5LocalV1);
            }
        }
        assert_eq!(s28_archive_roles(root, false), &["p", "q", "r"]);
        assert!(!replacement_archive_projection(root));
        for outside in [root.join("other"), root.join("p/other"), root.join("provider-view/q")] {
            assert!(local_archive_capacity(&outside).is_err());
        }
    }

    #[cfg(feature = "pndr-send-candidate")]
    #[test]
    fn nam_s09_archive_scope_keeps_original_peers_and_only_projects_bob() {
        use cec_core::pndr_publication::Capacity;
        let root = Path::new(cec_core::pndr_nam_binding::RUN_ROOT);
        for child in [
            "p/archive-work/input",
            "q/archive-work/input",
            "r/archive-work/input",
            "w/p/publication-bootstrap/native.archive",
            "recovery/q/archive-work/input",
            "restored/bob/archive-work/input",
        ] {
            assert_eq!(s28_archive_run(&root.join(child)).unwrap(), root);
            assert_eq!(
                local_archive_capacity(&root.join(child)).unwrap(),
                Capacity::S28LocalV1
            );
        }
        assert_eq!(s28_archive_roles(root, false), &["p", "q", "r"]);
        assert_eq!(s28_archive_roles(root, true), &["p", "recovery/q", "r"]);
        assert!(replacement_archive_projection(root));
        assert!(
            archive_reader_tag(
                Capacity::S28LocalV1,
                cec_abci::pndr_transport::ArchiveCodec::DposI5LocalV1
            )
            .is_err()
        );
        for invalid in [
            root.parent().unwrap().join("run-02/p/archive"),
            std::path::PathBuf::from(format!("{}-other/p/archive", root.display())),
            root.join("p/./archive"),
            root.join("../run-01/p/archive"),
        ] {
            assert!(s28_archive_run(&invalid).is_err());
        }
    }
}

#[cfg(all(test, feature = "pndr-send-candidate"))]
mod dpos_i5_archive_scope_tests {
    use super::*;
    use cec_abci::pndr_transport::ArchiveCodec;
    use cec_core::pndr_publication::Capacity;
    #[test]
    fn i5_archive_capacity_is_exact_root_and_strict_codec() {
        let root = Path::new(
            "/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/CEC-DPoS/S04-I5/run-r3-01",
        );
        for child in ["p/archive-work/input", "recovery/q/archive-work/input"] {
            assert_eq!(
                local_archive_capacity(&root.join(child)).unwrap(),
                Capacity::DposI5LocalV1
            );
        }
        for invalid in [
            root.parent().unwrap().join("run-01/p/archive"),
            root.parent().unwrap().join("run-r1-01/p/archive"),
            root.parent().unwrap().join("run-r2-01/p/archive"),
            root.parent().unwrap().join("run-02/p/archive"),
            std::path::PathBuf::from(format!("{}-other/p/archive", root.display())),
            root.join("../run-01/p/archive"),
        ] {
            assert!(local_archive_capacity(&invalid).is_err());
        }
        assert_eq!(
            archive_reader_tag(Capacity::DposI5LocalV1, ArchiveCodec::DposI5LocalV1).unwrap(),
            b"PNDRS17A\x07"
        );
        assert!(archive_reader_tag(Capacity::DposI5LocalV1, ArchiveCodec::S28LocalV1).is_err());
        assert!(archive_reader_tag(Capacity::S28LocalV1, ArchiveCodec::DposI5LocalV1).is_err());
        assert_eq!(
            archive_chunk_bytes(Capacity::DposI5LocalV1),
            cec_core::pndr_publication::S28Local::ARCHIVE_CHUNK_BYTES
        );
    }

    #[test]
    fn original_operator_archive_scope_keeps_original_single_endpoint_and_exact_capacity() {
        for selected_root in [
            cec_core::pndr_p7_binding::RUN_ROOT,
            cec_core::pndr_p9_binding::RUN_ROOT,
            cec_core::pndr_p10_binding::RUN_ROOT,
            cec_core::pndr_p11_binding::RUN_ROOT,
        ] {
            let root = Path::new(selected_root);
            for child in [
                "p/archive-work/input",
                "w/operator/publication-bootstrap/native.archive",
            ] {
                assert_eq!(s28_archive_run(&root.join(child)).unwrap(), root);
                assert_eq!(
                    local_archive_capacity(&root.join(child)).unwrap(),
                    Capacity::DposI5LocalV1
                );
            }
            assert_eq!(s28_archive_roles(root, false), &["p"]);
            assert!(!replacement_archive_projection(root));
            assert_eq!(s28_archive_roles(root, true), &["p"]);
            for invalid in [
                root.parent().unwrap().join("run-02/p/archive"),
                std::path::PathBuf::from(format!("{}-other/p/archive", root.display())),
                root.join("../run-02/p/archive"),
            ] {
                assert!(local_archive_capacity(&invalid).is_err());
            }
        }
        assert_eq!(
            s28_archive_roles(Path::new(cec_core::pndr_p6_binding::RUN_ROOT), false),
            &["p", "q", "r"]
        );
        assert!(archive_reader_tag(Capacity::DposI5LocalV1, ArchiveCodec::S28LocalV1).is_err());
    }

    /// Exact P10 pending-Reserve archive diagnosis. It reconstructs a separate
    /// guarded scratch from the already imported provider archive, uses only
    /// original kit trust/public native tools, and never opens the lost device
    /// or any provider/network service. No restored writer can be activated here.
    #[cfg(feature = "pndr-local-network-candidate")]
    #[test]
    #[ignore = "one explicitly authorized P10 run02 exact archived-history diagnostic"]
    fn retained_p10_archive_history_diagnostic() {
        use std::{
            io::Write,
            os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
            sync::{Arc, atomic::AtomicBool},
            time::{Duration, Instant},
        };
        fn bytes(path: &Path, limit: usize) -> Zeroizing<Vec<u8>> {
            assert!(path.is_absolute() && path.canonicalize().ok().as_deref() == Some(path));
            Zeroizing::new(
                crate::secret_store::read_private(path, limit)
                    .unwrap_or_else(|_| panic!("P10_DIAGNOSTIC_PRIVATE_INPUT")),
            )
        }
        fn pinned(path: &Path, length: usize, hash: &str) -> Zeroizing<Vec<u8>> {
            let raw = bytes(path, length);
            assert!(raw.len() == length, "P10_DIAGNOSTIC_PIN_LENGTH");
            assert!(
                hex::encode(Sha256::digest(raw.as_slice())) == hash,
                "P10_DIAGNOSTIC_PIN_HASH"
            );
            raw
        }
        fn fingerprint(root: &Path) -> (String, u64, u64) {
            fn visit(
                root: &Path,
                path: &Path,
                digest: &mut Sha256,
                count: &mut u64,
                total: &mut u64,
            ) {
                let metadata = std::fs::symlink_metadata(path)
                    .unwrap_or_else(|_| panic!("P10_DIAGNOSTIC_FINGERPRINT_METADATA"));
                assert!(
                    !metadata.file_type().is_symlink(),
                    "P10_DIAGNOSTIC_FINGERPRINT_SYMLINK"
                );
                let relative = path
                    .strip_prefix(root)
                    .unwrap()
                    .as_os_str()
                    .as_encoded_bytes();
                digest.update((relative.len() as u64).to_be_bytes());
                digest.update(relative);
                digest.update((metadata.mode() & 0o7777).to_be_bytes());
                if metadata.is_dir() {
                    digest.update([0]);
                    let mut entries = std::fs::read_dir(path)
                        .unwrap()
                        .map(|entry| entry.unwrap().path())
                        .collect::<Vec<_>>();
                    entries.sort();
                    for entry in entries {
                        visit(root, &entry, digest, count, total);
                    }
                } else {
                    assert!(metadata.is_file(), "P10_DIAGNOSTIC_FINGERPRINT_FILE");
                    digest.update([1]);
                    let raw = std::fs::read(path).unwrap();
                    digest.update((raw.len() as u64).to_be_bytes());
                    digest.update(Sha256::digest(&raw));
                    *count += 1;
                    *total += raw.len() as u64;
                }
            }
            let mut digest = Sha256::new();
            let (mut count, mut total) = (0, 0);
            visit(root, root, &mut digest, &mut count, &mut total);
            (hex::encode(digest.finalize()), count, total)
        }
        let root = Path::new(
            "/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/CEC-DPoS/S05-P10/run-02",
        );
        let failed = root.join("restored/operator");
        let before = fingerprint(&failed);
        let original = Original(
            pinned(
                &failed.join("original-inputs/original"),
                160,
                "2f1420ce3a1ce3d485d94573fa609365b03b035ba3923634f8881e4dc4b6cd0d",
            )
            .as_slice()
            .try_into()
            .unwrap(),
        );
        let carrier = failed.join("archive-work/archive-owner-6ecf6817831189e690c7e69c31aa19c9");
        let archive = carrier.join("native.recovered");
        let _archive_pin = pinned(
            &archive,
            982330,
            "29065a6933e4a3005e9d6c386fdf3b30f3cc8671652c3a215110c189947f0303",
        );
        let descriptor = pinned(
            &carrier.join("descriptor.recovered"),
            1534,
            "eac2b928408d3d6753caff3e645fd8c446e66ef5d268697bb91bbe30adbeb4b9",
        );
        let history_raw = pinned(
            &failed.join("original-inputs/history-trust"),
            11007,
            "68baa0a6811092ded70f6a5cfdb4734b04125d0c9d3a53c35efc9185b10fa021",
        );
        let saved =
            crate::pndr_owner_restore::P10HistorySourceV1::decode(&history_raw, &original.0)
                .unwrap_or_else(|_| panic!("P10_DIAGNOSTIC_ORIGINAL_TRUST"));
        let trust = saved
            .history
            .initialization_trust()
            .unwrap_or_else(|_| panic!("P10_DIAGNOSTIC_INITIALIZATION_TRUST"));
        let authorization = saved
            .history
            .authorization()
            .unwrap_or_else(|_| panic!("P10_DIAGNOSTIC_ORIGINAL_PERMIT"));
        assert!(
            authorization.as_slice()
                == bytes(&root.join("native/pndr-local-authorization.json"), 262144).as_slice(),
            "P10_DIAGNOSTIC_PUBLIC_PERMIT_CHANGED"
        );
        let engine_path = root.join("native/engine-genesis.json");
        let engine = bytes(&engine_path, 32 * 1024 * 1024);
        assert!(
            hex::encode(Sha256::digest(engine.as_slice()))
                == saved.history.source.engine_genesis_sha256_hex,
            "P10_DIAGNOSTIC_ENGINE_CHANGED"
        );
        let helper_sha: [u8; 32] = hex::decode(&saved.history_helper_sha256_hex)
            .unwrap()
            .try_into()
            .unwrap();
        let _helper = PinnedArchiveWorker::pin(&saved.history_helper_path, helper_sha)
            .unwrap_or_else(|_| panic!("P10_DIAGNOSTIC_HELPER_CHANGED"));
        let artifacts = Arc::new(
            cec_nam::proof::Artifacts::derive()
                .unwrap_or_else(|_| panic!("P10_DIAGNOSTIC_COMPILED_ARTIFACTS")),
        );
        assert!(
            artifacts.identity() == trust.genesis.proof,
            "P10_DIAGNOSTIC_PROOF_CHANGED"
        );
        let deadline = Instant::now() + Duration::from_secs(600);
        let genesis = cec_abci::genesis::ApplicationGenesis::load_dpos_p10_local_with_cancel(
            &saved.history_helper_path,
            &engine_path,
            Sha256::digest(engine.as_slice()).into(),
            original.0[32..64].try_into().unwrap(),
            artifacts,
            &trust,
            &authorization,
            Arc::new(AtomicBool::new(false)),
            deadline,
        )
        .unwrap_or_else(|_| panic!("P10_DIAGNOSTIC_ADMITTED_GENESIS"));
        let scratch = Path::new(
            "/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/dpos-s05-p10-build/history-diagnostic-03",
        );
        assert!(
            matches!(std::fs::symlink_metadata(scratch), Err(error) if error.kind() == std::io::ErrorKind::NotFound),
            "P10_DIAGNOSTIC_ABSENT_SCRATCH"
        );
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(scratch)
            .unwrap_or_else(|_| panic!("P10_DIAGNOSTIC_FRESH_SCRATCH"));
        let mut recovered = import_joint(
            &original,
            &descriptor,
            &archive,
            &scratch.join("quarantine"),
            None,
        )
        .unwrap_or_else(|_| panic!("P10_DIAGNOSTIC_EXACT_ARCHIVE_IMPORT"));
        // Read-only counters explain the closed ordinary-state refusal. No
        // cursor, note, opening, owner key or runtime row contents are emitted.
        let store = &mut recovered.store;
        let metadata = store.metadata().unwrap().clone();
        let progress = store.pndr_progress().unwrap();
        let nam_notes = store.nam_notes(None, 1).unwrap().len();
        let imported_nullifiers = store.pndr_imported_nullifiers(None, 1).unwrap().len();
        let send_commands = store.pndr_send_commands(1).unwrap().len();
        let plans = store.dpos_plans().unwrap();
        let results = store.dpos_results().unwrap();
        let secret = crate::nam_spending_secret(&*store.seed_copy().unwrap()).unwrap();
        let owner = cec_nam::note::owner(secret.field())
            .map(cec_nam::note::FieldBytes::from_field)
            .unwrap();
        let permit = genesis
            .ledger()
            .descriptor()
            .local_pndr_authorization()
            .unwrap();
        let binding =
            cec_core::pndr_p10_binding::verify(&permit.manifest()["pndr_binding"]).unwrap();
        let mut present_namespaces = Vec::new();
        for (current, prefixes) in [
            (
                false,
                vec![
                    "p/nam-note",
                    "p/nam-commitment/",
                    "p/nam-delivery/",
                    "p/nam-send-",
                    "p/nam-authority/",
                    "p/nam-authority-sequence/",
                    "p/nam-owner-authorized-proof-recovery/",
                    "p/intent",
                    "p/op/",
                    "p/op-seq/",
                    "p/receipt",
                    "p/note",
                    "p/swap-",
                    "p/s25-workflow/",
                    "p/child/",
                    "p/candidate/",
                    "p/receiver-command/",
                    "p/invalidation/",
                    "p/terminal-",
                    "p/credit-",
                    "p/recovery-budget",
                    "p/native-control-event/",
                ],
            ),
            (
                true,
                vec![
                    "note/",
                    "note-event/",
                    "lock/",
                    "state/",
                    "nam-delivery-state/",
                    "active/",
                    "active-intent/",
                    "original/",
                    "lineage/",
                    "candidate/",
                    "receipt-final/",
                    "proof-intent/",
                    "public-payment/",
                    "swap-",
                    "s25-",
                    "completion/",
                    "recovery-budget/",
                    "invalidation/",
                    "native-control-budget/",
                ],
            ),
        ] {
            for prefix in prefixes {
                let key = if current {
                    CurrentIndexKey::new(prefix.as_bytes())
                        .unwrap()
                        .as_bytes()
                        .to_vec()
                } else {
                    prefix.as_bytes().to_vec()
                };
                let page = store
                    .engine
                    .prefix(&key, None, 1, crate::indexed_store::MAX_PAGE_BYTES)
                    .unwrap();
                present_namespaces.push(serde_json::json!({"current":current,"namespace":prefix,
                    "present":!page.rows.is_empty(),"has_next":page.next.is_some()}));
            }
        }
        let counter_diagnostic = serde_json::json!({
            "descriptor_p10_recovery":genesis.ledger().descriptor().dpos_reserve_recovery(),
            "descriptor_admission_allowed":genesis.ledger().descriptor().network_admission_allowed(),
            "metadata_network_matches":metadata.network==genesis.ledger().context().network,
            "metadata_profile_matches":metadata.profile==genesis.ledger().context().profile,
            "metadata_config_matches":metadata.binding.as_ref().is_some_and(|b|b.config==genesis.ledger().context().config),
            "metadata_genesis_matches":metadata.binding.as_ref().is_some_and(|b|b.genesis==genesis.ledger().genesis_hash()),
            "public_scan_count":metadata.public_scan_count,"operation_count":metadata.operation_count,"receipt_count":metadata.receipt_count,"intent_count":metadata.intent_count,
            "active_ordinary":metadata.active_ordinary,
            "seed_only_guard":metadata.seed_only_guard,
            "contradiction_guard":metadata.contradiction_guard,"ordinary_completion_open":metadata.completion.ordinary_open,
            "delivered":progress.delivered,
            "reconciled":progress.reconciled,"completed":progress.completed,"cursor_length":progress.cursor.len(),
            "nam_note_count":nam_notes,"imported_nullifier_count":imported_nullifiers,
            "send_command_count":send_commands,"dpos_plan_count":plans.len(),
            "dpos_plan_roots_match_genesis":plans.iter().map(|p|p.native_root==genesis.ledger().root()).collect::<Vec<_>>(),
            "positive_result_count":results.iter().filter(|r|r.amount>0).count(),
            "selected_owner_matches":binding.owners.len()==1 && binding.owners[0].owner_key==owner.bytes(),
            "genesis_owner_liquid_allocations":genesis.ledger().descriptor().nam_genesis().partition().liquid_allocations()
                .iter().filter(|a|a.owner==owner).count(),
            "ordinary_namespaces":present_namespaces,
            "empty_ordinary_audit_error":store.audit_p10_empty_ordinary_rows().err().map(|e|e.to_string())});
        // This input cache is deliberately absent: recovery must materialize
        // the protected original prefix solely from its archived dependencies.
        let result = recovered.verify_history_classified(
            &genesis,
            &scratch.join("public-pages"),
            &saved.history_helper_path,
            &engine_path,
            &scratch.join("no-external-history"),
            Arc::new(AtomicBool::new(false)),
            deadline,
        );
        let (verified, stage, class, error) = match result {
            Ok(mut bound) => {
                let prefix = CurrentIndexKey::new(b"public-payment/").unwrap();
                let page = bound
                    .guarded
                    .store
                    .engine
                    .prefix(
                        prefix.as_bytes(),
                        None,
                        1,
                        crate::indexed_store::MAX_PAGE_BYTES,
                    )
                    .unwrap();
                assert!(
                    page.rows.len() == 1,
                    "P10_DIAGNOSTIC_ACTUAL_CAPTURE_POSITION"
                );
                let (key, raw) = &page.rows[0];
                let position: PaymentPositionData = decode(raw).unwrap();
                check_transfer_free_dpos_native_position(
                    &mut bound.replay,
                    key,
                    &position,
                    &genesis,
                )
                .unwrap();
                let mut changed = position.clone();
                changed.first_position = changed.first_position.checked_add(1).unwrap();
                assert!(
                    check_transfer_free_dpos_native_position(
                        &mut bound.replay,
                        key,
                        &changed,
                        &genesis
                    )
                    .is_err(),
                    "P10_DIAGNOSTIC_CHANGED_POSITION_REFUSES"
                );
                changed = position.clone();
                changed.global_index = bound.replay.payment_count().unwrap();
                assert!(
                    check_transfer_free_dpos_native_position(
                        &mut bound.replay,
                        key,
                        &changed,
                        &genesis
                    )
                    .is_err(),
                    "P10_DIAGNOSTIC_ORPHAN_POSITION_REFUSES"
                );
                let mut wrong_key = key.clone();
                *wrong_key.last_mut().unwrap() ^= 1;
                assert!(
                    check_transfer_free_dpos_native_position(
                        &mut bound.replay,
                        &wrong_key,
                        &position,
                        &genesis
                    )
                    .is_err(),
                    "P10_DIAGNOSTIC_WRONG_TX_KEY_REFUSES"
                );
                let mut native = bound.replay.payment(position.global_index).unwrap();
                let candidate = cec_nam::operation::Candidate::decode(&native.payment).unwrap();
                let mut wrong_action = candidate;
                wrong_action.body.kind = cec_nam::operation::Kind::Transfer;
                wrong_action.body.nullifiers = vec![wrong_action.body.root];
                wrong_action.body.outputs = vec![wrong_action.body.root];
                // Canonical detached DATA with a wrong operation class. Its
                // reused proof is never verified, signed, replayed or applied.
                native.payment = wrong_action.encode().unwrap();
                native.tx = wrong_action.identity().unwrap();
                let wrong_key = current_key(b"public-payment/", &native.tx).unwrap();
                assert!(
                    check_transfer_free_dpos_native_position_row(
                        wrong_key.as_bytes(),
                        &position,
                        &native,
                        &genesis
                    )
                    .is_err(),
                    "P10_DIAGNOSTIC_WRONG_ACTION_REFUSES"
                );
                drop(bound);
                (true, None, None, None)
            }
            Err(failure) => (
                false,
                failure.replay.as_ref().map(|f| f.stage_code()),
                failure.replay.as_ref().map(|f| f.source_class_code()),
                Some(failure.error.to_string()),
            ),
        };
        let after = fingerprint(&failed);
        let record = serde_json::json!({"schema":"cec-dpos-p10-exact-archive-history-diagnostic-v1",
            "history_verified":verified,"replay_stage":stage,"replay_class":class,"wallet_error":error,
            "ordinary_state_diagnostic":counter_diagnostic,
            "original_partial_before":before,"original_partial_after":after,
            "original_partial_unchanged":before==after,"provider_or_native_actions":0,"proofs_created":0,
            "original_sources":"AUTHENTICATED_ARCHIVE_ONLY","writer_activated":false,
            "native_position_refusals_exercised":verified});
        let mut output = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(scratch.join("result.json"))
            .unwrap_or_else(|_| panic!("P10_DIAGNOSTIC_RESULT_FILE"));
        output
            .write_all(&serde_json::to_vec(&record).unwrap())
            .and_then(|_| output.sync_all())
            .unwrap();
        File::open(scratch)
            .and_then(|directory| directory.sync_all())
            .unwrap();
        eprintln!("P10_HISTORY_DIAGNOSTIC={record}");
        assert!(before == after, "P10_DIAGNOSTIC_ORIGINAL_PARTIAL_CHANGED");
        assert!(verified, "P10_DIAGNOSTIC_HISTORY_REFUSED");
    }

    /// One offline diagnostic of capture028's already authenticated archive.
    /// It creates only fresh guarded scratch and never contacts the providers,
    /// exposes a writer, or reopens the failed recovery quarantine.
    #[test]
    #[ignore = "one explicitly authorized retained I5 history diagnostic"]
    fn retained_i5_archive_history_diagnostic() {
        use std::{
            io::Write,
            os::unix::fs::{DirBuilderExt, OpenOptionsExt},
            sync::{Arc, atomic::AtomicBool},
            time::{Duration, Instant},
        };
        fn bytes(path: &Path, limit: usize) -> Zeroizing<Vec<u8>> {
            assert!(path.is_absolute() && path.canonicalize().ok().as_deref() == Some(path));
            Zeroizing::new(
                crate::secret_store::read_private(path, limit)
                    .unwrap_or_else(|_| panic!("I5_DIAGNOSTIC_PRIVATE_INPUT")),
            )
        }
        fn pinned(
            path: &Path,
            length: Option<usize>,
            limit: usize,
            expected: &str,
        ) -> Zeroizing<Vec<u8>> {
            let raw = bytes(path, limit);
            assert!(length.is_none_or(|length| raw.len() == length));
            assert!(hex::encode(Sha256::digest(&*raw)) == expected);
            raw
        }
        let root = Path::new(
            "/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/CEC-DPoS/S04-I5/run-01",
        );
        let failed = root.join("recovery/r");
        let preserved = [
            failed.join("restored/keyring/current-head"),
            failed.join("restored/keyring/identity.txt"),
            failed.join("restored/keyring/pndr-restore-incomplete"),
        ];
        let fingerprints = || {
            preserved
                .each_ref()
                .map(|path| hex::encode(Sha256::digest(&*bytes(path, 4096))))
        };
        let before = fingerprints();
        let worker = failed.join("archive-work/archive-owner-98b7c405b50f62ec3f4fb8cf7257f282");
        let archive = worker.join("native.recovered");
        let _archive = pinned(
            &archive,
            Some(941915),
            941915,
            "59b23cd70ade9817f66c487c64518a490038df3987b9bd9698a111a676594a63",
        );
        let descriptor = pinned(
            &worker.join("descriptor.recovered"),
            Some(1531),
            DESCRIPTOR_CAP,
            "d14f6d2466cd5dd67d6844a5399f7622fbfd3ffdcf11648045798bb44be03707",
        );
        let original = Original(
            bytes(&failed.join("original-inputs/original"), 160)
                .as_slice()
                .try_into()
                .unwrap_or_else(|_| panic!("I5_DIAGNOSTIC_ORIGINAL")),
        );
        let trust_raw = pinned(
            &failed.join("original-inputs/history-trust"),
            None,
            262144,
            "48d36fd94e9032169c6b1854d4d4d3ea24560c9f9c7dc1fc458ddab3403e4596",
        );
        let history =
            crate::pndr_owner_restore::CurrentHistorySourceV2::decode(&trust_raw, &original.0)
                .unwrap_or_else(|_| panic!("I5_DIAGNOSTIC_ORIGINAL_TRUST"));
        let engine_path = root.join("native/engine-genesis.json");
        let engine = pinned(
            &engine_path,
            None,
            32 * 1024 * 1024,
            "b96bd38ad9db2bb69eb9683db514e59125a397a87673234356de66ad5539a816",
        );
        let permit = pinned(
            &root.join("native/pndr-local-authorization.json"),
            None,
            262144,
            "29b3b325f3a3e9cb7ab16d7196976375cd52e9a51388fc6b43b37c3c39311735",
        );
        let authorization = history
            .authorization()
            .unwrap_or_else(|_| panic!("I5_DIAGNOSTIC_ORIGINAL_PERMIT"));
        assert!(authorization.as_slice() == permit.as_slice());
        let trust = history
            .initialization_trust()
            .unwrap_or_else(|_| panic!("I5_DIAGNOSTIC_INITIALIZATION_TRUST"));
        let artifacts = Arc::new(
            cec_nam::proof::Artifacts::derive()
                .unwrap_or_else(|_| panic!("I5_DIAGNOSTIC_COMPILED_ARTIFACTS")),
        );
        assert!(artifacts.identity() == trust.genesis.proof);
        let helper = Path::new(
            "/media/echo/WD4TB1/privacy_coin/cec/.local/artifact-store/objects/sha256/8daa621f74b2fb059ee1ab231bb5fa46c0919107fcff4c9c1f5120069fe19af6",
        );
        let deadline = Instant::now() + Duration::from_secs(1800);
        let genesis = cec_abci::genesis::ApplicationGenesis::load_dpos_i5_local_with_cancel(
            helper,
            &engine_path,
            Sha256::digest(&*engine).into(),
            original.0[32..64]
                .try_into()
                .unwrap_or_else(|_| panic!("I5_DIAGNOSTIC_CONFIG")),
            artifacts,
            &trust,
            &authorization,
            Arc::new(AtomicBool::new(false)),
            deadline,
        )
        .unwrap_or_else(|_| panic!("I5_DIAGNOSTIC_ADMITTED_GENESIS"));
        let scratch = Path::new(
            "/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/dpos-i5-history-diagnostic-01",
        );
        assert!(
            matches!(std::fs::symlink_metadata(scratch), Err(error) if error.kind() == std::io::ErrorKind::NotFound)
        );
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(scratch)
            .unwrap_or_else(|_| panic!("I5_DIAGNOSTIC_FRESH_SCRATCH"));
        let recovered = import_joint(
            &original,
            &descriptor,
            &archive,
            &scratch.join("quarantine"),
            None,
        )
        .unwrap_or_else(|_| panic!("I5_DIAGNOSTIC_EXACT_ARCHIVE_IMPORT"));
        let result = recovered.verify_history_classified(
            &genesis,
            &scratch.join("public-pages"),
            helper,
            &engine_path,
            &failed.join("history-cache"),
            Arc::new(AtomicBool::new(false)),
            deadline,
        );
        let (verified, stage, class) = match result {
            Ok(bound) => {
                drop(bound);
                (true, None, None)
            }
            Err(failure) => (
                false,
                failure.replay.as_ref().map(|failure| failure.stage_code()),
                failure
                    .replay
                    .as_ref()
                    .map(|failure| failure.source_class_code()),
            ),
        };
        let after = fingerprints();
        let record = serde_json::json!({
            "history_verified": verified, "replay_stage": stage, "replay_class": class,
            "original_marker_sha256_before": before, "original_marker_sha256_after": after,
        });
        let raw = serde_json::to_vec(&record).unwrap_or_else(|_| panic!("I5_DIAGNOSTIC_RECORD"));
        let mut output = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(scratch.join("result.json"))
            .unwrap_or_else(|_| panic!("I5_DIAGNOSTIC_RESULT_FILE"));
        output
            .write_all(&raw)
            .and_then(|()| output.sync_all())
            .unwrap_or_else(|_| panic!("I5_DIAGNOSTIC_RETAIN_RESULT"));
        File::open(scratch)
            .and_then(|directory| directory.sync_all())
            .unwrap_or_else(|_| panic!("I5_DIAGNOSTIC_RESULT_DIRECTORY"));
        eprintln!("I5_HISTORY_DIAGNOSTIC={record}");
        assert!(before == after, "I5_DIAGNOSTIC_ORIGINAL_MARKERS_CHANGED");
        assert!(verified, "I5_DIAGNOSTIC_HISTORY_REFUSED");
    }

    /// A distinct, one-shot corrected offline diagnostic. The fixture server
    /// carries recorded public DATA through the maintained downloader; only the
    /// original pinned native verifier and CEC replay authorize history.
    #[cfg(feature = "local-fault-tests")]
    #[test]
    #[ignore = "one explicitly authorized corrected retained I5 history diagnostic"]
    fn retained_i5_archive_history_diagnostic_02() {
        use std::{
            io::Write,
            os::unix::fs::{DirBuilderExt, OpenOptionsExt},
            sync::{
                Arc,
                atomic::{AtomicBool, AtomicUsize, Ordering},
            },
            time::{Duration, Instant},
        };
        fn bytes(path: &Path, limit: usize) -> Zeroizing<Vec<u8>> {
            assert!(path.is_absolute() && path.canonicalize().ok().as_deref() == Some(path));
            Zeroizing::new(
                crate::secret_store::read_private(path, limit)
                    .unwrap_or_else(|_| panic!("I5_DIAGNOSTIC_PRIVATE_INPUT")),
            )
        }
        fn pinned(
            path: &Path,
            length: Option<usize>,
            limit: usize,
            expected: &str,
        ) -> Zeroizing<Vec<u8>> {
            let raw = bytes(path, limit);
            assert!(length.is_none_or(|length| raw.len() == length));
            assert!(hex::encode(Sha256::digest(&*raw)) == expected);
            raw
        }
        let root = Path::new(
            "/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/CEC-DPoS/S04-I5/run-01",
        );
        let failed = root.join("recovery/r");
        let preserved = [
            failed.join("restored/keyring/current-head"),
            failed.join("restored/keyring/identity.txt"),
            failed.join("restored/keyring/pndr-restore-incomplete"),
        ];
        let fingerprints = || {
            preserved
                .each_ref()
                .map(|path| hex::encode(Sha256::digest(&*bytes(path, 4096))))
        };
        let before = fingerprints();
        assert!(
            before
                == [
                    "5257ba706e1dbbe54896b3031347c10670dc182274d81651cda72f7b93a1ad5f",
                    "839e9bab5622f57db0e082fff078a249f1d0ec646ce3af259b083f18c328baa3",
                    "3f1530ce23ba3504eadc2291d9d52008d3450786bd98a5b07d1f8b8fd0d5888b",
                ]
        );
        let worker = failed.join("archive-work/archive-owner-98b7c405b50f62ec3f4fb8cf7257f282");
        let archive = worker.join("native.recovered");
        let _archive = pinned(
            &archive,
            Some(941915),
            941915,
            "59b23cd70ade9817f66c487c64518a490038df3987b9bd9698a111a676594a63",
        );
        let descriptor = pinned(
            &worker.join("descriptor.recovered"),
            Some(1531),
            DESCRIPTOR_CAP,
            "d14f6d2466cd5dd67d6844a5399f7622fbfd3ffdcf11648045798bb44be03707",
        );
        let original = Original(
            bytes(&failed.join("original-inputs/original"), 160)
                .as_slice()
                .try_into()
                .unwrap_or_else(|_| panic!("I5_DIAGNOSTIC_ORIGINAL")),
        );
        let trust_raw = pinned(
            &failed.join("original-inputs/history-trust"),
            None,
            262144,
            "48d36fd94e9032169c6b1854d4d4d3ea24560c9f9c7dc1fc458ddab3403e4596",
        );
        let history =
            crate::pndr_owner_restore::CurrentHistorySourceV2::decode(&trust_raw, &original.0)
                .unwrap_or_else(|_| panic!("I5_DIAGNOSTIC_ORIGINAL_TRUST"));
        let engine_path = root.join("native/engine-genesis.json");
        let engine = pinned(
            &engine_path,
            None,
            32 * 1024 * 1024,
            "b96bd38ad9db2bb69eb9683db514e59125a397a87673234356de66ad5539a816",
        );
        let permit = pinned(
            &root.join("native/pndr-local-authorization.json"),
            None,
            262144,
            "29b3b325f3a3e9cb7ab16d7196976375cd52e9a51388fc6b43b37c3c39311735",
        );
        let authorization = history
            .authorization()
            .unwrap_or_else(|_| panic!("I5_DIAGNOSTIC_ORIGINAL_PERMIT"));
        assert!(authorization.as_slice() == permit.as_slice());
        let trust = history
            .initialization_trust()
            .unwrap_or_else(|_| panic!("I5_DIAGNOSTIC_INITIALIZATION_TRUST"));
        let artifacts = Arc::new(
            cec_nam::proof::Artifacts::derive()
                .unwrap_or_else(|_| panic!("I5_DIAGNOSTIC_COMPILED_ARTIFACTS")),
        );
        assert!(artifacts.identity() == trust.genesis.proof);
        let helper = Path::new(
            "/media/echo/WD4TB1/privacy_coin/cec/.local/artifact-store/objects/sha256/8daa621f74b2fb059ee1ab231bb5fa46c0919107fcff4c9c1f5120069fe19af6",
        );
        let deadline = Instant::now() + Duration::from_secs(1800);
        let genesis = cec_abci::genesis::ApplicationGenesis::load_dpos_i5_local_with_cancel(
            helper,
            &engine_path,
            Sha256::digest(&*engine).into(),
            original.0[32..64]
                .try_into()
                .unwrap_or_else(|_| panic!("I5_DIAGNOSTIC_CONFIG")),
            artifacts,
            &trust,
            &authorization,
            Arc::new(AtomicBool::new(false)),
            deadline,
        )
        .unwrap_or_else(|_| panic!("I5_DIAGNOSTIC_ADMITTED_GENESIS"));
        let scratch = Path::new(
            "/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/dpos-i5-history-diagnostic-02",
        );
        assert!(
            matches!(std::fs::symlink_metadata(scratch), Err(error) if error.kind() == std::io::ErrorKind::NotFound)
        );
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(scratch)
            .unwrap_or_else(|_| panic!("I5_DIAGNOSTIC_FRESH_SCRATCH"));
        let recovered = import_joint(
            &original,
            &descriptor,
            &archive,
            &scratch.join("quarantine"),
            None,
        )
        .unwrap_or_else(|_| panic!("I5_DIAGNOSTIC_EXACT_ARCHIVE_IMPORT"));
        let cache = scratch.join("history-cache");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&cache)
            .unwrap_or_else(|_| panic!("I5_DIAGNOSTIC_FRESH_CACHE"));
        let reference = root.join("history");
        let validators = pinned(
            &reference.join("validators-242.json"),
            None,
            cec_api::MAX_NATIVE_VALIDATORS,
            "186b5599c16c86ca49aff2ca7334021ea65be278e6b91c57a5431a2b12e483cf",
        );
        let validator_data: serde_json::Value = serde_json::from_slice(&validators)
            .unwrap_or_else(|_| panic!("I5_DIAGNOSTIC_VALIDATOR_REFERENCE"));
        let served_validators = Arc::new(AtomicBool::new(false));
        let requests = Arc::new(AtomicUsize::new(0));
        let server_validators = served_validators.clone();
        let server_requests = requests.clone();
        let server_validator_data = validator_data.clone();
        // Reference reads are bounded public carrier bytes. No response opens a
        // wallet, chooses trust, submits work, or writes any original cache.
        fn reference_bytes(path: &Path, cap: usize) -> cec_api::Result<Vec<u8>> {
            if path.canonicalize().ok().as_deref() != Some(path) {
                return Err(cec_api::Code::Malformed);
            }
            crate::secret_store::read_private(path, cap).map_err(|_| cec_api::Code::NotFound)
        }
        let server = cec_api::http::serve_blocking_for_local_fault(
            "127.0.0.1:0".parse().unwrap(),
            4096,
            4,
            move |request, authorization| {
                use cec_api::{Code, Request, Response, checkpoints::*, http::ServerResponse};
                let response = if authorization.is_some()
                    || Instant::now() >= deadline
                    || server_requests.fetch_add(1, Ordering::AcqRel) >= 295
                {
                    ServerResponse::Json(Response::error(Code::Malformed))
                } else {
                    match request {
                        Request::StreamCheckpoints {
                            from_height,
                            limit: 1,
                        } if (1..=294).contains(&from_height) => {
                            let result = (|| {
                                let block = reference_bytes(
                                    &reference.join(format!("block-{from_height}.json")),
                                    MAX_BLOCK,
                                )?;
                                let commit = reference_bytes(
                                    &reference.join(format!("commit-{from_height}.json")),
                                    MAX_COMMIT,
                                )?;
                                Ok(Page {
                                    checkpoints: vec![Checkpoint {
                                        height: from_height,
                                        block: block.into(),
                                        commit: commit.into(),
                                        // Shape-only checkpoint DATA. The downloader
                                        // does not use these fields as authority;
                                        // native replay authenticates the actual
                                        // signed block/commit and resulting ledger.
                                        replay: Replay {
                                            state_hash: [0; 32],
                                            root: [0; 32],
                                            tree_size: 0,
                                            engine_block_hash: [0; 32],
                                        },
                                    }],
                                    next_height: from_height + 1,
                                    tip_height: 294,
                                })
                            })();
                            ServerResponse::Checkpoints {
                                operation: Operation::Stream {
                                    from_height,
                                    limit: 1,
                                },
                                result,
                            }
                        }
                        Request::GetNativeValidators { height: 242 } => {
                            server_validators.store(true, Ordering::Release);
                            // Full original engine JSON wrapper, not a bare list.
                            ServerResponse::Json(Response::success(server_validator_data.clone()))
                        }
                        _ => ServerResponse::Json(Response::error(Code::Malformed)),
                    }
                };
                async move { response }
            },
        )
        .unwrap_or_else(|_| panic!("I5_DIAGNOSTIC_REFERENCE_TRANSPORT"));
        let config = crate::runtime_history::HistoryConfig {
            address: server.address(),
            private_network: None,
            cache: cache.clone(),
            request_timeout: Duration::from_secs(30),
        };
        let downloaded = crate::runtime_history::download_snapshot(
            &config,
            0,
            Arc::new(AtomicBool::new(false)),
            deadline,
        );
        // This RAII shutdown cancels and joins only this fixture's bounded
        // connection tasks, including on downloader failure or unwinding.
        drop(server);
        let downloaded_tip = downloaded.as_ref().ok().copied();
        let download_error = downloaded.as_ref().err().map(|failure| failure.error);
        let validator_received = served_validators.load(Ordering::Acquire);
        let cached_validator_matches = crate::secret_store::read_private(
            &cache.join("validators-242.json"),
            cec_api::MAX_NATIVE_VALIDATORS,
        )
        .ok()
        .and_then(|raw| serde_json::from_slice::<serde_json::Value>(&raw).ok())
        .is_some_and(|value| value == validator_data);
        let transport_complete = downloaded_tip == Some(294)
            && validator_received
            && cached_validator_matches
            && requests.load(Ordering::Acquire) == 295;
        let result = transport_complete.then(|| {
            recovered.verify_history_classified(
                &genesis,
                &scratch.join("public-pages"),
                helper,
                &engine_path,
                &cache,
                Arc::new(AtomicBool::new(false)),
                deadline,
            )
        });
        let (verified, stage, class) = match result {
            Some(Ok(bound)) => {
                drop(bound);
                (true, None, None)
            }
            Some(Err(failure)) => (
                false,
                failure.replay.as_ref().map(|failure| failure.stage_code()),
                failure
                    .replay
                    .as_ref()
                    .map(|failure| failure.source_class_code()),
            ),
            None => (false, None, None),
        };
        let after = fingerprints();
        let record = serde_json::json!({
            "history_verified": verified, "replay_stage": stage, "replay_class": class,
            "downloaded_tip_data": downloaded_tip, "download_error": download_error,
            "validator242_received": validator_received,
            "validator242_data_matches_reference": cached_validator_matches,
            "transport_requests": requests.load(Ordering::Acquire),
            "checkpoint_replay_fields": "SHAPE_ONLY_DATA",
            "original_marker_sha256_before": before, "original_marker_sha256_after": after,
        });
        let raw = serde_json::to_vec(&record).unwrap_or_else(|_| panic!("I5_DIAGNOSTIC_RECORD"));
        let mut output = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(scratch.join("result.json"))
            .unwrap_or_else(|_| panic!("I5_DIAGNOSTIC_RESULT_FILE"));
        output
            .write_all(&raw)
            .and_then(|()| output.sync_all())
            .unwrap_or_else(|_| panic!("I5_DIAGNOSTIC_RETAIN_RESULT"));
        File::open(scratch)
            .and_then(|directory| directory.sync_all())
            .unwrap_or_else(|_| panic!("I5_DIAGNOSTIC_RESULT_DIRECTORY"));
        eprintln!("I5_HISTORY_DIAGNOSTIC_02={record}");
        assert!(before == after, "I5_DIAGNOSTIC_ORIGINAL_MARKERS_CHANGED");
        assert!(transport_complete, "I5_DIAGNOSTIC_DOWNLOADER_REFUSED");
        assert!(verified, "I5_DIAGNOSTIC_HISTORY_REFUSED");
    }
}

#[cfg(all(test, feature = "pndr-send-candidate"))]
#[test]
fn same_pair_i5_archive_keeps_original_provider_authority() {
    let i5 = Path::new(
        "/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/CEC-DPoS/S04-I5/run-01",
    );
    assert!(!replacement_archive_projection(i5));
    assert!(replacement_archive_projection(Path::new(
        "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S30/run-01"
    )));
    assert!(!replacement_archive_projection(Path::new(
        "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S28/run-03"
    )));
}

#[cfg(all(test, feature = "pndr-send-candidate"))]
mod protected_worker_tests {
    use super::*;
    #[test]
    #[ignore = "inert pinned R1 worker namespace preflight; no enrollment or signing"]
    fn s02_r1_protected_worker_isolation_preflight() {
        let worker =
            std::path::PathBuf::from(std::env::var_os("CEC_W11_W15_S02_ARCHIVE_WORKER").unwrap());
        let digest: Id =
            hex::decode(std::env::var("CEC_W11_W15_S02_ARCHIVE_WORKER_SHA256").unwrap())
                .unwrap()
                .try_into()
                .unwrap();
        let route = cec_core::pndr_in_process::ORDINARY_BALANCE_ROUTES[0];
        let authority = Path::new(route.authority);
        let mut wrong = digest;
        wrong[0] ^= 1;
        assert!(PinnedArchiveWorker::probe_protected_component(&worker, wrong, authority).is_err());
        assert!(
            PinnedArchiveWorker::probe_protected_component(
                &worker,
                digest,
                &authority.join("child")
            )
            .is_err()
        );
        let scratch = crate::protected_worker::MemoryWorkspace::new().unwrap();
        let alias = scratch.path().join("worker-link");
        std::os::unix::fs::symlink(&worker, &alias).unwrap();
        assert!(PinnedArchiveWorker::probe_protected_component(&alias, digest, authority).is_err());
        PinnedArchiveWorker::probe_protected_component(&worker, digest, authority).unwrap();
    }
    #[test]
    #[ignore = "S04 inert pinned worker namespace preflight; no custody/key/enrollment"]
    fn s04_asset_protected_worker_isolation_preflight() {
        let worker = std::path::PathBuf::from(std::env::var_os("CEC_S04_ARCHIVE_WORKER").unwrap());
        let digest: Id = hex::decode(std::env::var("CEC_S04_ARCHIVE_WORKER_SHA256").unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let route = cec_core::pndr_in_process::ORDINARY_BALANCE_ROUTES[5];
        let authority = Path::new(route.authority);
        let mut wrong = digest;
        wrong[0] ^= 1;
        assert!(PinnedArchiveWorker::probe_protected_component(&worker, wrong, authority).is_err());
        assert!(
            PinnedArchiveWorker::probe_protected_component(
                &worker,
                digest,
                &authority.join("child")
            )
            .is_err()
        );
        let scratch = crate::protected_worker::MemoryWorkspace::new().unwrap();
        let alias = scratch.path().join("worker-link");
        std::os::unix::fs::symlink(&worker, &alias).unwrap();
        assert!(PinnedArchiveWorker::probe_protected_component(&alias, digest, authority).is_err());
        PinnedArchiveWorker::probe_protected_component(&worker, digest, authority).unwrap();
    }
    #[test]
    fn b06_protected_worker_scope_and_original_archive_route_are_exact() {
        use cec_core::pndr_dpos_b06_binding as b06;
        use std::path::PathBuf;
        let run = Path::new(b06::RUN_ROOT);
        for accepted in [
            Path::new(b06::OWNER_ROOT).to_owned(),
            Path::new(b06::RESTORED_OWNER_ROOT).to_owned(),
            run.join("p"),
        ] {
            assert!(s09_protected_authority_scope(&accepted));
            assert_eq!(s28_archive_run(&accepted).unwrap(), run);
            assert_eq!(
                local_archive_capacity(&accepted).unwrap(),
                cec_core::pndr_publication::Capacity::DposI5LocalV1
            );
        }
        // The root names fixture DATA; it does not appoint protected custody.
        assert!(!s09_protected_authority_scope(run));
        assert_eq!(s28_archive_run(run).unwrap(), run);
        for refused in [
            run.join("q"),
            run.join("p/child"),
            run.join("protected-worker"),
            Path::new(b06::OWNER_ROOT).join("keyring"),
            Path::new(b06::RESTORED_OWNER_ROOT).join("child"),
            PathBuf::from(format!("{}-unselected/p", b06::RUN_ROOT)),
            PathBuf::from(format!("{}/./p", b06::RUN_ROOT)),
        ] {
            assert!(!s09_protected_authority_scope(&refused));
            assert!(s28_archive_run(&refused).is_err());
        }
        assert_eq!(s28_archive_roles(run, false), &["p"]);
        assert_eq!(s28_archive_roles(run, true), &["p"]);
    }

    #[test]
    fn w06_s09_protected_routes_keep_original_recovered_and_operation_scopes_exact() {
        use cec_core::pndr_wallet_w06_s09_binding as binding;
        for route in binding::ROUTES {
            let run = Path::new(route.root);
            let shared = binding::operation_destination(route.import_root, [1; 32], 2).unwrap();
            for accepted in [
                Path::new(route.owner).to_owned(),
                Path::new(route.restored).to_owned(),
                run.join("p"),
                shared.clone(),
            ] {
                assert!(s09_protected_authority_scope(&accepted));
                assert_eq!(s28_archive_run(&accepted).unwrap(), run);
                assert_eq!(
                    local_archive_capacity(&accepted).unwrap(),
                    cec_core::pndr_publication::Capacity::DposI5LocalV1
                );
            }
            for refused in [
                run.to_owned(),
                run.join("q"),
                run.join("p/child"),
                run.join("p/./"),
                shared.join("child"),
                shared.join("."),
                Path::new(route.import_root).to_owned(),
                Path::new(route.protected_root).to_owned(),
            ] {
                assert!(
                    !s09_protected_authority_scope(&refused),
                    "{}",
                    refused.display()
                );
            }
        }
    }
    #[test]
    fn s10_protected_original_scope_refuses_restore_and_neighbors() {
        for route in cec_core::pndr_wallet_w06_s10_binding::ROUTES {
            let root = Path::new(route.root);
            for accepted in [std::path::PathBuf::from(route.owner), root.join("p")] {
                assert!(s09_protected_authority_scope(&accepted));
                assert_eq!(s28_archive_run(&accepted).unwrap(), root);
                assert_eq!(
                    local_archive_capacity(&accepted).unwrap(),
                    cec_core::pndr_publication::Capacity::DposI5LocalV1
                );
            }
            for denied in [
                std::path::PathBuf::from(route.restored),
                root.to_owned(),
                root.join("source"),
                root.join("source/account/child"),
                root.join("p/child"),
                root.join("source/./account"),
                root.join("q"),
                std::path::PathBuf::from(route.protected_root),
            ] {
                assert!(
                    !s09_protected_authority_scope(&denied),
                    "{}",
                    denied.display()
                );
            }
            assert!(
                s28_archive_run(&std::path::PathBuf::from(format!("{}-other/p", route.root)))
                    .is_err()
            );
            assert_eq!(s28_archive_roles(root, false), &["p"]);
            assert_eq!(s28_archive_roles(root, true), &["p"]);
        }
    }
    #[test]
    fn s07r1_protected_original_scope_excludes_restore_and_neighboring_paths() {
        use cec_core::pndr_wallet_s07r1_binding as route;
        let run = Path::new(route::RUN_ROOT);
        for accepted in [Path::new(route::OWNER_ROOT).to_owned(), run.join("p")] {
            assert!(s09_protected_authority_scope(&accepted));
            assert_eq!(s28_archive_run(&accepted).unwrap(), run);
            assert_eq!(
                local_archive_capacity(&accepted).unwrap(),
                cec_core::pndr_publication::Capacity::DposI5LocalV1
            );
        }
        for refused in [
            run.to_owned(),
            run.join("source"),
            run.join("source/account/keyring"),
            run.join("p/child"),
            run.join("p/./"),
            run.join("source/./account"),
            run.join("q"),
            Path::new(route::RESTORED_OWNER_ROOT).to_owned(),
            std::path::PathBuf::from(format!("{}-unselected/p", route::RUN_ROOT)),
        ] {
            assert!(!s09_protected_authority_scope(&refused));
        }
        assert!(
            s28_archive_run(&std::path::PathBuf::from(format!(
                "{}-unselected/p",
                route::RUN_ROOT
            )))
            .is_err()
        );
        assert_eq!(s28_archive_roles(run, false), &["p"]);
        assert_eq!(s28_archive_roles(run, true), &["p"]);
    }

    #[test]
    fn swaps_s18_protected_authority_and_four_archive_routes_are_exact() {
        for route in cec_core::pndr_swaps_s18_binding::ROUTES {
            let run = Path::new(route.root);
            for role in ["p", "q", "r", "validator3"] {
                for path in [run.join(role), run.join("w").join(role).join("account")] {
                    assert!(s09_protected_authority_scope(&path));
                    assert_eq!(s28_archive_run(&path).unwrap(), run);
                    assert_eq!(
                        local_archive_capacity(&path).unwrap(),
                        cec_core::pndr_publication::Capacity::DposI5LocalV1
                    );
                    assert!(!s09_protected_authority_scope(&path.join("child")));
                    let alias = std::path::PathBuf::from(format!("{}/.", path.display()));
                    assert!(!s09_protected_authority_scope(&alias));
                    assert!(s28_archive_run(&alias).is_err());
                }
            }
            let restored = Path::new(route.restored);
            assert!(s09_protected_authority_scope(restored));
            assert_eq!(s28_archive_run(restored).unwrap(), run);
            for path in [
                run.join("w/p"),
                run.join("master"),
                run.join("service-inputs"),
                run.join("validator0"),
                run.join("restored/alice"),
                run.parent().unwrap().join("r1/w/p/account"),
                run.parent().unwrap().join("r4/w/p/account"),
            ] {
                assert!(!s09_protected_authority_scope(&path));
                assert!(s28_archive_run(&path).is_err());
            }
            assert!(!s09_protected_authority_scope(run));
            assert_eq!(
                s28_archive_roles(run, false),
                &["p", "q", "r", "validator3"]
            );
            assert_eq!(s28_archive_roles(run, true), &["p", "q", "r", "validator3"]);
        }
    }

    #[test]
    fn swaps_s09_protected_original_authority_and_archive_routes_are_exact() {
        for root in cec_core::pndr_swaps_s09_binding::ROOTS {
            let run = Path::new(root);
            for role in ["p", "q", "r"] {
                for path in [run.join(role), run.join("w").join(role).join("account")] {
                    assert!(s09_protected_authority_scope(&path));
                    assert_eq!(s28_archive_run(&path).unwrap(), run);
                    assert_eq!(
                        local_archive_capacity(&path).unwrap(),
                        cec_core::pndr_publication::Capacity::DposI5LocalV1
                    );
                    assert!(!s09_protected_authority_scope(&path.join("child")));
                    assert!(!s09_protected_authority_scope(&std::path::PathBuf::from(
                        format!("{}/.", path.display())
                    )));
                }
            }
            for path in [
                run.to_owned(),
                run.join("w/p"),
                run.join("restored/bob"),
                run.join("master"),
                run.join("service-inputs"),
            ] {
                assert!(!s09_protected_authority_scope(&path));
            }
            assert!(s28_archive_run(&run.join("restored/bob")).is_err());
            assert!(s28_archive_run(&run.join("w/p")).is_err());
            assert_eq!(s28_archive_roles(run, false), &["p", "q", "r"]);
        }
    }

    #[test]
    fn s09_protected_worker_scope_and_original_archive_route_are_exact() {
        use cec_core::pndr_wallet_s09_binding as s09;
        use cec_core::pndr_wallet_w06_s06_binding as w06_s06;
        for (root, owner, restored) in [
            (s09::RUN_ROOT, s09::OWNER_ROOT, s09::RESTORED_OWNER_ROOT),
            (
                w06_s06::RUN_ROOT,
                w06_s06::OWNER_ROOT,
                w06_s06::RESTORED_OWNER_ROOT,
            ),
        ] {
            let run = Path::new(root);
            for accepted in [
                Path::new(owner).to_owned(),
                Path::new(restored).to_owned(),
                run.join("p"),
            ] {
                assert!(s09_protected_authority_scope(&accepted));
                assert_eq!(s28_archive_run(&accepted).unwrap(), run);
                assert_eq!(
                    local_archive_capacity(&accepted).unwrap(),
                    cec_core::pndr_publication::Capacity::DposI5LocalV1
                );
            }
            for refused in [
                run.to_owned(),
                run.join("a/vault"),
                run.join("c/vault"),
                run.join("p/child"),
                run.join("q"),
                Path::new(owner).join("keyring"),
                Path::new(restored).join("child"),
                std::path::PathBuf::from(format!("{root}-unselected/p")),
            ] {
                assert!(!s09_protected_authority_scope(&refused));
            }
            assert!(
                s28_archive_run(&std::path::PathBuf::from(format!("{root}-unselected/p"))).is_err()
            );
            assert_eq!(s28_archive_roles(run, false), &["p"]);
            assert_eq!(s28_archive_roles(run, true), &["p"]);
        }
        assert_eq!(
            s28_archive_roles(Path::new(cec_core::pndr_wallet_s08_binding::RUN_ROOT), true),
            &["p"]
        );
    }

    #[test]
    #[ignore = "requires freshly pinned S01B worker and authorized fixture namespace"]
    fn real_protected_original_worker_roundtrip_and_refusals() {
        let path = std::path::PathBuf::from(
            std::env::var_os("CEC_S01B_ARCHIVE_WORKER").expect("worker path"),
        );
        let expected: Id =
            hex::decode(std::env::var("CEC_S01B_ARCHIVE_WORKER_SHA256").expect("worker sha"))
                .unwrap()
                .try_into()
                .unwrap();
        let retained_root =
            std::env::var_os("CEC_S01B_ARCHIVE_WORKER_ROOT").map(std::path::PathBuf::from);
        let authority = retained_root.as_deref().unwrap_or_else(|| {
            Path::new(crate::protected_worker::WORKER_NAMESPACE)
                .parent()
                .unwrap()
        });
        let worker = PinnedArchiveWorker::pin_protected(&path, expected, authority).unwrap();
        let mut original = Original([0; 160]);
        for (index, field) in original.0.chunks_mut(32).enumerate() {
            field.fill(index as u8 + 1);
        }
        let candidate = worker
            .enroll_protected_original(&original, authority)
            .unwrap();
        assert_eq!(candidate.custody_bytes().len(), 234);
        let public = candidate.recovery_public_key().to_vec();
        // In the application the selected vault commit occurs at this handoff.
        let credential = crate::protected_worker::OriginalBackendCredential::from_custody(
            candidate.custody_bytes(),
        )
        .unwrap();
        let worker = worker.select_protected_backend(credential).unwrap();
        let forbidden_disk_backend = Path::new("/source-account-is-unavailable/software-backend");
        assert_eq!(
            worker
                .recovery_public_key(&original, forbidden_disk_backend, authority)
                .unwrap(),
            public
        );
        let contact = worker
            .protect_owner_record(
                &original,
                forbidden_disk_backend,
                b"original-contact-authority",
                authority,
            )
            .unwrap();
        assert_eq!(
            worker
                .open_owner_record(&original, forbidden_disk_backend, &contact, authority)
                .unwrap()
                .as_slice(),
            b"original-contact-authority"
        );
        for role in [1, 2] {
            let note = cec_crypto::pndr_nd1::Context::new(
                [1; 32],
                [2; 32],
                [3; 32],
                [4; 32],
                cec_crypto::pndr_nd1::Purpose::Delivery,
                role,
                1,
            )
            .unwrap();
            let mut owner = [0; 32];
            owner[0] = 1;
            let seed = [role + 40; 32];
            let protected = worker
                .protect_delivery_key(
                    &original,
                    forbidden_disk_backend,
                    &note,
                    owner,
                    &seed,
                    authority,
                )
                .unwrap();
            let recovered = worker
                .recover_delivery_key(
                    &original,
                    forbidden_disk_backend,
                    &protected.ciphertext,
                    authority,
                )
                .unwrap();
            assert_eq!(*recovered.seed, seed);
            assert_eq!(recovered.note.encode().as_slice(), note.encode().as_slice());
            assert_eq!(recovered.recovery_public, public);
        }
        let mut wrong = Original(original.0);
        wrong.0[0] ^= 1;
        assert!(
            worker
                .recovery_public_key(&wrong, forbidden_disk_backend, authority)
                .is_err()
        );
        let mut tampered = contact.clone();
        tampered[30] ^= 1;
        assert!(
            worker
                .open_owner_record(&original, forbidden_disk_backend, &tampered, authority)
                .is_err()
        );
        let wrong_context = cec_crypto::pndr_nd1::Context::new(
            [9; 32],
            [2; 32],
            [3; 32],
            [4; 32],
            cec_crypto::pndr_nd1::Purpose::Delivery,
            1,
            1,
        )
        .unwrap();
        let mut owner = [0; 32];
        owner[0] = 1;
        assert!(
            worker
                .protect_delivery_key(
                    &original,
                    forbidden_disk_backend,
                    &wrong_context,
                    owner,
                    &[42; 32],
                    authority
                )
                .is_err()
        );
    }
}

/// Exercise the actual denied production importer against a live selected
/// native source, including its exact encrypted-journal continuation. This is
/// called by the fresh S01B fixture; it creates no substitute history authority.
#[cfg(all(test, feature = "pndr-local-network-candidate"))]
pub(crate) fn check_protected_child_import_continuation(
    source: &mut WalletStore,
    verifier: &cec_abci::pndr_archive::Verifier,
    identity: &age::x25519::Identity,
    vault_id: Id,
    deadline: std::time::Instant,
) -> Result<()> {
    use age::secrecy::ExposeSecret;
    if vault_id == [0; 32] {
        return Err(WalletError::RecoveryGuarded);
    }
    let workspace = crate::protected_worker::MemoryWorkspace::new()?;
    let archive_path = workspace.path().join("archive");
    let original = joint_enrollment(source)?;
    let descriptor = export_joint(source, &original, &archive_path)?.encode()?;
    let checked = JointDescriptor::decode(&descriptor, &original)?;
    if identity.to_string().expose_secret().as_bytes() != checked.selection.identity.as_slice() {
        return Err(WalletError::Encryption);
    }
    let archive = Zeroizing::new(crate::secret_store::read_private(
        &archive_path,
        crate::pndr_archive_verifier::ARCHIVE_CAP as usize,
    )?);
    let before = selected_financial_data(source)?;
    let cancel = std::sync::atomic::AtomicBool::new(false);
    let new_target = || -> Result<crate::protected_worker::MemoryWorkspace> {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let target = crate::protected_worker::MemoryWorkspace::new()?;
        let mut marker = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(target.path().join(cec_abci::local_custody::MARKER))
            .map_err(|_| WalletError::Io)?;
        marker
            .write_all(&cec_abci::local_custody::marker_bytes(vault_id))
            .and_then(|_| marker.sync_all())
            .map_err(|_| WalletError::Io)?;
        Ok(target)
    };
    let fresh = new_target()?;
    let secret = identity.to_string();
    let head = verifier
        .import_target(
            fresh.path(),
            original.0,
            &descriptor,
            secret.expose_secret().as_bytes(),
            &archive,
            &cancel,
            deadline,
        )
        .map_err(|_| WalletError::RecoveryGuarded)?;
    if head != <Id>::from(Sha256::digest(&checked.selection.head)) {
        return Err(WalletError::JournalRollback);
    }
    let mut imported = reopen_guarded_joint_with_identity(
        &original,
        &descriptor,
        &archive_path,
        &fresh.path().join("restored"),
        identity,
    )?;
    if selected_financial_data(&mut imported.store)? != before {
        return Err(WalletError::JournalRollback);
    }
    drop(imported);
    let interrupted = new_target()?;
    pndr_native::prepare_interrupted_child_import_fixture(
        &mut source.engine,
        &archive_path,
        interrupted.path(),
    )?;
    let resumed = verifier
        .resume_import_target(
            interrupted.path(),
            original.0,
            &descriptor,
            secret.expose_secret().as_bytes(),
            &archive,
            &cancel,
            deadline,
        )
        .map_err(|_| WalletError::RecoveryGuarded)?;
    if resumed != head {
        return Err(WalletError::JournalRollback);
    }
    let mut imported = reopen_guarded_joint_with_identity(
        &original,
        &descriptor,
        &archive_path,
        &interrupted.path().join("restored"),
        identity,
    )?;
    if selected_financial_data(&mut imported.store)? != before {
        return Err(WalletError::JournalRollback);
    }
    drop(imported);
    let refused = new_target()?;
    let wrong = age::x25519::Identity::generate().to_string();
    if verifier
        .import_target(
            refused.path(),
            original.0,
            &descriptor,
            wrong.expose_secret().as_bytes(),
            &archive,
            &cancel,
            deadline,
        )
        .is_ok()
        || refused
            .path()
            .join("restored")
            .try_exists()
            .map_err(|_| WalletError::Io)?
    {
        return Err(WalletError::RecoveryGuarded);
    }
    if selected_financial_data(source)? != before {
        return Err(WalletError::JournalRollback);
    }
    Ok(())
}
