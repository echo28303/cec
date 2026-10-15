//! Inactive standalone native DATA recovery. Complete secrets are spending-
//! equivalent; this application's guarded result is not key-holder revocation.
use super::*;
use crate::indexed_store::pndr_native::{self, Selection};
use std::{fs::File, path::Path};
const TAG: &[u8] = b"PNDRS12N\x01";
const SCHEMA: &[u8] = b"cec-wallet-store-v2-prototype-1";
pub(crate) const DESCRIPTOR_CAP: usize = 4096;

/// Independently retained original enrollment, not an archive-supplied flag.
pub(crate) struct Original(pub [u8; 160]);
pub(crate) struct Descriptor {
    original: Original,
    fee: u64,
    selection: Selection,
}
pub(crate) struct GuardedNativeRecovery {
    // No store, path, identity, head, seed, lease or replay capability survives.
    inspection: Inspection,
}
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
impl Descriptor {
    pub(crate) fn encode(&self) -> Result<Zeroizing<Vec<u8>>> {
        let mut b = Zeroizing::new(TAG.to_vec());
        b.push(1);
        put(&mut b, SCHEMA)?;
        b.extend(self.original.0);
        b.extend(self.fee.to_be_bytes());
        b.extend(self.selection.generation.to_be_bytes());
        b.extend(self.selection.context);
        put(&mut b, &self.selection.head)?;
        put(&mut b, &self.selection.identity)?;
        if b.len() > DESCRIPTOR_CAP {
            return Err(WalletError::Limit);
        }
        Ok(b)
    }
    pub(crate) fn decode(raw: &[u8], original: &Original) -> Result<Self> {
        if raw.len() > DESCRIPTOR_CAP {
            return Err(WalletError::Limit);
        }
        let mut r = Decoder::new(raw);
        if r.take(TAG.len())? != TAG || r.take(1)? != [1] || r.blob(64)? != SCHEMA {
            return Err(WalletError::Artifact);
        }
        let expected = r.array::<160>()?;
        if expected != original.0 {
            return Err(WalletError::Network);
        }
        let fee = r.u64()?;
        let generation = r.u64()?;
        let ctx = r.array()?;
        let head = Zeroizing::new(r.blob(2048)?.to_vec());
        let identity = Zeroizing::new(r.blob(256)?.to_vec());
        r.end()?;
        let network = expected[..32]
            .try_into()
            .map_err(|_| WalletError::Artifact)?;
        let profile = expected[64..96]
            .try_into()
            .map_err(|_| WalletError::Artifact)?;
        if context(network, profile) != ctx {
            return Err(WalletError::Network);
        }
        Ok(Self {
            original: Original(expected),
            fee,
            selection: Selection {
                wallet: expected[128..]
                    .try_into()
                    .map_err(|_| WalletError::Artifact)?,
                context: ctx,
                generation,
                head,
                identity,
            },
        })
    }
    fn check_store(&self, store: &mut WalletStore) -> Result<()> {
        let m = store.metadata()?;
        let binding = m.binding.as_ref().ok_or(WalletError::Network)?;
        if m.schema != DOMAIN
            || m.network != self.original.0[..32]
            || binding.config != self.original.0[32..64]
            || m.profile != self.original.0[64..96]
            || binding.genesis != self.original.0[96..128]
            || binding.fee != self.fee
        {
            return Err(WalletError::Network);
        }
        if !pndr_native::capture(&mut store.engine)?.same(&self.selection) {
            return Err(WalletError::JournalRollback);
        }
        Ok(())
    }
}
/// Read identity/context independently from the owned native store at enrollment.
pub(crate) fn enrollment(store: &mut WalletStore) -> Result<Original> {
    let selected = pndr_native::capture(&mut store.engine)?;
    let m = store.metadata()?;
    let b = m.binding.as_ref().ok_or(WalletError::Network)?;
    let mut original = [0; 160];
    for (slot, data) in original.chunks_exact_mut(32).zip([
        m.network,
        b.config,
        m.profile,
        b.genesis,
        selected.wallet,
    ]) {
        slot.copy_from_slice(&data);
    }
    Ok(Original(original))
}
pub(crate) fn export(
    store: &mut WalletStore,
    original: &Original,
    path: &Path,
) -> Result<Descriptor> {
    store.ensure_committed()?;
    let selected = pndr_native::capture(&mut store.engine)?;
    let fee = store
        .metadata()?
        .binding
        .as_ref()
        .ok_or(WalletError::Network)?
        .fee;
    let descriptor = Descriptor {
        original: Original(original.0),
        fee,
        selection: selected,
    };
    descriptor.check_store(store)?;
    store.audit()?;
    audit_export_engine(&mut store.engine)?;
    pndr_native::export_bounded(&mut store.engine, path)?;
    descriptor.check_store(store)?;
    if std::fs::metadata(path).map_err(|_| WalletError::Io)?.len() > pndr_native::CAP {
        return Err(WalletError::Limit);
    }
    Ok(descriptor)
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
    store.audit()?;
    audit_export_engine(&mut store.engine)?;
    pndr_native::ancestry(&mut store.engine)?;
    let (metadata, rows, count) = selected_row_digest(store)?;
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
#[cfg(test)]
pub(crate) fn audit_materialized_parent(
    store: &mut WalletStore,
    source: &cec_abci::joint_head::RootedPrivateSelection,
) -> Result<()> {
    pndr_native::publication_parent(&mut store.engine, source, false)?;
    pndr_native::publication_retention(&mut store.engine)
}
/// No freshness observation means historical DATA only, even after all audits.
/// An optional observation rejects stale/equivocating DATA and grants nothing.
pub(crate) fn import(
    original: &Original,
    raw: &[u8],
    archive: &Path,
    absent_quarantine: &Path,
    known: Option<(u64, &[u8])>,
) -> Result<GuardedNativeRecovery> {
    let d = Descriptor::decode(raw, original)?;
    if let Some((generation, head)) = known {
        if d.selection.generation < generation
            || (d.selection.generation == generation && d.selection.head.as_slice() != head)
        {
            return Err(WalletError::JournalRollback);
        }
    }
    pndr_native::reconstruct(absent_quarantine, archive, &d.selection)?;
    let network = original.0[..32]
        .try_into()
        .map_err(|_| WalletError::Network)?;
    let profile = original.0[64..96]
        .try_into()
        .map_err(|_| WalletError::Network)?;
    let mut store = WalletStore::open(
        &absent_quarantine.join("data"),
        &absent_quarantine.join("keyring"),
        network,
        profile,
    )?;
    d.check_store(&mut store)?;
    let inspected = inspection(&mut store, archive)?;
    d.check_store(&mut store)?;
    drop(store);
    Ok(GuardedNativeRecovery {
        inspection: inspected,
    })
}
#[cfg(test)]
#[path = "pndr_recovery_tests.rs"]
mod tests;

// Separate owner-authenticated joint DATA protocol. Standalone PNDRS12N is
// deliberately unchanged and still refuses joint archives.
const JOINT_TAG: &[u8] = b"P4-JOINT-DATA-v1\0";
pub(crate) struct JointDescriptor {
    original: Original,
    fee: u64,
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
        b.extend(self.fee.to_be_bytes());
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
        let fee = r.u64()?;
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
            fee,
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
        store.check_recovered_joint_binding(&joint_context(&self.original), self.fee)?;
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
    store.ensure_committed()?;
    let selected = pndr_native::capture_joint(&mut store.engine)?;
    // Mutable actor backup jobs are outside the selected financial archive.
    // A live job must finish or remain explicitly guarded; it is never omitted
    // and silently promoted as a completed recovery closure.
    if !store.runtime_job_active(None, 1)?.is_empty() {
        return Err(WalletError::RecoveryGuarded);
    }
    let fee = store
        .metadata()?
        .binding
        .as_ref()
        .ok_or(WalletError::Network)?
        .fee;
    store.check_recovered_joint_binding(&joint_context(original), fee)?;
    if selected.wallet != original.0[128..] || selected.context != joint_context_hash(original)? {
        return Err(WalletError::Network);
    }
    store.audit()?;
    audit_export_engine(&mut store.engine)?;
    pndr_native::ancestry(&mut store.engine)?;
    audit_joint_runtime(store)?;
    pndr_native::export_joint_bounded(&mut store.engine, path)?;
    describe_joint_archive(store, original, path)
}
/// Construct actual owner DATA from one already materialized native archive
/// and its owned store. No second export, source path or expected projection
/// participates. The verifier uses its fresh audited guarded import here.
pub(crate) fn describe_joint_archive(
    store: &mut WalletStore,
    original: &Original,
    path: &Path,
) -> Result<JointDescriptor> {
    store.ensure_committed()?;
    let selected = pndr_native::capture_joint(&mut store.engine)?;
    let fee = store
        .metadata()?
        .binding
        .as_ref()
        .ok_or(WalletError::Network)?
        .fee;
    store.check_recovered_joint_binding(&joint_context(original), fee)?;
    if selected.wallet != original.0[128..] || selected.context != joint_context_hash(original)? {
        return Err(WalletError::Network);
    }
    let inspected = inspection(store, path)?;
    let (archive, archive_length) = pndr_native::archive_digest(path)?;
    if archive != inspected.archive {
        return Err(WalletError::Artifact);
    }
    let d = JointDescriptor {
        original: Original(original.0),
        fee,
        selection: selected,
        inspection: inspected,
        archive_length,
    };
    d.check_store(store)?;
    // A descriptor that cannot fit the versioned protocol is never published.
    let _ = d.encode()?;
    Ok(d)
}
fn equal_inspection(a: &Inspection, b: &Inspection) -> bool {
    a.metadata == b.metadata
        && a.rows == b.rows
        && a.archive == b.archive
        && a.generation == b.generation
        && a.row_count == b.row_count
}
fn audit_joint_runtime(store: &mut WalletStore) -> Result<()> {
    audit_joint_keys(store)?;
    crate::runtime_backend::audit_pndr_recovered_runtime(store)
}
/// Private native verifier seam. This returns no store, writer or replay token
/// and cannot substitute caller-supplied rows for the maintained import audit.
pub(crate) fn audit_publication_import_contents(
    store: &mut WalletStore,
    selection: &Selection,
    source: &cec_abci::joint_head::RootedPrivateSelection,
    bootstrap: bool,
) -> Result<()> {
    store.audit()?;
    audit_export_engine(&mut store.engine)?;
    pndr_native::publication_parent(&mut store.engine, source, bootstrap)?;
    pndr_native::publication_retention(&mut store.engine)?;
    audit_joint_runtime(store)?;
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
    #[cfg(test)]
    crate::pndr_key_metrics::record(crate::pndr_key_metrics::Event::RetainedZip32);
    let spending =
        cec_crypto::SpendingKey::from_zip32_seed(seed.as_ref(), 1, zip32::AccountId::ZERO)
            .map_err(|_| WalletError::Note)?;
    let viewing = crate::retained_viewing_key(&spending);
    let mut cursor = None;
    loop {
        let page = store.engine.prefix(
            b"p/note/",
            cursor.as_ref(),
            32,
            crate::indexed_store::MAX_PAGE_BYTES,
        )?;
        for (row, raw) in page.rows {
            let note: NoteData = decode(&raw)?;
            crate::wallet_v2::reconstruct(&note, &viewing)?;
            let mut expected = key(b"p/note/", &note.origin);
            expected.push(note.action);
            if row != expected {
                return Err(WalletError::Artifact);
            }
            let current = store.note_data(&note.nullifier)?.ok_or(WalletError::Note)?;
            crate::wallet_v2::reconstruct(&current, &viewing)?;
            let mut retained = note;
            retained.position = current.position;
            if encode(&retained)? != encode(&current)? {
                return Err(WalletError::Note);
            }
        }
        cursor = page.next;
        if cursor.is_none() {
            break;
        }
    }
    let mut cursor = None;
    loop {
        let page = store.engine.prefix(
            CurrentIndexKey::new(b"note/")?.as_bytes(),
            cursor.as_ref(),
            32,
            crate::indexed_store::MAX_PAGE_BYTES,
        )?;
        for (row, raw) in page.rows {
            let note: NoteData = decode(&raw)?;
            crate::wallet_v2::reconstruct(&note, &viewing)?;
            if row != current_key(b"note/", &note.nullifier)?.as_bytes() {
                return Err(WalletError::Note);
            }
            let mut original = key(b"p/note/", &note.origin);
            original.push(note.action);
            let retained: NoteData =
                decode(&store.engine.read(&original)?.ok_or(WalletError::Note)?)?;
            if retained.nullifier != note.nullifier {
                return Err(WalletError::Note);
            }
            let reverse: (Id, u8) = decode(
                &store
                    .engine
                    .read(&key(b"p/note-nullifier/", &note.nullifier))?
                    .ok_or(WalletError::Note)?,
            )?;
            if reverse != (note.origin, note.action) {
                return Err(WalletError::Note);
            }
        }
        cursor = page.next;
        if cursor.is_none() {
            break;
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
        if matches!(store.intent_state(&id)?, Some(IntentState::Prepared))
            && store.terminal_prepared(&id)?.is_none()
            && store.terminal_prepared_parent(&id)?.is_none()
        {
            for nf in &intent.inputs {
                let lock = store.lock_data(nf)?.ok_or(WalletError::RecoveryGuarded)?;
                if lock.original != intent.original.unwrap_or(id)
                    || lock.current_child != intent.original.map(|_| id)
                {
                    return Err(WalletError::RecoveryGuarded);
                }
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
    let native = genesis.ledger().context();
    let context = cec_crypto::PaymentContext {
        network_id: native.network,
        config_hash: native.config,
        profile_id: native.profile,
        fee: genesis.ledger().descriptor().fee(),
    };
    let crypto = genesis.crypto();
    for kind in [HistoryKind::Operations, HistoryKind::Receipts] {
        let mut cursor = None;
        loop {
            let page = store.history(kind, cursor.as_ref(), 32)?;
            for item in page.items {
                let (tx, scope, blob, original, owned) = match item {
                    HistoryItem::Operation(op) => (
                        op.tx,
                        op.candidate_scope,
                        op.bytes,
                        op.original,
                        op.owned_real_inputs,
                    ),
                    HistoryItem::Receipt(receipt) => (
                        receipt.tx,
                        receipt.candidate_scope,
                        receipt.bytes,
                        None,
                        Vec::new(),
                    ),
                    _ => return Err(WalletError::Artifact),
                };
                let mut bytes = Zeroizing::new(Vec::new());
                store.stream_blob(&blob, &mut *bytes)?;
                let raw = if matches!(kind, HistoryKind::Receipts) {
                    let receipt = cec_core::certificate::Receipt::decode(
                        &bytes,
                        &native,
                        genesis.ledger().descriptor().roster(),
                        cec_crypto::PAYMENT_BYTES,
                    )
                    .map_err(|_| WalletError::Receipt)?;
                    receipt.payment
                } else {
                    bytes.as_slice()
                };
                let root = cec_crypto::unverified_anchor_hint(raw, &context)
                    .map_err(|_| WalletError::Artifact)?
                    .root();
                if !replay
                    .accepted_root(&root)
                    .map_err(|_| WalletError::History)?
                {
                    return Err(WalletError::History);
                }
                let payment = crypto
                    .verify_payment(raw, &context, &[root])
                    .map_err(|_| WalletError::Crypto)?;
                if payment.tx_id() != &tx || payment.nullifiers() != &scope {
                    return Err(WalletError::Artifact);
                }
                if !matches!(kind, HistoryKind::Receipts)
                    && (payment.kind() == cec_crypto::PaymentKind::Recovery) != original.is_some()
                {
                    return Err(WalletError::Artifact);
                }
                for nf in &owned {
                    if !payment.nullifiers().contains(nf) || store.note_data(nf)?.is_none() {
                        return Err(WalletError::Note);
                    }
                    if store.state_data(&tx)?.is_some_and(|state| {
                        matches!(state.state, CurrentState::Pending | CurrentState::Final)
                    }) {
                        let lock = store.lock_data(nf)?.ok_or(WalletError::RecoveryGuarded)?;
                        if lock.original != original.unwrap_or(tx) {
                            return Err(WalletError::RecoveryGuarded);
                        }
                    }
                }
                if let Some(parent) = original {
                    let parent = store.operation(&parent)?.ok_or(WalletError::Artifact)?;
                    if parent.original.is_some()
                        || owned
                            .iter()
                            .any(|nf| !parent.owned_real_inputs.contains(nf))
                    {
                        return Err(WalletError::Artifact);
                    }
                }
                if store
                    .state_data(&tx)?
                    .is_some_and(|state| state.state == CurrentState::Checkpointed)
                    && replay
                        .applied(&tx)
                        .map_err(|_| WalletError::History)?
                        .is_none()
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
    Ok(())
}
/// Actual recovered store remains private to the recovery coordinator. DATA
/// audits do not expose a writer, selected view or a public replay capability.
pub(crate) struct GuardedJointRecovery {
    store: WalletStore,
    inspection: Inspection,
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
    pub(crate) fn inspection(&self) -> &Inspection {
        &self.inspection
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
        if m.binding.as_ref().ok_or(WalletError::Network)?.fee
            != genesis.ledger().descriptor().fee()
        {
            return Err(WalletError::Network.into());
        }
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
        let mut cursor = None;
        loop {
            let page = self.store.engine.prefix(
                CurrentIndexKey::new(b"note/")?.as_bytes(),
                cursor.as_ref(),
                32,
                crate::indexed_store::MAX_PAGE_BYTES,
            )?;
            for (_, raw) in page.rows {
                let note: NoteData = decode(&raw)?;
                if let Some(position) = note.position {
                    if replay.commitment(position).map_err(|_| WalletError::Note)?
                        != note.commitment
                    {
                        return Err(WalletError::Note.into());
                    }
                }
            }
            cursor = page.next;
            if cursor.is_none() {
                break;
            }
        }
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
fn history_stage(_stage: u16) {
    #[cfg(test)]
    eprintln!("PNDR_NATIVE_HISTORY_AUDIT_STAGE={}", _stage);
}
impl HistoryBoundJointRecovery {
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
    let d = JointDescriptor::decode(raw, original)?;
    if let Some((generation, head)) = known {
        if d.selection.generation < generation
            || (d.selection.generation == generation && d.selection.head.as_slice() != head)
        {
            return Err(WalletError::JournalRollback);
        }
    }
    if pndr_native::archive_digest(archive)? != (d.inspection.archive, d.archive_length) {
        return Err(WalletError::Artifact);
    }
    let engine = pndr_native::reconstruct_joint(
        absent_quarantine,
        archive,
        &d.selection,
        joint_context(original),
    )?;
    let mut store = WalletStore::from_joint_engine(engine)?;
    d.check_store(&mut store)?;
    audit_joint_runtime(&mut store)?;
    let inspected = inspection(&mut store, archive)?;
    if !equal_inspection(&inspected, &d.inspection) {
        return Err(WalletError::Artifact);
    }
    d.check_store(&mut store)?;
    Ok(GuardedJointRecovery {
        store,
        inspection: inspected,
    })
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
    let d = JointDescriptor::decode(raw, original)?;
    if pndr_native::archive_digest(archive)? != (d.inspection.archive, d.archive_length) {
        return Err(WalletError::Artifact);
    }
    let head = cec_abci::joint_head::OpenedJointHead::open_guarded(
        &quarantine.join("keyring"),
        &quarantine.join("data/objects"),
        joint_context(original),
        d.selection.wallet,
    )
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

#[cfg(test)]
#[path = "pndr_joint_tests.rs"]
mod joint_tests;
