//! Writer-private retained financial safety DATA, backed by its complete
//! authenticated Guard/DB history. Quorum knowledge is not world-public native
//! history. This index is never stored beneath or exported with public pages.
//! No private exclusions, UNKNOWN records or original IDs are compacted.
use super::*;
use cec_core::wire::Context;
use std::collections::BTreeSet;

pub(super) const BOOTSTRAP_HEADER: &[u8] = b"CEC-PRIVATE-FINANCIAL-BOOTSTRAP-v1\0";
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct BootstrapReceipt {
    pub(super) count: u64,
    pub(super) digest: Id,
}
#[derive(Clone)]
pub(super) struct FinancialBootstrap {
    file: Arc<std::fs::File>,
    identity: FileIdentity,
    parent: std::path::PathBuf,
}
#[derive(Clone, Copy, PartialEq, Eq)]
struct FileIdentity {
    dev: u64,
    ino: u64,
    len: u64,
    mtime: i64,
    mtime_ns: i64,
    ctime: i64,
    ctime_ns: i64,
    mode: u32,
    links: u64,
    uid: u32,
}
impl FileIdentity {
    fn of(metadata: &std::fs::Metadata) -> Self {
        use std::os::unix::fs::MetadataExt;
        Self {
            dev: metadata.dev(),
            ino: metadata.ino(),
            len: metadata.len(),
            mtime: metadata.mtime(),
            mtime_ns: metadata.mtime_nsec(),
            ctime: metadata.ctime(),
            ctime_ns: metadata.ctime_nsec(),
            mode: metadata.mode(),
            links: metadata.nlink(),
            uid: metadata.uid(),
        }
    }
}
impl FinancialBootstrap {
    pub(super) fn open_private(path: &std::path::Path) -> Result<Self, StoreError> {
        Self::open_private_header(path, BOOTSTRAP_HEADER)
    }
    pub(super) fn open_private_header(
        path: &std::path::Path,
        header: &[u8],
    ) -> Result<Self, StoreError> {
        use std::os::unix::fs::OpenOptionsExt;
        crate::guard::check_private(path.parent().ok_or(StoreError::Layout)?, true)?;
        crate::guard::check_private(path, false)?;
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)?;
        let identity = FileIdentity::of(&file.metadata()?);
        if identity.mode & 0o777 != 0o400 || identity.links != 1 {
            return Err(StoreError::Permissions);
        }
        let result = Self {
            file: Arc::new(file),
            identity,
            parent: path.parent().ok_or(StoreError::Layout)?.canonicalize()?,
        };
        if result.read(0, header.len())? != header {
            return Err(StoreError::Integrity);
        }
        Ok(result)
    }
    pub(super) fn fresh(&self) -> Result<(), StoreError> {
        if FileIdentity::of(&self.file.metadata()?) != self.identity {
            return Err(StoreError::HistoryUnavailable);
        }
        Ok(())
    }
    pub(super) fn read(&self, offset: u64, len: usize) -> Result<Vec<u8>, StoreError> {
        use std::os::unix::fs::FileExt;
        self.fresh()?;
        if offset
            .checked_add(len as u64)
            .is_none_or(|end| end > self.identity.len)
        {
            return Err(StoreError::HistoryUnavailable);
        }
        let mut bytes = vec![0; len];
        self.file.read_exact_at(&mut bytes, offset)?;
        self.fresh()?;
        Ok(bytes)
    }
    pub(super) fn validation_directory(&self) -> Result<std::path::PathBuf, StoreError> {
        use std::os::unix::fs::DirBuilderExt;
        self.fresh()?;
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| StoreError::Configuration)?
            .as_nanos();
        let directory = self.parent.join(format!(
            "native-admission-checked-{}-{unique}",
            std::process::id()
        ));
        std::fs::DirBuilder::new().mode(0o700).create(&directory)?;
        Ok(directory)
    }
    pub(super) fn len(&self) -> u64 {
        self.identity.len
    }
    pub(super) fn cursor(&self) -> Result<BootstrapCursor, StoreError> {
        self.fresh()?;
        Ok(BootstrapCursor {
            source: self.clone(),
            offset: BOOTSTRAP_HEADER.len() as u64,
            receipt: BootstrapReceipt {
                count: 0,
                digest: codec::digest(
                    b"CEC-PRIVATE-FINANCIAL-BOOTSTRAP-DATA-v1",
                    &[BOOTSTRAP_HEADER],
                ),
            },
        })
    }
}
pub(super) struct BootstrapCursor {
    source: FinancialBootstrap,
    offset: u64,
    receipt: BootstrapReceipt,
}
impl BootstrapCursor {
    pub(super) fn next(&mut self) -> Result<Option<cec_core::handover::Completion>, StoreError> {
        self.source.fresh()?;
        if self.offset == self.source.identity.len {
            return Ok(None);
        }
        let len = u32::from_le_bytes(
            self.source
                .read(self.offset, 4)?
                .try_into()
                .map_err(|_| StoreError::Integrity)?,
        ) as usize;
        let capacity = cec_core::handover::Capacity::DposB03Local;
        if len == 0 || len > capacity.max_completion_bytes() {
            return Err(StoreError::Limit);
        }
        let offset = self.offset.checked_add(4).ok_or(StoreError::Limit)?;
        let bytes = self.source.read(offset, len)?;
        let completion = cec_core::handover::Completion::decode_with_capacity(&bytes, capacity)?;
        if completion.encode_with_capacity(capacity)? != bytes {
            return Err(StoreError::Integrity);
        }
        self.offset = offset.checked_add(len as u64).ok_or(StoreError::Limit)?;
        self.receipt.count = self.receipt.count.checked_add(1).ok_or(StoreError::Limit)?;
        self.receipt.digest = codec::digest(
            b"CEC-PRIVATE-FINANCIAL-BOOTSTRAP-DATA-v1",
            &[&self.receipt.digest, &bytes],
        );
        Ok(Some(completion))
    }
    pub(super) fn receipt(&self) -> Result<BootstrapReceipt, StoreError> {
        self.source.fresh()?;
        if self.offset != self.source.identity.len {
            return Err(StoreError::HistoryUnavailable);
        }
        Ok(self.receipt)
    }
}

/// Only a completed handshake may be evicted from the resident maps. Its exact
/// report/install/ACK/release bytes stay in the DB under immutable financial keys
/// and are reconciled against the entire Guard history at every custody open.
#[derive(Clone, Default)]
pub(super) struct FinancialHistory {
    pub(super) completed: u64,
    pub(super) tip: Id,
    pub(super) latest: Option<Id>,
    imported: OrdSet<Id>,
    pages: Option<FinancialPages>,
}
#[derive(Clone)]
struct FinancialPages {
    store: Arc<Mutex<cec_ledger::page_store::PageStore>>,
    root: cec_ledger::page_store::Root,
    allocation_unit: u64,
    directory: std::path::PathBuf,
}
impl FinancialHistory {
    pub(super) fn new(
        ledger: &Ledger,
        custody: &std::path::Path,
        signer: Id,
        nonce: Id,
    ) -> Result<Self, StoreError> {
        if !ledger.descriptor().dpos_b10_retained_frontier_local() {
            return Ok(Self::default());
        }
        Self::open_private(
            ledger.context(),
            ledger.genesis_hash(),
            custody,
            signer,
            nonce,
        )
    }
    fn open_private(
        context: Context,
        genesis: Id,
        custody: &std::path::Path,
        signer: Id,
        nonce: Id,
    ) -> Result<Self, StoreError> {
        use cec_ledger::page_store::{Context as PageContext, Coverage, PageStore, ReadAccess};
        use std::os::unix::fs::{DirBuilderExt, MetadataExt};
        crate::guard::check_private(custody, true)?;
        let custody = custody.canonicalize()?;
        crate::guard::check_private(&custody.join("cec-continuity.bin"), false)?;
        let directory = custody.join("financial-history");
        for path in [&directory, &directory.join("objects")] {
            if !path.exists() {
                std::fs::DirBuilder::new().mode(0o700).create(path)?;
            }
            crate::guard::check_private(path, true)?;
        }
        let store_id = codec::digest(
            b"CEC-PRIVATE-FINANCIAL-PAGES-v1",
            &[
                &context.network,
                &context.config,
                &genesis,
                &context.profile,
                &signer,
                &nonce,
            ],
        );
        let mut pages = PageStore::open_observed_with_access(
            &directory,
            store_id,
            PageContext {
                network: context.network,
                config: context.config,
                genesis,
                profile: context.profile,
            },
            "cec-financial-history-pages-v1",
            Coverage::Sparse,
            false,
            ReadAccess::OwnerReadOnly,
        )
        .map_err(|_| StoreError::HistoryUnavailable)?;
        // Reconstruction is DATA only. Leave halt headroom while the complete
        // private Guard/DB fold authenticates its selected roots. The owning
        // live writer installs its full prospective quote before any effects.
        pages.set_publication_budget(Some(financial_handover::retained_publication_budget(
            &directory,
            financial_handover::RetainedSpaceQuote {
                bytes: 64 * 1024 * 1024,
                inodes: 4096,
            },
        )?));
        let (_, _, allocation_unit) = financial_handover::retained_available(&directory)?;
        if std::fs::metadata(&directory)?.dev() != std::fs::metadata(&custody)?.dev() {
            return Err(StoreError::Configuration);
        }
        let root = pages.empty_root();
        Ok(Self {
            pages: Some(FinancialPages {
                store: Arc::new(Mutex::new(pages)),
                root,
                allocation_unit,
                directory,
            }),
            ..Self::default()
        })
    }
    pub(super) fn directory(&self) -> Option<&std::path::Path> {
        self.pages.as_ref().map(|pages| pages.directory.as_path())
    }
    pub(super) fn enabled(&self) -> bool {
        self.pages.is_some()
    }
    pub(super) fn resources(
        &self,
        updates: u64,
    ) -> Result<cec_ledger::page_store::PointUpdateResources, StoreError> {
        let pages = self.pages.as_ref().ok_or(StoreError::Configuration)?;
        pages
            .store
            .lock()
            .map_err(|_| StoreError::Integrity)?
            .point_update_resources(&pages.root, updates, 74, 512, pages.allocation_unit)
            .map_err(|_| StoreError::Limit)
    }
    pub(super) fn set_publication_budget(
        &self,
        budget: Option<cec_ledger::page_store::PublicationBudget>,
    ) -> Result<(), StoreError> {
        if let Some(pages) = &self.pages {
            pages
                .store
                .lock()
                .map_err(|_| StoreError::Integrity)?
                .set_publication_budget(budget);
        }
        Ok(())
    }
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        let pages = self.pages.as_ref().ok_or(StoreError::Configuration)?;
        pages
            .store
            .lock()
            .map_err(|_| StoreError::Integrity)?
            .get(&pages.root, key)
            .map_err(|_| StoreError::HistoryUnavailable)
    }
    fn put(&mut self, key: Vec<u8>, value: Vec<u8>) -> Result<(), StoreError> {
        let pages = self.pages.as_mut().ok_or(StoreError::Configuration)?;
        let mut store = pages.store.lock().map_err(|_| StoreError::Integrity)?;
        pages.root = store
            .apply(
                &pages.root,
                &[cec_ledger::page_store::Change::Put(key, value)],
                cec_ledger::page_store::Budget {
                    changes: 1,
                    new_bytes: 4 * 1024 * 1024,
                    object_reads: 256,
                    object_writes: 128,
                },
            )
            .map_err(|error| match error {
                cec_ledger::page_store::Error::Budget => StoreError::Busy,
                cec_ledger::page_store::Error::Bounds => StoreError::Limit,
                _ => StoreError::HistoryUnavailable,
            })?;
        Ok(())
    }
    fn row_key(kind: &[u8], transition: Id) -> Vec<u8> {
        let mut key = vec![0, kind.len() as u8];
        key.extend(kind);
        key.extend(transition);
        key
    }
    fn intent_key(intent: &cec_core::handover::IntentRecord) -> Vec<u8> {
        let mut key = vec![1, intent.phase as u8];
        key.extend(intent.tx);
        key.extend(intent.authority.encode());
        key
    }
    pub(super) fn intent(
        &self,
        intent: &cec_core::handover::IntentRecord,
    ) -> Result<bool, StoreError> {
        match self.get(&Self::intent_key(intent))? {
            None => Ok(false),
            Some(value) if value == [1] => Ok(true),
            _ => Err(StoreError::Integrity),
        }
    }
    /// Owning read boundary for historical authorization. A matching digest is
    /// not enough: the exact selected pages must supply each requested record.
    /// Call only under the private writer lock with its current completed tip.
    pub(super) fn assert_historical_intents(
        &self,
        context: Context,
        expected_tip: Id,
        expected_completed: u64,
        records: Vec<cec_core::handover::IntentRecord>,
    ) -> Result<cec_core::protocol::OwnerAssertedIntentMembership, StoreError> {
        if self.tip != expected_tip || self.completed != expected_completed {
            return Err(StoreError::HistoryUnavailable);
        }
        if records.len() > 2 {
            return Err(StoreError::Limit);
        }
        for record in &records {
            if !self.intent(record)? {
                return Err(StoreError::HistoryUnavailable);
            }
        }
        Ok(
            cec_core::protocol::OwnerAssertedIntentMembership::from_trusted_owner_index(
                context,
                expected_tip,
                records,
            )?,
        )
    }
    pub(super) fn retain_intents(
        &mut self,
        completion: &cec_core::handover::Completion,
    ) -> Result<(), StoreError> {
        let intents = completion
            .manifest
            .reports
            .iter()
            .flat_map(|r| r.projection.intents.iter())
            .cloned()
            .collect::<BTreeSet<_>>();
        for intent in intents {
            if !self.intent(&intent)? {
                self.put(Self::intent_key(&intent), vec![1])?;
            }
        }
        Ok(())
    }
    pub(super) fn record(
        &mut self,
        kind: &[u8],
        transition: Id,
        raw: &[u8],
    ) -> Result<(), StoreError> {
        let hash = codec::digest(b"CEC-RETAINED-FINANCIAL-ROW-v1", &[kind, &transition, raw]);
        let key = Self::row_key(kind, transition);
        match self.get(&key)? {
            Some(old) if old.as_slice() != hash => Err(StoreError::Integrity),
            Some(_) => Ok(()),
            None => self.put(key, hash.to_vec()),
        }
    }
    pub(super) fn check(&self, kind: &[u8], transition: Id, raw: &[u8]) -> Result<(), StoreError> {
        let hash = codec::digest(b"CEC-RETAINED-FINANCIAL-ROW-v1", &[kind, &transition, raw]);
        if self.get(&Self::row_key(kind, transition))?.as_deref() != Some(hash.as_slice()) {
            return Err(StoreError::HistoryUnavailable);
        }
        Ok(())
    }
    pub(super) fn contains(&self, kind: &[u8], transition: Id) -> Result<bool, StoreError> {
        Ok(self.get(&Self::row_key(kind, transition))?.is_some())
    }
    fn vote_key(id: u64) -> Vec<u8> {
        let mut key = vec![3];
        key.extend(id.to_be_bytes());
        key
    }
    fn vote_intent_key(phase: Phase, tx: Id, authority: AuthorityTag) -> Vec<u8> {
        let mut key = vec![4, phase as u8];
        key.extend(tx);
        key.extend(authority.encode());
        key
    }
    pub(super) fn vote(&self, id: u64) -> Result<Option<(AuthorityTag, PendingVote)>, StoreError> {
        let Some(value) = self.get(&Self::vote_key(id))? else {
            return Ok(None);
        };
        let mut reader = Reader::new(&value, 512)?;
        if reader.u8()? != 1 {
            return Err(StoreError::Integrity);
        }
        let authority = AuthorityTag::decode(reader.take(AuthorityTag::SIZE)?)?;
        if reader.u8()? != 1 {
            return Err(StoreError::Integrity);
        }
        let delivered = match reader.u8()? {
            0 => false,
            1 => true,
            _ => return Err(StoreError::Integrity),
        };
        let vote = Vote::decode(reader.take(Vote::SIZE)?)?;
        reader.finish()?;
        Ok(Some((
            authority,
            PendingVote {
                id,
                vote,
                delivered,
            },
        )))
    }
    pub(super) fn retain_vote(
        &mut self,
        authority: AuthorityTag,
        pending: &PendingVote,
    ) -> Result<(), StoreError> {
        let mut value = vec![1];
        value.extend(authority.encode());
        value.extend(outbox_value(pending));
        if value.len() > 512 {
            return Err(StoreError::Limit);
        }
        if let Some((old_authority, old)) = self.vote(pending.id)? {
            if old_authority != authority
                || old.vote != pending.vote
                || (old.delivered && !pending.delivered)
            {
                return Err(StoreError::Integrity);
            }
            if old == *pending {
                return Ok(());
            }
        }
        let intent_key = Self::vote_intent_key(pending.vote.phase, pending.vote.tx, authority);
        if self
            .get(&intent_key)?
            .is_some_and(|old| old.as_slice() != pending.id.to_be_bytes())
        {
            return Err(StoreError::Integrity);
        }
        self.put(Self::vote_key(pending.id), value)?;
        if self.get(&intent_key)?.is_none() {
            self.put(intent_key, pending.id.to_be_bytes().to_vec())?;
        }
        Ok(())
    }
    pub(super) fn encoded_root(&self) -> Option<Vec<u8>> {
        self.pages.as_ref().map(|pages| pages.root.encode())
    }
    pub(super) fn boundary(&self, height: u64) -> Result<Option<Id>, StoreError> {
        let mut key = vec![2];
        key.extend(height.to_be_bytes());
        self.get(&key)?
            .map(|value| value.try_into().map_err(|_| StoreError::Integrity))
            .transpose()
    }
    pub(super) fn retain_boundary(
        &mut self,
        height: u64,
        reference: Id,
    ) -> Result<Vec<u8>, StoreError> {
        let mut key = vec![2];
        key.extend(height.to_be_bytes());
        if self
            .get(&key)?
            .is_some_and(|old| old.as_slice() != reference)
        {
            return Err(StoreError::Integrity);
        }
        self.put(key, reference.to_vec())?;
        Ok(self
            .pages
            .as_ref()
            .ok_or(StoreError::Integrity)?
            .root
            .encode())
    }
    fn settled_dependency_key(tx: Id) -> Vec<u8> {
        let mut key = vec![5];
        key.extend(tx);
        key
    }
    pub(super) fn settled_dependency(
        &self,
        tx: Id,
    ) -> Result<Option<HistoricalPaymentDuties>, StoreError> {
        if !self.enabled() {
            return Ok(None);
        }
        let Some(raw) = self.get(&Self::settled_dependency_key(tx))? else {
            return Ok(None);
        };
        let mut reader = Reader::new(&raw, 144)?;
        if reader.u8()? != 1 {
            return Err(StoreError::Integrity);
        }
        let height = reader.u64()?;
        let _: u32 = reader.u32()?;
        let dependency: Id = reader.fixed()?;
        if height == 0 || dependency == [0; 32] {
            return Err(StoreError::Integrity);
        }
        let mut duties = HistoricalPaymentDuties {
            ordinary_intents: reader.u64()?,
            ordinary_unsigned_intents: reader.u64()?,
            ordinary_votes: reader.u64()?,
            financial_continuations: reader.u64()?,
            financial_unsigned_continuations: reader.u64()?,
            financial_votes: reader.u64()?,
            outbox_rows: reader.u64()?,
            pending_outbox_rows: reader.u64()?,
            reservation_history_rows: reader.u64()?,
            authority_reservation_history_rows: reader.u64()?,
            active_reservation_rows: reader.u64()?,
            local_reservation: false,
            financial_dependency: true,
        };
        duties.local_reservation = match reader.u8()? {
            0 => false,
            1 => true,
            _ => return Err(StoreError::Integrity),
        };
        reader.finish()?;
        Ok(Some(duties))
    }
    pub(super) fn retire_dependency(
        &mut self,
        tx: Id,
        inclusion: (u64, u32),
        dependency: Id,
        duties: HistoricalPaymentDuties,
    ) -> Result<(), StoreError> {
        if !self.enabled() {
            // Unused admission scratch has only the immutable signed input
            // stream. The owning import later constructs its private index.
            self.imported.remove(&tx);
            return Ok(());
        }
        if inclusion.0 == 0 || dependency == [0; 32] || !duties.financial_dependency {
            return Err(StoreError::Integrity);
        }
        let mut value = vec![1];
        value.extend(inclusion.0.to_le_bytes());
        value.extend(inclusion.1.to_le_bytes());
        value.extend(dependency);
        for count in [
            duties.ordinary_intents,
            duties.ordinary_unsigned_intents,
            duties.ordinary_votes,
            duties.financial_continuations,
            duties.financial_unsigned_continuations,
            duties.financial_votes,
            duties.outbox_rows,
            duties.pending_outbox_rows,
            duties.reservation_history_rows,
            duties.authority_reservation_history_rows,
            duties.active_reservation_rows,
        ] {
            value.extend(count.to_le_bytes());
        }
        value.push(u8::from(duties.local_reservation));
        let key = Self::settled_dependency_key(tx);
        match self.get(&key)? {
            Some(prior) if prior != value => return Err(StoreError::Integrity),
            Some(_) => {}
            None => self.put(key, value)?,
        }
        self.imported.remove(&tx);
        Ok(())
    }
    fn retired_ordinary_vote_key(id: u64) -> Vec<u8> {
        let mut key = vec![6];
        key.extend(id.to_be_bytes());
        key
    }
    pub(super) fn retired_ordinary_vote(&self, id: u64) -> Result<Option<PendingVote>, StoreError> {
        if !self.enabled() {
            return Ok(None);
        }
        let Some(value) = self.get(&Self::retired_ordinary_vote_key(id))? else {
            return Ok(None);
        };
        let mut reader = Reader::new(&value, 2 + Vote::SIZE)?;
        if reader.u8()? != 1 {
            return Err(StoreError::Integrity);
        }
        let delivered = match reader.u8()? {
            0 => false,
            1 => true,
            _ => return Err(StoreError::Integrity),
        };
        let vote = Vote::decode(reader.take(Vote::SIZE)?)?;
        reader.finish()?;
        Ok(Some(PendingVote {
            id,
            vote,
            delivered,
        }))
    }
    pub(super) fn retain_retired_ordinary_vote(
        &mut self,
        vote: &PendingVote,
    ) -> Result<(), StoreError> {
        if let Some(old) = self.retired_ordinary_vote(vote.id)?
            && (old.vote != vote.vote || old.delivered && !vote.delivered)
        {
            return Err(StoreError::Integrity);
        }
        self.put(Self::retired_ordinary_vote_key(vote.id), outbox_value(vote))
    }
    pub(super) fn imported(&self, id: &Id) -> bool {
        self.imported.contains(id)
    }
    pub(super) fn import(&mut self, id: Id) {
        self.imported.insert(id);
    }
    pub(super) fn complete(
        &mut self,
        transition: Id,
        completed: u64,
        tip: Id,
    ) -> Result<Vec<u8>, StoreError> {
        if self.completed.checked_add(1) != Some(completed) || tip == self.tip {
            return Err(StoreError::Integrity);
        }
        self.completed = completed;
        self.tip = tip;
        self.latest = Some(transition);
        let mut bytes = b"CEC-RETAINED-FINANCIAL-TIP-v1\0".to_vec();
        bytes.extend(completed.to_le_bytes());
        bytes.extend(transition);
        bytes.extend(tip);
        if let Some(pages) = &self.pages {
            codec::bytes(&mut bytes, &pages.root.encode())?;
        }
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn completion_is_monotonic_and_does_not_reclassify_imported_originals() {
        let mut history = FinancialHistory::default();
        history.import([3; 32]);
        let first = history.complete([1; 32], 1, [8; 32]).unwrap();
        assert_eq!(first.len(), b"CEC-RETAINED-FINANCIAL-TIP-v1\0".len() + 72);
        assert!(history.complete([2; 32], 1, [9; 32]).is_err());
        assert!(history.complete([2; 32], 2, [8; 32]).is_err());
        for n in 2..=40u64 {
            history.complete([n as u8; 32], n, [n as u8; 32]).unwrap();
        }
        assert_eq!(history.completed, 40);
        assert!(history.imported(&[3; 32]));
    }
    struct Permit;
    impl cec_ledger::page_store::PublicationPermit for Permit {
        fn materialized(&self, _: i64, _: i64) -> Result<(), ()> {
            Ok(())
        }
        fn published(self: Box<Self>) -> Result<(), ()> {
            Ok(())
        }
    }
    fn fixture() -> (std::path::PathBuf, FinancialHistory) {
        use cec_ledger::page_store::{Context, Coverage, PageStore};
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "cec-financial-history-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let mut store = PageStore::open(
            &path,
            [1; 32],
            Context {
                network: [2; 32],
                config: [3; 32],
                genesis: [4; 32],
                profile: [5; 32],
            },
            "cec-financial-history-pages-v1",
            Coverage::Sparse,
        )
        .unwrap();
        store.set_publication_budget(Some(Arc::new(|_, _| Ok(Box::new(Permit)))));
        let root = store.empty_root();
        (
            path.clone(),
            FinancialHistory {
                pages: Some(FinancialPages {
                    store: Arc::new(Mutex::new(store)),
                    root,
                    allocation_unit: 4096,
                    directory: path.clone(),
                }),
                ..FinancialHistory::default()
            },
        )
    }
    #[test]
    fn settled_dependency_keeps_duty_history_and_late_delivery_at_the_selected_root() {
        let (path, mut history) = fixture();
        let tx = [11; 32];
        history.import(tx);
        let predecessor = history.clone();
        let duties = HistoricalPaymentDuties {
            ordinary_intents: 1,
            ordinary_votes: 1,
            outbox_rows: 1,
            reservation_history_rows: 1,
            local_reservation: true,
            financial_dependency: true,
            ..HistoricalPaymentDuties::default()
        };
        history
            .retire_dependency(tx, (7, 0), [1; 32], duties)
            .unwrap();
        assert!(!history.imported(&tx));
        assert!(predecessor.imported(&tx));
        assert_eq!(predecessor.settled_dependency(tx).unwrap(), None);
        assert_eq!(history.settled_dependency(tx).unwrap(), Some(duties));
        history
            .retire_dependency(tx, (7, 0), [1; 32], duties)
            .unwrap();
        assert!(
            history
                .retire_dependency(tx, (8, 0), [1; 32], duties)
                .is_err()
        );
        assert!(
            history
                .retire_dependency(tx, (7, 0), [2; 32], duties)
                .is_err()
        );
        let changed = HistoricalPaymentDuties {
            ordinary_votes: 2,
            ..duties
        };
        assert!(
            history
                .retire_dependency(tx, (7, 0), [1; 32], changed)
                .is_err()
        );
        assert_eq!(history.settled_dependency(tx).unwrap(), Some(duties));

        let key = SigningKey::from_bytes(&[7; 32]);
        let context = Context {
            network: [2; 32],
            config: [3; 32],
            profile: [5; 32],
        };
        let roster = Roster::from_keys(&[key.verifying_key().to_bytes()]).unwrap();
        let vote = Vote {
            phase: Phase::Reserve,
            tx,
            signer: 0,
            signature: key
                .sign(&roster.statement(&context, Phase::Reserve, tx))
                .to_bytes(),
        };
        roster.verify_vote(&context, &vote).unwrap();
        let mut pending = PendingVote {
            id: 9,
            vote,
            delivered: false,
        };
        history.retain_retired_ordinary_vote(&pending).unwrap();
        let before = history.clone();
        pending.delivered = true;
        history.retain_retired_ordinary_vote(&pending).unwrap();
        assert_eq!(
            history.retired_ordinary_vote(9).unwrap(),
            Some(pending.clone())
        );
        assert!(!before.retired_ordinary_vote(9).unwrap().unwrap().delivered);
        pending.delivered = false;
        assert!(history.retain_retired_ordinary_vote(&pending).is_err());
        drop(before);
        drop(predecessor);
        drop(history);
        std::fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn paged_old_retry_and_intent_membership_refuse_missing_corrupt_or_crossed_rows() {
        use std::os::unix::fs::PermissionsExt;
        let (path, mut history) = fixture();
        let mut first = [0; 32];
        first[..8].copy_from_slice(&1u64.to_be_bytes());
        history
            .record(b"report", first, b"exact-old-signed-report")
            .unwrap();
        let predecessor = history.clone();
        for ordinal in 2..=160u64 {
            let mut id = [0; 32];
            id[..8].copy_from_slice(&ordinal.to_be_bytes());
            history
                .record(b"report", id, &ordinal.to_le_bytes())
                .unwrap();
        }
        let intent = cec_core::handover::IntentRecord {
            phase: Phase::Reserve,
            tx: [8; 32],
            authority: AuthorityTag {
                effective_height: 7,
                identity: [9; 32],
            },
        };
        history
            .put(FinancialHistory::intent_key(&intent), vec![1])
            .unwrap();
        assert!(history.intent(&intent).unwrap());
        let context = Context {
            network: [2; 32],
            config: [3; 32],
            profile: [5; 32],
        };
        let before = history.pages.as_ref().unwrap().root.clone();
        let writes = history
            .pages
            .as_ref()
            .unwrap()
            .store
            .lock()
            .unwrap()
            .work()
            .object_writes;
        history
            .assert_historical_intents(
                context,
                history.tip,
                history.completed,
                vec![intent.clone()],
            )
            .unwrap();
        assert!(
            predecessor
                .assert_historical_intents(
                    context,
                    predecessor.tip,
                    predecessor.completed,
                    vec![intent.clone()]
                )
                .is_err()
        );
        assert!(
            history
                .assert_historical_intents(
                    context,
                    [255; 32],
                    history.completed,
                    vec![intent.clone()]
                )
                .is_err()
        );
        assert_eq!(history.pages.as_ref().unwrap().root, before);
        assert_eq!(
            history
                .pages
                .as_ref()
                .unwrap()
                .store
                .lock()
                .unwrap()
                .work()
                .object_writes,
            writes
        );
        assert!(!predecessor.intent(&intent).unwrap());
        let mut wrong = intent.clone();
        wrong.authority.effective_height += 1;
        assert!(!history.intent(&wrong).unwrap());
        assert!(
            history
                .check(b"report", first, b"exact-old-signed-report")
                .is_ok()
        );
        assert!(history.check(b"report", first, b"altered").is_err());
        let pages = history.pages.as_ref().unwrap();
        let root: serde_json::Value = serde_json::from_slice(&pages.root.encode()).unwrap();
        let hash = root["index"]["hash"].as_str().unwrap();
        let selected = path.join("objects").join(hash);
        let original = std::fs::read(&selected).unwrap();
        pages.store.lock().unwrap().clear_cache();
        std::fs::remove_file(&selected).unwrap();
        assert!(history.intent(&intent).is_err());
        std::fs::write(&selected, &original).unwrap();
        std::fs::set_permissions(&selected, std::fs::Permissions::from_mode(0o444)).unwrap();
        pages.store.lock().unwrap().clear_cache();
        assert!(history.intent(&intent).unwrap());
        std::fs::set_permissions(&selected, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::write(&selected, b"corrupt").unwrap();
        std::fs::set_permissions(&selected, std::fs::Permissions::from_mode(0o444)).unwrap();
        pages.store.lock().unwrap().clear_cache();
        assert!(history.intent(&intent).is_err());
        drop(history);
        drop(predecessor);
        std::fs::remove_dir_all(path).unwrap();
    }
    #[test]
    fn private_custody_isolates_same_genesis_and_refuses_missing_guard_prefix() {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let parent = std::env::temp_dir().join(format!(
            "cec-private-financial-custody-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&parent)
            .unwrap();
        let first = ProvisionedIdentity::provision(&parent.join("first")).unwrap();
        let second = ProvisionedIdentity::provision(&parent.join("second")).unwrap();
        let nonce = |identity: &ProvisionedIdentity| {
            let (guard, nonce) =
                Guard::open_checked(&identity.directory.join("cec-continuity.bin"), |guard| {
                    guard.require_pristine()?;
                    Ok(guard.nonce)
                })
                .unwrap();
            drop(guard);
            nonce
        };
        let context = Context {
            network: [1; 32],
            config: [2; 32],
            profile: [3; 32],
        };
        let mut a = FinancialHistory::open_private(
            context,
            [4; 32],
            &first.directory,
            first.public_key(),
            nonce(&first),
        )
        .unwrap();
        let mut b = FinancialHistory::open_private(
            context,
            [4; 32],
            &second.directory,
            second.public_key(),
            nonce(&second),
        )
        .unwrap();
        assert!(a.directory().unwrap().starts_with(&first.directory));
        assert!(b.directory().unwrap().starts_with(&second.directory));
        assert_ne!(a.directory(), b.directory());
        a.record(b"report", [9; 32], b"private-known-unknown-original")
            .unwrap();
        assert!(
            a.check(b"report", [9; 32], b"private-known-unknown-original")
                .is_ok()
        );
        assert!(!b.contains(b"report", [9; 32]).unwrap());
        assert_eq!(
            std::fs::metadata(a.directory().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        for entry in std::fs::read_dir(a.directory().unwrap().join("objects")).unwrap() {
            assert_eq!(
                entry.unwrap().metadata().unwrap().permissions().mode() & 0o777,
                0o400
            );
        }
        let selected_b = b.pages.as_ref().unwrap().root.clone();
        b.pages.as_mut().unwrap().root = a.pages.as_ref().unwrap().root.clone();
        assert!(
            b.check(b"report", [9; 32], b"private-known-unknown-original")
                .is_err()
        );
        b.pages.as_mut().unwrap().root = selected_b;
        let original_nonce = nonce(&second);
        std::fs::remove_file(second.directory.join("cec-continuity.bin")).unwrap();
        assert!(
            FinancialHistory::open_private(
                context,
                [4; 32],
                &second.directory,
                second.public_key(),
                original_nonce
            )
            .is_err()
        );
        drop(a);
        drop(b);
        std::fs::remove_dir_all(parent).unwrap();
    }
    #[test]
    fn bootstrap_reader_requires_immutable_private_file_and_complete_frames() {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        let root = std::env::temp_dir().join(format!(
            "cec-financial-bootstrap-reader-{}",
            std::process::id()
        ));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .unwrap();
        let path = root.join("prefix");
        std::fs::write(&path, BOOTSTRAP_HEADER).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();
        let source = FinancialBootstrap::open_private(&path).unwrap();
        let mut cursor = source.cursor().unwrap();
        assert!(cursor.next().unwrap().is_none());
        assert_eq!(cursor.receipt().unwrap().count, 0);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(source.cursor().is_err());
        let mut truncated = BOOTSTRAP_HEADER.to_vec();
        truncated.extend(100u32.to_le_bytes());
        truncated.push(7);
        std::fs::write(&path, truncated).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();
        let source = FinancialBootstrap::open_private(&path).unwrap();
        assert!(source.cursor().unwrap().next().is_err());
        std::fs::remove_dir_all(root).unwrap();
    }
}
