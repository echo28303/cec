//! Derived native public facts. These roots are selected only by genuine
//! genesis plus the common verified checkpoint effects, never by decoding a
//! persisted descriptor. Full native replay rederives every row after restart.
use super::*;
use crate::page_store::{Budget, Change, Coverage, PageStore, Root};
use cec_core::protocol::AuthorityClaim;
use std::{collections::BTreeMap, path::Path, sync::Mutex};

#[derive(Clone)]
pub(super) struct NativeHistoryIndex {
    store: Arc<Mutex<PageStore>>,
    root: Root,
    unresolved: u64,
    selected_height: u64,
    selected_hash: Id,
}
fn storage<T>(value: page_store::Result<T>) -> Result<T> {
    value.map_err(|_| LedgerError::PublicStateCorrupt)
}
fn tagged(tag: u8, id: Id) -> Vec<u8> {
    [&[tag], id.as_slice()].concat()
}
fn authority_key(claim: AuthorityClaim) -> Vec<u8> {
    let mut key = vec![b'A'];
    match claim {
        AuthorityClaim::Admission { asset } => {
            key.push(0);
            key.extend(asset);
        }
        AuthorityClaim::Issuer { asset, nonce } => {
            key.push(1);
            key.extend(asset);
            key.extend(nonce.to_le_bytes());
        }
        AuthorityClaim::Entitlement { identity } => {
            key.push(2);
            key.extend(identity);
        }
        AuthorityClaim::Staking { pool, sequence } => {
            key.push(3);
            key.extend(pool);
            key.extend(sequence.to_le_bytes());
        }
    }
    key
}
fn id(raw: &[u8]) -> Result<Id> {
    raw.try_into().map_err(|_| LedgerError::PublicStateCorrupt)
}
impl NativeHistoryIndex {
    pub(super) fn open(
        ledger: &Ledger,
        directory: &Path,
        budget: Option<page_store::PublicationBudget>,
    ) -> Result<Self> {
        use sha2::{Digest, Sha256};
        if ledger.height() != 0 || !ledger.descriptor().dpos_b10_retained_frontier_local() {
            return Err(LedgerError::PublicStateCorrupt);
        }
        let c = ledger.context();
        let store_id: Id = Sha256::digest(
            [
                b"CEC-NATIVE-DERIVED-HISTORY-v2\0".as_slice(),
                &c.network,
                &c.config,
                &c.profile,
                &ledger.genesis_hash(),
            ]
            .concat(),
        )
        .into();
        let mut store = storage(PageStore::open_observed_with_access(
            &directory.join("derived-facts-v2"),
            store_id,
            page_store::Context {
                network: c.network,
                config: c.config,
                profile: c.profile,
                genesis: ledger.genesis_hash(),
            },
            "cec-native-derived-history-v2",
            Coverage::Sparse,
            false,
            page_store::ReadAccess::OwnerReadOnly,
        ))?;
        store.set_publication_budget(budget);
        let root = store.empty_root();
        let mut index = Self {
            store: Arc::new(Mutex::new(store)),
            root,
            unresolved: 0,
            selected_height: ledger.height(),
            selected_hash: ledger.state_hash(),
        };
        index.retain_checkpoint(0, ledger.state_hash(), ledger.block_context())?;
        Ok(index)
    }
    pub(super) fn binding(&self) -> Id {
        use sha2::{Digest, Sha256};
        Sha256::digest(
            [
                b"CEC-NATIVE-DERIVED-SELECTION-v2\0".as_slice(),
                self.root.encode().as_slice(),
                self.unresolved.to_le_bytes().as_slice(),
                self.selected_height.to_le_bytes().as_slice(),
                self.selected_hash.as_slice(),
            ]
            .concat(),
        )
        .into()
    }
    pub(super) fn check_head(&self, height: u64, hash: Id) -> Result<()> {
        if self.selected_height != height || self.selected_hash != hash {
            return Err(LedgerError::PublicStateCorrupt);
        }
        Ok(())
    }
    fn retain_checkpoint(&mut self, height: u64, hash: Id, block: BlockContext) -> Result<()> {
        let mut value = Vec::with_capacity(77);
        value.extend(block.engine_hash.unwrap_or([0; 32]));
        value.extend(hash);
        match block.time {
            Some(time) => {
                time.validate()?;
                value.push(1);
                value.extend(time.seconds.to_le_bytes());
                value.extend(time.nanos.to_le_bytes());
            }
            None => {
                value.push(0);
                value.extend([0; 12]);
            }
        }
        let key = [b"H".as_slice(), height.to_be_bytes().as_slice()].concat();
        if let Some(old) = self.get(&key)? {
            if old != value {
                return Err(LedgerError::PublicStateCorrupt);
            }
            return Ok(());
        }
        self.apply_rows([(key, Some(value))].into_iter().collect())
    }
    pub(super) fn select_next(&mut self, height: u64, hash: Id, block: BlockContext) -> Result<()> {
        if self.selected_height.checked_add(1) != Some(height) {
            return Err(LedgerError::Height);
        }
        self.retain_checkpoint(height, hash, block)?;
        self.selected_height = height;
        self.selected_hash = hash;
        Ok(())
    }
    pub(super) fn checkpoint(&self, height: u64) -> Result<(Id, Option<ConsensusTime>, Id)> {
        if height > self.selected_height {
            return Err(LedgerError::Height);
        }
        let key = [b"H".as_slice(), height.to_be_bytes().as_slice()].concat();
        let value = self.get(&key)?.ok_or(LedgerError::PublicStateCorrupt)?;
        if value.len() != 77 {
            return Err(LedgerError::PublicStateCorrupt);
        }
        let time = match value[64] {
            0 if value[65..] == [0; 12] => None,
            1 => Some(
                ConsensusTime {
                    seconds: i64::from_le_bytes(
                        value[65..73]
                            .try_into()
                            .map_err(|_| LedgerError::PublicStateCorrupt)?,
                    ),
                    nanos: u32::from_le_bytes(
                        value[73..77]
                            .try_into()
                            .map_err(|_| LedgerError::PublicStateCorrupt)?,
                    ),
                }
                .validate()?,
            ),
            _ => return Err(LedgerError::PublicStateCorrupt),
        };
        Ok((id(&value[..32])?, time, id(&value[32..64])?))
    }
    pub(super) fn set_budget(&self, budget: Option<page_store::PublicationBudget>) -> Result<()> {
        self.store
            .lock()
            .map_err(|_| LedgerError::PublicStateCorrupt)?
            .set_publication_budget(budget);
        Ok(())
    }
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        storage(
            self.store
                .lock()
                .map_err(|_| LedgerError::PublicStateCorrupt)?
                .get(&self.root, key),
        )
    }
    fn apply_rows(&mut self, changes: BTreeMap<Vec<u8>, Option<Vec<u8>>>) -> Result<()> {
        if changes.is_empty() {
            return Ok(());
        }
        let changes = changes
            .into_iter()
            .map(|(k, v)| match v {
                Some(v) => Change::Put(k, v),
                None => Change::Delete(k),
            })
            .collect::<Vec<_>>();
        self.root = storage(
            self.store
                .lock()
                .map_err(|_| LedgerError::PublicStateCorrupt)?
                .apply(
                    &self.root,
                    &changes,
                    Budget {
                        changes: 16,
                        new_bytes: 32 * 1024 * 1024,
                        object_reads: 4096,
                        object_writes: 2048,
                    },
                ),
        )?;
        Ok(())
    }
    pub(super) fn authority(&self, claim: AuthorityClaim) -> Result<Option<Id>> {
        self.get(&authority_key(claim))?.map(|v| id(&v)).transpose()
    }
    fn immutable(
        &self,
        changes: &mut BTreeMap<Vec<u8>, Option<Vec<u8>>>,
        key: Vec<u8>,
        value: Id,
    ) -> Result<()> {
        match self.get(&key)? {
            Some(old) if old != value => return Err(LedgerError::PublicStateCorrupt),
            Some(_) => (),
            None => {
                changes.insert(key, Some(value.to_vec()));
            }
        }
        Ok(())
    }
    fn authority_effect(&mut self, claim: AuthorityClaim, tx: Id) -> Result<()> {
        let mut changes = BTreeMap::new();
        self.immutable(&mut changes, authority_key(claim), tx)?;
        self.apply_rows(changes)
    }
    fn swap_effect(
        &mut self,
        escrow: Id,
        consumption: Id,
        funding: Option<Id>,
        consumed: bool,
    ) -> Result<()> {
        let mut changes = BTreeMap::new();
        self.immutable(&mut changes, tagged(b'C', escrow), consumption)?;
        self.immutable(&mut changes, tagged(b'N', consumption), escrow)?;
        if let Some(transaction) = funding {
            self.immutable(&mut changes, tagged(b'B', consumption), transaction)?;
        }
        let live = tagged(b'F', consumption);
        let old = self.get(&live)?;
        if old
            .as_ref()
            .is_some_and(|old| old.len() != 64 || old[..32] != escrow)
        {
            return Err(LedgerError::PublicStateCorrupt);
        }
        let present = old.is_some();
        let mut unresolved = self.unresolved;
        if let Some(transaction) = funding.filter(|_| !consumed && !present) {
            changes.insert(
                live,
                Some([escrow.as_slice(), transaction.as_slice()].concat()),
            );
            unresolved = unresolved.checked_add(1).ok_or(LedgerError::Arithmetic)?;
        } else if consumed && present {
            changes.insert(live, None);
            unresolved = unresolved
                .checked_sub(1)
                .ok_or(LedgerError::PublicStateCorrupt)?;
        }
        self.apply_rows(changes)?;
        self.unresolved = unresolved;
        Ok(())
    }
    pub(super) fn apply(
        &mut self,
        payments: &[VerifiedPayment],
        spends: &BTreeMap<Id, Id>,
    ) -> Result<()> {
        for payment in payments {
            if let Some(claim) = crate::authority_claim(payment) {
                self.authority_effect(claim, *payment.tx_id())?;
            }
            if let Some(cec_nam::operation::Candidate {
                body:
                    cec_nam::operation::Body {
                        kind: cec_nam::operation::Kind::Swap { statement },
                        ..
                    },
                ..
            }) = payment.nam_candidate()
            {
                let s = cec_nam::swap::Statement::decode(statement).map_err(LedgerError::Nam)?;
                self.swap_effect(
                    s.escrow.bytes(),
                    s.consumption.bytes(),
                    (s.branch == cec_nam::swap::Branch::Funding).then_some(*payment.tx_id()),
                    spends.contains_key(&s.consumption.bytes()),
                )?;
            }
        }
        // The common canonical nullifier owns discharge, including an accepted
        // atomic checkpoint containing more than one related operation.
        for nf in spends.keys() {
            if let Some(escrow) = self.get(&tagged(b'F', *nf))? {
                if escrow.len() != 64 {
                    return Err(LedgerError::PublicStateCorrupt);
                }
                self.swap_effect(id(&escrow[..32])?, *nf, None, true)?;
            }
        }
        Ok(())
    }
    pub(super) fn funding_pair(&self, escrow: Id, consumption: Id) -> Result<Option<Id>> {
        let by_escrow = self.get(&tagged(b'C', escrow))?;
        let by_consumption = self.get(&tagged(b'N', consumption))?;
        let funding = self.get(&tagged(b'B', consumption))?;
        if by_escrow.is_none() && by_consumption.is_none() && funding.is_none() {
            return Ok(None);
        }
        if by_escrow.as_deref() != Some(consumption.as_slice())
            || by_consumption.as_deref() != Some(escrow.as_slice())
        {
            return Err(LedgerError::PublicStateCorrupt);
        }
        Ok(Some(id(&funding.ok_or(LedgerError::PublicStateCorrupt)?)?))
    }
    pub(super) fn visit_unresolved(
        &self,
        visitor: &mut dyn FnMut(Id, Id) -> Result<()>,
    ) -> Result<()> {
        let mut cursor = None;
        let mut seen = 0u64;
        loop {
            let (rows, next) = {
                let mut store = self
                    .store
                    .lock()
                    .map_err(|_| LedgerError::PublicStateCorrupt)?;
                let page = storage(store.page(&self.root, b"F", cursor.as_ref(), 64))?;
                let mut rows = Vec::with_capacity(page.rows.len());
                for (key, value) in page.rows {
                    if key.len() != 33 || key[0] != b'F' {
                        return Err(LedgerError::PublicStateCorrupt);
                    }
                    let consumption = id(&key[1..])?;
                    if value.len() != 64 {
                        return Err(LedgerError::PublicStateCorrupt);
                    }
                    let escrow = id(&value[..32])?;
                    let funding = id(&value[32..])?;
                    if storage(store.get(&self.root, &tagged(b'B', consumption)))?.as_deref()
                        != Some(funding.as_slice())
                        || storage(store.get(&self.root, &tagged(b'C', escrow)))?.as_deref()
                            != Some(consumption.as_slice())
                        || storage(store.get(&self.root, &tagged(b'N', consumption)))?.as_deref()
                            != Some(escrow.as_slice())
                    {
                        return Err(LedgerError::PublicStateCorrupt);
                    }
                    rows.push((escrow, consumption));
                }
                (rows, page.next)
            };
            // No index/cache lock crosses the caller's independently checked
            // native-spend lookup or any other owning storage boundary.
            for (escrow, consumption) in rows {
                seen = seen.checked_add(1).ok_or(LedgerError::Arithmetic)?;
                visitor(escrow, consumption)?;
            }
            cursor = next;
            if cursor.is_none() {
                break;
            }
        }
        if seen != self.unresolved {
            return Err(LedgerError::PublicStateCorrupt);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Permit;
    impl page_store::PublicationPermit for Permit {
        fn materialized(&self, _: i64, _: i64) -> std::result::Result<(), ()> {
            Ok(())
        }
        fn published(self: Box<Self>) -> std::result::Result<(), ()> {
            Ok(())
        }
    }
    fn fixture() -> (std::path::PathBuf, NativeHistoryIndex) {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "cec-native-facts-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let mut store = PageStore::open(
            &path,
            [1; 32],
            page_store::Context {
                network: [2; 32],
                config: [3; 32],
                genesis: [4; 32],
                profile: [5; 32],
            },
            "cec-native-derived-history-v2",
            Coverage::Sparse,
        )
        .unwrap();
        store.set_publication_budget(Some(Arc::new(|_, _| Ok(Box::new(Permit)))));
        let root = store.empty_root();
        (
            path,
            NativeHistoryIndex {
                store: Arc::new(Mutex::new(store)),
                root,
                unresolved: 0,
                selected_height: 0,
                selected_hash: [0; 32],
            },
        )
    }
    fn ordinal(n: u64, tag: u8) -> Id {
        let mut id = [tag; 32];
        id[..8].copy_from_slice(&n.to_be_bytes());
        id
    }
    #[test]
    fn native_current_swap_debt_keeps_history_and_old_snapshot_without_history_vectors() {
        // DATA index regression. Only the production apply accepts genuine
        // VerifiedPayment effects; this test claims no native monetary validity.
        let (path, mut index) = fixture();
        index
            .swap_effect(ordinal(1, 1), ordinal(1, 2), Some(ordinal(1, 3)), false)
            .unwrap();
        let old = index.clone();
        for n in 1..=160 {
            if n > 1 {
                index
                    .swap_effect(ordinal(n, 1), ordinal(n, 2), Some(ordinal(n, 3)), false)
                    .unwrap();
            }
            assert_eq!(index.unresolved, 1);
            index
                .swap_effect(ordinal(n, 1), ordinal(n, 2), None, true)
                .unwrap();
            assert_eq!(index.unresolved, 0);
            let claim = AuthorityClaim::Issuer {
                asset: [6; 32],
                nonce: n,
            };
            index.authority_effect(claim, ordinal(n, 4)).unwrap();
        }
        let mut current = Vec::new();
        index
            .visit_unresolved(&mut |c, n| {
                current.push((c, n));
                Ok(())
            })
            .unwrap();
        assert!(current.is_empty());
        let mut retained = Vec::new();
        old.visit_unresolved(&mut |c, n| {
            retained.push((c, n));
            Ok(())
        })
        .unwrap();
        assert_eq!(retained, vec![(ordinal(1, 1), ordinal(1, 2))]);
        assert_eq!(
            index
                .authority(AuthorityClaim::Issuer {
                    asset: [6; 32],
                    nonce: 1
                })
                .unwrap(),
            Some(ordinal(1, 4))
        );
        let root = index.root.clone();
        assert!(
            index
                .swap_effect(ordinal(1, 1), ordinal(999, 2), Some(ordinal(999, 3)), false)
                .is_err()
        );
        assert!(
            index
                .swap_effect(ordinal(999, 1), ordinal(1, 2), Some(ordinal(999, 3)), false)
                .is_err()
        );
        assert!(
            index
                .swap_effect(ordinal(1, 1), ordinal(1, 2), Some(ordinal(999, 3)), false)
                .is_err()
        );
        assert!(
            index
                .authority_effect(
                    AuthorityClaim::Issuer {
                        asset: [6; 32],
                        nonce: 1
                    },
                    ordinal(999, 4)
                )
                .is_err()
        );
        assert_eq!(index.root, root);
        assert_eq!(index.unresolved, 0);
        drop(index);
        drop(old);
        std::fs::remove_dir_all(path).unwrap();
    }
    #[test]
    fn native_header_points_preserve_older_exact_hash_time_and_selection_floor() {
        let (path, mut index) = fixture();
        index
            .retain_checkpoint(0, [0; 32], BlockContext::legacy(0))
            .unwrap();
        let old = index.clone();
        for height in 1..=160 {
            let block = BlockContext {
                height,
                time: Some(ConsensusTime {
                    seconds: 100 + 12 * height as i64,
                    nanos: 124,
                }),
                engine_hash: Some(ordinal(height, 8)),
            };
            index
                .select_next(height, ordinal(height, 9), block)
                .unwrap();
        }
        assert_eq!(
            index.checkpoint(1).unwrap(),
            (
                ordinal(1, 8),
                Some(ConsensusTime {
                    seconds: 112,
                    nanos: 124
                }),
                ordinal(1, 9)
            )
        );
        assert!(old.checkpoint(1).is_err());
        assert!(index.checkpoint(161).is_err());
        assert!(index.check_head(159, ordinal(159, 9)).is_err());
        index.check_head(160, ordinal(160, 9)).unwrap();
        let root = index.root.clone();
        assert!(
            index
                .select_next(160, [5; 32], BlockContext::legacy(160))
                .is_err()
        );
        assert_eq!(index.root, root);
        drop(index);
        drop(old);
        std::fs::remove_dir_all(path).unwrap();
    }
    #[test]
    fn native_derived_point_refuses_missing_or_corrupt_selected_page() {
        use std::os::unix::fs::PermissionsExt;
        let (path, mut index) = fixture();
        let claim = AuthorityClaim::Admission { asset: [7; 32] };
        index.authority_effect(claim, [8; 32]).unwrap();
        let root: serde_json::Value = serde_json::from_slice(&index.root.encode()).unwrap();
        let file = path
            .join("objects")
            .join(root["index"]["hash"].as_str().unwrap());
        let bytes = std::fs::read(&file).unwrap();
        index.store.lock().unwrap().clear_cache();
        std::fs::remove_file(&file).unwrap();
        assert!(index.authority(claim).is_err());
        std::fs::write(&file, &bytes).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o444)).unwrap();
        index.store.lock().unwrap().clear_cache();
        assert_eq!(index.authority(claim).unwrap(), Some([8; 32]));
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::write(&file, b"corrupt").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o444)).unwrap();
        index.store.lock().unwrap().clear_cache();
        assert!(index.authority(claim).is_err());
        drop(index);
        std::fs::remove_dir_all(path).unwrap();
    }
}
