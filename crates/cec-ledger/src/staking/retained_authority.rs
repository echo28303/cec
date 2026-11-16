//! Exact sparse authority-history DATA. Canonical genesis replay still owns
//! semantic authority; selecting a page root alone grants no signing authority.
use super::*;
use crate::page_store::{self, Budget, Change, Coverage, PageStore, Root};
use std::{
    path::Path,
    sync::{Arc, Mutex},
};

const NAMESPACE: &str = "staking-authority-a1";
const MAX_BYTES: usize = 2 + 32 * 72;
const FLOOR_READS: u64 = 34;

#[derive(Clone)]
pub(super) struct RetainedAuthorityHistory {
    store: Arc<Mutex<PageStore>>,
    root: Root,
    first: u64,
}
impl PartialEq for RetainedAuthorityHistory {
    fn eq(&self, other: &Self) -> bool {
        self.first == other.first && self.root == other.root
    }
}
impl Eq for RetainedAuthorityHistory {}
fn storage<T>(value: page_store::Result<T>) -> Result<T> {
    value.map_err(|_| Reject::State)
}
impl RetainedAuthorityHistory {
    pub(super) fn open(
        directory: &Path,
        store_id: Id,
        context: page_store::Context,
        initial_height: u64,
        selected: Option<&[u8]>,
    ) -> Result<Self> {
        if initial_height == 0 {
            return Err(Reject::Context);
        }
        let mut store = storage(PageStore::open(
            directory,
            store_id,
            context,
            NAMESPACE,
            Coverage::Sparse,
        ))?;
        let root = match selected {
            Some(raw) => storage(Root::decode(raw))?,
            None => store.empty_root(),
        };
        // Authenticate the selected root/context even below its minimum. The
        // owning complete replay, rather than this open, checks all vectors.
        if storage(store.floor_bounded(&root, &(initial_height - 1).to_be_bytes(), FLOOR_READS))?
            .0
            .is_some()
        {
            return Err(Reject::Context);
        }
        Ok(Self {
            store: Arc::new(Mutex::new(store)),
            root,
            first: initial_height,
        })
    }
    pub(super) fn put(&mut self, height: u64, powers: &[Power]) -> Result<()> {
        if height < self.first {
            return Err(Reject::Context);
        }
        let raw = encode_powers(powers)?;
        let next = storage(self.store.lock().map_err(|_| Reject::State)?.apply(
            &self.root,
            &[Change::Put(height.to_be_bytes().to_vec(), raw)],
            Budget {
                changes: 1,
                new_bytes: 1024 * 1024,
                object_reads: 8192,
                object_writes: 8192,
            },
        ))?;
        self.root = next;
        Ok(())
    }
    pub(super) fn floor(&self, height: u64) -> Result<Option<(u64, Vec<Power>)>> {
        let (row, _) = storage(self.store.lock().map_err(|_| Reject::State)?.floor_bounded(
            &self.root,
            &height.to_be_bytes(),
            FLOOR_READS,
        ))?;
        row.map(|(key, raw)| {
            let selected = u64::from_be_bytes(key.try_into().map_err(|_| Reject::Encoding)?);
            if selected < self.first || selected > height {
                return Err(Reject::Context);
            }
            Ok((selected, decode_powers(&raw)?))
        })
        .transpose()
    }
    pub(super) fn encoded_root(&self) -> Vec<u8> {
        self.root.encode()
    }
    pub(super) fn root_identity(&self) -> Id {
        self.root.commitment()
    }
    pub(super) fn set_publication_budget(
        &self,
        budget: Option<page_store::PublicationBudget>,
    ) -> Result<()> {
        self.store
            .lock()
            .map_err(|_| Reject::State)?
            .set_publication_budget(budget);
        Ok(())
    }
}
fn encode_powers(powers: &[Power]) -> Result<Vec<u8>> {
    if powers.len() > 32 {
        return Err(Reject::Bounds);
    }
    if !powers.is_empty() {
        registry::validate(powers)?;
    }
    let mut raw = Vec::with_capacity(2 + powers.len() * 72);
    raw.extend((powers.len() as u16).to_le_bytes());
    for p in powers {
        raw.extend(p.pool);
        raw.extend(p.consensus);
        raw.extend(p.power.to_le_bytes());
    }
    Ok(raw)
}
fn decode_powers(raw: &[u8]) -> Result<Vec<Power>> {
    if raw.len() < 2 || raw.len() > MAX_BYTES {
        return Err(Reject::Encoding);
    }
    let count = usize::from(u16::from_le_bytes(
        raw[..2].try_into().map_err(|_| Reject::Encoding)?,
    ));
    if count > 32 || raw.len() != 2 + count * 72 {
        return Err(Reject::Encoding);
    }
    let mut powers = Vec::with_capacity(count);
    for row in raw[2..].chunks_exact(72) {
        powers.push(Power {
            pool: row[..32].try_into().map_err(|_| Reject::Encoding)?,
            consensus: row[32..64].try_into().map_err(|_| Reject::Encoding)?,
            power: u64::from_le_bytes(row[64..].try_into().map_err(|_| Reject::Encoding)?),
        });
    }
    if !powers.is_empty() {
        registry::validate(&powers)?;
    }
    Ok(powers)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn retained_authority_floor_reopen_and_predecessor_are_exact() {
        let directory = std::env::temp_dir().join(format!(
            "cec-a1-authority-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let context = page_store::Context {
            network: [1; 32],
            config: [2; 32],
            genesis: [3; 32],
            profile: [4; 32],
        };
        let mut history =
            RetainedAuthorityHistory::open(&directory, [5; 32], context, 1, None).unwrap();
        let powers = vec![Power {
            pool: [6; 32],
            consensus: [7; 32],
            power: 20,
        }];
        assert_eq!(history.floor(0).unwrap(), None);
        history.put(1, &powers).unwrap();
        history.put(6, &powers).unwrap();
        let predecessor = history.clone();
        let raw = history.encoded_root();
        history.put(11, &[]).unwrap();
        assert_eq!(predecessor.floor(99).unwrap(), Some((6, powers.clone())));
        assert_ne!(predecessor.root_identity(), history.root_identity());
        assert_eq!(history.floor(10).unwrap(), Some((6, powers.clone())));
        assert_eq!(history.floor(11).unwrap(), Some((11, vec![])));
        let reopened =
            RetainedAuthorityHistory::open(&directory, [5; 32], context, 1, Some(&raw)).unwrap();
        assert_eq!(reopened.floor(u64::MAX).unwrap(), Some((6, powers)));
        assert!(
            RetainedAuthorityHistory::open(&directory, [8; 32], context, 1, Some(&raw)).is_err()
        );
        let mut crossed = context;
        crossed.profile[0] ^= 1;
        assert!(
            RetainedAuthorityHistory::open(&directory, [5; 32], crossed, 1, Some(&raw)).is_err()
        );
        assert!(
            RetainedAuthorityHistory::open(&directory, [5; 32], context, 2, Some(&raw)).is_err()
        );
        assert!(history.put(0, &[]).is_err());
        let mut bad = encode_powers(&[]).unwrap();
        bad.push(0);
        assert!(decode_powers(&bad).is_err());
        drop(reopened);
        drop(predecessor);
        drop(history);
        std::fs::remove_dir_all(directory).unwrap();
    }
}
