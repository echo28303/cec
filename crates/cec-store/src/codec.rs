//! Versioned bounded private persistence encoding, not a consensus wire format.
use crate::{COLUMN_FAMILIES, StoreError};
use cec_core::{Id, wire::Reader};
use sha2::{Digest, Sha256};
use std::sync::Arc;

#[cfg(test)]
thread_local! {
    pub(crate) static RECORD_DECODES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

pub(crate) const MAX_RECORD_BYTES: usize = 64 * 1024 * 1024;
pub(crate) const MAX_BATCH_ITEMS: usize = 1_000_000;
const _: () =
    assert!(MAX_RECORD_BYTES == cec_core::pndr_dpos_b10_p6_binding::MAX_JOURNAL_RECORD_BYTES);
const _: () =
    assert!(MAX_BATCH_ITEMS == cec_core::pndr_dpos_b10_p6_binding::MAX_JOURNAL_BATCH_ITEMS);
pub(crate) const LOG_PREFIX: &[u8] = b"event/";
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Record {
    pub family: u8,
    pub key: Vec<u8>,
    pub value: Vec<u8>,
}
impl Record {
    pub fn new(family: &str, key: impl Into<Vec<u8>>, value: impl Into<Vec<u8>>) -> Self {
        let family = COLUMN_FAMILIES
            .iter()
            .position(|x| *x == family)
            .expect("internal column family name") as u8;
        Self {
            family,
            key: key.into(),
            value: value.into(),
        }
    }
    pub fn family(&self) -> Result<&'static str, StoreError> {
        COLUMN_FAMILIES
            .get(self.family as usize)
            .copied()
            .ok_or(StoreError::Integrity)
    }
}
pub(crate) fn bytes(out: &mut Vec<u8>, value: &[u8]) -> Result<(), StoreError> {
    if value.len() > MAX_RECORD_BYTES {
        return Err(StoreError::Limit);
    }
    out.extend(
        u32::try_from(value.len())
            .map_err(|_| StoreError::Limit)?
            .to_le_bytes(),
    );
    out.extend(value);
    if out.len() > MAX_RECORD_BYTES {
        return Err(StoreError::Limit);
    }
    Ok(())
}
pub(crate) fn encode_records(records: &[Record]) -> Result<Vec<u8>, StoreError> {
    if records.len() > MAX_BATCH_ITEMS {
        return Err(StoreError::Limit);
    }
    let mut out = vec![1];
    out.extend(
        u32::try_from(records.len())
            .map_err(|_| StoreError::Limit)?
            .to_le_bytes(),
    );
    for r in records {
        r.family()?;
        out.push(r.family);
        bytes(&mut out, &r.key)?;
        bytes(&mut out, &r.value)?;
    }
    Ok(out)
}

/// Exact encoded length with the same validation order as `encode_records`.
/// In particular, a key that exceeds the aggregate limit wins over the value
/// or a later record's invalid family.
pub(crate) fn encoded_records_len(records: &[Record]) -> Result<usize, StoreError> {
    if records.len() > MAX_BATCH_ITEMS {
        return Err(StoreError::Limit);
    }
    u32::try_from(records.len()).map_err(|_| StoreError::Limit)?;
    let mut length = 5usize;
    for record in records {
        record.family()?;
        length = length.checked_add(1).ok_or(StoreError::Limit)?;
        for value in [&record.key, &record.value] {
            if value.len() > MAX_RECORD_BYTES {
                return Err(StoreError::Limit);
            }
            u32::try_from(value.len()).map_err(|_| StoreError::Limit)?;
            length = length
                .checked_add(4)
                .and_then(|n| n.checked_add(value.len()))
                .filter(|n| *n <= MAX_RECORD_BYTES)
                .ok_or(StoreError::Limit)?;
        }
    }
    Ok(length)
}

/// A finalized record list and its checked size. No mutable access is exposed,
/// so quota and completion-credit calculations refer to these exact records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CheckedRecords {
    records: Arc<[Record]>,
    encoded_len: u64,
}
impl CheckedRecords {
    pub(crate) fn new(records: Vec<Record>) -> Result<Self, StoreError> {
        let encoded_len =
            u64::try_from(encoded_records_len(&records)?).map_err(|_| StoreError::Limit)?;
        Ok(Self {
            records: records.into(),
            encoded_len,
        })
    }
    pub(crate) fn records(&self) -> &[Record] {
        &self.records
    }
    pub(crate) fn encoded_len(&self) -> u64 {
        self.encoded_len
    }
}
pub(crate) fn decode_records(raw: &[u8]) -> Result<Vec<Record>, StoreError> {
    #[cfg(test)]
    RECORD_DECODES.with(|count| count.set(count.get() + 1));
    let mut r = Reader::new(raw, MAX_RECORD_BYTES)?;
    if r.u8()? != 1 {
        return Err(StoreError::Integrity);
    }
    let count = r.u32()? as usize;
    if count > MAX_BATCH_ITEMS || count > raw.len() / 9 {
        return Err(StoreError::Limit);
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let item = Record {
            family: r.u8()?,
            key: r.bytes(MAX_RECORD_BYTES)?.to_vec(),
            value: r.bytes(MAX_RECORD_BYTES)?.to_vec(),
        };
        item.family()?;
        out.push(item);
    }
    r.finish()?;
    Ok(out)
}
pub(crate) fn digest(domain: &[u8], fields: &[&[u8]]) -> Id {
    let mut h = Sha256::new();
    h.update(domain);
    for f in fields {
        h.update((f.len() as u64).to_le_bytes());
        h.update(f);
    }
    h.finalize().into()
}
pub(crate) fn event_key(seq: u64) -> Vec<u8> {
    let mut key = LOG_PREFIX.to_vec();
    key.extend(seq.to_be_bytes());
    key
}

#[cfg(test)]
mod length_tests;
