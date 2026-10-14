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
fn inspection(store: &mut WalletStore, archive: &Path) -> Result<Inspection> {
    store.audit()?;
    audit_export_engine(&mut store.engine)?;
    pndr_native::ancestry(&mut store.engine)?;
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
        rows: rows.finalize().into(),
        archive: hash.finalize().into(),
        generation: store.engine.generation(),
        row_count: count,
    })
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
