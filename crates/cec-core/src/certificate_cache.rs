//! Disposable positive certificate evidence, scoped to one authenticated roster.
use crate::{
    Id,
    certificate::{AuthorityTag, VerifiedCertificate},
    wire::Context,
};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, VecDeque},
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

const ITEMS: usize = 256;
const BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug)]
struct Entry {
    context: Context,
    raw: Vec<u8>,
    verified: VerifiedCertificate,
    bytes: usize,
}
#[derive(Debug, Default)]
struct Entries {
    map: BTreeMap<Id, Entry>,
    order: VecDeque<Id>,
    bytes: usize,
}
#[derive(Debug, Default)]
pub(crate) struct CertificateCache {
    entries: Mutex<Entries>,
    pub signatures: AtomicU64,
    pub signature_ns: AtomicU64,
    pub hits: AtomicU64,
    pub misses: AtomicU64,
    pub evictions: AtomicU64,
}
impl CertificateCache {
    pub fn key(context: &Context, authority: Option<AuthorityTag>, raw: &[u8]) -> Id {
        let mut digest = Sha256::new();
        digest.update(b"CEC-CERTIFICATE-CACHE-v1\0");
        digest.update(context.network);
        digest.update(context.config);
        digest.update(context.profile);
        if let Some(authority) = authority {
            digest.update(authority.encode());
        }
        digest.update((raw.len() as u64).to_le_bytes());
        digest.update(raw);
        digest.finalize().into()
    }
    pub fn get(&self, key: Id, context: &Context, raw: &[u8]) -> Option<VerifiedCertificate> {
        let found = self.entries.lock().ok().and_then(|entries| {
            entries
                .map
                .get(&key)
                .filter(|entry| entry.context == *context && entry.raw == raw)
                .map(|entry| entry.verified.clone())
        });
        if found.is_some() {
            self.hits.fetch_add(1, Ordering::Relaxed);
        } else {
            self.misses.fetch_add(1, Ordering::Relaxed);
        }
        found
    }
    pub fn insert(
        &self,
        key: Id,
        context: Context,
        raw: Vec<u8>,
        verified: VerifiedCertificate,
        roster_len: usize,
    ) {
        // Both retained encodings, the roster binding, and fixed entry overhead.
        let Some(bytes) = raw
            .len()
            .checked_mul(2)
            .and_then(|n| n.checked_add(roster_len.checked_mul(32)?))
            .and_then(|n| n.checked_add(256))
        else {
            return;
        };
        if bytes > BYTES {
            return;
        }
        let Ok(mut entries) = self.entries.lock() else {
            return;
        };
        if entries.map.contains_key(&key) {
            return;
        }
        while entries.map.len() >= ITEMS || entries.bytes > BYTES - bytes {
            let Some(old) = entries.order.pop_front() else {
                return;
            };
            if let Some(entry) = entries.map.remove(&old) {
                entries.bytes -= entry.bytes;
                self.evictions.fetch_add(1, Ordering::Relaxed);
            }
        }
        entries.bytes += bytes;
        entries.order.push_back(key);
        entries.map.insert(
            key,
            Entry {
                context,
                raw,
                verified,
                bytes,
            },
        );
    }
    pub fn snapshot(&self) -> serde_json::Value {
        let (items, bytes) = self
            .entries
            .lock()
            .map(|e| (e.map.len(), e.bytes))
            .unwrap_or((0, 0));
        serde_json::json!({"strict_signature_calls":self.signatures.load(Ordering::Relaxed),
            "strict_signature_ns":self.signature_ns.load(Ordering::Relaxed),
            "duration_scope":"upstream strict verifier monotonic wall nanoseconds, including failed calls",
            "positive_hits":self.hits.load(Ordering::Relaxed), "misses":self.misses.load(Ordering::Relaxed),
            "evictions":self.evictions.load(Ordering::Relaxed), "items":items,"bytes":bytes,
            "item_limit":ITEMS,"byte_limit":BYTES})
    }
}
