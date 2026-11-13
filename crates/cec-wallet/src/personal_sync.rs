//! Manual protected-file synchronization of original-wallet display records.
//! Authentication identifies a same-wallet secret holder, never a device.
use crate::native_session::{
    PersonalRecordView, PersonalRecordsView, personal_record_view, restored_personal_view,
};
use crate::personal_records::{
    MAX_SNAPSHOT_BYTES, PersonalMutation, PersonalResolution, PersonalSnapshot, PersonalStore,
    PersonalSummary, random_id,
};
use crate::wallet_recovery_package::files;
use crate::{Result, WalletError};
use cec_core::Id;
use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{path::Path, sync::Arc};
use zeroize::Zeroizing;

const MAGIC: &[u8; 8] = b"CECPSY01";
const PURPOSE: &str = "CEC-W06-PERSONAL-SYNC-FILE-v1";
const CATEGORIES: [&str; 6] = [
    "WalletLabel",
    "Contact",
    "Annotation",
    "Note",
    "Category",
    "Template",
];
/// Includes the bounded nested snapshot, small envelope and AEAD overhead.
pub const MAX_CARRIER_BYTES: usize = MAX_SNAPSHOT_BYTES + 4096;
fn guarded<T>(_: T) -> WalletError {
    WalletError::RecoveryGuarded
}
fn require(ok: bool) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(WalletError::RecoveryGuarded)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::personal_records::{Appearance, PersonalAccount, PersonalValue};
    use crate::protected_setup::{Credential, ProtectedSetup, Protection};
    struct Life;
    impl SyncLifecycle for Life {
        fn check(&self) -> Result<()> {
            Ok(())
        }
        fn publish(&self, work: &mut dyn FnMut() -> Result<()>) -> Result<()> {
            work()
        }
        fn cached(&self, work: &mut dyn FnMut() -> Result<()>) -> Result<()> {
            work()
        }
    }
    fn current() -> Credential<'static> {
        Credential::Password {
            slot: [1; 16],
            password: b"S08 disposable unit custody",
        }
    }
    fn seal_body(sync: &PersonalSync, body: &serde_json::Value) -> Vec<u8> {
        let key = sync.store.sync_key();
        let cipher = XChaCha20Poly1305::new_from_slice(key.as_ref()).unwrap();
        let nonce = [71; 24];
        let bytes = Zeroizing::new(serde_json::to_vec(body).unwrap());
        let ciphertext = cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &bytes,
                    aad: MAGIC,
                },
            )
            .unwrap();
        [MAGIC.as_slice(), &nonce, &ciphertext].concat()
    }
    #[test]
    fn authenticated_carrier_policy_context_and_receipt_refusals() {
        let root = std::env::temp_dir().join(format!(
            "cec-s08-carrier-{}",
            hex::encode(random_id().unwrap())
        ));
        crate::secret_store::create_private_dir(&root).unwrap();
        let directory = root.join("custody");
        let mut custody = ProtectedSetup::create(
            &directory,
            [8; 32],
            Protection::Password {
                slot: [1; 16],
                password: b"S08 disposable unit custody",
            },
            [9; 32],
            [3; 32],
            "catalog",
        )
        .unwrap();
        let allocation = custody.allocate_initial_catalog(current()).unwrap();
        let store = custody.open_personal_records(current()).unwrap();
        let sync = PersonalSync::new(store, Arc::new(Life)).unwrap();
        let empty = sync.store.snapshot(|| Ok(())).unwrap();
        let raw = sync
            .seal([40; 32], empty.sync_projection().unwrap())
            .unwrap();
        let envelope = sync.open(&raw).unwrap();
        let body = serde_json::to_value(&envelope).unwrap();
        for field in ["purpose", "version", "categories"] {
            let mut bad = body.clone();
            match field {
                "purpose" => bad[field] = "CEC-W10-ENROLLMENT".into(),
                "version" => bad[field] = 999.into(),
                _ => bad[field][0] = "Preference".into(),
            }
            assert!(sync.open(&seal_body(&sync, &bad)).is_err());
        }
        let mut bad = body.clone();
        bad["snapshot"]["scope"]["root_ref"] = serde_json::to_value([10u8; 32]).unwrap();
        assert!(sync.open(&seal_body(&sync, &bad)).is_err());
        // A genuine authenticated same-group wrapper cannot transport a local
        // Preference, even when it is only an ancestor of a deletion.
        let preference = empty
            .successor(&PersonalMutation {
                request_id: [41; 32],
                record_id: [42; 32],
                expected_parent: None,
                value: Some(PersonalValue::Preference {
                    appearance: Appearance::Dark,
                }),
            })
            .unwrap();
        let deleted = preference
            .successor(&PersonalMutation {
                request_id: [43; 32],
                record_id: [42; 32],
                expected_parent: Some(preference.records()[0].revision),
                value: None,
            })
            .unwrap();
        for snapshot in [preference, deleted] {
            let mut bad = body.clone();
            bad["snapshot"] = serde_json::to_value(&snapshot).unwrap();
            assert!(sync.open(&seal_body(&sync, &bad)).is_err());
        }
        // Structurally valid authenticated receipt data is still not local
        // Catalog authority. The protected store owns this distinct boundary.
        let forged = empty
            .successor(&PersonalMutation {
                request_id: [44; 32],
                record_id: [45; 32],
                expected_parent: None,
                value: Some(PersonalValue::Note {
                    account: Some(PersonalAccount::Derived {
                        allocation,
                        identity: cec_wallet_catalog::ImportedIdentity {
                            owner: [1; 32],
                            network: [2; 32],
                            configuration: [3; 32],
                            profile: [4; 32],
                            genesis: [5; 32],
                        },
                    }),
                    text: "receipt-canary".into(),
                    categories: vec![],
                }),
            })
            .unwrap();
        let forged_raw = sync
            .seal([46; 32], forged.sync_projection().unwrap())
            .unwrap();
        let opened = sync.open(&forged_raw).unwrap();
        assert!(
            sync.store
                .prepare_merge(
                    &opened.snapshot,
                    opened.bundle_id,
                    Sha256::digest(&forged_raw).into(),
                    || Ok(())
                )
                .is_err()
        );
        assert_eq!(sync.store.snapshot(|| Ok(())).unwrap(), empty);
        let mut unknown = body.clone();
        unknown["snapshot"]["version"] = 1.into();
        assert!(sync.open(&seal_body(&sync, &unknown)).is_err());
        let mut changed = raw.to_vec();
        changed[48] ^= 1;
        assert!(sync.open(&changed).is_err());
        assert!(sync.open(&raw[..raw.len() - 1]).is_err());
        let mut trailing = raw.to_vec();
        trailing.push(0);
        assert!(sync.open(&trailing).is_err());
        assert!(sync.open(&vec![0; MAX_CARRIER_BYTES + 1]).is_err());
        assert!(!format!("{:?}", sync).contains("receipt-canary"));
        std::fs::remove_dir_all(root).unwrap();
    }
}

/// The owning native boundary holds its lifecycle lock through publication.
pub(crate) trait SyncLifecycle: Send + Sync {
    fn check(&self) -> Result<()>;
    fn publish(&self, work: &mut dyn FnMut() -> Result<()>) -> Result<()>;
    /// Pure rendering: no CURRENT poll, KDF, helper or file access.
    fn cached(&self, work: &mut dyn FnMut() -> Result<()>) -> Result<()>;
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    purpose: String,
    version: u16,
    categories: [String; 6],
    bundle_id: Id,
    snapshot: PersonalSnapshot,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyncFileSummary {
    pub bundle_id: Id,
    pub digest: Id,
    pub bytes: u64,
}
/// Authorized detailed acquisition. Routine status should use summary counts.
#[derive(Clone)]
pub struct SyncView {
    pub summary: PersonalSummary,
    pub records: PersonalRecordsView,
    pub conflicts: Vec<PersonalConflictView>,
}
/// Detailed conflict alternatives use the same flattened personal view allowlist.
#[derive(Clone, PartialEq, Eq)]
pub struct PersonalConflictView {
    pub record_id: Id,
    pub heads: Vec<PersonalRecordView>,
}
/// Authenticated file plus exact destination cut, bound to one live endpoint.
pub struct SyncPreview {
    endpoint: Id,
    base: PersonalSnapshot,
    candidate: PersonalSnapshot,
    file: SyncFileSummary,
}
impl SyncPreview {
    pub fn file(&self) -> &SyncFileSummary {
        &self.file
    }
    pub fn summary(&self) -> PersonalSummary {
        self.candidate.summary()
    }
    pub fn conflicts(&self) -> usize {
        self.candidate.conflicts().len()
    }
}

/// Opaque original-custody capability, issued only after explicit local consent.
/// Enrollment is session local and is never restored by a backup.
pub struct PersonalSync {
    store: PersonalStore,
    life: Arc<dyn SyncLifecycle>,
    endpoint: Id,
    cached: Option<SyncView>,
}
macro_rules! redacted {
    ($($t:ty),*) => {$(impl std::fmt::Debug for $t {
        fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result {
            f.write_str(concat!(stringify!($t), "([REDACTED])"))
        }
    })*};
}
redacted!(PersonalSync, SyncPreview, SyncView, PersonalConflictView);

impl PersonalSync {
    pub(crate) fn new(store: PersonalStore, life: Arc<dyn SyncLifecycle>) -> Result<Self> {
        life.check()?;
        store.validate_open(&|| life.check())?;
        Ok(Self {
            store: store.with_sync_lifecycle(life.clone()),
            life,
            endpoint: random_id()?,
            cached: None,
        })
    }
    fn view(snapshot: &PersonalSnapshot) -> SyncView {
        SyncView {
            summary: snapshot.summary(),
            records: restored_personal_view(snapshot),
            conflicts: snapshot
                .conflicts()
                .into_iter()
                .map(|c| PersonalConflictView {
                    record_id: c.record_id,
                    heads: c.heads.into_iter().map(personal_record_view).collect(),
                })
                .collect(),
        }
    }
    fn publish_view(&mut self, snapshot: &PersonalSnapshot) -> Result<SyncView> {
        let view = Self::view(snapshot);
        let life = self.life.clone();
        life.publish(&mut || {
            self.cached = Some(view.clone());
            Ok(())
        })?;
        Ok(view)
    }
    /// Explicit acquisition polls authenticated CURRENT and reads protected data.
    pub fn acquire(&mut self) -> Result<SyncView> {
        let snapshot = self.store.snapshot(|| self.life.check())?;
        self.publish_view(&snapshot)
    }
    /// Pure cached display. The host must explicitly acquire/sample CURRENT and
    /// conceal its own copied details after Lock; external changes are not polled.
    pub fn cached(&self) -> Result<Option<SyncView>> {
        let mut result = None;
        self.life.cached(&mut || {
            result = Some(self.cached.clone());
            Ok(())
        })?;
        Ok(result.flatten())
    }
    pub fn mutate(&mut self, mutation: &PersonalMutation) -> Result<SyncView> {
        let snapshot = self.store.mutate(mutation, || self.life.check())?;
        self.publish_view(&snapshot)
    }
    /// Deliberate resolution binds every currently observed competing head.
    pub fn resolve(&mut self, resolution: &PersonalResolution) -> Result<SyncView> {
        let snapshot = self.store.resolve(resolution, || self.life.check())?;
        self.publish_view(&snapshot)
    }
    fn seal(&self, bundle_id: Id, snapshot: PersonalSnapshot) -> Result<Zeroizing<Vec<u8>>> {
        require(bundle_id != [0; 32])?;
        snapshot.validate_sync()?;
        let body = Zeroizing::new(
            serde_json::to_vec(&Envelope {
                purpose: PURPOSE.into(),
                version: 1,
                categories: CATEGORIES.map(String::from),
                bundle_id,
                snapshot,
            })
            .map_err(guarded)?,
        );
        require(body.len() <= MAX_CARRIER_BYTES - 48)?;
        let mut nonce = [0; 24];
        OsRng
            .try_fill_bytes(&mut nonce)
            .map_err(|_| WalletError::Entropy)?;
        let key = self.store.sync_key();
        let cipher = XChaCha20Poly1305::new_from_slice(key.as_ref()).map_err(guarded)?;
        let encrypted = cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &body,
                    aad: MAGIC,
                },
            )
            .map_err(guarded)?;
        let mut raw = Zeroizing::new(Vec::with_capacity(32 + encrypted.len()));
        raw.extend_from_slice(MAGIC);
        raw.extend_from_slice(&nonce);
        raw.extend_from_slice(&encrypted);
        require(raw.len() <= MAX_CARRIER_BYTES)?;
        Ok(raw)
    }
    fn open(&self, raw: &[u8]) -> Result<Envelope> {
        require(raw.len() >= 48 && raw.len() <= MAX_CARRIER_BYTES && &raw[..8] == MAGIC)?;
        let key = self.store.sync_key();
        let cipher = XChaCha20Poly1305::new_from_slice(key.as_ref()).map_err(guarded)?;
        let body = Zeroizing::new(
            cipher
                .decrypt(
                    XNonce::from_slice(&raw[8..32]),
                    Payload {
                        msg: &raw[32..],
                        aad: MAGIC,
                    },
                )
                .map_err(guarded)?,
        );
        let envelope: Envelope = serde_json::from_slice(&body).map_err(guarded)?;
        require(
            envelope.purpose == PURPOSE
                && envelope.version == 1
                && envelope.categories == CATEGORIES.map(String::from)
                && envelope.bundle_id != [0; 32]
                && envelope.snapshot.scope() == self.store.scope(),
        )?;
        envelope.snapshot.validate_sync()?;
        Ok(envelope)
    }
    /// Retains original encrypted bytes before publishing a saved file. A retry
    /// with the same ID always uses those bytes, even after subsequent edits.
    pub fn export_file(&mut self, bundle_id: Id, path: &Path) -> Result<SyncFileSummary> {
        self.life.check()?;
        require(bundle_id != [0; 32])?;
        let raw = if let Some(raw) = self.store.retained_export(bundle_id)? {
            raw
        } else {
            let snapshot = self
                .store
                .snapshot(|| self.life.check())?
                .sync_projection()?;
            self.seal(bundle_id, snapshot)?
        };
        let raw = self
            .store
            .retain_export(bundle_id, &raw, || self.life.check())?;
        let envelope = self.open(&raw)?;
        require(envelope.bundle_id == bundle_id)?;
        let summary = SyncFileSummary {
            bundle_id,
            digest: Sha256::digest(&raw).into(),
            bytes: raw.len() as u64,
        };
        self.life.publish(&mut || {
            if files::exists(path)? {
                require(files::read(path, MAX_CARRIER_BYTES)?.as_slice() == raw.as_slice())?;
            } else {
                files::publish_new(path, &raw)?;
            }
            require(files::read(path, MAX_CARRIER_BYTES)?.as_slice() == raw.as_slice())
        })?;
        Ok(summary)
    }
    pub fn retry_export(&mut self, bundle_id: Id, path: &Path) -> Result<SyncFileSummary> {
        self.life.check()?;
        require(self.store.retained_export(bundle_id)?.is_some())?;
        self.export_file(bundle_id, path)
    }
    pub fn preview_file(&self, path: &Path) -> Result<SyncPreview> {
        self.life.check()?;
        let raw = files::read(path, MAX_CARRIER_BYTES)?;
        let envelope = self.open(&raw)?;
        let digest = Sha256::digest(&raw).into();
        let (base, candidate) =
            self.store
                .prepare_merge(&envelope.snapshot, envelope.bundle_id, digest, || {
                    self.life.check()
                })?;
        let mut result = None;
        self.life.publish(&mut || {
            result = Some(SyncPreview {
                endpoint: self.endpoint,
                base: base.clone(),
                candidate: candidate.clone(),
                file: SyncFileSummary {
                    bundle_id: envelope.bundle_id,
                    digest,
                    bytes: raw.len() as u64,
                },
            });
            Ok(())
        })?;
        result.ok_or(WalletError::RecoveryGuarded)
    }
    /// Select only the approved destination cut or reconcile its exact original.
    /// File edits after preview cannot change the retained authenticated action.
    pub fn apply(&mut self, preview: &SyncPreview) -> Result<SyncView> {
        self.life.check()?;
        require(preview.endpoint == self.endpoint)?;
        let snapshot = self
            .store
            .select_merge(&preview.base, &preview.candidate, || self.life.check())?;
        self.publish_view(&snapshot)
    }
}
