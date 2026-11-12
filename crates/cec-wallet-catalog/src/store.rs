use crate::{
    Account, Command, Coverage, Error, Expectation, ImportCommand, ImportReceipt, ImportedIdentity,
    Receipt, Result, Scope, StorageKey,
    envelope::{self, Kind},
    files::{self, Lease, SELECTED},
    model::{self, Body, CheckedCapture, Stored},
};
use sha2::{Digest, Sha256};
use std::{cell::Cell, fs, path::Path};

/// An exclusive retained operational catalog. No root/leaf or owner store enters
/// this API. Drop releases the stable lock, including a poisoned handle's lease.
pub struct Catalog {
    pub(crate) lease: Lease,
    pub(crate) key: StorageKey,
    pub(crate) stored: Stored,
    pub(crate) selected_digest: [u8; 32],
    pub(crate) poisoned: Cell<bool>,
    pub(crate) lineage: Option<crate::lineage::Lineage>,
}

impl Catalog {
    /// Trusted creation for a genuinely NEW wallet/root association, in an absent
    /// directory. Assigning another ID to an already-used root is not fresh
    /// creation. This caller obligation cannot be verified from opaque RootRef.
    /// Never use this as a missing-store or old-checkpoint recovery fallback.
    pub fn create_new(path: &Path, key: StorageKey, scope: Scope) -> Result<Self> {
        let stored = Stored {
            body: Body::new(scope),
            checked: None,
        };
        stored.validate()?;
        let bytes = envelope::seal(&key, scope, Kind::Live, &model::encode(&stored)?)?;
        let lease = Lease::acquire(path, true)?;
        files::publish(&lease.path.join(SELECTED), &bytes, false)?;
        Ok(Self {
            lease,
            key,
            stored,
            selected_digest: digest(&bytes),
            poisoned: Cell::new(false),
            lineage: None,
        })
    }

    /// Reopen the original retained store, with independent scope and optional
    /// independently retained freshness floor. Authentication AND file/parent
    /// re-sync succeed before any usable catalog or recovered receipt is exposed.
    pub fn open(
        path: &Path,
        key: StorageKey,
        scope: Scope,
        expected: Option<&Expectation>,
    ) -> Result<Self> {
        let lease = Lease::acquire(path, false)?;
        let bytes = files::read(&lease.path.join(SELECTED))?;
        let plaintext = envelope::open(&key, scope, Kind::Live, &bytes)?;
        let stored: Stored = model::decode(&plaintext)?;
        stored.validate()?;
        check_scope(&stored.body, scope, expected)?;
        lease.resync(&bytes)?;
        let lineage = crate::lineage::read_lineage(&lease, &key, scope, true)?;
        Ok(Self {
            lease,
            key,
            stored,
            selected_digest: digest(&bytes),
            poisoned: Cell::new(false),
            lineage,
        })
    }

    pub fn identity(&self) -> Result<Expectation> {
        self.check_current()?;
        self.stored.body.identity()
    }

    /// Explicit records include empty and archived accounts; no balance/gap scan.
    pub fn accounts(&self) -> Result<&[Account]> {
        self.check_current()?;
        Ok(self.stored.body.accounts())
    }

    /// Immutable imported origins authenticated by the same replay as derived
    /// rows. They contain no secret material and grant no active capability.
    pub fn imports(&self) -> Result<&[ImportReceipt]> {
        self.check_current()?;
        Ok(self.stored.body.imports())
    }

    pub fn lookup_import_request(&self, request_id: [u8; 32]) -> Result<Option<&ImportReceipt>> {
        self.check_current()?;
        Ok(self.stored.body.lookup_import_request(&request_id))
    }

    pub fn import_receipt(&self, identity: &ImportedIdentity) -> Result<Option<&ImportReceipt>> {
        self.check_current()?;
        self.stored.body.import_receipt(identity)
    }

    /// Check the exact candidate against the retained model and storage bounds
    /// before the native coordinator reserves an import or writes material.
    /// The same lease must remain held through the later durable commit.
    pub fn validate_import(&self, command: &ImportCommand) -> Result<()> {
        self.check_current()?;
        let (body, _) = self.stored.body.apply_import(command)?;
        let candidate = Stored {
            body,
            checked: self.stored.checked.clone(),
        };
        candidate.validate()?;
        model::encode(&candidate)?;
        Ok(())
    }

    /// Commit metadata only after the native coordinator has authenticated and
    /// durably saved the exact protected material, verified fresh approval and
    /// excluded collision with locally derived financial owners. On uncertainty
    /// reopen and reconcile the original request; never publish replacement
    /// authority. A duplicate returns the original material reference unchanged.
    pub fn execute_import(&mut self, command: &ImportCommand) -> Result<ImportReceipt> {
        self.check_current()?;
        let (body, receipt) = self.stored.body.apply_import(command)?;
        if body != self.stored.body {
            self.require_local_mutation()?;
            self.commit(Stored {
                body,
                checked: self.stored.checked.clone(),
            })?;
        }
        Ok(receipt)
    }

    /// Borrow the authenticated original allocation for a retained account.
    /// No reconciliation, mutation, index guessing or authority promotion.
    pub fn recovery_allocation(
        &self,
        path: cec_wallet_keys::DerivationPath,
    ) -> Result<Option<&Receipt>> {
        self.check_current()?;
        Ok(self.stored.body.allocation_receipt(path))
    }
    pub fn lookup_request(&self, request_id: [u8; 32]) -> Result<Option<&Receipt>> {
        self.check_current()?;
        Ok(self.stored.body.lookup_request(&request_id))
    }

    /// Exact accepted retries precede CAS checks and never reapply lifecycle
    /// changes. New results return only after selected file + directory durability.
    pub fn execute(&mut self, command: &Command) -> Result<Receipt> {
        self.check_current()?;
        let (body, receipt) = self.stored.body.apply(command)?;
        if body != self.stored.body {
            self.require_local_mutation()?;
            let next = Stored {
                body,
                checked: self.stored.checked.clone(),
            };
            self.commit(next)?;
        }
        Ok(receipt)
    }

    pub fn coverage(&self) -> Result<Coverage> {
        self.check_current()?;
        Ok(self.stored.coverage())
    }

    /// Capture authenticated checkpoint bytes under this handle's existing
    /// exclusive lease without publishing a checkpoint or changing live checked
    /// coverage. The aggregate owner must save, reopen and validate its package
    /// before claiming checked recovery; this seam grants no allocator authority.
    pub fn capture_checkpoint_bytes(&self) -> Result<Vec<u8>> {
        self.check_current()?;
        let identity = self.stored.body.identity()?;
        let raw = model::encode(&self.stored.body)?;
        let bytes = envelope::seal(&self.key, identity.scope, Kind::Checkpoint, &raw)?;
        let snapshot =
            ImportedSnapshot::from_bytes(&bytes, &self.key, identity.scope, Some(&identity))?;
        if snapshot.body != self.stored.body {
            return Err(Error::Conflict);
        }
        self.check_current()?;
        Ok(bytes)
    }

    /// Opaque source pin for an aggregate's before/after publication checks.
    /// Identical bytes substituted at another inode are a different capture.
    pub fn capture_source_binding(&self) -> Result<[u8; 32]> {
        use std::os::unix::fs::MetadataExt;
        self.check_current()?;
        let metadata =
            fs::symlink_metadata(self.lease.path.join(SELECTED)).map_err(|_| Error::Io)?;
        let mut hash = Sha256::new();
        hash.update(b"CEC-W05-CATALOG-CAPTURE-SOURCE-v1\0");
        hash.update(metadata.dev().to_be_bytes());
        hash.update(metadata.ino().to_be_bytes());
        hash.update(metadata.len().to_be_bytes());
        hash.update(self.selected_digest);
        self.check_current()?;
        Ok(hash.finalize().into())
    }

    /// Save encrypted metadata to an owner-private destination, reopen and
    /// authenticate exact canonical bytes, THEN durably record checked coverage.
    /// Existing destinations accept only the identical body, never overwrite.
    /// The caller supplies/retains the independent developer key elsewhere.
    pub fn checkpoint(&mut self, destination: &Path) -> Result<Coverage> {
        self.check_current()?;
        let captured_identity = self.stored.body.identity()?;
        let raw = model::encode(&self.stored.body)?;
        files::private_dir(destination.parent().ok_or(Error::Permissions)?)?;
        match fs::symlink_metadata(destination) {
            Ok(_) => {} // checked private reader below rejects symlinks/nonfiles
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let ciphertext =
                    envelope::seal(&self.key, captured_identity.scope, Kind::Checkpoint, &raw)?;
                if let Err(e) = files::publish(destination, &ciphertext, false) {
                    if e == Error::Uncertain {
                        self.poisoned.set(true);
                    }
                    return Err(e);
                }
            }
            Err(_) => return Err(Error::Io),
        }
        #[cfg(test)]
        crate::fault::hit(crate::fault::Point::CheckpointReadback)?;
        let saved = files::read(destination)?;
        let decoded = envelope::open(&self.key, captured_identity.scope, Kind::Checkpoint, &saved)?;
        let checked: Body = model::decode(&decoded)?;
        checked.validate()?;
        if decoded.as_slice() != raw.as_slice() {
            return Err(Error::Conflict);
        }
        // Also on an exact destination retry: a prior process may have stopped
        // between selection and directory sync. Reading alone is not durability.
        files::resync(destination, &saved)?;
        self.check_current()?;
        let capture = CheckedCapture::from_verified_body(&checked)?;
        let next = self.stored.complete_capture(capture, &captured_identity)?;
        if next != self.stored {
            #[cfg(test)]
            crate::fault::hit(crate::fault::Point::ReceiptPublish)?;
            self.commit(next)?;
        }
        Ok(self.stored.coverage())
    }

    pub(crate) fn check_current(&self) -> Result<()> {
        if self.poisoned.get() {
            return Err(Error::Poisoned);
        }
        let check = (|| {
            self.lease.check()?;
            crate::lineage::check_lineage(self)?;
            if digest(&files::read(&self.lease.path.join(SELECTED))?) != self.selected_digest {
                return Err(Error::Conflict);
            }
            Ok(())
        })();
        if check.is_err() {
            self.poisoned.set(true);
        }
        check
    }

    fn require_local_mutation(&self) -> Result<()> {
        if self.lineage.is_some() {
            return Err(Error::Stale);
        }
        Ok(())
    }

    fn commit(&mut self, next: Stored) -> Result<()> {
        next.validate()?;
        let scope = next.body.identity()?.scope;
        let bytes = envelope::seal(&self.key, scope, Kind::Live, &model::encode(&next)?)?;
        self.check_current()?;
        if let Err(e) = files::publish(&self.lease.path.join(SELECTED), &bytes, true) {
            if e == Error::Uncertain {
                self.poisoned.set(true);
            }
            return Err(e);
        }
        #[cfg(test)]
        if let Err(e) = crate::fault::hit(crate::fault::Point::AfterDurable) {
            self.poisoned.set(true);
            return Err(e);
        }
        self.stored = next;
        self.selected_digest = digest(&bytes);
        Ok(())
    }
}

fn digest(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn check_scope(body: &Body, scope: Scope, expected: Option<&Expectation>) -> Result<()> {
    let actual = body.identity()?;
    if actual.scope != scope {
        return Err(Error::Authentication);
    }
    if let Some(expected) = expected {
        expected.check(&actual)?;
    }
    Ok(())
}

/// An old-only snapshot cannot prove existence OR absence/count of later rows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LaterAccounts {
    Unknown,
}

/// Authenticated metadata enumeration only. No mutation/promotion API exists,
/// even for a namespace absent from the capture or an empty captured catalog.
///
/// ```compile_fail
/// fn cannot_allocate(s: &mut cec_wallet_catalog::ImportedSnapshot,
///                    c: &cec_wallet_catalog::Command) {
///     s.execute(c);
/// }
/// ```
/// ```compile_fail
/// fn cannot_promote(s: cec_wallet_catalog::ImportedSnapshot)
///     -> cec_wallet_catalog::Catalog { s.into() }
/// ```
pub struct ImportedSnapshot {
    body: Body,
}

impl ImportedSnapshot {
    pub fn read(
        path: &Path,
        key: &StorageKey,
        scope: Scope,
        expected: Option<&Expectation>,
    ) -> Result<Self> {
        files::private_dir(path.parent().ok_or(Error::Permissions)?)?;
        let bytes = files::read(path)?;
        Self::from_bytes(&bytes, key, scope, expected)
    }

    /// Authenticate an exact encrypted checkpoint already held by a trusted
    /// caller, using the same bounded envelope, canonical model, accepted-history
    /// replay and independent expectation checks as `read`. This performs no
    /// filesystem access and grants no writable catalog or allocation authority.
    /// The caller supplies scope/freshness independently of these bytes.
    pub fn from_bytes(
        bytes: &[u8],
        key: &StorageKey,
        scope: Scope,
        expected: Option<&Expectation>,
    ) -> Result<Self> {
        let raw = envelope::open(key, scope, Kind::Checkpoint, bytes)?;
        let body: Body = model::decode(&raw)?;
        body.validate()?;
        check_scope(&body, scope, expected)?;
        Ok(Self { body })
    }

    pub fn accounts(&self) -> &[Account] {
        self.body.accounts()
    }
    /// Imported rows retain their original immutable accepted intent; they
    /// never masquerade as allocations or children of the checkpoint root.
    pub fn imports(&self) -> &[ImportReceipt] {
        self.body.imports()
    }
    pub fn lookup_import_request(&self, request_id: [u8; 32]) -> Option<&ImportReceipt> {
        self.body.lookup_import_request(&request_id)
    }
    pub fn import_receipt(&self, identity: &ImportedIdentity) -> Result<Option<&ImportReceipt>> {
        self.body.import_receipt(identity)
    }
    /// Exact original Allocate command/result authenticated by full checkpoint
    /// replay. Later labels, lifecycle or declarations do not change this receipt.
    /// It authenticates metadata association, not custody of supplied root bytes.
    pub fn allocation_receipt(&self, path: cec_wallet_keys::DerivationPath) -> Option<&Receipt> {
        self.body.allocation_receipt(path)
    }
    pub fn identity(&self) -> Result<Expectation> {
        self.body.identity()
    }
    pub fn later_accounts(&self) -> LaterAccounts {
        LaterAccounts::Unknown
    }
    pub fn later_account_count(&self) -> Option<u64> {
        None
    }
}
