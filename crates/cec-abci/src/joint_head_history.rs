//! Prospective kind2 recovery. Stored bytes remain DATA; only a fresh native
//! replay can authorize the public advance. No ordinary writer/read lease is
//! exposed over the historical parent.
use super::*;
use cec_crypto::Zeroizing;

/// Authenticated encrypted snapshot DATA, never an execution capability.
pub struct HistorySnapshot {
    pub capacity: cec_core::pndr_publication::Capacity,
    pub selected_head: Vec<u8>,
    pub metadata_objects: Vec<(Hash, Vec<u8>)>,
    pub private: RootedPrivateSelection,
    pub height: u64,
}

/// Restricted reads of one historical parent under the same sole writer lock.
/// Provider currentness concerns only the exact authenticated operation.
pub struct RecoveryReadLease {
    lock: Arc<WriterLock>,
    keyring: PathBuf,
    parent: Vec<u8>,
    authority: Arc<crate::pndr_publication::Authority>,
    candidate: cec_core::pndr_publication::NativeBinding,
    provider_head: Hash,
}
impl RecoveryReadLease {
    pub fn check(&self) -> Result<()> {
        if self.lock.poisoned.load(Ordering::Acquire) {
            return Err(Error::Poisoned);
        }
        if read_counted(
            &self.keyring.join("current-head"),
            0o600,
            MAX_HEAD,
            &self.lock.work,
            ContentKind::Head,
        )? != self.parent
        {
            return Err(Error::Stale);
        }
        self.authority
            .check_history_recovery(&self.candidate, self.provider_head)
            .map_err(publication_error)
    }
}

/// No Deref, Clone, deserialization or conversion to an ordinary parent head.
pub struct OpenedHistoryRecovery {
    pub(crate) inner: OpenedJointHead,
    scope: Arc<RecoveryReadLease>,
    target: PreparedPublication,
    archive: Zeroizing<Vec<u8>>,
    descriptor: Vec<u8>,
    original_intent: Option<(PathBuf, Hash)>,
}
impl OpenedHistoryRecovery {
    pub fn open(
        keyring: &Path,
        objects: &Path,
        context: Context,
        wallet: Hash,
        authority: Arc<crate::pndr_publication::Authority>,
    ) -> Result<Self> {
        let inner = OpenedJointHead::open_mode(
            keyring,
            objects,
            context,
            wallet,
            PublicationMode::Recovering(authority.clone()),
        )?;
        Self::from_opened(inner, authority, false)
    }

    /// Restricted historical recovery retaining supplied identity, with selected
    /// ciphertext authenticated under the same lease before any durable retry.
    pub fn open_custodied(
        keyring: &Path,
        objects: &Path,
        context: Context,
        wallet: Hash,
        identity: x25519::Identity,
        authority: Arc<crate::pndr_publication::Authority>,
        authenticate: impl FnOnce(&OpeningSelection<'_>, &x25519::Identity) -> Result<()>,
    ) -> Result<Self> {
        let inner = OpenedJointHead::open_mode_custody(
            keyring,
            objects,
            context,
            wallet,
            PublicationMode::Recovering(authority.clone()),
            false,
            None,
            Some(identity),
            authenticate,
            false,
        )?;
        Self::from_opened(inner, authority, false)
    }

    /// Read-only construction for the exact admitted B04 recipient's held
    /// native guard. Retained intent/archive bytes remain DATA until real replay
    /// and the wallet's complete private overlay comparison finish below.
    pub fn open_b04_native_custodied(
        keyring: &Path,
        objects: &Path,
        context: Context,
        wallet: Hash,
        identity: x25519::Identity,
        authority: Arc<crate::pndr_publication::Authority>,
        guard: &crate::pndr_publication::B06NativeUseGuard,
        authenticate: impl FnOnce(&OpeningSelection<'_>, &x25519::Identity) -> Result<()>,
    ) -> Result<Self> {
        authority
            .check_b04_history_guard(guard, keyring, wallet)
            .map_err(publication_error)?;
        authority
            .check_native_context(&context, wallet)
            .map_err(publication_error)?;
        let inner = OpenedJointHead::open_mode_custody(
            keyring,
            objects,
            context,
            wallet,
            PublicationMode::Recovering(authority.clone()),
            false,
            None,
            Some(identity),
            authenticate,
            true,
        )?;
        let recovery = Self::from_opened(inner, authority, true)?;
        recovery
            .scope
            .authority
            .check_b04_history_guard(
                guard,
                &recovery.inner.keyring,
                recovery.inner.expected_wallet,
            )
            .map_err(publication_error)?;
        Ok(recovery)
    }

    fn from_opened(
        mut inner: OpenedJointHead,
        authority: Arc<crate::pndr_publication::Authority>,
        retained_data_only: bool,
    ) -> Result<Self> {
        let intent_path = inner.keyring.join(format!(
            "pndr-prepared-history-{}",
            hex_hash(inner.selected_hash)
        ));
        let original_intent = if retained_data_only {
            Some((
                intent_path.clone(),
                hash(&read_counted(
                    &intent_path,
                    0o400,
                    MAX_OBJECT as usize,
                    &inner._lock.work,
                    ContentKind::Object,
                )?),
            ))
        } else {
            None
        };
        let intent = inner
            .read_history_intent(inner.selected_hash)?
            .ok_or(Error::Stale)?;
        authority
            .check_native_context(&inner.expected_context, inner.expected_wallet)
            .map_err(publication_error)?;
        authority
            .check_retained_epoch(&inner.keyring)
            .map_err(publication_error)?;
        if intent.epoch != authority.epoch_identity().map_err(publication_error)? {
            return Err(Error::Stale);
        }
        let head =
            match decode_selection(&intent.head, &inner.expected_context, inner.expected_wallet)? {
                Selected::Joint(head, _) => head,
                _ => return Err(Error::Corrupt),
            };
        let old = match &inner.selected {
            Selected::Joint(old, _) => old,
            _ => return Err(Error::InitializationRequired),
        };
        if head.private_kind != 2
            || head.previous_head != inner.selected_hash
            || old.generation.checked_add(1) != Some(head.generation)
            || head.public_record == old.public_record
        {
            return Err(Error::Stale);
        }
        let private = inner.read_rooted_private(head.private_closure)?;
        if retained_data_only {
            inner.validate_rooted_private_data(&private, head.generation)?;
        } else {
            inner.validate_rooted_private(&private, head.generation)?;
        }
        let record: ReplayRecord = decode(
            &inner.read_object(head.public_record, MAX_RECORD)?,
            MAX_RECORD,
        )?;
        record.validate()?;
        let mut target = if retained_data_only {
            inner.prepare_install_data(head, record)?
        } else {
            inner.prepare_install(head, record)?
        };
        let protected =
            inner.verify_retained_publication_archive(&mut target, intent.archive.to_vec())?;
        if target.encoded != intent.head
            || target.binding.command_kind != 2
            || target.authority_epoch != Some(intent.epoch)
            || protected.descriptor() != intent.descriptor
        {
            return Err(Error::Corrupt);
        }
        let provider_head = authority
            .attach_history_recovery(&inner.keyring, &target.binding)
            .map_err(publication_error)?;
        let scope = Arc::new(RecoveryReadLease {
            lock: inner._lock.clone(),
            keyring: inner.keyring.clone(),
            parent: inner.selected_bytes.clone(),
            authority,
            candidate: target.binding.clone(),
            provider_head,
        });
        scope.check()?;
        if let Some((path, digest)) = &original_intent {
            if hash(&read_counted(
                path,
                0o400,
                MAX_OBJECT as usize,
                &inner._lock.work,
                ContentKind::Object,
            )?) != *digest
            {
                return Err(Error::Corrupt);
            }
        }
        Ok(Self {
            inner,
            scope,
            target,
            archive: intent.archive,
            descriptor: intent.descriptor,
            original_intent,
        })
    }
    pub fn read_lease(&self) -> Result<Arc<RecoveryReadLease>> {
        self.scope.check()?;
        Ok(self.scope.clone())
    }
    pub fn keyring_directory(&self) -> &Path {
        &self.inner.keyring
    }
    pub fn objects_directory(&self) -> &Path {
        &self.inner.objects
    }
    pub fn context(&self) -> &Context {
        &self.inner.expected_context
    }
    pub fn wallet(&self) -> Hash {
        self.inner.expected_wallet
    }
    pub fn with_identity_reader<T>(
        &self,
        operation: impl FnOnce(&mut dyn Read) -> Result<T>,
    ) -> Result<T> {
        self.scope.check()?;
        let result = self.inner.with_retained_identity_reader(operation)?;
        self.scope.check()?;
        Ok(result)
    }
    pub fn parent_snapshot(&self) -> Result<HistorySnapshot> {
        self.scope.check()?;
        let (head, record) = match &self.inner.selected {
            Selected::Joint(h, r) => (h, r),
            _ => return Err(Error::InitializationRequired),
        };
        let mut metadata = Vec::new();
        for (id, limit) in [
            (head.private_closure, MAX_HEAD),
            (head.public_record, MAX_RECORD),
            (record.closure, MAX_DESCRIPTOR),
            (record.public_history, crate::recovery_history::MANIFEST_CAP),
        ] {
            metadata.push((id, self.inner.read_object(id, limit)?));
        }
        Ok(HistorySnapshot {
            capacity: self.inner.publication_capacity()?,
            selected_head: self.inner.selected_bytes.clone(),
            metadata_objects: metadata,
            private: self.inner.read_rooted_private(head.private_closure)?,
            height: record.height,
        })
    }
    pub fn target_snapshot(&self) -> Result<HistorySnapshot> {
        self.scope.check()?;
        Ok(HistorySnapshot {
            capacity: self.inner.publication_capacity()?,
            selected_head: self.target.encoded.clone(),
            metadata_objects: self.target.metadata.clone(),
            private: self
                .inner
                .read_rooted_private(self.target.head.private_closure)?,
            height: self.target.record.height,
        })
    }
    /// Authenticated prospective target DATA under this exact recovery scope.
    /// This accessor grants no replay or selection authority.
    pub(crate) fn reconstruction_target(
        &self,
    ) -> Result<cec_ledger::paged_state::PagedStateDescriptor> {
        self.scope.check()?;
        let target = cec_ledger::paged_state::PagedStateDescriptor::decode(
            &self.target.record.paged_descriptor,
        )
        .map_err(|_| Error::Corrupt)?;
        if target.encode().map_err(|_| Error::Corrupt)? != self.target.record.paged_descriptor {
            return Err(Error::Corrupt);
        }
        Ok(target)
    }
    pub(crate) fn continuation(&self) -> Result<RetainedReplay> {
        self.scope.check()?;
        self.inner.replay_data_unchecked()
    }
    pub(crate) fn source_hash(&self) -> Hash {
        self.inner.selected_hash
    }
    pub(crate) fn source_public(&self) -> Hash {
        match &self.inner.selected {
            Selected::Joint(h, _) => h.public_record,
            _ => unreachable!(),
        }
    }
    /// The wallet adapter must first audit and compare the complete recomputed
    /// private rows/metadata against target_snapshot. This method independently
    /// requires genuine replay and exact public/head/metadata/archive equality;
    /// DATA alone cannot invoke a public advance.
    #[cfg(not(test))]
    pub fn finish(
        mut self,
        completed: crate::incremental::CompletedReplay,
    ) -> Result<OpenedJointHead> {
        self.scope.check()?;
        if completed.source_selection_hash() != self.inner.selected_hash {
            return Err(Error::Stale);
        }
        let replay = self.inner.prepare_replay_candidate_data(completed)?;
        let private = self
            .inner
            .read_rooted_private(self.target.head.private_closure)?;
        let mut prepared = self.inner.prepare_joint_data(private, replay)?;
        if prepared.encoded != self.target.encoded || prepared.metadata != self.target.metadata {
            return Err(Error::Corrupt);
        }
        let protected = self
            .inner
            .verify_retained_publication_archive(&mut prepared, self.archive.to_vec())?;
        if prepared.binding != self.target.binding || protected.descriptor() != self.descriptor {
            return Err(Error::Corrupt);
        }
        self.scope.check()?;
        self.inner
            .finish_retained_publication(prepared, Some(protected))?;
        let authority = self.scope.authority.clone();
        authority
            .attach(&self.inner.keyring, self.inner.selected_hash, false)
            .map_err(publication_error)?;
        self.inner.publication = PublicationMode::Enrolled(authority);
        Ok(self.inner)
    }

    /// The caller has completed the same owning private-overlay comparison as
    /// `finish`. The additional native checker binds the real replay seal to
    /// the independently selected current F; intent DATA cannot supply it.
    #[cfg(not(test))]
    pub fn finish_b04_native(
        mut self,
        completed: crate::incremental::CompletedReplay,
        guard: &crate::pndr_publication::B06NativeUseGuard,
        check_completed: impl FnOnce(&crate::incremental::CompletedReplay) -> Result<()>,
    ) -> Result<OpenedJointHead> {
        self.scope.check()?;
        let authority = self.scope.authority.clone();
        authority
            .check_b04_history_guard(guard, &self.inner.keyring, self.inner.expected_wallet)
            .map_err(publication_error)?;
        let descriptor = completed.network_descriptor();
        if !descriptor.dpos_b04_local()
            || !descriptor.network_admission_allowed()
            || completed.source_selection_hash() != self.inner.selected_hash
        {
            return Err(Error::Foreign);
        }
        check_completed(&completed)?;
        let (intent_path, intent_digest) = self.original_intent.take().ok_or(Error::Foreign)?;
        // Every byte necessary for this candidate already belongs to the
        // authenticated WAL. Missing objects refuse; reconstruction never writes.
        let replay = self.inner.replay_candidate_data(completed, true)?;
        let private = self
            .inner
            .read_rooted_private(self.target.head.private_closure)?;
        let mut prepared = self.inner.prepare_joint_inner(private, replay, true)?;
        if prepared.encoded != self.target.encoded || prepared.metadata != self.target.metadata {
            return Err(Error::Corrupt);
        }
        let protected = self
            .inner
            .verify_retained_publication_archive(&mut prepared, self.archive.to_vec())?;
        if prepared.binding != self.target.binding || protected.descriptor() != self.descriptor {
            return Err(Error::Corrupt);
        }
        self.scope.check()?;
        let lock = self.inner._lock.clone();
        let current_head = self.inner.keyring.join("current-head");
        let parent = prepared.binding.parent;
        let target = prepared.binding.head;
        let retained = Arc::new(move || {
            if hash(
                &read_counted(
                    &intent_path,
                    0o400,
                    MAX_OBJECT as usize,
                    &lock.work,
                    ContentKind::Object,
                )
                .map_err(|_| crate::pndr_publication::Error::Guarded)?,
            ) != intent_digest
            {
                return Err(crate::pndr_publication::Error::Guarded);
            }
            let selected = hash(
                &read_counted(
                    &current_head,
                    0o600,
                    MAX_HEAD,
                    &lock.work,
                    ContentKind::Head,
                )
                .map_err(|_| crate::pndr_publication::Error::Guarded)?,
            );
            if selected != parent && selected != target {
                return Err(crate::pndr_publication::Error::Stale);
            }
            Ok(())
        });
        let permit = authority
            .exact_b04_history(guard, &prepared.binding, retained)
            .map_err(publication_error)?;
        self.inner
            .finish_exact_b04_history(prepared, protected, &permit)?;
        authority
            .check_exact_b04_history(&permit, &self.target.binding)
            .map_err(publication_error)?;
        authority
            .attach(&self.inner.keyring, self.inner.selected_hash, false)
            .map_err(publication_error)?;
        authority
            .check_exact_b04_history(&permit, &self.target.binding)
            .map_err(publication_error)?;
        self.inner.check_local_current()?;
        self.inner.publication = PublicationMode::Enrolled(authority);
        Ok(self.inner)
    }
}
