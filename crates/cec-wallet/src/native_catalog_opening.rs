//! One native opening, created before prompts. Lock cannot be undone by a late
//! successful factor check or provider response.
use super::*;
use crate::native_session::{LifecycleEvent, SessionTimers};
use std::sync::{
    Mutex, Weak,
    atomic::{AtomicU16, Ordering},
};
struct OpeningState {
    revoked: bool,
    target: Option<Weak<InteractiveAuthority>>,
    closed: Option<Weak<AtomicBool>>,
}
struct Shared {
    state: Mutex<OpeningState>,
    windows: AtomicU16,
}
#[derive(Clone)]
pub struct CatalogLifecycle(Arc<Shared>);
impl CatalogLifecycle {
    pub(crate) fn same_route(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
    /// Move an existing opening's event route to its next opaque native stage.
    /// The revoked bit is never reset, including between two factor prompts.
    pub(super) fn bind_authority(&self, gate: &Arc<InteractiveAuthority>) -> Result<()> {
        let mut state = self.0.state.lock().map_err(refused)?;
        if state.revoked {
            drop(state);
            gate.revoke();
            return Err(WalletError::RecoveryGuarded);
        }
        state.target = Some(Arc::downgrade(gate));
        state.closed = None;
        Ok(())
    }
    pub(crate) fn publish_pending<T>(&self, work: impl FnOnce() -> Result<T>) -> Result<T> {
        let state = self.0.state.lock().map_err(refused)?;
        if state.revoked {
            return Err(WalletError::RecoveryGuarded);
        }
        work()
    }
    pub(crate) fn check_pending(&self) -> Result<()> {
        if self.0.state.lock().map_err(refused)?.revoked {
            Err(WalletError::RecoveryGuarded)
        } else {
            Ok(())
        }
    }
    pub fn notify(&self, event: LifecycleEvent) -> Result<bool> {
        let revoke = match event {
            LifecycleEvent::ManualLock
            | LifecycleEvent::ScreenLock
            | LifecycleEvent::SessionSwitch
            | LifecycleEvent::Sleep
            | LifecycleEvent::Hibernate
            | LifecycleEvent::Restart => true,
            LifecycleEvent::WindowOpened => {
                self.0
                    .windows
                    .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                        n.checked_add(1).filter(|v| *v <= 64)
                    })
                    .map_err(refused)?;
                false
            }
            LifecycleEvent::WindowClosed => {
                self.0
                    .windows
                    .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                        Some(n.saturating_sub(1))
                    })
                    .map_err(refused)?
                    <= 1
            }
            LifecycleEvent::Minimize
            | LifecycleEvent::ApplicationSwitch
            | LifecycleEvent::ScreenUnlock => false,
        };
        if revoke {
            let target = {
                let mut state = self.0.state.lock().map_err(refused)?;
                state.revoked = true;
                if let Some(closed) = state.closed.as_ref().and_then(Weak::upgrade) {
                    closed.store(true, Ordering::Release);
                }
                state.target.as_ref().and_then(Weak::upgrade)
            };
            if let Some(gate) = target {
                gate.revoke();
            }
        }
        Ok(revoke)
    }
}
pub struct CatalogOpening {
    lifecycle: CatalogLifecycle,
    completed: bool,
    #[cfg(all(feature = "pndr-local-network-candidate", target_os = "linux"))]
    installed: Option<InstalledSource>,
}

#[cfg(all(feature = "pndr-local-network-candidate", target_os = "linux"))]
pub(super) struct InstalledSource {
    directory: PathBuf,
    id: Id,
    authority: Arc<InteractiveAuthority>,
    revoke: Arc<dyn Fn() + Send + Sync>,
}

#[cfg(all(feature = "pndr-local-network-candidate", target_os = "linux"))]
impl Drop for InstalledSource {
    fn drop(&mut self) {
        self.authority.remove_revoke(&self.revoke);
    }
}
/// Independently installed native selection for resuming one original
/// owner-preparation candidate while reopening staged Catalog custody.
pub struct StagedOwnerOriginal<'a> {
    pub path: cec_wallet_keys::DerivationPath,
    pub operation: Id,
    pub destination: &'a Path,
}

impl CatalogOpening {
    /// Attach the existing restore lifecycle before collecting a credential.
    pub fn bind_staged_lifecycle(
        &self,
        staged: &crate::native_restore_staging::StagedRestore,
    ) -> Result<()> {
        staged.bind_catalog_lifecycle(&self.lifecycle)
    }
    pub(super) fn finish_owner<T>(
        mut self,
        work: impl FnOnce() -> Result<(T, Arc<InteractiveAuthority>)>,
    ) -> Result<T> {
        self.check_pending()?;
        let (value, gate) = work()?;
        self.lifecycle.bind_authority(&gate)?;
        self.completed = true;
        Ok(value)
    }
    pub fn lifecycle_handle(&self) -> CatalogLifecycle {
        self.lifecycle.clone()
    }
    pub fn timers(&self) -> SessionTimers {
        SessionTimers::default()
    }
    pub fn check_pending(&self) -> Result<()> {
        if self.lifecycle.0.state.lock().map_err(refused)?.revoked {
            Err(WalletError::RecoveryGuarded)
        } else {
            Ok(())
        }
    }
    pub(super) fn finish(
        mut self,
        work: impl FnOnce() -> Result<(NativeCatalog, Session)>,
    ) -> Result<(NativeCatalog, Session)> {
        self.check_pending()?;
        let (mut native, session) = work()?;
        let mut state = self.lifecycle.0.state.lock().map_err(refused)?;
        if state.revoked {
            native.gate.revoke();
            return Err(WalletError::RecoveryGuarded);
        }
        state.target = Some(Arc::downgrade(&native.gate));
        state.closed = Some(Arc::downgrade(&native.closed));
        native
            .gate
            .publish_session(&session, || ())
            .map_err(refused)?;
        #[cfg(all(feature = "pndr-local-network-candidate", target_os = "linux"))]
        {
            native.installed_source = self.installed.take();
        }
        self.completed = true;
        drop(state);
        Ok((native, session))
    }
    pub fn open_source(
        self,
        directory: &Path,
        id: Id,
        current: Credential<'_>,
        endpoints: [PathBuf; 2],
    ) -> Result<(NativeCatalog, Session)> {
        self.finish(|| NativeCatalog::open_source(directory, id, current, endpoints))
    }
    pub fn open_source_resume(
        self,
        directory: &Path,
        id: Id,
        current: Credential<'_>,
        endpoints: [PathBuf; 2],
    ) -> Result<(NativeCatalog, Session)> {
        self.finish(|| NativeCatalog::open_source_resume(directory, id, current, endpoints))
    }

    #[cfg(all(feature = "pndr-local-network-candidate", target_os = "linux"))]
    pub(crate) fn bind_installed_source(
        &mut self,
        wallet: &crate::native_session::NativeWallet,
        session: &Session,
    ) -> Result<()> {
        let authority = wallet.authority.clone();
        let lifecycle = self.lifecycle.clone();
        let revoke: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            let _ = lifecycle.notify(LifecycleEvent::ManualLock);
        });
        authority.on_revoke(revoke.clone()).map_err(refused)?;
        self.installed = Some(InstalledSource {
            directory: wallet.directory.clone(),
            id: wallet.vault_id,
            authority,
            revoke,
        });
        // A concurrent Lock can precede hook registration. Recheck the exact
        // parent after attaching the callback and before collecting a factor.
        wallet.authority.check_session(session).map_err(refused)
    }

    /// Open the exact completed installed Create selected before the prompt.
    #[cfg(all(feature = "pndr-local-network-candidate", target_os = "linux"))]
    pub fn open_installed_source(
        self,
        current: Credential<'_>,
        endpoints: [PathBuf; 2],
    ) -> Result<(NativeCatalog, Session)> {
        let selection = self
            .installed
            .as_ref()
            .ok_or(WalletError::RecoveryGuarded)?;
        let directory = selection.directory.clone();
        let id = selection.id;
        self.finish(|| NativeCatalog::open_source(&directory, id, current, endpoints))
    }
    pub fn open_recovered(
        self,
        directory: &Path,
        id: Id,
        current: Credential<'_>,
        endpoints: [PathBuf; 2],
    ) -> Result<(NativeCatalog, Session)> {
        self.finish(|| NativeCatalog::open_recovered(directory, id, current, endpoints))
    }
    /// Reopen the selected promoted Catalog with its authenticated live parent.
    /// This acquires current provider evidence; captured data is never a writer.
    pub fn open_staged_catalog(
        self,
        staged: &crate::native_restore_staging::StagedRestore,
        current: Credential<'_>,
        endpoints: [PathBuf; 2],
    ) -> Result<(NativeCatalog, Session)> {
        self.open_staged_catalog_inner(staged, current, endpoints, None)
    }

    pub fn open_staged_catalog_with_owner_recovery(
        self,
        staged: &crate::native_restore_staging::StagedRestore,
        current: Credential<'_>,
        endpoints: [PathBuf; 2],
        original: StagedOwnerOriginal<'_>,
    ) -> Result<(NativeCatalog, Session)> {
        self.open_staged_catalog_inner(staged, current, endpoints, Some(original))
    }

    fn open_staged_catalog_inner(
        self,
        staged: &crate::native_restore_staging::StagedRestore,
        current: Credential<'_>,
        endpoints: [PathBuf; 2],
        original: Option<StagedOwnerOriginal<'_>>,
    ) -> Result<(NativeCatalog, Session)> {
        staged.bind_catalog_lifecycle(&self.lifecycle_handle())?;
        self.finish(|| {
            let (directory, id, material, origin) = staged.promotion_material(&current)?;
            let selected = ProtectedMasterRecovery::open_v3_with_parent(
                &directory,
                id,
                credential(&current),
                &material,
                &origin,
                true,
            );
            let master = match (selected, original) {
                (Err(WalletError::RecoveryGuarded | WalletError::Encryption), Some(original)) => {
                    let intended = staged.captured_intended()?;
                    let allocation = intended
                        .accounts
                        .iter()
                        .find(|account| account.allocation.path == original.path)
                        .ok_or(WalletError::RecoveryGuarded)?;
                    ProtectedMasterRecovery::resume_owner_preparation(
                        &directory,
                        id,
                        current,
                        &material,
                        &origin,
                        allocation,
                        original.operation,
                        original.destination,
                    )?
                }
                (result, _) => result?,
            };
            let result = NativeCatalog::open_recovered_custody(master, &directory, endpoints)?;
            staged.publish_promotion(|| result)
        })
    }

    /// Resume only an original protected progress mutation after interrupted
    /// selection. Other captured, owner and continuity fields must be unchanged.
    pub fn resume_staged_progress(
        self,
        staged: &crate::native_restore_staging::StagedRestore,
        mutation: Id,
        current: Credential<'_>,
        endpoints: [PathBuf; 2],
    ) -> Result<(NativeCatalog, Session)> {
        staged.bind_catalog_lifecycle(&self.lifecycle_handle())?;
        self.finish(|| {
            let (directory, id, material, origin) = staged.promotion_material(&current)?;
            let master = ProtectedMasterRecovery::resume_recovery_progress(
                &directory,
                id,
                current,
                &material,
                &origin,
                Some(mutation),
            )?;
            let result = NativeCatalog::open_recovered_custody(master, &directory, endpoints)?;
            staged.publish_promotion(|| result)
        })
    }

    /// Confirm explicit local v3 promotion with the staged destination's current
    /// credential and a separately protected, independently opened companion.
    /// The result still requires native preview_recovery/recover consent.
    pub fn begin_staged_recovery(
        self,
        staged: &crate::native_restore_staging::StagedRestore,
        companion: &Path,
        identity: &age::x25519::Identity,
        endpoints: [PathBuf; 2],
        current: Credential<'_>,
    ) -> Result<(NativeCatalog, Session)> {
        staged.bind_catalog_lifecycle(&self.lifecycle_handle())?;
        self.finish(|| {
            NativeCatalog::stage_v3_recovery(staged, companion, identity, endpoints, current, false)
        })
    }
    /// Resume only the original protected local promotion candidate; no new
    /// request, destination writer, wrapping key or source material is created.
    pub fn resume_staged_recovery(
        self,
        staged: &crate::native_restore_staging::StagedRestore,
        companion: &Path,
        identity: &age::x25519::Identity,
        endpoints: [PathBuf; 2],
        current: Credential<'_>,
    ) -> Result<(NativeCatalog, Session)> {
        staged.bind_catalog_lifecycle(&self.lifecycle_handle())?;
        self.finish(|| {
            NativeCatalog::stage_v3_recovery(staged, companion, identity, endpoints, current, true)
        })
    }
    pub fn begin_recovery(
        self,
        inactive: crate::wallet_recovery_package::portable::InactiveImport,
        companion: &Path,
        identity: &age::x25519::Identity,
        directory: &Path,
        id: Id,
        endpoints: [PathBuf; 2],
        method: Protection<'_>,
    ) -> Result<(NativeCatalog, Session)> {
        self.finish(|| {
            NativeCatalog::begin_recovery(
                inactive, companion, identity, directory, id, endpoints, method,
            )
        })
    }
    pub fn resume_recovery_staging(
        self,
        inactive: crate::wallet_recovery_package::portable::InactiveImport,
        companion: &Path,
        identity: &age::x25519::Identity,
        directory: &Path,
        id: Id,
        endpoints: [PathBuf; 2],
        current: Credential<'_>,
    ) -> Result<(NativeCatalog, Session)> {
        self.finish(|| {
            NativeCatalog::resume_recovery_staging(
                inactive, companion, identity, directory, id, endpoints, current,
            )
        })
    }
}
impl Drop for CatalogOpening {
    fn drop(&mut self) {
        if !self.completed {
            if let Ok(mut state) = self.lifecycle.0.state.lock() {
                state.revoked = true;
            }
        }
    }
}
impl NativeCatalog {
    pub fn begin_opening() -> CatalogOpening {
        CatalogOpening {
            lifecycle: CatalogLifecycle(Arc::new(Shared {
                state: Mutex::new(OpeningState {
                    revoked: false,
                    target: None,
                    closed: None,
                }),
                windows: AtomicU16::new(1),
            })),
            completed: false,
            #[cfg(all(feature = "pndr-local-network-candidate", target_os = "linux"))]
            installed: None,
        }
    }
    pub fn lifecycle_handle(&self) -> CatalogLifecycle {
        CatalogLifecycle(Arc::new(Shared {
            state: Mutex::new(OpeningState {
                revoked: false,
                target: Some(Arc::downgrade(&self.gate)),
                closed: Some(Arc::downgrade(&self.closed)),
            }),
            windows: AtomicU16::new(1),
        }))
    }
    pub fn timers(&self) -> SessionTimers {
        SessionTimers::default()
    }
}

#[cfg(test)]
mod host_lifecycle_tests {
    use super::*;
    #[test]
    fn owner_lifecycle_rebinding_preserves_revocation_and_denies_late_publication() {
        let opening = NativeCatalog::begin_opening();
        let lifecycle = opening.lifecycle_handle();
        let first = InteractiveAuthority::new([1; 32], true, [2; 32]).unwrap();
        let session = first
            .open_session_if(&first.authentication_stamp().unwrap())
            .unwrap();
        let first = opening
            .finish_owner(|| Ok((first.clone(), first.clone())))
            .unwrap();
        assert!(!lifecycle.notify(LifecycleEvent::ApplicationSwitch).unwrap());
        assert!(first.check_session(&session).is_ok());
        let next = InteractiveAuthority::new([1; 32], true, [3; 32]).unwrap();
        let next_session = next
            .open_session_if(&next.authentication_stamp().unwrap())
            .unwrap();
        lifecycle.bind_authority(&next).unwrap();
        assert!(next.check_session(&next_session).is_ok());
        lifecycle.notify(LifecycleEvent::ManualLock).unwrap();
        assert!(next.check_session(&next_session).is_err());
        assert!(lifecycle.check_pending().is_err());
        let late = InteractiveAuthority::new([1; 32], true, [4; 32]).unwrap();
        assert!(lifecycle.bind_authority(&late).is_err());
        let opening = NativeCatalog::begin_opening();
        let life = opening.lifecycle_handle();
        let result = opening.finish_owner(|| {
            life.notify(LifecycleEvent::ManualLock)?;
            Ok(((), late.clone()))
        });
        assert!(result.is_err());
        assert!(!late.active());
    }
}
