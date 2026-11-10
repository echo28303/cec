//! A native opening exists before any factor prompt or authentication work.
//! Its lifecycle endpoint cannot be recreated by a late successful callback.
use super::*;
use std::sync::{Mutex, Weak};

struct OpeningState {
    revoked: bool,
    target: Option<Weak<InteractiveAuthority>>,
}
struct OpeningShared {
    state: Mutex<OpeningState>,
    windows: Arc<AtomicU16>,
}
/// Pending native custody selection. No password, master key or selected
/// capability is stored here; every completion consumes this opening.
pub struct NativeOpening {
    directory: PathBuf,
    vault_id: Id,
    shared: Arc<OpeningShared>,
    completed: bool,
}
/// Trusted event endpoint for a pending factor ceremony. After completion it
/// forwards revocation to that exact wallet, sharing native window accounting.
#[derive(Clone)]
pub struct OpeningLifecycle {
    shared: Arc<OpeningShared>,
}
impl OpeningLifecycle {
    pub fn notify(&self, event: LifecycleEvent) -> Result<bool> {
        let (revoke, target) = {
            let mut state = self.shared.state.lock().map_err(refused)?;
            let revoke = match event {
                LifecycleEvent::WindowOpened => {
                    self.shared
                        .windows
                        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                            n.checked_add(1).filter(|n| *n <= 64)
                        })
                        .map_err(|_| WalletError::Limit)?;
                    false
                }
                LifecycleEvent::WindowClosed => {
                    self.shared
                        .windows
                        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                            Some(n.saturating_sub(1))
                        })
                        .map_err(|_| WalletError::Limit)?
                        <= 1
                }
                LifecycleEvent::Minimize
                | LifecycleEvent::ApplicationSwitch
                | LifecycleEvent::ScreenUnlock => false,
                LifecycleEvent::ManualLock
                | LifecycleEvent::ScreenLock
                | LifecycleEvent::SessionSwitch
                | LifecycleEvent::Sleep
                | LifecycleEvent::Hibernate
                | LifecycleEvent::Restart => true,
            };
            if revoke {
                state.revoked = true;
            }
            (revoke, state.target.as_ref().and_then(Weak::upgrade))
        };
        // Native sink concealment may run here. Never hold the opening mutex
        // across callbacks, authentication, runtime teardown or other work.
        if revoke {
            if let Some(authority) = target {
                authority.revoke();
            }
        }
        Ok(revoke)
    }
}
impl NativeWallet {
    /// The host creates and registers this lifecycle endpoint before starting a
    /// password prompt or other asynchronous factor ceremony.
    pub fn begin_open(directory: &Path, vault_id: Id) -> Result<NativeOpening> {
        use std::path::Component;
        if vault_id == [0; 32]
            || !directory.is_absolute()
            || directory
                .components()
                .any(|part| matches!(part, Component::ParentDir | Component::CurDir))
        {
            return Err(WalletError::Request);
        }
        Ok(NativeOpening {
            directory: directory.into(),
            vault_id,
            shared: Arc::new(OpeningShared {
                state: Mutex::new(OpeningState {
                    revoked: false,
                    target: None,
                }),
                windows: Arc::new(AtomicU16::new(1)),
            }),
            completed: false,
        })
    }
}
impl NativeOpening {
    pub fn lifecycle_handle(&self) -> OpeningLifecycle {
        OpeningLifecycle {
            shared: self.shared.clone(),
        }
    }
    fn ensure_pending(&self) -> Result<()> {
        if self.shared.state.lock().map_err(refused)?.revoked {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(())
    }
    /// Authentication and selected issuance run outside the opening mutex. This
    /// short publication point orders their result against every native event.
    fn complete_finished(
        mut self,
        result: Result<(NativeWallet, Session)>,
    ) -> Result<(NativeWallet, Session)> {
        let (mut wallet, session) = result?;
        let publication = (|| -> Result<()> {
            let mut state = self.shared.state.lock().map_err(refused)?;
            if state.revoked {
                return Err(WalletError::RecoveryGuarded);
            }
            wallet.authority.check_session(&session).map_err(refused)?;
            wallet.windows = self.shared.windows.clone();
            state.target = Some(Arc::downgrade(&wallet.authority));
            self.completed = true;
            Ok(())
        })();
        match publication {
            Ok(()) => Ok((wallet, session)),
            Err(error) => {
                // Drop uses normal revoke/stop/join and releases selected keys.
                // No just-authenticated capability escapes a cancelled opening.
                drop(wallet);
                Err(error)
            }
        }
    }
    pub fn open(
        self,
        current: Credential<'_>,
        binding: &AccountBinding,
        request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
    ) -> Result<(NativeWallet, Session)> {
        self.ensure_pending()?;
        let result = NativeWallet::open(
            &self.directory,
            self.vault_id,
            current,
            binding,
            request,
            env,
        );
        self.complete_finished(result)
    }
    pub fn open_methods(self, current: Credential<'_>) -> Result<(NativeWallet, Session)> {
        self.ensure_pending()?;
        let result = NativeWallet::open_methods(&self.directory, self.vault_id, current);
        self.complete_finished(result)
    }
    pub fn open_recovered(
        self,
        current: Credential<'_>,
        binding: &AccountBinding,
        request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
    ) -> Result<(NativeWallet, Session)> {
        self.ensure_pending()?;
        let result = NativeWallet::open_recovered(
            &self.directory,
            self.vault_id,
            current,
            binding,
            request,
            env,
        );
        self.complete_finished(result)
    }
    pub fn resume_interrupted_method(
        self,
        mutation: Id,
        expected_generation: u64,
        current: Credential<'_>,
        change: MethodChange<'_>,
    ) -> Result<(NativeWallet, Session)> {
        self.ensure_pending()?;
        let result = NativeWallet::resume_interrupted_method(
            &self.directory,
            self.vault_id,
            mutation,
            expected_generation,
            current,
            change,
        );
        self.complete_finished(result)
    }
    pub fn open_recovery(self, current: Credential<'_>) -> Result<(NativeWallet, Session)> {
        self.ensure_pending()?;
        let result = NativeWallet::open_recovery(&self.directory, self.vault_id, current);
        self.complete_finished(result)
    }
}
impl Drop for NativeOpening {
    fn drop(&mut self) {
        if !self.completed {
            // Abandoning a prompt or receiving failed authentication cannot
            // turn a later callback for this opening into a new interaction.
            let _ = self.lifecycle_handle().notify(LifecycleEvent::ManualLock);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protected_setup::Protection;
    use std::os::unix::fs::PermissionsExt;
    #[test]
    fn real_unprotected_opening_cannot_publish_after_native_revocation() {
        let parent = std::env::temp_dir().join(format!(
            "cec-s02-opening-{}",
            hex::encode(random().unwrap())
        ));
        std::fs::create_dir(&parent).unwrap();
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o700)).unwrap();
        let directory = parent.join("vault");
        let id = random().unwrap();
        let setup = ProtectedSetup::create(
            &directory,
            id,
            Protection::Unprotected,
            random().unwrap(),
            random().unwrap(),
            "native opening test",
        )
        .unwrap();
        drop(setup);

        let opening = NativeWallet::begin_open(&directory, id).unwrap();
        let lifecycle = opening.lifecycle_handle();
        assert!(lifecycle.notify(LifecycleEvent::ScreenLock).unwrap());
        assert!(opening.open_methods(Credential::Unprotected).is_err());
        assert!(!lifecycle.notify(LifecycleEvent::ScreenUnlock).unwrap());

        // Deterministic factor/publication race: real vault authentication has
        // returned, but no result was published to the application yet.
        let opening = NativeWallet::begin_open(&directory, id).unwrap();
        let lifecycle = opening.lifecycle_handle();
        let authenticated =
            NativeWallet::open_methods(&directory, id, Credential::Unprotected).unwrap();
        let gate = authenticated.0.authority.clone();
        let late = authenticated.1.clone();
        assert!(lifecycle.notify(LifecycleEvent::Sleep).unwrap());
        assert!(opening.complete_finished(Ok(authenticated)).is_err());
        assert!(
            gate.check_session(&late).is_err(),
            "cancelled completion releases/revokes newly issued custody"
        );

        let opening = NativeWallet::begin_open(&directory, id).unwrap();
        let lifecycle = opening.lifecycle_handle();
        assert!(!lifecycle.notify(LifecycleEvent::WindowOpened).unwrap());
        let (mut wallet, session) = opening.open_methods(Credential::Unprotected).unwrap();
        assert!(
            !wallet
                .lifecycle_handle()
                .notify(LifecycleEvent::WindowClosed)
                .unwrap()
        );
        assert!(wallet.authority.check_session(&session).is_ok());
        assert!(!lifecycle.notify(LifecycleEvent::Minimize).unwrap());
        assert!(!lifecycle.notify(LifecycleEvent::ApplicationSwitch).unwrap());
        assert!(wallet.authority.check_session(&session).is_ok());
        // The original pending-opening endpoint remains attached to the exact
        // completed gate and shares the actual wallet's window count.
        assert!(lifecycle.notify(LifecycleEvent::WindowClosed).unwrap());
        assert!(wallet.authority.check_session(&session).is_err());
        wallet.finish_pending_cleanup().unwrap();
        drop(wallet);
        let reopened = ProtectedSetup::open(&directory, id, Credential::Unprotected).unwrap();
        assert!(!reopened.is_protected().unwrap());
        drop(reopened);
        std::fs::remove_dir_all(parent).unwrap();
    }
}
