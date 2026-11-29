//! A native opening exists before any factor prompt or authentication work.
//! Its lifecycle endpoint cannot be recreated by a late successful callback.
use super::*;
use std::sync::{Mutex, Weak};

struct OpeningState {
    revoked: bool,
    target: Option<Weak<InteractiveAuthority>>,
    cancelled: Option<Weak<AtomicBool>>,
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
/// A package opening starts before prompts and has no source-vault identity,
/// path, local slot, selected owner or means to publish an interactive session.
pub struct PortableOpening {
    package_id: Id,
    deadline: Instant,
    shared: Arc<OpeningShared>,
    cancelled: Arc<AtomicBool>,
}
/// Trusted event endpoint for a pending factor ceremony. After completion it
/// forwards revocation to that exact wallet, sharing native window accounting.
#[derive(Clone)]
pub struct OpeningLifecycle {
    shared: Arc<OpeningShared>,
}
impl OpeningLifecycle {
    pub fn notify(&self, event: LifecycleEvent) -> Result<bool> {
        let (revoke, target, cancelled) = {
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
            (
                revoke,
                state.target.as_ref().and_then(Weak::upgrade),
                state.cancelled.as_ref().and_then(Weak::upgrade),
            )
        };
        // Native sink concealment may run here. Never hold the opening mutex
        // across callbacks, authentication, runtime teardown or other work.
        if revoke {
            if let Some(cancelled) = cancelled {
                cancelled.store(true, Ordering::Release);
            }
            if let Some(authority) = target {
                authority.revoke();
            }
        }
        Ok(revoke)
    }
}
impl NativeWallet {
    pub fn begin_portable_open(package_id: Id) -> Result<PortableOpening> {
        if package_id == [0; 32] {
            return Err(WalletError::Request);
        }
        let cancelled = Arc::new(AtomicBool::new(false));
        Ok(PortableOpening {
            package_id,
            deadline: Instant::now() + Duration::from_secs(120),
            shared: Arc::new(OpeningShared {
                state: Mutex::new(OpeningState {
                    revoked: false,
                    target: None,
                    cancelled: Some(Arc::downgrade(&cancelled)),
                }),
                windows: Arc::new(AtomicU16::new(1)),
            }),
            cancelled,
        })
    }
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
                    cancelled: None,
                }),
                windows: Arc::new(AtomicU16::new(1)),
            }),
            completed: false,
        })
    }
}
impl PortableOpening {
    pub fn lifecycle_handle(&self) -> OpeningLifecycle {
        OpeningLifecycle {
            shared: self.shared.clone(),
        }
    }
    pub fn deadline(&self) -> Instant {
        self.deadline
    }
    pub fn timers(&self) -> SessionTimers {
        SessionTimers::default()
    }
    /// Call before prompts and while waiting for a provider worker. A refused
    /// check requires cancelling and joining the owned worker before returning.
    pub fn check_pending(&self) -> Result<()> {
        let state = self.shared.state.lock().map_err(refused)?;
        if state.revoked
            || self.cancelled.load(Ordering::Acquire)
            || Instant::now() >= self.deadline
        {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(())
    }
    /// Authentication, parsing and semantic checks run outside the lifecycle
    /// mutex. Only an already validated opaque inactive result can be published.
    pub fn finish(
        self,
        work: impl FnOnce(
            &PortableOpening,
        ) -> Result<crate::wallet_recovery_package::portable::InactiveImport>,
    ) -> Result<crate::wallet_recovery_package::portable::InactiveImport> {
        self.check_pending()?;
        let inactive = work(&self)?;
        let state = self.shared.state.lock().map_err(refused)?;
        if state.revoked
            || self.cancelled.load(Ordering::Acquire)
            || Instant::now() >= self.deadline
            || inactive.package_id() != self.package_id
        {
            return Err(WalletError::RecoveryGuarded);
        }
        drop(state);
        Ok(inactive)
    }
}
impl Drop for PortableOpening {
    fn drop(&mut self) {
        self.cancelled.store(true, Ordering::Release);
        if let Ok(mut state) = self.shared.state.lock() {
            state.revoked = true;
        }
    }
}
impl NativeOpening {
    pub fn lifecycle_handle(&self) -> OpeningLifecycle {
        OpeningLifecycle {
            shared: self.shared.clone(),
        }
    }
    pub(crate) fn check_target(&self, directory: &Path, vault: Id) -> Result<()> {
        if self.directory != directory || self.vault_id != vault {
            return Err(WalletError::RecoveryGuarded);
        }
        self.ensure_pending()
    }
    #[cfg(test)]
    pub(crate) fn test_check_pending(&self) -> Result<()> {
        self.ensure_pending()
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
            state.cancelled = Some(Arc::downgrade(&wallet.hardware_cancelled));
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
        if matches!(
            current,
            Credential::Hardware { .. } | Credential::Passkey { .. }
        ) {
            return Err(WalletError::RecoveryGuarded);
        }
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
        if matches!(
            current,
            Credential::Hardware { .. } | Credential::Passkey { .. }
        ) {
            return Err(WalletError::RecoveryGuarded);
        }
        self.ensure_pending()?;
        let result = NativeWallet::open_methods(&self.directory, self.vault_id, current);
        self.complete_finished(result)
    }
    /// Reconcile only the original personal-store initialization. This explicit
    /// opening remains method-only; unrelated pending custody changes refuse.
    /// Register the ordinary opening lifecycle before credential acquisition.
    pub fn resume_personal_records(
        self,
        current: Credential<'_>,
    ) -> Result<(NativeWallet, Session)> {
        if matches!(
            current,
            Credential::Hardware { .. } | Credential::Passkey { .. }
        ) {
            return Err(WalletError::RecoveryGuarded);
        }
        self.ensure_pending()?;
        let result =
            NativeWallet::resume_personal_initialization(&self.directory, self.vault_id, current);
        self.complete_finished(result)
    }
    /// Resume the retained original copy-record initialization only.
    pub fn resume_copy_records(self, current: Credential<'_>) -> Result<(NativeWallet, Session)> {
        if matches!(
            current,
            Credential::Hardware { .. } | Credential::Passkey { .. }
        ) {
            return Err(WalletError::RecoveryGuarded);
        }
        self.ensure_pending()?;
        let result =
            NativeWallet::resume_copy_initialization(&self.directory, self.vault_id, current);
        self.complete_finished(result)
    }
    /// Resume only retained original policy-store initialization, with normal authentication.
    pub fn resume_backup_policy(self, current: Credential<'_>) -> Result<(NativeWallet, Session)> {
        if matches!(
            current,
            Credential::Hardware { .. } | Credential::Passkey { .. }
        ) {
            return Err(WalletError::RecoveryGuarded);
        }
        self.ensure_pending()?;
        let result =
            NativeWallet::resume_backup_initialization(&self.directory, self.vault_id, current);
        self.complete_finished(result)
    }
    pub fn open_recovered(
        self,
        current: Credential<'_>,
        binding: &AccountBinding,
        request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
    ) -> Result<(NativeWallet, Session)> {
        if matches!(
            current,
            Credential::Hardware { .. } | Credential::Passkey { .. }
        ) {
            return Err(WalletError::RecoveryGuarded);
        }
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
        if matches!(
            current,
            Credential::Hardware { .. } | Credential::Passkey { .. }
        ) || matches!(
            change,
            MethodChange::AddHardware { .. }
                | MethodChange::ProtectHardware { .. }
                | MethodChange::AddPasskey { .. }
                | MethodChange::ProtectPasskey { .. }
        ) {
            return Err(WalletError::RecoveryGuarded);
        }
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
        if matches!(
            current,
            Credential::Hardware { .. } | Credential::Passkey { .. }
        ) {
            return Err(WalletError::RecoveryGuarded);
        }
        self.ensure_pending()?;
        let result = NativeWallet::open_recovery(&self.directory, self.vault_id, current);
        self.complete_finished(result)
    }
}
impl NativeOpening {
    fn hardware_check(&self, deadline: Instant) -> crate::native_hardware::Result<()> {
        if Instant::now() >= deadline {
            return Err(crate::native_hardware::Error::Deadline);
        }
        self.ensure_pending()
            .map_err(|_| crate::native_hardware::Error::Cancelled)
    }
    fn authenticate_hardware(
        &self,
        slot: [u8; 16],
        hint: crate::native_hardware::DeviceHint,
        operation: Id,
        deadline: Instant,
    ) -> Result<crate::native_hardware::HardwareMaterial> {
        self.hardware_check(deadline)?;
        let descriptor = ProtectedSetup::locked_hardware_descriptor(
            &self.directory,
            self.vault_id,
            slot,
            false,
        )?;
        let check = || self.hardware_check(deadline);
        Ok(hardware::wait_bound(
            crate::native_hardware::HardwareWorker::authenticate(
                descriptor, operation, deadline, hint,
            )?,
            &check,
        )?)
    }
    pub fn open_methods_hardware(
        self,
        slot: [u8; 16],
        hint: crate::native_hardware::DeviceHint,
    ) -> Result<(NativeWallet, Session)> {
        let deadline = Instant::now() + Duration::from_secs(120);
        let operation = random()?;
        let material = self.authenticate_hardware(slot, hint, operation, deadline)?;
        let result = NativeWallet::open_methods(
            &self.directory,
            self.vault_id,
            Credential::Hardware {
                material: &material,
                operation_id: operation,
            },
        );
        self.hardware_check(deadline)?;
        self.complete_finished(result)
    }
    /// Initialize genuine local financial custody with the enrolled key under
    /// this original opening. Recovery enrollment and selected owner issuance
    /// remain separate; this returns a method-only native session, never an actor.
    pub fn initialize_hardware(
        self,
        slot: [u8; 16],
        hint: crate::native_hardware::DeviceHint,
        binding: &AccountBinding,
        request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
    ) -> Result<(NativeWallet, Session, crate::protected_setup::Status)> {
        let (wallet, session, status, ()) =
            self.initialize_hardware_inner(slot, hint, binding, request, env, |_, _| Ok(()))?;
        Ok((wallet, session, status))
    }
    /// Trusted qualification may inspect the already authenticated constructor
    /// state inside this same opening, without a second factor ceremony. This
    /// callback and its private result do not exist in the public native API.
    #[cfg(test)]
    pub(crate) fn initialize_hardware_checked<T>(
        self,
        slot: [u8; 16],
        hint: crate::native_hardware::DeviceHint,
        binding: &AccountBinding,
        request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
        inspect: impl FnOnce(&ProtectedSetup, &crate::protected_setup::Status) -> Result<T>,
    ) -> Result<(NativeWallet, Session, crate::protected_setup::Status, T)> {
        self.initialize_hardware_inner(slot, hint, binding, request, env, inspect)
    }
    fn initialize_hardware_inner<T>(
        self,
        slot: [u8; 16],
        hint: crate::native_hardware::DeviceHint,
        binding: &AccountBinding,
        request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
        inspect: impl FnOnce(&ProtectedSetup, &crate::protected_setup::Status) -> Result<T>,
    ) -> Result<(NativeWallet, Session, crate::protected_setup::Status, T)> {
        let deadline = Instant::now() + Duration::from_secs(120);
        let operation = random()?;
        let material = self.authenticate_hardware(slot, hint, operation, deadline)?;
        self.hardware_check(deadline)?;
        let current = Credential::Hardware {
            material: &material,
            operation_id: operation,
        };
        let mut setup =
            ProtectedSetup::open(&self.directory, self.vault_id, borrow_credential(&current))?;
        let status = setup.initialize(current, binding, request, env)?;
        self.hardware_check(deadline)?;
        let checked = inspect(&setup, &status)?;
        self.hardware_check(deadline)?;
        let result = NativeWallet::from_authenticated(
            &self.directory,
            self.vault_id,
            setup.generation(),
            setup.is_protected()?,
            None,
            false,
            setup.configuration_check()?,
        );
        drop(setup);
        let (wallet, session) = self.complete_finished(result)?;
        Ok((wallet, session, status, checked))
    }
    pub fn open_hardware(
        self,
        slot: [u8; 16],
        hint: crate::native_hardware::DeviceHint,
        binding: &AccountBinding,
        request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
    ) -> Result<(NativeWallet, Session)> {
        let deadline = Instant::now() + Duration::from_secs(120);
        let operation = random()?;
        let material = self.authenticate_hardware(slot, hint, operation, deadline)?;
        let result = NativeWallet::open(
            &self.directory,
            self.vault_id,
            Credential::Hardware {
                material: &material,
                operation_id: operation,
            },
            binding,
            request,
            env,
        );
        self.hardware_check(deadline)?;
        self.complete_finished(result)
    }
    pub fn open_recovered_hardware(
        self,
        slot: [u8; 16],
        hint: crate::native_hardware::DeviceHint,
        binding: &AccountBinding,
        request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
    ) -> Result<(NativeWallet, Session)> {
        let deadline = Instant::now() + Duration::from_secs(120);
        let operation = random()?;
        let material = self.authenticate_hardware(slot, hint, operation, deadline)?;
        let result = NativeWallet::open_recovered(
            &self.directory,
            self.vault_id,
            Credential::Hardware {
                material: &material,
                operation_id: operation,
            },
            binding,
            request,
            env,
        );
        self.hardware_check(deadline)?;
        self.complete_finished(result)
    }
    pub fn open_recovery_hardware(
        self,
        slot: [u8; 16],
        hint: crate::native_hardware::DeviceHint,
    ) -> Result<(NativeWallet, Session)> {
        let deadline = Instant::now() + Duration::from_secs(120);
        let operation = random()?;
        let material = self.authenticate_hardware(slot, hint, operation, deadline)?;
        let result = NativeWallet::open_recovery(
            &self.directory,
            self.vault_id,
            Credential::Hardware {
                material: &material,
                operation_id: operation,
            },
        );
        self.hardware_check(deadline)?;
        self.complete_finished(result)
    }
    /// A fresh assertion tests only the actual retained candidate. This route
    /// cannot create another credential, mutation or candidate after restart.
    pub fn resume_interrupted_hardware_method(
        self,
        mutation: Id,
        expected_generation: u64,
        current: Credential<'_>,
        slot: [u8; 16],
        protect: bool,
        hint: crate::native_hardware::DeviceHint,
    ) -> Result<(NativeWallet, Session)> {
        if matches!(
            current,
            Credential::Hardware { .. } | Credential::Passkey { .. }
        ) {
            return Err(WalletError::RecoveryGuarded);
        }
        let deadline = Instant::now() + Duration::from_secs(120);
        self.hardware_check(deadline)?;
        let descriptor =
            ProtectedSetup::locked_hardware_descriptor(&self.directory, self.vault_id, slot, true)?;
        let check = || self.hardware_check(deadline);
        let readback = hardware::BoundReadback {
            hint,
            operation: mutation,
            deadline,
            check: &check,
        };
        let change = if protect {
            MethodChange::ProtectHardware {
                descriptor: &descriptor,
                enrollment: None,
                operation_id: mutation,
                readback: &readback,
            }
        } else {
            MethodChange::AddHardware {
                descriptor: &descriptor,
                enrollment: None,
                operation_id: mutation,
                readback: &readback,
            }
        };
        let result = NativeWallet::resume_interrupted_method(
            &self.directory,
            self.vault_id,
            mutation,
            expected_generation,
            current,
            change,
        );
        self.hardware_check(deadline)?;
        self.complete_finished(result)
    }
    /// Restart continuation using an already enrolled CURRENT key. Both
    /// CURRENT and saved candidate use fresh assertions; makeCredential is absent.
    pub fn resume_interrupted_hardware_method_with_key(
        self,
        mutation: Id,
        expected_generation: u64,
        current_slot: [u8; 16],
        current_hint: crate::native_hardware::DeviceHint,
        candidate_slot: [u8; 16],
        protect: bool,
        candidate_hint: crate::native_hardware::DeviceHint,
    ) -> Result<(NativeWallet, Session)> {
        let deadline = Instant::now() + Duration::from_secs(120);
        self.hardware_check(deadline)?;
        let current_descriptor = ProtectedSetup::locked_hardware_descriptor(
            &self.directory,
            self.vault_id,
            current_slot,
            false,
        )?;
        let descriptor = ProtectedSetup::locked_hardware_descriptor(
            &self.directory,
            self.vault_id,
            candidate_slot,
            true,
        )?;
        let check = || self.hardware_check(deadline);
        let material = hardware::wait_bound(
            crate::native_hardware::HardwareWorker::authenticate(
                current_descriptor,
                mutation,
                deadline,
                current_hint,
            )?,
            &check,
        )?;
        let readback = hardware::BoundReadback {
            hint: candidate_hint,
            operation: mutation,
            deadline,
            check: &check,
        };
        let change = if protect {
            MethodChange::ProtectHardware {
                descriptor: &descriptor,
                enrollment: None,
                operation_id: mutation,
                readback: &readback,
            }
        } else {
            MethodChange::AddHardware {
                descriptor: &descriptor,
                enrollment: None,
                operation_id: mutation,
                readback: &readback,
            }
        };
        let result = NativeWallet::resume_interrupted_method(
            &self.directory,
            self.vault_id,
            mutation,
            expected_generation,
            Credential::Hardware {
                material: &material,
                operation_id: mutation,
            },
            change,
        );
        self.hardware_check(deadline)?;
        self.complete_finished(result)
    }
    /// Fresh passkey CURRENT authority can continue the original hardware
    /// candidate without requiring a password or recreating its registration.
    pub fn resume_interrupted_hardware_method_with_passkey(
        self,
        mutation: Id,
        expected_generation: u64,
        current_slot: [u8; 16],
        current_profile: crate::native_passkey::BrowserProfile,
        candidate_slot: [u8; 16],
        protect: bool,
        candidate_hint: crate::native_hardware::DeviceHint,
    ) -> Result<(NativeWallet, Session)> {
        let deadline = Instant::now() + Duration::from_secs(120);
        self.passkey_check(deadline)?;
        let descriptor = ProtectedSetup::locked_hardware_descriptor(
            &self.directory,
            self.vault_id,
            candidate_slot,
            true,
        )?;
        let material = self.authenticate_passkey_for(
            current_slot,
            current_profile,
            mutation,
            deadline,
            crate::native_passkey::CeremonyPurpose::Action,
        )?;
        let check = || self.hardware_check(deadline);
        let readback = hardware::BoundReadback {
            hint: candidate_hint,
            operation: mutation,
            deadline,
            check: &check,
        };
        let change = if protect {
            MethodChange::ProtectHardware {
                descriptor: &descriptor,
                enrollment: None,
                operation_id: mutation,
                readback: &readback,
            }
        } else {
            MethodChange::AddHardware {
                descriptor: &descriptor,
                enrollment: None,
                operation_id: mutation,
                readback: &readback,
            }
        };
        let result = NativeWallet::resume_interrupted_method(
            &self.directory,
            self.vault_id,
            mutation,
            expected_generation,
            Credential::Passkey {
                material: &material,
                operation_id: mutation,
            },
            change,
        );
        self.passkey_check(deadline)?;
        self.complete_finished(result)
    }
    /// Continue the exact registered credential when its first assertion failed
    /// before a CANDIDATE existed. This path never calls makeCredential.
    pub fn resume_registered_hardware_method(
        self,
        mutation: Id,
        expected_generation: u64,
        current: Credential<'_>,
        slot: [u8; 16],
        protect: bool,
        hint: crate::native_hardware::DeviceHint,
    ) -> Result<(NativeWallet, Session)> {
        if matches!(
            current,
            Credential::Hardware { .. } | Credential::Passkey { .. }
        ) {
            return Err(WalletError::RecoveryGuarded);
        }
        let deadline = Instant::now() + Duration::from_secs(120);
        self.hardware_check(deadline)?;
        let descriptor = ProtectedSetup::locked_enrollment_descriptor(
            &self.directory,
            self.vault_id,
            mutation,
            expected_generation,
            slot,
            mutation,
        )?;
        let result = self.complete_registered_hardware_method(
            mutation,
            expected_generation,
            current,
            protect,
            descriptor,
            hint,
            deadline,
        );
        self.hardware_check(deadline)?;
        self.complete_finished(result)
    }
    pub fn resume_registered_hardware_method_with_key(
        self,
        mutation: Id,
        expected_generation: u64,
        current_slot: [u8; 16],
        current_hint: crate::native_hardware::DeviceHint,
        slot: [u8; 16],
        protect: bool,
        hint: crate::native_hardware::DeviceHint,
    ) -> Result<(NativeWallet, Session)> {
        let deadline = Instant::now() + Duration::from_secs(120);
        self.hardware_check(deadline)?;
        let descriptor = ProtectedSetup::locked_enrollment_descriptor(
            &self.directory,
            self.vault_id,
            mutation,
            expected_generation,
            slot,
            mutation,
        )?;
        let current_descriptor = ProtectedSetup::locked_hardware_descriptor(
            &self.directory,
            self.vault_id,
            current_slot,
            false,
        )?;
        let check = || self.hardware_check(deadline);
        let material = hardware::wait_bound(
            crate::native_hardware::HardwareWorker::authenticate(
                current_descriptor,
                mutation,
                deadline,
                current_hint,
            )?,
            &check,
        )?;
        let result = self.complete_registered_hardware_method(
            mutation,
            expected_generation,
            Credential::Hardware {
                material: &material,
                operation_id: mutation,
            },
            protect,
            descriptor,
            hint,
            deadline,
        );
        self.hardware_check(deadline)?;
        self.complete_finished(result)
    }
    /// Receipt-known hardware continuation with a freshly authenticated
    /// existing passkey. Both providers share this original opening deadline.
    pub fn resume_registered_hardware_method_with_passkey(
        self,
        mutation: Id,
        expected_generation: u64,
        current_slot: [u8; 16],
        current_profile: crate::native_passkey::BrowserProfile,
        slot: [u8; 16],
        protect: bool,
        hint: crate::native_hardware::DeviceHint,
    ) -> Result<(NativeWallet, Session)> {
        let deadline = Instant::now() + Duration::from_secs(120);
        self.passkey_check(deadline)?;
        let descriptor = ProtectedSetup::locked_enrollment_descriptor(
            &self.directory,
            self.vault_id,
            mutation,
            expected_generation,
            slot,
            mutation,
        )?;
        let material = self.authenticate_passkey_for(
            current_slot,
            current_profile,
            mutation,
            deadline,
            crate::native_passkey::CeremonyPurpose::Action,
        )?;
        let result = self.complete_registered_hardware_method(
            mutation,
            expected_generation,
            Credential::Passkey {
                material: &material,
                operation_id: mutation,
            },
            protect,
            descriptor,
            hint,
            deadline,
        );
        self.passkey_check(deadline)?;
        self.complete_finished(result)
    }
    fn complete_registered_hardware_method(
        &self,
        mutation: Id,
        expected_generation: u64,
        current: Credential<'_>,
        protect: bool,
        descriptor: crate::native_hardware::HardwareDescriptor,
        hint: crate::native_hardware::DeviceHint,
        deadline: Instant,
    ) -> Result<(NativeWallet, Session)> {
        let mut setup =
            ProtectedSetup::open(&self.directory, self.vault_id, borrow_credential(&current))?;
        if setup.generation() != expected_generation || setup.is_protected()? == protect {
            return Err(WalletError::JournalRollback);
        }
        let check = || self.hardware_check(deadline);
        check()?;
        let enrollment = hardware::wait_bound(
            crate::native_hardware::HardwareWorker::authenticate(
                descriptor.clone(),
                mutation,
                deadline,
                hint.clone(),
            )?,
            &check,
        )?;
        let readback = hardware::BoundReadback {
            hint,
            operation: mutation,
            deadline,
            check: &check,
        };
        let change = if protect {
            MethodChange::ProtectHardware {
                descriptor: &descriptor,
                enrollment: Some(&enrollment),
                operation_id: mutation,
                readback: &readback,
            }
        } else {
            MethodChange::AddHardware {
                descriptor: &descriptor,
                enrollment: Some(&enrollment),
                operation_id: mutation,
                readback: &readback,
            }
        };
        setup.change_method(mutation, expected_generation, current, change)?;
        check()?;
        let result = NativeWallet::from_authenticated(
            &self.directory,
            self.vault_id,
            setup.generation(),
            setup.is_protected()?,
            None,
            false,
            setup.configuration_check()?,
        );
        drop(setup);
        result
    }
    /// Continue a known registration only while the retained create reservation
    /// proves no vault payload exists. Existing roots/candidates are never reset.
    pub fn resume_registered_hardware_create(
        self,
        slot: [u8; 16],
        hint: crate::native_hardware::DeviceHint,
        allocation: Id,
        namespace: Id,
        label: &str,
    ) -> Result<(NativeWallet, Session)> {
        self.ensure_pending()?;
        if slot == [0; 16] || allocation == [0; 32] || label.len() > 256 {
            return Err(WalletError::Request);
        }
        let operation = allocation;
        let descriptor = ProtectedSetup::preflight_registered_hardware_create(
            &self.directory,
            self.vault_id,
            slot,
            operation,
        )?;
        let deadline = Instant::now() + Duration::from_secs(120);
        let check = || self.hardware_check(deadline);
        check()?;
        let enrollment = hardware::wait_bound(
            crate::native_hardware::HardwareWorker::authenticate(
                descriptor,
                operation,
                deadline,
                hint.clone(),
            )?,
            &check,
        )?;
        let result = self.complete_hardware_create(
            &enrollment,
            hint,
            operation,
            deadline,
            allocation,
            namespace,
            label,
        );
        self.complete_finished(result)
    }
    fn complete_hardware_create(
        &self,
        enrollment: &crate::native_hardware::HardwareMaterial,
        hint: crate::native_hardware::DeviceHint,
        operation: Id,
        deadline: Instant,
        allocation: Id,
        namespace: Id,
        label: &str,
    ) -> Result<(NativeWallet, Session)> {
        let check = || self.hardware_check(deadline);
        check()?;
        let readback = hardware::BoundReadback {
            hint,
            operation,
            deadline,
            check: &check,
        };
        let setup = ProtectedSetup::create(
            &self.directory,
            self.vault_id,
            crate::protected_setup::Protection::Hardware {
                enrollment,
                operation_id: operation,
                readback: &readback,
            },
            allocation,
            namespace,
            label,
        )?;
        check()?;
        let result = NativeWallet::from_authenticated(
            &self.directory,
            self.vault_id,
            setup.generation(),
            setup.is_protected()?,
            None,
            false,
            setup.configuration_check()?,
        );
        drop(setup);
        result
    }
    /// Direct local hardware-only creation, without a temporary password.
    pub fn create_hardware(
        self,
        slot: [u8; 16],
        hint: crate::native_hardware::DeviceHint,
        allocation: Id,
        namespace: Id,
        label: &str,
    ) -> Result<(NativeWallet, Session)> {
        self.ensure_pending()?;
        if slot == [0; 16] || allocation == [0; 32] || label.len() > 256 {
            return Err(WalletError::Request);
        }
        ProtectedSetup::preflight_create(&self.directory, self.vault_id)?;
        let deadline = Instant::now() + Duration::from_secs(120);
        let operation = allocation;
        ProtectedSetup::begin_hardware_create(&self.directory, self.vault_id, slot, operation)?;
        let check = || self.hardware_check(deadline);
        if let Err(error) = check() {
            ProtectedSetup::abandon_hardware_create(
                &self.directory,
                self.vault_id,
                slot,
                operation,
            )?;
            return Err(error.into());
        }
        let (descriptor, revoked) = match crate::native_hardware::RegistrationWorker::register(
            self.vault_id,
            slot,
            operation,
            deadline,
            hint.clone(),
        )
        .and_then(|worker| hardware::wait_registration(worker, &check))
        {
            Ok(result) => result,
            Err(error) => {
                if error.creation_definitely_not_occurred() {
                    ProtectedSetup::abandon_hardware_create(
                        &self.directory,
                        self.vault_id,
                        slot,
                        operation,
                    )?;
                    return Err(error.into());
                }
                return Err(match error {
                    crate::native_hardware::Error::Cancelled
                    | crate::native_hardware::Error::Deadline => {
                        crate::native_hardware::Error::EnrollmentUncertain
                    }
                    other => other,
                }
                .into());
            }
        };
        ProtectedSetup::record_hardware_create_descriptor(
            &self.directory,
            self.vault_id,
            &descriptor,
            operation,
        )?;
        if let Some(error) = revoked {
            return Err(error.into());
        }
        check()?;
        let enrollment = hardware::wait_bound(
            crate::native_hardware::HardwareWorker::authenticate(
                descriptor,
                operation,
                deadline,
                hint.clone(),
            )?,
            &check,
        )?;
        let result = self.complete_hardware_create(
            &enrollment,
            hint,
            operation,
            deadline,
            allocation,
            namespace,
            label,
        );
        self.complete_finished(result)
    }
}
impl NativeOpening {
    fn passkey_check(&self, deadline: Instant) -> crate::native_passkey::Result<()> {
        if Instant::now() >= deadline {
            return Err(crate::native_passkey::Error::Deadline);
        }
        self.ensure_pending()
            .map_err(|_| crate::native_passkey::Error::Cancelled)
    }
    fn passkey_profile(
        &self,
        profile: crate::native_passkey::BrowserProfile,
        candidate: bool,
        purpose: crate::native_passkey::CeremonyPurpose,
    ) -> Result<crate::native_passkey::BrowserProfile> {
        let (generation, configuration) =
            ProtectedSetup::locked_passkey_context(&self.directory, self.vault_id, candidate)?;
        Ok(profile.with_context(generation, configuration, purpose))
    }
    fn authenticate_passkey(
        &self,
        slot: [u8; 16],
        hint: crate::native_passkey::BrowserProfile,
        operation: Id,
        deadline: Instant,
    ) -> Result<crate::native_passkey::PasskeyMaterial> {
        self.authenticate_passkey_for(
            slot,
            hint,
            operation,
            deadline,
            crate::native_passkey::CeremonyPurpose::Open,
        )
    }
    fn authenticate_passkey_for(
        &self,
        slot: [u8; 16],
        hint: crate::native_passkey::BrowserProfile,
        operation: Id,
        deadline: Instant,
        purpose: crate::native_passkey::CeremonyPurpose,
    ) -> Result<crate::native_passkey::PasskeyMaterial> {
        self.passkey_check(deadline)?;
        let context =
            ProtectedSetup::locked_passkey_context(&self.directory, self.vault_id, false)?;
        let descriptor =
            ProtectedSetup::locked_passkey_descriptor(&self.directory, self.vault_id, slot, false)?;
        let hint = hint.with_context(context.0, context.1, purpose);
        let check = || {
            self.passkey_check(deadline)?;
            let actual =
                ProtectedSetup::locked_passkey_context(&self.directory, self.vault_id, false)
                    .map_err(|_| crate::native_passkey::Error::StaleContext)?;
            if actual != context {
                return Err(crate::native_passkey::Error::StaleContext);
            }
            Ok(())
        };
        Ok(passkey::wait_bound(
            crate::native_passkey::PasskeyWorker::authenticate(
                descriptor, operation, deadline, hint,
            )?,
            &check,
        )?)
    }
    pub fn open_methods_passkey(
        self,
        slot: [u8; 16],
        hint: crate::native_passkey::BrowserProfile,
    ) -> Result<(NativeWallet, Session)> {
        let deadline = Instant::now() + Duration::from_secs(120);
        let operation = random()?;
        let material = self.authenticate_passkey(slot, hint, operation, deadline)?;
        let result = NativeWallet::open_methods(
            &self.directory,
            self.vault_id,
            Credential::Passkey {
                material: &material,
                operation_id: operation,
            },
        );
        self.passkey_check(deadline)?;
        self.complete_finished(result)
    }
    /// Initialize genuine local financial custody with the enrolled key under
    /// this original opening. Recovery enrollment and selected owner issuance
    /// remain separate; this returns a method-only native session, never an actor.
    pub fn initialize_passkey(
        self,
        slot: [u8; 16],
        hint: crate::native_passkey::BrowserProfile,
        binding: &AccountBinding,
        request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
    ) -> Result<(NativeWallet, Session, crate::protected_setup::Status)> {
        let (wallet, session, status, ()) =
            self.initialize_passkey_inner(slot, hint, binding, request, env, |_, _| Ok(()))?;
        Ok((wallet, session, status))
    }
    /// Trusted qualification may inspect the already authenticated constructor
    /// state inside this same opening, without a second factor ceremony. This
    /// callback and its private result do not exist in the public native API.
    #[cfg(test)]
    pub(crate) fn initialize_passkey_checked<T>(
        self,
        slot: [u8; 16],
        hint: crate::native_passkey::BrowserProfile,
        binding: &AccountBinding,
        request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
        inspect: impl FnOnce(&ProtectedSetup, &crate::protected_setup::Status) -> Result<T>,
    ) -> Result<(NativeWallet, Session, crate::protected_setup::Status, T)> {
        self.initialize_passkey_inner(slot, hint, binding, request, env, inspect)
    }
    fn initialize_passkey_inner<T>(
        self,
        slot: [u8; 16],
        hint: crate::native_passkey::BrowserProfile,
        binding: &AccountBinding,
        request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
        inspect: impl FnOnce(&ProtectedSetup, &crate::protected_setup::Status) -> Result<T>,
    ) -> Result<(NativeWallet, Session, crate::protected_setup::Status, T)> {
        let deadline = Instant::now() + Duration::from_secs(120);
        let operation = random()?;
        let material = self.authenticate_passkey(slot, hint, operation, deadline)?;
        self.passkey_check(deadline)?;
        let current = Credential::Passkey {
            material: &material,
            operation_id: operation,
        };
        let mut setup =
            ProtectedSetup::open(&self.directory, self.vault_id, borrow_credential(&current))?;
        let status = setup.initialize(current, binding, request, env)?;
        self.passkey_check(deadline)?;
        let checked = inspect(&setup, &status)?;
        self.passkey_check(deadline)?;
        let result = NativeWallet::from_authenticated(
            &self.directory,
            self.vault_id,
            setup.generation(),
            setup.is_protected()?,
            None,
            false,
            setup.configuration_check()?,
        );
        drop(setup);
        let (wallet, session) = self.complete_finished(result)?;
        Ok((wallet, session, status, checked))
    }
    pub fn open_passkey(
        self,
        slot: [u8; 16],
        hint: crate::native_passkey::BrowserProfile,
        binding: &AccountBinding,
        request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
    ) -> Result<(NativeWallet, Session)> {
        let deadline = Instant::now() + Duration::from_secs(120);
        let operation = random()?;
        let material = self.authenticate_passkey(slot, hint, operation, deadline)?;
        let result = NativeWallet::open(
            &self.directory,
            self.vault_id,
            Credential::Passkey {
                material: &material,
                operation_id: operation,
            },
            binding,
            request,
            env,
        );
        self.passkey_check(deadline)?;
        self.complete_finished(result)
    }
    pub fn open_recovered_passkey(
        self,
        slot: [u8; 16],
        hint: crate::native_passkey::BrowserProfile,
        binding: &AccountBinding,
        request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
    ) -> Result<(NativeWallet, Session)> {
        let deadline = Instant::now() + Duration::from_secs(120);
        let operation = random()?;
        let material = self.authenticate_passkey(slot, hint, operation, deadline)?;
        let result = NativeWallet::open_recovered(
            &self.directory,
            self.vault_id,
            Credential::Passkey {
                material: &material,
                operation_id: operation,
            },
            binding,
            request,
            env,
        );
        self.passkey_check(deadline)?;
        self.complete_finished(result)
    }
    pub fn open_recovery_passkey(
        self,
        slot: [u8; 16],
        hint: crate::native_passkey::BrowserProfile,
    ) -> Result<(NativeWallet, Session)> {
        let deadline = Instant::now() + Duration::from_secs(120);
        let operation = random()?;
        let material = self.authenticate_passkey(slot, hint, operation, deadline)?;
        let result = NativeWallet::open_recovery(
            &self.directory,
            self.vault_id,
            Credential::Passkey {
                material: &material,
                operation_id: operation,
            },
        );
        self.passkey_check(deadline)?;
        self.complete_finished(result)
    }
    /// Reconcile the exact retained candidate or selected lost reply. This route
    /// cannot create another credential, mutation or candidate after restart.
    pub fn resume_interrupted_passkey_method(
        self,
        mutation: Id,
        expected_generation: u64,
        current: Credential<'_>,
        slot: [u8; 16],
        protect: bool,
        hint: crate::native_passkey::BrowserProfile,
    ) -> Result<(NativeWallet, Session)> {
        if matches!(
            current,
            Credential::Hardware { .. } | Credential::Passkey { .. }
        ) {
            return Err(WalletError::RecoveryGuarded);
        }
        let deadline = Instant::now() + Duration::from_secs(120);
        self.passkey_check(deadline)?;
        let result = self.complete_interrupted_passkey_method(
            mutation,
            expected_generation,
            current,
            slot,
            protect,
            hint,
            deadline,
        );
        self.complete_finished(result)
    }
    fn complete_interrupted_passkey_method(
        &self,
        mutation: Id,
        expected_generation: u64,
        current: Credential<'_>,
        slot: [u8; 16],
        protect: bool,
        hint: crate::native_passkey::BrowserProfile,
        deadline: Instant,
    ) -> Result<(NativeWallet, Session)> {
        self.passkey_check(deadline)?;
        let descriptor = ProtectedSetup::locked_passkey_resume_descriptor(
            &self.directory,
            self.vault_id,
            mutation,
            expected_generation,
            slot,
        )?;
        let check = || self.passkey_check(deadline);
        let readback = passkey::BoundReadback {
            hint,
            operation: mutation,
            deadline,
            check: &check,
        };
        let change = if protect {
            MethodChange::ProtectPasskey {
                descriptor: &descriptor,
                enrollment: None,
                operation_id: mutation,
                readback: &readback,
            }
        } else {
            MethodChange::AddPasskey {
                descriptor: &descriptor,
                enrollment: None,
                operation_id: mutation,
                readback: &readback,
            }
        };
        let result = NativeWallet::resume_interrupted_method(
            &self.directory,
            self.vault_id,
            mutation,
            expected_generation,
            current,
            change,
        );
        self.passkey_check(deadline)?;
        result
    }
    /// CURRENT and the exact saved candidate receive fresh assertions. Already
    /// selected lost replies reconcile only the original mutation and generation.
    pub fn resume_interrupted_passkey_method_with_passkey(
        self,
        mutation: Id,
        expected_generation: u64,
        current_slot: [u8; 16],
        current_hint: crate::native_passkey::BrowserProfile,
        candidate_slot: [u8; 16],
        protect: bool,
        candidate_hint: crate::native_passkey::BrowserProfile,
    ) -> Result<(NativeWallet, Session)> {
        let deadline = Instant::now() + Duration::from_secs(120);
        self.passkey_check(deadline)?;
        ProtectedSetup::locked_passkey_resume_descriptor(
            &self.directory,
            self.vault_id,
            mutation,
            expected_generation,
            candidate_slot,
        )?;
        let material = self.authenticate_passkey_for(
            current_slot,
            current_hint,
            mutation,
            deadline,
            crate::native_passkey::CeremonyPurpose::Action,
        )?;
        let result = self.complete_interrupted_passkey_method(
            mutation,
            expected_generation,
            Credential::Passkey {
                material: &material,
                operation_id: mutation,
            },
            candidate_slot,
            protect,
            candidate_hint,
            deadline,
        );
        self.complete_finished(result)
    }
    /// An independent existing security key can authenticate CURRENT while a
    /// passkey mutation resumes. No raw factor material enters this public API.
    pub fn resume_interrupted_passkey_method_with_key(
        self,
        mutation: Id,
        expected_generation: u64,
        current_slot: [u8; 16],
        current_hint: crate::native_hardware::DeviceHint,
        candidate_slot: [u8; 16],
        protect: bool,
        candidate_hint: crate::native_passkey::BrowserProfile,
    ) -> Result<(NativeWallet, Session)> {
        let deadline = Instant::now() + Duration::from_secs(120);
        self.passkey_check(deadline)?;
        ProtectedSetup::locked_passkey_resume_descriptor(
            &self.directory,
            self.vault_id,
            mutation,
            expected_generation,
            candidate_slot,
        )?;
        let material =
            self.authenticate_hardware(current_slot, current_hint, mutation, deadline)?;
        let result = self.complete_interrupted_passkey_method(
            mutation,
            expected_generation,
            Credential::Hardware {
                material: &material,
                operation_id: mutation,
            },
            candidate_slot,
            protect,
            candidate_hint,
            deadline,
        );
        self.complete_finished(result)
    }
    /// Continue the exact registered credential when its first assertion failed
    /// before a CANDIDATE existed. This path never calls makeCredential.
    pub fn resume_registered_passkey_method(
        self,
        mutation: Id,
        expected_generation: u64,
        current: Credential<'_>,
        slot: [u8; 16],
        protect: bool,
        hint: crate::native_passkey::BrowserProfile,
    ) -> Result<(NativeWallet, Session)> {
        if matches!(
            current,
            Credential::Hardware { .. } | Credential::Passkey { .. }
        ) {
            return Err(WalletError::RecoveryGuarded);
        }
        let deadline = Instant::now() + Duration::from_secs(120);
        self.passkey_check(deadline)?;
        let descriptor = ProtectedSetup::locked_passkey_enrollment_descriptor(
            &self.directory,
            self.vault_id,
            mutation,
            expected_generation,
            slot,
            mutation,
        )?;
        let result = self.complete_registered_passkey_method(
            mutation,
            expected_generation,
            current,
            protect,
            descriptor,
            hint,
            deadline,
        );
        self.passkey_check(deadline)?;
        self.complete_finished(result)
    }
    pub fn resume_registered_passkey_method_with_passkey(
        self,
        mutation: Id,
        expected_generation: u64,
        current_slot: [u8; 16],
        current_hint: crate::native_passkey::BrowserProfile,
        slot: [u8; 16],
        protect: bool,
        hint: crate::native_passkey::BrowserProfile,
    ) -> Result<(NativeWallet, Session)> {
        let deadline = Instant::now() + Duration::from_secs(120);
        self.passkey_check(deadline)?;
        let descriptor = ProtectedSetup::locked_passkey_enrollment_descriptor(
            &self.directory,
            self.vault_id,
            mutation,
            expected_generation,
            slot,
            mutation,
        )?;
        let current_descriptor = ProtectedSetup::locked_passkey_descriptor(
            &self.directory,
            self.vault_id,
            current_slot,
            false,
        )?;
        let check = || self.passkey_check(deadline);
        let current_hint = self.passkey_profile(
            current_hint,
            false,
            crate::native_passkey::CeremonyPurpose::Action,
        )?;
        let material = passkey::wait_bound(
            crate::native_passkey::PasskeyWorker::authenticate(
                current_descriptor,
                mutation,
                deadline,
                current_hint,
            )?,
            &check,
        )?;
        let result = self.complete_registered_passkey_method(
            mutation,
            expected_generation,
            Credential::Passkey {
                material: &material,
                operation_id: mutation,
            },
            protect,
            descriptor,
            hint,
            deadline,
        );
        self.passkey_check(deadline)?;
        self.complete_finished(result)
    }
    pub fn resume_registered_passkey_method_with_key(
        self,
        mutation: Id,
        expected_generation: u64,
        current_slot: [u8; 16],
        current_hint: crate::native_hardware::DeviceHint,
        slot: [u8; 16],
        protect: bool,
        hint: crate::native_passkey::BrowserProfile,
    ) -> Result<(NativeWallet, Session)> {
        let deadline = Instant::now() + Duration::from_secs(120);
        self.passkey_check(deadline)?;
        let descriptor = ProtectedSetup::locked_passkey_enrollment_descriptor(
            &self.directory,
            self.vault_id,
            mutation,
            expected_generation,
            slot,
            mutation,
        )?;
        let material =
            self.authenticate_hardware(current_slot, current_hint, mutation, deadline)?;
        let result = self.complete_registered_passkey_method(
            mutation,
            expected_generation,
            Credential::Hardware {
                material: &material,
                operation_id: mutation,
            },
            protect,
            descriptor,
            hint,
            deadline,
        );
        self.passkey_check(deadline)?;
        self.complete_finished(result)
    }
    fn complete_registered_passkey_method(
        &self,
        mutation: Id,
        expected_generation: u64,
        current: Credential<'_>,
        protect: bool,
        descriptor: crate::native_passkey::PasskeyDescriptor,
        hint: crate::native_passkey::BrowserProfile,
        deadline: Instant,
    ) -> Result<(NativeWallet, Session)> {
        let mut setup = ProtectedSetup::open_registered_passkey_resume(
            &self.directory,
            self.vault_id,
            borrow_credential(&current),
        )?;
        if setup.generation() != expected_generation || setup.is_protected()? == protect {
            return Err(WalletError::JournalRollback);
        }
        let check = || self.passkey_check(deadline);
        check()?;
        let hint =
            self.passkey_profile(hint, false, crate::native_passkey::CeremonyPurpose::Derive)?;
        let enrollment = passkey::wait_bound(
            crate::native_passkey::PasskeyWorker::authenticate(
                descriptor.clone(),
                mutation,
                deadline,
                hint.clone(),
            )?,
            &check,
        )?;
        let readback = passkey::BoundReadback {
            hint,
            operation: mutation,
            deadline,
            check: &check,
        };
        let change = if protect {
            MethodChange::ProtectPasskey {
                descriptor: &descriptor,
                enrollment: Some(&enrollment),
                operation_id: mutation,
                readback: &readback,
            }
        } else {
            MethodChange::AddPasskey {
                descriptor: &descriptor,
                enrollment: Some(&enrollment),
                operation_id: mutation,
                readback: &readback,
            }
        };
        setup.change_method(mutation, expected_generation, current, change)?;
        check()?;
        let result = NativeWallet::from_authenticated(
            &self.directory,
            self.vault_id,
            setup.generation(),
            setup.is_protected()?,
            None,
            false,
            setup.configuration_check()?,
        );
        drop(setup);
        result
    }
    /// Explicit continuation of one original direct-create candidate or its
    /// selected lost reply. This fresh opening cannot recreate a registration,
    /// root, payload or mutation, nor revive a previous expired opening.
    pub fn resume_created_passkey(
        self,
        slot: [u8; 16],
        hint: crate::native_passkey::BrowserProfile,
        allocation: Id,
        namespace: Id,
        label: &str,
    ) -> Result<(NativeWallet, Session)> {
        if slot == [0; 16] || allocation == [0; 32] || label.len() > 256 {
            return Err(WalletError::Request);
        }
        let deadline = Instant::now() + Duration::from_secs(120);
        self.passkey_check(deadline)?;
        let check = || self.passkey_check(deadline);
        let readback = passkey::BoundReadback {
            hint,
            operation: allocation,
            deadline,
            check: &check,
        };
        let setup = ProtectedSetup::resume_created_passkey(
            &self.directory,
            self.vault_id,
            slot,
            allocation,
            &readback,
            allocation,
            namespace,
            label,
        )?;
        check()?;
        let result = NativeWallet::from_authenticated(
            &self.directory,
            self.vault_id,
            setup.generation(),
            setup.is_protected()?,
            None,
            false,
            setup.configuration_check()?,
        );
        drop(setup);
        self.complete_finished(result)
    }
    /// Continue a known registration only while the retained create reservation
    /// proves no vault payload exists. Existing roots/candidates are never reset.
    pub fn resume_registered_passkey_create(
        self,
        slot: [u8; 16],
        hint: crate::native_passkey::BrowserProfile,
        allocation: Id,
        namespace: Id,
        label: &str,
    ) -> Result<(NativeWallet, Session)> {
        self.ensure_pending()?;
        if slot == [0; 16] || allocation == [0; 32] || label.len() > 256 {
            return Err(WalletError::Request);
        }
        let operation = allocation;
        let descriptor = ProtectedSetup::preflight_registered_passkey_create(
            &self.directory,
            self.vault_id,
            slot,
            operation,
        )?;
        if !descriptor.prf_enabled() {
            return Err(crate::native_passkey::Error::Unsupported.into());
        }
        let deadline = Instant::now() + Duration::from_secs(120);
        let (generation, configuration) = ProtectedSetup::passkey_create_context(
            &self.directory,
            self.vault_id,
            slot,
            operation,
        )?;
        let hint = hint.with_context(
            generation,
            configuration,
            crate::native_passkey::CeremonyPurpose::Derive,
        );
        let check = || self.passkey_check(deadline);
        check()?;
        let enrollment = passkey::wait_bound(
            crate::native_passkey::PasskeyWorker::authenticate(
                descriptor,
                operation,
                deadline,
                hint.clone(),
            )?,
            &check,
        )?;
        let result = self.complete_passkey_create(
            &enrollment,
            hint,
            operation,
            deadline,
            allocation,
            namespace,
            label,
        );
        self.complete_finished(result)
    }
    fn complete_passkey_create(
        &self,
        enrollment: &crate::native_passkey::PasskeyMaterial,
        hint: crate::native_passkey::BrowserProfile,
        operation: Id,
        deadline: Instant,
        allocation: Id,
        namespace: Id,
        label: &str,
    ) -> Result<(NativeWallet, Session)> {
        let check = || self.passkey_check(deadline);
        check()?;
        let readback = passkey::BoundReadback {
            hint,
            operation,
            deadline,
            check: &check,
        };
        let setup = ProtectedSetup::create(
            &self.directory,
            self.vault_id,
            crate::protected_setup::Protection::Passkey {
                enrollment,
                operation_id: operation,
                readback: &readback,
            },
            allocation,
            namespace,
            label,
        )?;
        check()?;
        let result = NativeWallet::from_authenticated(
            &self.directory,
            self.vault_id,
            setup.generation(),
            setup.is_protected()?,
            None,
            false,
            setup.configuration_check()?,
        );
        drop(setup);
        result
    }
    /// Direct local passkey-only creation, without a temporary password.
    pub fn create_passkey(
        self,
        slot: [u8; 16],
        hint: crate::native_passkey::BrowserProfile,
        allocation: Id,
        namespace: Id,
        label: &str,
    ) -> Result<(NativeWallet, Session)> {
        self.ensure_pending()?;
        if slot == [0; 16] || allocation == [0; 32] || label.len() > 256 {
            return Err(WalletError::Request);
        }
        ProtectedSetup::preflight_create(&self.directory, self.vault_id)?;
        let deadline = Instant::now() + Duration::from_secs(120);
        let operation = allocation;
        ProtectedSetup::begin_passkey_create(&self.directory, self.vault_id, slot, operation)?;
        let check = || self.passkey_check(deadline);
        if let Err(error) = check() {
            ProtectedSetup::abandon_passkey_create(
                &self.directory,
                self.vault_id,
                slot,
                operation,
            )?;
            return Err(error.into());
        }
        let (generation, configuration) = ProtectedSetup::passkey_create_context(
            &self.directory,
            self.vault_id,
            slot,
            operation,
        )?;
        let hint = hint.with_context(
            generation,
            configuration,
            crate::native_passkey::CeremonyPurpose::Register,
        );
        let (descriptor, revoked) = match crate::native_passkey::RegistrationWorker::register(
            self.vault_id,
            slot,
            operation,
            deadline,
            hint.clone(),
        )
        .and_then(|worker| passkey::wait_registration(worker, &check))
        {
            Ok(result) => result,
            Err(error) => {
                if error.creation_definitely_not_occurred() {
                    ProtectedSetup::abandon_passkey_create(
                        &self.directory,
                        self.vault_id,
                        slot,
                        operation,
                    )?;
                    return Err(error.into());
                }
                return Err(match error {
                    crate::native_passkey::Error::Cancelled
                    | crate::native_passkey::Error::Deadline => {
                        crate::native_passkey::Error::EnrollmentUncertain
                    }
                    other => other,
                }
                .into());
            }
        };
        ProtectedSetup::record_passkey_create_descriptor(
            &self.directory,
            self.vault_id,
            &descriptor,
            operation,
        )?;
        if !descriptor.prf_enabled() {
            return Err(crate::native_passkey::Error::Unsupported.into());
        }
        if let Some(error) = revoked {
            return Err(error.into());
        }
        check()?;
        let hint = hint.with_context(
            generation,
            configuration,
            crate::native_passkey::CeremonyPurpose::Derive,
        );
        let enrollment = passkey::wait_bound(
            crate::native_passkey::PasskeyWorker::authenticate(
                descriptor,
                operation,
                deadline,
                hint.clone(),
            )?,
            &check,
        )?;
        let result = self.complete_passkey_create(
            &enrollment,
            hint,
            operation,
            deadline,
            allocation,
            namespace,
            label,
        );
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
    #[test]
    fn portable_opening_has_no_session_timer_and_cannot_revive_after_lock() {
        assert!(NativeWallet::begin_portable_open([0; 32]).is_err());
        let opening = NativeWallet::begin_portable_open([9; 32]).unwrap();
        assert_eq!(opening.timers(), SessionTimers::default());
        assert_eq!(opening.timers().idle, None);
        assert_eq!(opening.timers().maximum, None);
        assert!(opening.deadline() <= Instant::now() + Duration::from_secs(120));
        assert!(opening.check_pending().is_ok());
        let lifecycle = opening.lifecycle_handle();
        assert!(!lifecycle.notify(LifecycleEvent::Minimize).unwrap());
        assert!(opening.check_pending().is_ok());
        assert!(lifecycle.notify(LifecycleEvent::ScreenLock).unwrap());
        assert!(opening.cancelled.load(Ordering::Acquire));
        assert!(opening.check_pending().is_err());
        assert!(!lifecycle.notify(LifecycleEvent::ScreenUnlock).unwrap());
        let mut called = false;
        assert!(
            opening
                .finish(|_| {
                    called = true;
                    Err(WalletError::RecoveryGuarded)
                })
                .is_err()
        );
        assert!(
            !called,
            "revoked opening cannot start import or another prompt"
        );
        assert!(lifecycle.shared.state.lock().unwrap().target.is_none());
    }

    #[test]
    fn portable_opening_keeps_original_deadline_and_abandonment_revokes() {
        let mut opening = NativeWallet::begin_portable_open([8; 32]).unwrap();
        let lifecycle = opening.lifecycle_handle();
        opening.deadline = Instant::now() - Duration::from_millis(1);
        assert!(opening.check_pending().is_err());
        drop(opening);
        assert!(lifecycle.shared.state.lock().unwrap().revoked);
        assert!(lifecycle.shared.state.lock().unwrap().target.is_none());
    }
    use crate::protected_setup::Protection;
    use std::os::unix::fs::PermissionsExt;
    #[test]
    fn original_opening_refuses_replayed_external_hardware_material() {
        let id = [1; 32];
        let material = crate::native_hardware::HardwareMaterial::test_fixture(
            crate::native_hardware::HardwareDescriptor::test_fixture(id, [2; 16], 3),
            [4; 32],
            [5; 32],
        );
        let opening =
            NativeWallet::begin_open(Path::new("/unused-native-opening-contract"), id).unwrap();
        let lifecycle = opening.lifecycle_handle();
        assert!(
            opening
                .open_methods(Credential::Hardware {
                    material: &material,
                    operation_id: [5; 32]
                })
                .is_err()
        );
        assert!(
            lifecycle.shared.state.lock().unwrap().revoked,
            "late result cannot obtain a replacement opening"
        );
    }
    #[test]
    fn original_opening_refuses_replayed_external_passkey_material() {
        let id = [1; 32];
        let material = crate::native_passkey::PasskeyMaterial::test_fixture(
            crate::native_passkey::PasskeyDescriptor::test_fixture(id, [2; 16], 3),
            [4; 32],
            [5; 32],
        );
        let opening =
            NativeWallet::begin_open(Path::new("/unused-native-passkey-opening-contract"), id)
                .unwrap();
        let lifecycle = opening.lifecycle_handle();
        assert!(
            opening
                .open_methods(Credential::Passkey {
                    material: &material,
                    operation_id: [5; 32],
                })
                .is_err()
        );
        assert!(lifecycle.shared.state.lock().unwrap().revoked);
    }
    #[test]
    fn passkey_original_opening_checks_revocation_and_finite_deadline_before_work() {
        let opening = NativeWallet::begin_open(
            Path::new("/unused-native-passkey-opening-contract"),
            [1; 32],
        )
        .unwrap();
        let deadline = Instant::now() + Duration::from_secs(120);
        assert!(opening.passkey_check(deadline).is_ok());
        assert_eq!(
            opening.passkey_check(Instant::now()),
            Err(crate::native_passkey::Error::Deadline)
        );
        let lifecycle = opening.lifecycle_handle();
        lifecycle.notify(LifecycleEvent::ScreenLock).unwrap();
        assert_eq!(
            opening.passkey_check(deadline),
            Err(crate::native_passkey::Error::Cancelled)
        );
        lifecycle.notify(LifecycleEvent::ScreenUnlock).unwrap();
        assert_eq!(
            opening.passkey_check(deadline),
            Err(crate::native_passkey::Error::Cancelled),
            "a provider reply cannot revive the original revoked opening"
        );
    }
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
