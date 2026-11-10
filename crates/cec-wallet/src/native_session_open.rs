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
        if matches!(current, Credential::Hardware { .. }) {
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
        if matches!(current, Credential::Hardware { .. }) {
            return Err(WalletError::RecoveryGuarded);
        }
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
        if matches!(current, Credential::Hardware { .. }) {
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
        if matches!(current, Credential::Hardware { .. })
            || matches!(
                change,
                MethodChange::AddHardware { .. } | MethodChange::ProtectHardware { .. }
            )
        {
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
        if matches!(current, Credential::Hardware { .. }) {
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
        if matches!(current, Credential::Hardware { .. }) {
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
        if matches!(current, Credential::Hardware { .. }) {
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
