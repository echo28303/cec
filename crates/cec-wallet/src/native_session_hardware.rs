//! Hardware ceremonies belong to one original native opening or exact action.
//! Only public descriptors survive a method attempt; transient material never
//! enters wallet/session state. Every worker is cancelled and joined on refusal.
use super::*;
use crate::native_hardware::{
    self as provider, DeviceHint, HardwareDescriptor, HardwareMaterial, HardwareReadback,
    HardwareWorker, RegistrationWorker,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HardwareScope {
    LocalVault,
    PortableRecovery,
}

pub(super) fn wait_bound(
    worker: HardwareWorker,
    check: &dyn Fn() -> provider::Result<()>,
) -> provider::Result<HardwareMaterial> {
    loop {
        if let Err(error) = check() {
            worker.cancel();
            // Never detach a PIN/secret-bearing worker, even after revocation.
            let _ = worker.join();
            return Err(error);
        }
        if worker.is_finished() {
            let material = worker.join()?;
            check()?;
            return Ok(material);
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}
/// A completed registration contains public metadata only. Retain that exact
/// descriptor even when cancellation won, so a created credential is never lost
/// between makeCredential and its first secret assertion.
pub(super) fn wait_registration(
    worker: RegistrationWorker,
    check: &dyn Fn() -> provider::Result<()>,
) -> provider::Result<(HardwareDescriptor, Option<provider::Error>)> {
    loop {
        if let Err(error) = check() {
            worker.cancel();
            return Ok((worker.join()?, Some(error)));
        }
        if worker.is_finished() {
            let descriptor = worker.join()?;
            return Ok((descriptor, check().err()));
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}
pub(super) struct BoundReadback<'a> {
    pub hint: DeviceHint,
    pub operation: Id,
    pub deadline: Instant,
    pub check: &'a dyn Fn() -> provider::Result<()>,
}
impl HardwareReadback for BoundReadback<'_> {
    fn authenticate(&self, descriptor: &HardwareDescriptor) -> provider::Result<HardwareMaterial> {
        (self.check)()?;
        wait_bound(
            HardwareWorker::authenticate(
                descriptor.clone(),
                self.operation,
                self.deadline,
                self.hint.clone(),
            )?,
            self.check,
        )
    }
    fn check_current(&self) -> provider::Result<()> {
        (self.check)()
    }
}
pub(super) fn admitted_check(cancelled: &AtomicBool, deadline: Instant) -> provider::Result<()> {
    if cancelled.load(Ordering::Acquire) {
        return Err(provider::Error::Cancelled);
    }
    if Instant::now() >= deadline {
        return Err(provider::Error::Deadline);
    }
    Ok(())
}
impl NativeWallet {
    /// Binds intent, slot, mutation, local scope and the original action BEFORE
    /// creating a credential. Portable recovery enrollment is not implemented.
    pub fn preview_hardware_method(
        &mut self,
        session: &Session,
        mutation: Id,
        slot: [u8; 16],
        protect: bool,
        scope: HardwareScope,
    ) -> Result<MethodPreview> {
        self.authority.check_session(session).map_err(refused)?;
        if scope != HardwareScope::LocalVault
            || slot == [0; 16]
            || mutation == [0; 32]
            || protect == self.protected
        {
            return Err(WalletError::RecoveryGuarded);
        }
        if self
            .method
            .as_ref()
            .is_some_and(|m| m.attempted || m.deadline > Instant::now())
        {
            return Err(WalletError::Busy);
        }
        self.stage_method(session, mutation, OwnedMethod::Hardware { slot, protect })
    }
    pub fn authorize_sensitive_hardware(
        &self,
        session: &Session,
        preview: &ActionPreview,
        slot: [u8; 16],
        hint: DeviceHint,
    ) -> Result<WireAuthorization> {
        let deadline = self
            .authority
            .pending_sensitive_deadline(session, preview)
            .map_err(refused)?;
        let operation = random()?;
        let descriptor = ProtectedSetup::locked_hardware_descriptor(
            &self.directory,
            self.vault_id,
            slot,
            false,
        )?;
        let check = || {
            admitted_check(&self.hardware_cancelled, deadline)?;
            self.authority
                .pending_sensitive_deadline(session, preview)
                .map(|_| ())
                .map_err(|_| provider::Error::StaleContext)
        };
        let material = wait_bound(
            HardwareWorker::authenticate(descriptor, operation, deadline, hint)?,
            &check,
        )?;
        self.authorize_sensitive_current(
            session,
            preview,
            Credential::Hardware {
                material: &material,
                operation_id: operation,
            },
        )
    }
    /// Fresh CURRENT hardware authentication for a previously staged ordinary
    /// method change (including password removal). It does not reuse opening.
    pub fn change_method_hardware(
        &mut self,
        session: &Session,
        preview: &MethodPreview,
        slot: [u8; 16],
        hint: DeviceHint,
    ) -> Result<()> {
        let deadline = self
            .authority
            .pending_sensitive_deadline(session, &preview.approval)
            .map_err(refused)?;
        let operation = random()?;
        let descriptor = ProtectedSetup::locked_hardware_descriptor(
            &self.directory,
            self.vault_id,
            slot,
            false,
        )?;
        let material = {
            let check = || {
                admitted_check(&self.hardware_cancelled, deadline)?;
                self.authority
                    .pending_sensitive_deadline(session, &preview.approval)
                    .map(|_| ())
                    .map_err(|_| provider::Error::StaleContext)
            };
            wait_bound(
                HardwareWorker::authenticate(descriptor, operation, deadline, hint)?,
                &check,
            )?
        };
        self.change_method_current(
            session,
            preview,
            Credential::Hardware {
                material: &material,
                operation_id: operation,
            },
        )
    }
    /// Admit exact CURRENT-authenticated intent, then enroll under that original
    /// finite action. Any uncertain creation is retained as attempted, never retried.
    pub fn change_hardware_method(
        &mut self,
        session: &Session,
        preview: &MethodPreview,
        current: Credential<'_>,
        hint: DeviceHint,
    ) -> Result<()> {
        if matches!(
            current,
            Credential::Hardware { .. } | Credential::Passkey { .. }
        ) {
            return Err(WalletError::RecoveryGuarded);
        }
        self.change_hardware_method_current(session, preview, current, hint)
    }
    pub(super) fn change_hardware_method_current(
        &mut self,
        session: &Session,
        preview: &MethodPreview,
        current: Credential<'_>,
        hint: DeviceHint,
    ) -> Result<()> {
        let deadline = self
            .authority
            .pending_sensitive_deadline(session, &preview.approval)
            .map_err(refused)?;
        let stage = self
            .method
            .as_ref()
            .filter(|m| m.id == preview.id && !m.attempted && m.deadline > Instant::now())
            .ok_or(WalletError::RecoveryGuarded)?;
        let (slot, protect) = match stage.change {
            OwnedMethod::Hardware { slot, protect, .. } => (slot, protect),
            _ => return Err(WalletError::RecoveryGuarded),
        };
        let mut setup =
            ProtectedSetup::open(&self.directory, self.vault_id, borrow_credential(&current))?;
        if setup.generation() != stage.generation || setup.is_protected()? != self.protected {
            return Err(WalletError::JournalRollback);
        }
        let grant = self
            .authority
            .approve_sensitive_authenticated(session, &preview.approval)
            .map_err(refused)?;
        self.authority
            .consume_local(&grant, LocalAction::MethodChange, &stage.id)
            .map_err(refused)?;
        let stage = self.method.as_mut().unwrap();
        stage.attempted = true;
        let operation = stage.mutation;
        setup.begin_hardware_enrollment(stage.mutation, stage.generation, slot, operation)?;
        let check = || admitted_check(&self.hardware_cancelled, deadline);
        if let Err(error) = check() {
            setup.abandon_hardware_enrollment(stage.mutation, stage.generation, slot, operation)?;
            self.method = None;
            return Err(error.into());
        }
        let (descriptor, revoked) = match RegistrationWorker::register(
            self.vault_id,
            slot,
            operation,
            deadline,
            hint.clone(),
        )
        .and_then(|worker| wait_registration(worker, &check))
        {
            Ok(result) => result,
            Err(error) => {
                if error.creation_definitely_not_occurred() {
                    setup.abandon_hardware_enrollment(
                        stage.mutation,
                        stage.generation,
                        slot,
                        operation,
                    )?;
                    self.method = None;
                    return Err(error.into());
                }
                return Err(match error {
                    provider::Error::Cancelled | provider::Error::Deadline => {
                        provider::Error::EnrollmentUncertain
                    }
                    other => other,
                }
                .into());
            }
        };
        // This durable receipt precedes *any* attempt to derive a secret.
        setup.record_hardware_descriptor(
            stage.mutation,
            stage.generation,
            &descriptor,
            operation,
        )?;
        if let Some(error) = revoked {
            return Err(error.into());
        }
        check()?;
        let enrollment = wait_bound(
            HardwareWorker::authenticate(descriptor.clone(), operation, deadline, hint.clone())?,
            &check,
        )?;
        let readback = BoundReadback {
            hint,
            operation,
            deadline,
            check: &check,
        };
        let change = if protect {
            MethodChange::ProtectHardware {
                descriptor: &descriptor,
                enrollment: Some(&enrollment),
                operation_id: operation,
                readback: &readback,
            }
        } else {
            MethodChange::AddHardware {
                descriptor: &descriptor,
                enrollment: Some(&enrollment),
                operation_id: operation,
                readback: &readback,
            }
        };
        setup.change_method(stage.mutation, stage.generation, current, change)?;
        let generation = setup.generation();
        let protected = setup.is_protected()?;
        drop(setup);
        self.configuration_generation = generation;
        self.protected = protected;
        self.authority
            .configuration_changed(configuration(generation), protected);
        self.lock()?;
        Ok(())
    }
    /// Hardware CURRENT may authorize adding a second independent key, without
    /// requiring a password. Both ceremonies remain one exact action operation.
    pub fn change_hardware_method_with_key(
        &mut self,
        session: &Session,
        preview: &MethodPreview,
        current_slot: [u8; 16],
        current_hint: DeviceHint,
        new_hint: DeviceHint,
    ) -> Result<()> {
        let deadline = self
            .authority
            .pending_sensitive_deadline(session, &preview.approval)
            .map_err(refused)?;
        let operation = self
            .method
            .as_ref()
            .filter(|s| s.id == preview.id && !s.attempted)
            .ok_or(WalletError::RecoveryGuarded)?
            .mutation;
        let descriptor = ProtectedSetup::locked_hardware_descriptor(
            &self.directory,
            self.vault_id,
            current_slot,
            false,
        )?;
        let material = {
            let check = || {
                admitted_check(&self.hardware_cancelled, deadline)?;
                self.authority
                    .pending_sensitive_deadline(session, &preview.approval)
                    .map(|_| ())
                    .map_err(|_| provider::Error::StaleContext)
            };
            wait_bound(
                HardwareWorker::authenticate(descriptor, operation, deadline, current_hint)?,
                &check,
            )?
        };
        self.change_hardware_method_current(
            session,
            preview,
            Credential::Hardware {
                material: &material,
                operation_id: operation,
            },
            new_hint,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn wallet() -> (NativeWallet, Session) {
        NativeWallet::from_authenticated(
            Path::new("/unused-native-hardware-contract"),
            [11; 32],
            1,
            false,
            None,
            false,
            Arc::new(|| true),
        )
        .unwrap()
    }
    #[test]
    fn portable_scope_and_pre_enrolled_secret_cannot_stage_native_enrollment() {
        let (mut wallet, session) = wallet();
        assert!(
            wallet
                .preview_hardware_method(
                    &session,
                    [1; 32],
                    [2; 16],
                    true,
                    HardwareScope::PortableRecovery
                )
                .is_err()
        );
        assert!(wallet.method.is_none());
        let descriptor = HardwareDescriptor::test_fixture(wallet.vault_id, [2; 16], 3);
        let material = HardwareMaterial::test_fixture(descriptor.clone(), [4; 32], [5; 32]);
        struct NoPrompt;
        impl HardwareReadback for NoPrompt {
            fn check_current(&self) -> provider::Result<()> {
                panic!("no provider work before native admission")
            }
            fn authenticate(&self, _: &HardwareDescriptor) -> provider::Result<HardwareMaterial> {
                panic!("pre-enrolled secret refused")
            }
        }
        assert!(
            wallet
                .preview_method(
                    &session,
                    [1; 32],
                    MethodChange::ProtectHardware {
                        descriptor: &descriptor,
                        enrollment: Some(&material),
                        operation_id: [5; 32],
                        readback: &NoPrompt
                    }
                )
                .is_err()
        );
        assert!(wallet.method.is_none());
        assert!(wallet.authority.check_session(&session).is_ok());
        let preview = wallet
            .preview_hardware_method(&session, [1; 32], [2; 16], true, HardwareScope::LocalVault)
            .unwrap();
        let display = wallet.method_display(&session, &preview).unwrap();
        assert_eq!(display.scope, HardwareScope::LocalVault);
        assert_eq!(display.kind, MethodKind::ProtectHardware);
        wallet.cancel_method(&session, &preview).unwrap();
    }
    #[test]
    fn public_credential_cannot_replay_hardware_result_into_later_action() {
        let (mut wallet, session) = wallet();
        let descriptor = HardwareDescriptor::test_fixture(wallet.vault_id, [2; 16], 3);
        let material = HardwareMaterial::test_fixture(descriptor, [4; 32], [5; 32]);
        let preview = wallet
            .preview_method(
                &session,
                [1; 32],
                MethodChange::Protect {
                    slot: [8; 16],
                    password: b"p",
                },
            )
            .unwrap();
        assert!(
            wallet
                .authorize_sensitive(
                    &session,
                    preview.authorization_preview(),
                    Credential::Hardware {
                        material: &material,
                        operation_id: [5; 32]
                    }
                )
                .is_err()
        );
        assert!(
            wallet
                .change_method(
                    &session,
                    &preview,
                    Credential::Hardware {
                        material: &material,
                        operation_id: [5; 32]
                    }
                )
                .is_err()
        );
        assert!(
            wallet
                .authority
                .pending_sensitive_deadline(&session, preview.authorization_preview())
                .is_ok(),
            "refusal does not consume the exact original action"
        );
        assert!(wallet.authority.check_session(&session).is_ok());
    }
    #[test]
    fn cancelled_registration_retains_exact_public_receipt_after_join() {
        let expected = HardwareDescriptor::test_fixture([1; 32], [2; 16], 3);
        let returned = expected.clone();
        let finished = Arc::new(AtomicBool::new(false));
        let completed = finished.clone();
        let worker = RegistrationWorker::test_worker(move || {
            std::thread::sleep(Duration::from_millis(20));
            completed.store(true, Ordering::Release);
            Ok(returned)
        });
        let (descriptor, revoked) =
            wait_registration(worker, &|| Err(provider::Error::Cancelled)).unwrap();
        assert!(
            descriptor == expected,
            "registration receipt survives cancellation for durable retention"
        );
        assert_eq!(revoked, Some(provider::Error::Cancelled));
        assert!(finished.load(Ordering::Acquire));
    }
    #[test]
    fn cancelled_owned_worker_is_joined_and_late_success_cannot_escape() {
        let finished = Arc::new(AtomicBool::new(false));
        let completed = finished.clone();
        let worker = HardwareWorker::test_worker(move || {
            std::thread::sleep(Duration::from_millis(20));
            completed.store(true, Ordering::Release);
            Ok(HardwareMaterial::test_fixture(
                HardwareDescriptor::test_fixture([1; 32], [2; 16], 3),
                [4; 32],
                [5; 32],
            ))
        });
        let result = wait_bound(worker, &|| Err(provider::Error::Cancelled));
        assert!(matches!(result, Err(provider::Error::Cancelled)));
        assert!(
            finished.load(Ordering::Acquire),
            "caller observes worker joined before custody may drop"
        );
    }
    #[test]
    fn original_lifecycle_and_deadline_guard_saved_readback() {
        let (wallet, _) = wallet();
        let deadline = Instant::now() + Duration::from_secs(120);
        assert!(admitted_check(&wallet.hardware_cancelled, deadline).is_ok());
        wallet
            .lifecycle_handle()
            .notify(LifecycleEvent::Sleep)
            .unwrap();
        assert_eq!(
            admitted_check(&wallet.hardware_cancelled, deadline),
            Err(provider::Error::Cancelled)
        );
        let untouched = AtomicBool::new(false);
        assert_eq!(
            admitted_check(&untouched, Instant::now()),
            Err(provider::Error::Deadline)
        );
    }
}
