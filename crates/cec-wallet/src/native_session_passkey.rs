//! Passkey ceremonies belong to one original native opening or exact action.
//! Only public descriptors survive a method attempt; transient material never
//! enters wallet/session state. Every worker is cancelled and joined on refusal.
use super::*;
use crate::native_passkey::{
    self as provider, BrowserProfile, CeremonyPurpose, PasskeyDescriptor, PasskeyMaterial,
    PasskeyReadback, PasskeyWorker, RegistrationWorker,
};

pub type PasskeyScope = HardwareScope;

pub(super) fn wait_bound(
    worker: PasskeyWorker,
    check: &dyn Fn() -> provider::Result<()>,
) -> provider::Result<PasskeyMaterial> {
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
) -> provider::Result<(PasskeyDescriptor, Option<provider::Error>)> {
    loop {
        if let Err(error) = check() {
            worker.cancel();
            let (descriptor, revoked) = worker.join()?.into_parts();
            return Ok((descriptor, revoked.or(Some(error))));
        }
        if worker.is_finished() {
            let (descriptor, revoked) = worker.join()?.into_parts();
            return Ok((descriptor, revoked.or_else(|| check().err())));
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}
pub(super) struct BoundReadback<'a> {
    pub hint: BrowserProfile,
    pub operation: Id,
    pub deadline: Instant,
    pub check: &'a dyn Fn() -> provider::Result<()>,
}
impl PasskeyReadback for BoundReadback<'_> {
    fn authenticate(&self, _: &PasskeyDescriptor) -> provider::Result<PasskeyMaterial> {
        Err(provider::Error::StaleContext)
    }
    fn authenticate_bound(
        &self,
        descriptor: &PasskeyDescriptor,
        generation: u64,
        configuration: Id,
    ) -> provider::Result<PasskeyMaterial> {
        (self.check)()?;
        wait_bound(
            PasskeyWorker::authenticate(
                descriptor.clone(),
                self.operation,
                self.deadline,
                self.hint.clone().with_context(
                    generation,
                    configuration,
                    CeremonyPurpose::Readback,
                ),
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
    pub fn preview_passkey_method(
        &mut self,
        session: &Session,
        mutation: Id,
        slot: [u8; 16],
        protect: bool,
        scope: PasskeyScope,
    ) -> Result<MethodPreview> {
        self.authority.check_session(session).map_err(refused)?;
        if scope != PasskeyScope::LocalVault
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
        self.stage_method(session, mutation, OwnedMethod::Passkey { slot, protect })
    }
    pub fn authorize_sensitive_passkey(
        &self,
        session: &Session,
        preview: &ActionPreview,
        slot: [u8; 16],
        hint: BrowserProfile,
    ) -> Result<WireAuthorization> {
        let deadline = self
            .authority
            .pending_sensitive_deadline(session, preview)
            .map_err(refused)?;
        let operation = random()?;
        let descriptor =
            ProtectedSetup::locked_passkey_descriptor(&self.directory, self.vault_id, slot, false)?;
        let check = || {
            admitted_check(&self.hardware_cancelled, deadline)?;
            self.authority
                .pending_sensitive_deadline(session, preview)
                .map(|_| ())
                .map_err(|_| provider::Error::StaleContext)
        };
        let (generation, context) =
            ProtectedSetup::locked_passkey_context(&self.directory, self.vault_id, false)?;
        let material = wait_bound(
            PasskeyWorker::authenticate(
                descriptor,
                operation,
                deadline,
                hint.with_context(generation, context, CeremonyPurpose::Action),
            )?,
            &check,
        )?;
        self.authorize_sensitive_current(
            session,
            preview,
            Credential::Passkey {
                material: &material,
                operation_id: operation,
            },
        )
    }
    /// Fresh CURRENT passkey authentication for a previously staged ordinary
    /// method change (including password removal). It does not reuse opening.
    pub fn change_method_passkey(
        &mut self,
        session: &Session,
        preview: &MethodPreview,
        slot: [u8; 16],
        hint: BrowserProfile,
    ) -> Result<()> {
        let deadline = self
            .authority
            .pending_sensitive_deadline(session, &preview.approval)
            .map_err(refused)?;
        let operation = random()?;
        let descriptor =
            ProtectedSetup::locked_passkey_descriptor(&self.directory, self.vault_id, slot, false)?;
        let material = {
            let check = || {
                admitted_check(&self.hardware_cancelled, deadline)?;
                self.authority
                    .pending_sensitive_deadline(session, &preview.approval)
                    .map(|_| ())
                    .map_err(|_| provider::Error::StaleContext)
            };
            wait_bound(
                PasskeyWorker::authenticate(descriptor, operation, deadline, {
                    let (generation, context) = ProtectedSetup::locked_passkey_context(
                        &self.directory,
                        self.vault_id,
                        false,
                    )?;
                    hint.with_context(generation, context, CeremonyPurpose::Action)
                })?,
                &check,
            )?
        };
        self.change_method_current(
            session,
            preview,
            Credential::Passkey {
                material: &material,
                operation_id: operation,
            },
        )
    }
    /// Admit exact CURRENT-authenticated intent, then enroll under that original
    /// finite action. Any uncertain creation is retained as attempted, never retried.
    pub fn change_passkey_method(
        &mut self,
        session: &Session,
        preview: &MethodPreview,
        current: Credential<'_>,
        hint: BrowserProfile,
    ) -> Result<()> {
        if matches!(
            current,
            Credential::Hardware { .. } | Credential::Passkey { .. }
        ) {
            return Err(WalletError::RecoveryGuarded);
        }
        self.change_passkey_method_current(session, preview, current, hint)
    }
    fn change_passkey_method_current(
        &mut self,
        session: &Session,
        preview: &MethodPreview,
        current: Credential<'_>,
        hint: BrowserProfile,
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
            OwnedMethod::Passkey { slot, protect, .. } => (slot, protect),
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
        setup.begin_passkey_enrollment(stage.mutation, stage.generation, slot, operation)?;
        let check = || admitted_check(&self.hardware_cancelled, deadline);
        if let Err(error) = check() {
            setup.abandon_passkey_enrollment(stage.mutation, stage.generation, slot, operation)?;
            self.method = None;
            return Err(error.into());
        }
        let (generation, context) =
            ProtectedSetup::locked_passkey_context(&self.directory, self.vault_id, false)?;
        let (descriptor, revoked) = match RegistrationWorker::register(
            self.vault_id,
            slot,
            operation,
            deadline,
            hint.clone()
                .with_context(generation, context, CeremonyPurpose::Register),
        )
        .and_then(|worker| wait_registration(worker, &check))
        {
            Ok(result) => result,
            Err(error) => {
                if error.creation_definitely_not_occurred() {
                    setup.abandon_passkey_enrollment(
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
        setup.record_passkey_descriptor(
            stage.mutation,
            stage.generation,
            &descriptor,
            operation,
        )?;
        if let Some(error) = revoked {
            return Err(error.into());
        }
        if !descriptor.prf_enabled() {
            return Err(provider::Error::Unsupported.into());
        }
        check()?;
        let enrollment = wait_bound(
            PasskeyWorker::authenticate(
                descriptor.clone(),
                operation,
                deadline,
                hint.clone()
                    .with_context(generation, context, CeremonyPurpose::Derive),
            )?,
            &check,
        )?;
        let readback = BoundReadback {
            hint,
            operation,
            deadline,
            check: &check,
        };
        let change = if protect {
            MethodChange::ProtectPasskey {
                descriptor: &descriptor,
                enrollment: Some(&enrollment),
                operation_id: operation,
                readback: &readback,
            }
        } else {
            MethodChange::AddPasskey {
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
    /// Passkey CURRENT may authorize adding a second independent key, without
    /// requiring a password. Both ceremonies remain one exact action operation.
    pub fn change_passkey_method_with_passkey(
        &mut self,
        session: &Session,
        preview: &MethodPreview,
        current_slot: [u8; 16],
        current_hint: BrowserProfile,
        new_hint: BrowserProfile,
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
        let descriptor = ProtectedSetup::locked_passkey_descriptor(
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
                PasskeyWorker::authenticate(descriptor, operation, deadline, {
                    let (generation, context) = ProtectedSetup::locked_passkey_context(
                        &self.directory,
                        self.vault_id,
                        false,
                    )?;
                    current_hint.with_context(generation, context, CeremonyPurpose::Action)
                })?,
                &check,
            )?
        };
        self.change_passkey_method_current(
            session,
            preview,
            Credential::Passkey {
                material: &material,
                operation_id: operation,
            },
            new_hint,
        )
    }
    /// A fresh S03 assertion may authorize adding the first independent passkey.
    pub fn change_passkey_method_with_key(
        &mut self,
        session: &Session,
        preview: &MethodPreview,
        current_slot: [u8; 16],
        current_hint: crate::native_hardware::DeviceHint,
        new_hint: BrowserProfile,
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
                hardware::admitted_check(&self.hardware_cancelled, deadline)?;
                self.authority
                    .pending_sensitive_deadline(session, &preview.approval)
                    .map(|_| ())
                    .map_err(|_| crate::native_hardware::Error::StaleContext)
            };
            hardware::wait_bound(
                crate::native_hardware::HardwareWorker::authenticate(
                    descriptor,
                    operation,
                    deadline,
                    current_hint,
                )?,
                &check,
            )?
        };
        self.change_passkey_method_current(
            session,
            preview,
            Credential::Hardware {
                material: &material,
                operation_id: operation,
            },
            new_hint,
        )
    }
    /// A fresh passkey assertion may authorize an independent S03 method.
    pub fn change_hardware_method_with_passkey(
        &mut self,
        session: &Session,
        preview: &MethodPreview,
        current_slot: [u8; 16],
        current_hint: BrowserProfile,
        new_hint: crate::native_hardware::DeviceHint,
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
        let descriptor = ProtectedSetup::locked_passkey_descriptor(
            &self.directory,
            self.vault_id,
            current_slot,
            false,
        )?;
        let (generation, context) =
            ProtectedSetup::locked_passkey_context(&self.directory, self.vault_id, false)?;
        let material = {
            let check = || {
                admitted_check(&self.hardware_cancelled, deadline)?;
                self.authority
                    .pending_sensitive_deadline(session, &preview.approval)
                    .map(|_| ())
                    .map_err(|_| provider::Error::StaleContext)
            };
            wait_bound(
                PasskeyWorker::authenticate(
                    descriptor,
                    operation,
                    deadline,
                    current_hint.with_context(generation, context, CeremonyPurpose::Action),
                )?,
                &check,
            )?
        };
        self.change_hardware_method_current(
            session,
            preview,
            Credential::Passkey {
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
            Path::new("/unused-native-passkey-contract"),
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
                .preview_passkey_method(
                    &session,
                    [1; 32],
                    [2; 16],
                    true,
                    PasskeyScope::PortableRecovery
                )
                .is_err()
        );
        assert!(wallet.method.is_none());
        let descriptor = PasskeyDescriptor::test_fixture(wallet.vault_id, [2; 16], 3);
        let material = PasskeyMaterial::test_fixture(descriptor.clone(), [4; 32], [5; 32]);
        struct NoPrompt;
        impl PasskeyReadback for NoPrompt {
            fn check_current(&self) -> provider::Result<()> {
                panic!("no provider work before native admission")
            }
            fn authenticate(&self, _: &PasskeyDescriptor) -> provider::Result<PasskeyMaterial> {
                panic!("pre-enrolled secret refused")
            }
        }
        assert!(
            wallet
                .preview_method(
                    &session,
                    [1; 32],
                    MethodChange::ProtectPasskey {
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
            .preview_passkey_method(&session, [1; 32], [2; 16], true, PasskeyScope::LocalVault)
            .unwrap();
        let display = wallet.method_display(&session, &preview).unwrap();
        assert_eq!(display.scope, PasskeyScope::LocalVault);
        assert_eq!(display.kind, MethodKind::ProtectPasskey);
        wallet.cancel_method(&session, &preview).unwrap();
    }
    #[test]
    fn public_credential_cannot_replay_passkey_result_into_later_action() {
        let (mut wallet, session) = wallet();
        let descriptor = PasskeyDescriptor::test_fixture(wallet.vault_id, [2; 16], 3);
        let material = PasskeyMaterial::test_fixture(descriptor, [4; 32], [5; 32]);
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
                    Credential::Passkey {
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
                    Credential::Passkey {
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
        let expected = PasskeyDescriptor::test_fixture([1; 32], [2; 16], 3);
        let returned = expected.clone();
        let finished = Arc::new(AtomicBool::new(false));
        let completed = finished.clone();
        let worker = RegistrationWorker::test_worker(move || {
            std::thread::sleep(Duration::from_millis(20));
            completed.store(true, Ordering::Release);
            Ok(provider::RegistrationReceipt::test_fixture(returned, None))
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
        let worker = PasskeyWorker::test_worker(move || {
            std::thread::sleep(Duration::from_millis(20));
            completed.store(true, Ordering::Release);
            Ok(PasskeyMaterial::test_fixture(
                PasskeyDescriptor::test_fixture([1; 32], [2; 16], 3),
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
