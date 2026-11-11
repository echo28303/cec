//! Normal-build external trusted Rust caller. Compile with wallet-accounts-candidate
//! and pndr-local-network-candidate. Main performs no operations. Functions below
//! type-check real ownership and API composition; hardware/FENCE/financial effects
//! are construction-only here and require separate exact runtime admission.
#![allow(dead_code, clippy::too_many_arguments)]
#[cfg(all(
    target_os = "linux",
    feature = "wallet-accounts-candidate",
    feature = "pndr-local-network-candidate"
))]
mod host {
    use cec_wallet::{
        native_catalog::{MasterOwnerSelection, NativeCatalog},
        native_desktop_lifecycle::NativeDesktopLifecycle,
        native_hardware::{DeviceHint, HardwareDescriptor, PackageHardwareDescriptor},
        native_session::{
            NativeWallet, Session, SharedWriterCoordinator, SharedWriterEndpoint,
            SharedWriterRelationship, SharedWriterRestore,
        },
        pndr_owner_restore::OwnerRestoreRequest,
        pndr_owner_runtime::OwnerRuntimeConfig,
        protected_setup::{Credential, ProtectedSetup},
        runtime_ipc::TypedRuntimeCommand,
        selected_spending::SelectedSpendingExpected,
        wallet_recovery_package::{
            IntendedCapture, OfflineChecker, RecoveryPreview, portable::InactiveImport,
        },
        wallet_recovery_set::RecoverySetExpectation,
    };
    use std::{path::Path, sync::Arc, time::Instant};
    type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

    fn original_master(
        selection: MasterOwnerSelection<'_>,
        slot: [u8; 16],
        hint: DeviceHint,
        template: OwnerRuntimeConfig,
        genesis: Arc<cec_abci::genesis::ApplicationGenesis>,
        deadline: Instant,
        command: TypedRuntimeCommand,
        state: &Path,
    ) -> Result<()> {
        let opening = NativeCatalog::begin_opening();
        let _events = NativeDesktopLifecycle::subscribe_catalog(opening.lifecycle_handle())?;
        let mut restore = opening.preview_owner_restore_hardware(slot, hint.clone(), selection)?;
        // Show the exact native Restore intent before choosing this operation.
        let _exact = restore.authorization_preview();
        let recovered = restore.restore_hardware(slot, hint.clone())?;
        let mut wallet = recovered.open_hardware(slot, hint.clone())?;
        let config = wallet.configure_runtime(template)?;
        let socket = config.socket.clone();
        let action = wallet.recovered_start_preview(&config, genesis.clone(), true, deadline)?;
        let policy = wallet.recovered_start_policy(&action)?;
        assert!(policy.local_pause_was_not_restored && policy.pause_first);
        let grant = wallet.approve_recovered_start_hardware(slot, hint, &action)?;
        wallet.start_recovered(action, &grant, config, genesis, deadline)?;
        let client = wallet.client(&socket, state)?;
        let original = client.retain(command)?;
        let exact = wallet.preview_command(original.command())?;
        let approved = wallet.approve(&exact)?;
        let response = client.deliver_once_authorized(&original, &approved)?;
        // Preserve actual UNKNOWN/status/code and original identity; no resend.
        let _status = response.status;
        wallet.close()?;
        Ok(())
    }

    fn complete_set_source(
        catalog: &NativeCatalog,
        session: &Session,
        current_slot: [u8; 16],
        hint: DeviceHint,
        set_id: [u8; 32],
        set_slot: [u8; 16],
        hardware: &HardwareDescriptor,
        package: &Path,
        companion: &Path,
        opening: &Path,
        identity: age::x25519::Identity,
        inactive: InactiveImport,
    ) -> Result<()> {
        let action = catalog.prepare_hardware_recovery_set_with_key(
            session,
            current_slot,
            hint.clone(),
            set_id,
            set_slot,
            hardware,
            package,
            companion,
            opening,
            identity,
            inactive,
        )?;
        let _exact = action.authorization_preview();
        let checked =
            catalog.export_hardware_recovery_set_with_key(session, action, current_slot, hint)?;
        let _saved_only = checked.expectation();
        Ok(())
    }
    fn complete_set_destination(
        package: &Path,
        package_slot: [u8; 16],
        companion: &Path,
        opener: &Path,
        expected: &RecoverySetExpectation,
        descriptor: &PackageHardwareDescriptor,
        intended: &IntendedCapture,
        approval: &RecoveryPreview,
        checker: &OfflineChecker,
        directory: &Path,
        id: [u8; 32],
        local_slot: [u8; 16],
        operation: [u8; 32],
        endpoints: [std::path::PathBuf; 2],
        hint: DeviceHint,
    ) -> Result<()> {
        let package_opening = NativeWallet::begin_portable_open(descriptor.package_id())?;
        let _package_events =
            NativeDesktopLifecycle::subscribe_opening(package_opening.lifecycle_handle())?;
        let inactive = package_opening.open_hardware_package(
            package,
            package_slot,
            hint.clone(),
            intended,
            approval,
            checker,
            None,
        )?;
        let opening = NativeCatalog::begin_opening();
        let _catalog_events =
            NativeDesktopLifecycle::subscribe_catalog(opening.lifecycle_handle())?;
        let action = opening.prepare_saved_hardware_recovery(
            inactive,
            package,
            companion,
            opener,
            expected,
            descriptor,
            directory,
            id,
            local_slot,
            operation,
            endpoints,
            hint.clone(),
        )?;
        let _exact = action.authorization_preview();
        let (mut catalog, session) = action.confirm(true, hint.clone())?;
        let action = catalog.preview_recovery(&session)?;
        catalog.recover_with_key(&session, action, local_slot, hint)?;
        let _current = catalog.current_snapshot(&session)?;
        catalog.lock();
        Ok(())
    }
    fn share_import(
        wallet: &mut NativeWallet,
        session: &Session,
        custody: &ProtectedSetup,
        current: Credential<'_>,
        expected: &SelectedSpendingExpected,
        checker: &OfflineChecker,
        source: &SharedWriterEndpoint,
        coordinator_key: [u8; 32],
        coordinator: SharedWriterCoordinator,
    ) -> Result<()> {
        let endpoint = wallet.shared_writer_import(session, custody, current, expected, checker)?;
        let relationship = SharedWriterRelationship::pair(source, &endpoint, coordinator_key)?;
        let preview = wallet.preview_shared_enrollment(session, &endpoint, &relationship)?;
        // Native host must obtain its own fresh credential for this exact action.
        // This function only returns the necessary construction in share_pair.
        let _exact = preview;
        let _selected = coordinator;
        Ok(())
    }
    fn share_pair(
        wallet: &mut NativeWallet,
        session: &Session,
        endpoint: SharedWriterEndpoint,
        relationship: SharedWriterRelationship,
        current: Credential<'_>,
        coordinator: SharedWriterCoordinator,
        deadline: Instant,
    ) -> Result<()> {
        let preview = wallet.preview_shared_enrollment(session, &endpoint, &relationship)?;
        let grant = wallet.authorize_sensitive(session, &preview, current)?;
        wallet.enroll_shared_relationship(session, &endpoint, &relationship, &grant)?;
        wallet.select_shared_writer(session, endpoint, relationship, coordinator)?;
        wallet.start_shared_writer(session, deadline)?;
        Ok(())
    }
    fn shared_source(
        wallet: &NativeWallet,
        session: &Session,
        current: Credential<'_>,
        request: &cec_wallet::pndr_owner_setup::CreateWallet,
        checker: &OfflineChecker,
    ) -> cec_wallet::Result<SharedWriterEndpoint> {
        wallet.shared_writer_source(session, current, request, checker)
    }
    fn shared_return(
        wallet: &NativeWallet,
        session: &Session,
        request: OwnerRestoreRequest,
        card: &Path,
        operation: [u8; 32],
        generation: u64,
    ) -> cec_wallet::Result<SharedWriterRestore> {
        SharedWriterRestore::original(wallet, session, request, card, operation, generation)
    }
    fn shared_coordinator(
        pair: cec_core::pndr_publication::Pair,
        socket: std::path::PathBuf,
        custody: ProtectedSetup,
        expected: SelectedSpendingExpected,
        checker: OfflineChecker,
        request: impl FnMut() -> OwnerRestoreRequest + Send + 'static,
        template: impl FnMut() -> OwnerRuntimeConfig + Send + 'static,
        password: zeroize::Zeroizing<Vec<u8>>,
        slot: [u8; 16],
    ) -> SharedWriterCoordinator {
        let mut request = request;
        let mut template = template;
        SharedWriterCoordinator::new(
            pair,
            socket,
            None,
            move |operation, generation| {
                SharedWriterRestore::imported(
                    &custody,
                    Credential::Password {
                        slot,
                        password: &password,
                    },
                    &expected,
                    &checker,
                    operation,
                    generation,
                    request(),
                )
            },
            move |runtime| runtime.configure(template()),
        )
    }
}
fn main() {
    println!("Native Rust host construction example; no runtime operations executed.");
}
