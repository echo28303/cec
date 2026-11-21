//! Normal-build external trusted Rust caller. Compile with wallet-accounts-candidate
//! and pndr-local-network-candidate. `--s12 <fixture>` executes the bounded Linux
//! foundation integration. `--s00 <fresh-fixture-dir>` executes the selected
//! account capability read and refusals. The other functions below type-check composition.
//! Hardware/FENCE/financial effects
//! are construction-only here and require separate exact runtime admission.
#![allow(dead_code, clippy::too_many_arguments)]
#[cfg(all(
    target_os = "linux",
    feature = "wallet-accounts-candidate",
    feature = "pndr-local-network-candidate"
))]
mod host {
    use cec_wallet::{
        native_catalog::{MasterOwnerSelection, NativeCatalog, RecoveredMasterWallet},
        native_desktop_lifecycle::NativeDesktopLifecycle,
        native_hardware::{DeviceHint, HardwareDescriptor, PackageHardwareDescriptor},
        native_network::{
            AccountRoute, DraftFields, NativeNetwork, NetworkConfiguration, ViewToken,
        },
        native_restore_staging::RestoreExpectations,
        native_session::{
            CopyRecords, LifecycleEvent, NativeWallet, PersonalRecords, Session,
            SharedWriterCoordinator, SharedWriterEndpoint, SharedWriterRelationship,
            SharedWriterRestore, SharedWriterRuntime,
        },
        native_setup::{NativeSetup, SetupIntent, SetupRestore, Stage},
        personal_records::PersonalMutation,
        pndr_owner_restore::OwnerRestoreRequest,
        pndr_owner_runtime::OwnerRuntimeConfig,
        protected_setup::{Credential, ProtectedSetup, Protection},
        runtime_client::{OriginalCommandRoute, RetainedCommand, RuntimeClient},
        runtime_ipc::TypedRuntimeCommand,
        selected_spending::SelectedSpendingExpected,
        wallet_accounts::AccountBinding,
        wallet_recovery_package::{
            IntendedCapture, OfflineChecker, RecoveryPreview,
            portable::{InactiveImport, MethodMaterial},
        },
        wallet_recovery_set::RecoverySetExpectation,
    };
    use std::{path::Path, sync::Arc, time::Instant};
    type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

    /// Construction-only in S15: local root/allocation, with no financial account.
    /// The host independently chooses the intent, destination and password slot.
    fn root_and_allocation(
        locator: &Path,
        intent: SetupIntent,
        slot: [u8; 16],
        password: &[u8],
    ) -> Result<(NativeSetup, ProtectedSetup, cec_wallet_catalog::Receipt)> {
        let mut setup = NativeSetup::begin(locator, intent)?;
        let mut custody = setup.create_root(
            Protection::Password { slot, password },
            Credential::Password { slot, password },
        )?;
        let receipt =
            setup.allocate_initial(&mut custody, Credential::Password { slot, password })?;
        let _original_owner = setup.public_owner(&custody)?;
        let progress = setup.progress()?;
        assert_eq!(progress.stage, Stage::Custody);
        assert!(progress.context_pending);
        // Root/allocation is neither PNDR protection nor ReadyToReceive. Keep
        // custody only until its next owning operation; release its lease before
        // opening NativeWallet. No root, credential or receipt is renderer DATA.
        Ok((setup, custody, receipt))
    }

    /// Construction-only in S15: exact same-original personal data and S03 advice.
    fn personal_and_postponed(
        setup: &mut NativeSetup,
        wallet: &mut NativeWallet,
        session: &Session,
        slot: [u8; 16],
        password: &[u8],
        mutation: &PersonalMutation,
        postpone_operation: [u8; 32],
    ) -> Result<(PersonalRecords, CopyRecords)> {
        // These owning initializations may advance CURRENT. NativeWallet owns
        // each transition; do not retain an earlier custody configuration pin.
        let personal =
            wallet.open_personal_records(session, Credential::Password { slot, password })?;
        wallet.mutate_personal_records(session, &personal, mutation)?;
        drop(personal);
        let copies = wallet.open_copy_records(session, Credential::Password { slot, password })?;
        drop(copies);
        // Copy initialization can invalidate the earlier personal capability.
        // Reacquire both after every required store is already initialized.
        let personal =
            wallet.open_personal_records(session, Credential::Password { slot, password })?;
        let mut copies =
            wallet.open_copy_records(session, Credential::Password { slot, password })?;
        // This reacquires setup's genuine same-original native cut, including
        // the CURRENT change made by record initialization.
        setup.postpone(wallet, session, &mut copies, postpone_operation)?;
        setup.refresh_copies(wallet, session, &mut copies)?;
        let view = wallet.copy_list(session, &copies)?;
        assert!(view.postponed);
        // Postponed never invents Saved, Verified, availability or restoration.
        let _cached_setup = setup.progress()?;
        let _personal_view = wallet.personal_records(session, &personal)?;
        Ok((personal, copies))
    }

    /// Construction-only in S15: network initialization precedes the final native
    /// opening. First initialize personal/copy stores and close their old owner.
    fn open_local_network_host(
        setup: &mut NativeSetup,
        mut custody: ProtectedSetup,
        configuration: NetworkConfiguration,
        binding: &AccountBinding,
        directory: &Path,
        vault: [u8; 32],
        slot: [u8; 16],
        password: &[u8],
    ) -> Result<(
        NativeNetwork,
        AccountRoute,
        NativeDesktopLifecycle,
        NativeWallet,
        Session,
    )> {
        let mut network = NativeNetwork::open(
            &mut custody,
            Credential::Password { slot, password },
            configuration,
        )?;
        // Network-store initialization may advance CURRENT too. Reacquire setup
        // against the owner-provided cut before releasing the custody lease.
        setup.acquire_custody(&mut custody, Credential::Password { slot, password })?;
        let route = AccountRoute::authenticate(&custody, binding)?;
        drop(custody);
        let opening = NativeWallet::begin_open(directory, vault)?;
        let events = NativeDesktopLifecycle::subscribe_opening(opening.lifecycle_handle())?;
        let (wallet, session) = opening.open_methods(Credential::Password { slot, password })?;
        network.attach_native(&wallet, &session)?;
        network.sample_current()?;
        // Retain events, wallet and network. Reopen the already initialized
        // personal/copy stores under this final session, then refresh setup's
        // native cut via postpone/refresh_copies before displaying its facts.
        Ok((network, route, events, wallet, session))
    }

    /// Construction-only in S15: six-family, same-original manual file transport.
    fn personal_sync_file(
        wallet: &NativeWallet,
        session: &Session,
        records: &PersonalRecords,
        bundle: [u8; 32],
        output: &Path,
    ) -> Result<()> {
        let enrollment = wallet.preview_personal_sync(session, records)?;
        // Metadata enrollment is exact ordinary consent, not a sensitive
        // credential ceremony. The owning action class refuses that mismatch.
        let grant = wallet.approve(session, enrollment.authorization_preview())?;
        let mut sync = wallet.enable_personal_sync(session, records, &enrollment, &grant)?;
        sync.acquire()?;
        sync.export_file(bundle, output)?;
        // A second same-original owner previews/applies the encrypted file.
        // Account sharing conveys no other wallet's personal-record membership;
        // local appearance/security preferences and financial consent stay local.
        Ok(())
    }

    /// Construction-only in S15: local draft DATA, with no quote or dispatch.
    fn network_draft(
        network: &mut NativeNetwork,
        account: &AccountRoute,
        id: [u8; 32],
        parent: Option<[u8; 32]>,
        revision: [u8; 32],
        fields: DraftFields,
    ) -> Result<()> {
        // Host supplies installed DATA independently, opens network custody and
        // authenticates AccountRoute from the original AccountBinding. After
        // releasing custody it attaches the actual NativeWallet/session.
        network.sample_current()?;
        let _pure_cached_view = network.cached_view()?;
        let token = network.token()?;
        network.edit_draft(&token, account, id, parent, revision, fields)?;
        let current = network.token()?;
        let draft = network.draft(&current, account, id)?;
        network.publish(&current, || draft)?;
        // A-B-A selection still changes generation. Cold reopening restores
        // local DATA, never this token or a financial grant. Imported routes
        // remain unsupported and release_qualified configuration is not trust.
        Ok(())
    }

    /// Construction-only in S15: original lookup/query uses its immutable route.
    fn original_route(
        network: &NativeNetwork,
        original_account: &AccountRoute,
        original_socket: &Path,
        original_state: &Path,
        original_id: &str,
        original_client: &RuntimeClient,
    ) -> Result<(OriginalCommandRoute, RetainedCommand)> {
        let route = network.open_original(
            original_account,
            original_socket,
            original_state,
            original_id,
        )?;
        let retained = route.resolve(original_client)?;
        // The visible selection cannot rewrite the account/full tuple/client/
        // request binding. Reading does not Continue or unlock an UNKNOWN.
        Ok((route, retained))
    }

    /// Construction-only in S15: host Lock fanout and native cleanup ownership.
    fn lock_local_host(
        setup: &NativeSetup,
        wallet: &mut NativeWallet,
        session: &Session,
        personal: &PersonalRecords,
        copies: &CopyRecords,
        network: &NativeNetwork,
        token: &ViewToken,
    ) -> Result<()> {
        // Conceal all published views before this fanout. Network has no second
        // lifecycle endpoint: attach_native binds it to this wallet's authority,
        // as are PersonalRecords and CopyRecords. Setup has its own endpoint.
        setup.lifecycle_handle().lock();
        let notified = wallet.lifecycle_handle().notify(LifecycleEvent::ManualLock);
        let cleanup = wallet.finish_pending_cleanup();
        // Never drop the cleanup owner on a failed stop/join; the host retains
        // &mut wallet and all children until this cleanup succeeds.
        notified?;
        cleanup?;
        assert!(setup.progress().is_err());
        assert!(wallet.personal_records(session, personal).is_err());
        assert!(wallet.copy_list(session, copies).is_err());
        assert!(network.publish(token, || ()).is_err());
        // Drop network/routes/records/setup handles, then close wallet. A new
        // opening requires fresh authentication; ScreenUnlock never unlocks it.
        Ok(())
    }

    /// Construction-only in S15: genuine validation leaves inactive owned custody.
    fn stage_inactive_restore(
        setup: NativeSetup,
        package: &Path,
        expectations: RestoreExpectations,
        material: MethodMaterial,
        checker: &OfflineChecker,
        helpers: &cec_disclosure::account_view::PinnedHelpers,
        slot: [u8; 16],
        password: &[u8],
    ) -> Result<SetupRestore> {
        let staged = setup.restore_saved(
            package,
            expectations,
            material,
            checker,
            helpers,
            slot,
            password,
        )?;
        let _inactive = staged.progress()?;
        let _captured = staged.staged().captured_catalog()?;
        let _personal = staged.staged().personal_records()?;
        // The result owns StagedRestore; importing/staging enrolls no writer.
        Ok(staged)
    }

    /// Construction-only in S15: Restore/FENCE and current history need separate
    /// admission. Keep the actual StagedRestore alive through recovered cleanup.
    fn staged_recovered_owner(
        staged: &SetupRestore,
        slot: [u8; 16],
        password: &[u8],
        path: cec_wallet_keys::DerivationPath,
        checker: &OfflineChecker,
        helpers: &cec_disclosure::account_view::PinnedHelpers,
        current: cec_core::pndr_catalog_authority::Current,
        endpoints: [std::path::PathBuf; 2],
        operation: [u8; 32],
        request: OwnerRestoreRequest,
        template: OwnerRuntimeConfig,
        genesis: Arc<cec_abci::genesis::ApplicationGenesis>,
        deadline: Instant,
    ) -> Result<(NativeDesktopLifecycle, RecoveredMasterWallet)> {
        let opening = NativeCatalog::begin_opening();
        let events = NativeDesktopLifecycle::subscribe_catalog(opening.lifecycle_handle())?;
        let mut action = opening.preview_staged_owner_restore(
            staged.staged(),
            Credential::Password { slot, password },
            path,
            checker,
            helpers,
            current,
            endpoints,
            operation,
            request,
        )?;
        let _exact_restore = action.authorization_preview();
        let owner = action.restore(Credential::Password { slot, password })?;
        let config = owner.configure_runtime(template)?;
        let readiness = owner.recovery_readiness(&config, genesis.clone(), deadline)?;
        // Native quantities stay exact integers, including u128 amounts.
        let _exact_native_amount: u128 = readiness.eligible_native_amount;
        let wallet = owner.open(Credential::Password { slot, password })?;
        let _support_only = wallet.recovered_operation_capabilities()?;
        // Return the real cleanup/event owners. The host retains its borrowed
        // SetupRestore (and thus StagedRestore), events and recovered wallet
        // through any review, Lock and successful stop/join. Drop the staged
        // owner only afterwards: dropping it earlier revokes this Catalog route.
        Ok((events, wallet))
    }

    /// Construction-only in S15: query/review never substitutes for Continue.
    fn recovered_original_review(
        wallet: &RecoveredMasterWallet,
        original_client: &RuntimeClient,
        retained: &RetainedCommand,
    ) -> Result<()> {
        let review = wallet.review_original_contact_payment(original_client, retained)?;
        let _exact_original_and_cut = wallet.recovered_operation_view(&review)?;
        let _acquisition = wallet.recovered_operation_acquisition()?;
        // Only the supported family can acquire a fresh native review/grant;
        // no approval, Continue, reservation release or UNKNOWN rewrite here.
        Ok(())
    }

    /// Construction-only in S15: current shared-owner readiness starts no actor.
    fn shared_readiness(
        owner: &SharedWriterRuntime<'_>,
        template: OwnerRuntimeConfig,
        genesis: Arc<cec_abci::genesis::ApplicationGenesis>,
        deadline: Instant,
    ) -> Result<()> {
        let config = owner.configure(template)?;
        let _current_readiness = owner.recovery_readiness(&config, genesis, deadline)?;
        Ok(())
    }

    /// Construction-only in S15: retained enrollment and fresh Start are distinct.
    fn recovered_shared_review(
        wallet: &mut RecoveredMasterWallet,
        checker: &OfflineChecker,
        genesis: Arc<cec_abci::genesis::ApplicationGenesis>,
        deadline: Instant,
    ) -> Result<()> {
        let endpoint = wallet.shared_writer_endpoint(checker)?;
        let _retained_relationship = SharedWriterRelationship::reopen(&endpoint)?;
        let _incoming = endpoint.retained_handoff()?;
        // A selected, reconciled coordinator is independently required. This
        // preview refuses when current provider/history/census is inadequate.
        let action = wallet.recovered_shared_start_preview(genesis, true, deadline)?;
        let _pause_first = wallet.recovered_start_policy(&action)?;
        Ok(())
    }

    /// Construction-only in S15: hardware Restore/FENCE, actor and dispatch path.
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

    /// Construction-only in S15: hardware export requires separate factor admission.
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
    /// Construction-only in S15: hardware import and Catalog RECOVER are not run.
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
    /// Construction-only in S15: inactive import is distinct from writer enrollment.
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
    /// Construction-only in S15: enrollment/Start require separate runtime admission.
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
    /// Construction-only in S15: source endpoint is native-owned, never a DTO.
    fn shared_source(
        wallet: &NativeWallet,
        session: &Session,
        current: Credential<'_>,
        request: &cec_wallet::pndr_owner_setup::CreateWallet,
        checker: &OfflineChecker,
    ) -> cec_wallet::Result<SharedWriterEndpoint> {
        wallet.shared_writer_source(session, current, request, checker)
    }
    /// Construction-only in S15: exact original-side preparation retains its owner.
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
    /// Construction-only in S15: coordinator callbacks preserve actual custody.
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
#[cfg(all(
    target_os = "linux",
    feature = "wallet-accounts-candidate",
    feature = "pndr-local-network-candidate"
))]
#[path = "../tests/support/native_foundation_host.rs"]
mod foundation;

#[cfg(all(
    target_os = "linux",
    feature = "wallet-accounts-candidate",
    feature = "pndr-local-network-candidate"
))]
#[path = "../tests/support/native_capability_host.rs"]
mod capabilities;

fn main() {
    #[cfg(all(
        target_os = "linux",
        feature = "wallet-accounts-candidate",
        feature = "pndr-local-network-candidate"
    ))]
    if let Some(mode) = std::env::args().nth(1) {
        let root = std::path::PathBuf::from(std::env::args_os().nth(2).expect("fixture root"));
        match mode.as_str() {
            "--s00" => capabilities::run(&root),
            "--s12" | "--s12-cold" => foundation::run(&root, mode == "--s12-cold"),
            _ => panic!("unknown native host mode"),
        }
        return;
    }
    println!("Native Rust host construction example; no runtime operations executed.");
}
