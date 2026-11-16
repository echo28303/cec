//! Closed Bitcoin route inside the existing resident owner. This module shares
//! native approval and external-history registration with the EVM route.
use super::*;
use crate::wallet_store::swap_owner_store::{ExternalHistoryData, TradeData};
use cec_swap_core::{nam_intent::ApprovedNativeIntent, nam_terms};
use std::path::Path;

pub(super) struct ExternalOwnerInputs {
    pub(super) actual: nam_terms::NativeContext,
    pub(super) approved: ApprovedNativeIntent,
    pub(super) signed: nam_terms::SignedTerms,
    pub(super) expected: nam_terms::ExpectedTerms,
    pub(super) selection: crate::swap_owner::ExternalSelection,
    pub(super) selection_pin: crate::pndr_owner_runtime::PinnedFile,
}

/// No environment value authorizes a process. The exact S18 protected restored
/// caller may supply only three actual kernel proc FILE descriptors; the typed
/// constructor independently authenticates their kind, lifetime and selected policy.
pub(crate) fn s18_current_core_process(
    policy: &cec_swap_btc::nam::SelectedLocalPolicy,
    exact_selected_restored_scope: bool,
) -> Result<Option<cec_swap_btc::core_process::CurrentCoreProcess>> {
    let Some(descriptors) = inherited_core_process_fds(exact_selected_restored_scope)? else {
        return Ok(None);
    };
    cec_swap_btc::core_process::CurrentCoreProcess::from_inherited_proc_files(
        descriptors[0],
        descriptors[1],
        descriptors[2],
        policy,
    )
    .map(Some)
    .map_err(external_boundary_error)
}
/// Called only at the exact S18 host entry, before Run::load or any helpers.
/// No trust is returned; original bootstrap FILE descriptors become CLOEXEC.
pub(crate) fn seal_inherited_core_process_descriptors() -> Result<()> {
    let Some(descriptors) = inherited_core_process_fds(true)? else {
        return Ok(());
    };
    cec_swap_btc::core_process::seal_inherited_core_process_descriptors(
        descriptors[0],
        descriptors[1],
        descriptors[2],
    )
    .map_err(external_boundary_error)
}
fn inherited_core_process_fds(exact_selected_restored_scope: bool) -> Result<Option<[i32; 3]>> {
    const NAMES: [&str; 3] = [
        "CEC_SWAPS_S18_CORE_CMDLINE_FD",
        "CEC_SWAPS_S18_CORE_STAT_FD",
        "CEC_SWAPS_S18_CORE_EXE_FD",
    ];
    let values = NAMES.map(std::env::var_os);
    if values.iter().all(Option::is_none) {
        return Ok(None);
    }
    // Refuse cross-profile, source-owner, unprotected and partial selections.
    // Invalid supplied capabilities never fall back to visible-proc discovery.
    if !exact_selected_restored_scope {
        return Err(WalletError::RecoveryGuarded);
    }
    let mut descriptors = [0i32; 3];
    for (slot, value) in descriptors.iter_mut().zip(values) {
        let value = value
            .and_then(|v| v.into_string().ok())
            .ok_or(WalletError::RecoveryGuarded)?;
        let descriptor = value
            .parse::<i32>()
            .map_err(|_| WalletError::RecoveryGuarded)?;
        if descriptor < 3 || descriptor.to_string() != value {
            return Err(WalletError::RecoveryGuarded);
        }
        *slot = descriptor;
    }
    Ok(Some(descriptors))
}

impl PndrOwnerBackend {
    /// Managed owners retain these independently selected records under the
    /// account's existing authority envelopes. Pin the authenticated plaintext;
    /// encrypted custody must never fall back to reading a legacy clear file.
    fn external_pin_bytes(
        &self,
        pin: &crate::pndr_owner_runtime::PinnedFile,
        maximum: usize,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        if let Some(records) = self.services.record_key() {
            let bytes = crate::private_authority_store::read_selected_protected(
                &pin.path, maximum, records,
            )
            .map_err(|_| WalletError::RecoveryGuarded)?
            .ok_or(WalletError::RecoveryGuarded)?;
            if hex::encode(Sha256::digest(&bytes)) != pin.sha256_hex {
                return Err(WalletError::Artifact);
            }
            Ok(zeroize::Zeroizing::new(bytes))
        } else {
            pin.private_bytes(maximum)
                .map_err(|_| WalletError::Artifact)
        }
    }

    fn selected_external(
        &self,
    ) -> Result<(
        crate::swap_owner::ExternalSelection,
        crate::pndr_owner_runtime::PinnedFile,
    )> {
        let pin = self
            .config
            .swap_external
            .as_ref()
            .ok_or(WalletError::Network)?;
        if pin.path
            != self
                .config
                .owner_directory
                .join("swap-external-selection.json")
        {
            return Err(WalletError::Network);
        }
        let selection = serde_json::from_slice(&self.external_pin_bytes(pin, 32768)?)
            .map_err(|_| WalletError::Artifact)?;
        Ok((selection, pin.clone()))
    }

    pub(super) fn external_signing_key(
        &self,
        pin: &crate::pndr_owner_runtime::PinnedFile,
        required: bool,
    ) -> Result<Option<zeroize::Zeroizing<[u8; 32]>>> {
        if pin.path != self.config.owner_directory.join("swap-external-key") {
            return Err(WalletError::Network);
        }
        if !required && !pin.path.exists() {
            return Ok(None);
        }
        let bytes = self.external_pin_bytes(pin, 32)?;
        let key = <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| WalletError::Artifact)?;
        Ok(Some(zeroize::Zeroizing::new(key)))
    }

    pub(super) fn external_owner_inputs(
        &mut self,
        trade: &TradeData,
    ) -> Result<ExternalOwnerInputs> {
        let actual = crate::swap_owner::native_context(&self.view)?;
        let (approved, _) = trade.restore(&actual, self.wallet.nam_owner()?.bytes())?;
        let signed = nam_terms::SignedTerms::from_canonical(
            &cec_api::decode(&trade.agreement, 32768).map_err(|_| WalletError::History)?,
        )
        .map_err(|_| WalletError::History)?;
        let expected = nam_terms::ExpectedTerms::decode_private(
            &cec_api::decode(&trade.expected, 256).map_err(|_| WalletError::History)?,
            trade.role,
            trade.identity,
        )
        .map_err(|_| WalletError::History)?;
        let (selection, selection_pin) = self.selected_external()?;
        if let crate::swap_owner::ExternalSelection::Bitcoin(selected) = &selection {
            let scopes = bitcoin_approval_scopes(&signed, selected, trade.role)?;
            self.wallet.store.require_bitcoin_approval(
                &trade.approval_data(),
                full_id(&selection_pin.sha256_hex)?,
                &scopes,
            )?;
        }
        Ok(ExternalOwnerInputs {
            actual,
            approved,
            signed,
            expected,
            selection,
            selection_pin,
        })
    }

    pub(super) fn external_history(
        &mut self,
        trade: &TradeData,
        signer: &crate::pndr_owner_runtime::PinnedFile,
        selection: &crate::pndr_owner_runtime::PinnedFile,
    ) -> Result<(PathBuf, PathBuf, ExternalHistoryData, bool)> {
        let parent = self.config.owner_directory.join("swap-external");
        if !parent.exists() {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&parent)
                .map_err(|_| WalletError::Io)?;
        }
        let metadata = std::fs::symlink_metadata(&parent).map_err(|_| WalletError::Io)?;
        if !metadata.is_dir()
            || metadata.uid() != unsafe { libc::geteuid() }
            || metadata.mode() & 0o077 != 0
            || parent.canonicalize().map_err(|_| WalletError::Io)? != parent
        {
            return Err(WalletError::Permissions);
        }
        let directory = parent.join(hex::encode(trade.id));
        let keyring = parent.join(format!("{}-keyring", hex::encode(trade.id)));
        let dependency = ExternalHistoryData {
            schema: "cec-swap-external-history-dependency-v1".into(),
            trade: trade.id,
            approval: trade.approval,
            owner: trade.owner,
            role: trade.role,
            selection: full_id(&selection.sha256_hex)?,
            selection_path: selection.path.clone(),
            signer_key_path: signer.path.clone(),
            directory: directory.clone(),
            keyring: keyring.clone(),
        };
        let registered = self.wallet.store.swap_external_history(&dependency)?;
        Ok((directory, keyring, dependency, registered))
    }

    pub(super) fn bitcoin_trade(trade: &TradeData) -> Result<bool> {
        let signed = nam_terms::SignedTerms::from_canonical(
            &cec_api::decode(&trade.agreement, 32768).map_err(|_| WalletError::History)?,
        )
        .map_err(|_| WalletError::History)?;
        Ok(matches!(
            signed.offer.terms.external,
            nam_terms::External::Bitcoin { .. }
        ))
    }

    /// The independently pinned local signer and policy are checked before
    /// retaining either participant's approval. An offer cannot choose them.
    pub(super) fn check_bitcoin_approval(
        &self,
        signed: &nam_terms::SignedTerms,
        role: nam_terms::Role,
    ) -> Result<Option<(Id, Vec<Id>)>> {
        if !matches!(
            signed.offer.terms.external,
            nam_terms::External::Bitcoin { .. }
        ) {
            return Ok(None);
        }
        // The retained S04 native-only fixture has no external signer route.
        // Its historical native approval/refund contract remains separate.
        if self.view.network_descriptor().swaps_s04_local() {
            return Ok(None);
        }
        if !self.view.network_descriptor().swaps_s07_local()
            && !self.view.network_descriptor().swaps_s08_local()
            && !self.view.network_descriptor().swaps_s09_local()
            && !self.view.network_descriptor().swaps_s18_local()
        {
            return Err(WalletError::Network);
        }
        let (selection, selection_pin) = self.selected_external()?;
        let crate::swap_owner::ExternalSelection::Bitcoin(selection) = selection else {
            return Err(WalletError::Network);
        };
        let _ = &selection.backend;
        selection
            .policy
            .check(&signed.offer.terms)
            .map_err(external_boundary_error)?;
        let key = self
            .external_signing_key(&selection.signer_key, true)?
            .ok_or(WalletError::Artifact)?;
        let signer = bitcoin_signer(&key)?;
        let expected = match role {
            nam_terms::Role::NativeContributor => selection.policy.escrow.claim_key,
            nam_terms::Role::ExternalContributor => selection.policy.escrow.refund_key,
        };
        if signer.public_key() != expected {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(Some((
            full_id(&selection_pin.sha256_hex)?,
            bitcoin_approval_scopes(signed, &selection, role)?,
        )))
    }

    fn bitcoin_external_adapter(
        &mut self,
        trade: &TradeData,
    ) -> Result<(cec_swap_btc::nam::LocalNamAdapter, ApprovedNativeIntent)> {
        if !self.view.network_descriptor().swaps_s07_local()
            && !self.view.network_descriptor().swaps_s08_local()
            && !self.view.network_descriptor().swaps_s09_local()
            && !self.view.network_descriptor().swaps_s18_local()
        {
            return Err(WalletError::Network);
        }
        let inputs = self.external_owner_inputs(trade)?;
        let crate::swap_owner::ExternalSelection::Bitcoin(selection) = inputs.selection else {
            return Err(WalletError::Network);
        };
        let (directory, keyring, dependency, registered) =
            self.external_history(trade, &selection.signer_key, &inputs.selection_pin)?;
        let key = self.external_signing_key(&selection.signer_key, !registered)?;
        let signer = key.as_deref().map(bitcoin_signer).transpose()?;
        let rpc = cec_swap_btc::rpc::CoreRpc {
            bitcoin_cli: selection.policy.bitcoin_cli.clone(),
            datadir: selection.policy.datadir.clone(),
            port: selection.policy.port,
        };
        let restored_scope = if self.view.network_descriptor().swaps_s18_local()
            && self.services.record_key().is_some()
        {
            if let Some(route) =
                cec_core::pndr_swaps_s18_binding::for_restored(&self.config.owner_directory)
            {
                let permit = self
                    .view
                    .network_descriptor()
                    .local_pndr_authorization()
                    .ok_or(WalletError::Network)?;
                let bound = cec_core::pndr_swaps_s18_binding::route_for_binding(
                    &permit.manifest()["pndr_binding"],
                )
                .map_err(|_| WalletError::Network)?;
                if route != bound {
                    return Err(WalletError::Network);
                }
                true
            } else {
                false
            }
        } else {
            false
        };
        let core_process = s18_current_core_process(&selection.policy, restored_scope)?;
        let retained = registered || directory.exists() || keyring.exists();
        let adapter = if let Some(process) = core_process {
            if retained {
                cec_swap_btc::nam::LocalNamAdapter::open_retained_with_core_process(
                    rpc,
                    &inputs.signed,
                    &inputs.expected,
                    &inputs.actual,
                    selection.policy,
                    signer,
                    &directory,
                    &keyring,
                    process,
                )
            } else {
                cec_swap_btc::nam::LocalNamAdapter::create_with_core_process(
                    rpc,
                    &inputs.signed,
                    &inputs.expected,
                    &inputs.actual,
                    selection.policy,
                    signer,
                    &directory,
                    &keyring,
                    process,
                )
            }
        } else if retained {
            cec_swap_btc::nam::LocalNamAdapter::open_retained(
                rpc,
                &inputs.signed,
                &inputs.expected,
                &inputs.actual,
                selection.policy,
                signer,
                &directory,
                &keyring,
            )
        } else {
            cec_swap_btc::nam::LocalNamAdapter::create(
                rpc,
                &inputs.signed,
                &inputs.expected,
                &inputs.actual,
                selection.policy,
                signer,
                &directory,
                &keyring,
            )
        }
        .map_err(external_boundary_error)?;
        if let Some(relocation) = self.wallet.store.swap_external_recovery(&trade.id)? {
            adapter
                .require_recovery_checkpoint(&relocation.external_checkpoint)
                .map_err(external_boundary_error)?;
        }
        if self
            .wallet
            .store
            .retain_swap_external_history(&dependency)?
        {
            self.wallet.refresh_view(&mut self.view)?;
        }
        Ok((adapter, inputs.approved))
    }

    /// One coherent due-tick observation under the existing sole writer.
    /// Preserve valid monotonic preimage knowledge if a later exact-original
    /// reconciliation fails; failures never create external signing authority.
    pub(super) fn monitor_external_observation(&mut self, trade: &TradeData) -> Result<bool> {
        if Self::bitcoin_trade(trade)? {
            let (mut adapter, _) = self.bitcoin_external_adapter(trade)?;
            let scan = adapter.scan_preimages();
            let reconcile = adapter.reconcile();
            if adapter.observed_preimage().is_some() {
                return Ok(true);
            }
            scan.map_err(external_boundary_error)?;
            reconcile.map_err(external_boundary_error)?;
            Ok(false)
        } else {
            let (mut adapter, _, _) = self.external_adapter(trade, false)?;
            let scan = adapter.scan_preimages();
            let reconcile = adapter.reconcile();
            if adapter.observed_preimage().is_some() {
                return Ok(true);
            }
            scan.map_err(external_boundary_error)?;
            reconcile.map_err(external_boundary_error)?;
            Ok(false)
        }
    }

    pub(super) fn observed_external_preimage(&mut self, trade: &TradeData) -> Result<Id> {
        use crate::wallet_store::swap_owner_store::CheckedPublicPreimage;
        let monitor = self.wallet.store.swap_monitor(&trade.id)?;
        let (preimage, checked) = if Self::bitcoin_trade(trade)? {
            let (mut adapter, _) = self.bitcoin_external_adapter(trade)?;
            if adapter.observed_preimage().is_none() {
                adapter.scan_preimages().map_err(external_boundary_error)?;
            }
            let preimage = *adapter
                .observed_preimage()
                .ok_or(WalletError::RecoveryGuarded)?
                .secret();
            let checked = match monitor.as_ref() {
                Some(monitor) => {
                    let inputs = self.external_owner_inputs(trade)?;
                    let crate::swap_owner::ExternalSelection::Bitcoin(selection) = inputs.selection
                    else {
                        return Err(WalletError::Network);
                    };
                    Some(CheckedPublicPreimage::bitcoin(
                        trade,
                        monitor,
                        &adapter,
                        full_id(&inputs.selection_pin.sha256_hex)?,
                        &selection.policy.escrow,
                    )?)
                }
                None => None,
            };
            (preimage, checked)
        } else {
            let (mut adapter, _, _) = self.external_adapter(trade, false)?;
            if adapter.observed_preimage().is_none() {
                adapter.scan_preimages().map_err(external_boundary_error)?;
            }
            let preimage = *adapter
                .observed_preimage()
                .ok_or(WalletError::RecoveryGuarded)?
                .secret();
            let checked = match monitor.as_ref() {
                Some(monitor) => {
                    let inputs = self.external_owner_inputs(trade)?;
                    Some(CheckedPublicPreimage::evm(
                        trade,
                        monitor,
                        &adapter,
                        full_id(&inputs.selection_pin.sha256_hex)?,
                    )?)
                }
                None => None,
            };
            (preimage, checked)
        };
        if let Some(checked) = checked {
            if self.wallet.store.retain_swap_public_preimage(checked)? {
                self.wallet.refresh_view(&mut self.view)?;
            }
        }
        Ok(preimage)
    }

    pub(super) fn bitcoin_swap_command(
        &mut self,
        trade: &TradeData,
        operation: crate::swap_owner::ExternalCommand,
    ) -> Result<RuntimeResponse> {
        use crate::swap_owner::ExternalCommand as External;
        let (mut adapter, approved) = self.bitcoin_external_adapter(trade)?;
        let original_attempt = match &operation {
            External::SignBitcoin { attempt_id_hex, .. }
            | External::Submit { attempt_id_hex }
            | External::ContinueOriginal { attempt_id_hex }
            | External::ReplaceBitcoin { attempt_id_hex, .. } => Some(full_id(attempt_id_hex)?),
            _ => None,
        };
        let new_exposure = match &operation {
            External::PrepareBitcoin { action } => {
                matches!(action, cec_swap_btc::nam::ExternalAction::Fund { .. })
            }
            _ => original_attempt
                .map(|id| {
                    adapter
                        .requires_offer_association(id)
                        .map_err(external_boundary_error)
                })
                .transpose()?
                .unwrap_or(false),
        };
        if new_exposure {
            self.wallet
                .store
                .require_s09_funding(&trade.approval_data())?;
        }
        if let Some(id) = original_attempt {
            if reserve_bitcoin_attempt(&mut self.wallet.store, &adapter, trade.approval, id)? {
                self.wallet.refresh_view(&mut self.view)?;
            }
        }
        let abort = if matches!(&operation, External::Abort) {
            let deadline =
                history_observation_deadline(self.config.observation_deadline, Instant::now())?;
            let funding = self.original_swap_funding(trade)?;
            let services = &self.services;
            Some(observe_bitcoin_abort(
                &mut self.wallet,
                trade,
                &approved,
                funding,
                &mut adapter,
                deadline,
                |wallet, deadline| services.observe_swaps_history(wallet, deadline),
                &AbortClock::default(),
            )?)
        } else {
            None
        };
        let mut prepared_attempt = None;
        let needs_native = match &operation {
            External::Abort => false,
            External::PrepareBitcoin { action } => action.needs_native(),
            External::SignBitcoin { attempt_id_hex, .. }
            | External::Submit { attempt_id_hex }
            | External::ContinueOriginal { attempt_id_hex }
            | External::ReplaceBitcoin { attempt_id_hex, .. } => adapter
                .requires_native(full_id(attempt_id_hex)?)
                .map_err(external_boundary_error)?,
            _ => false,
        };
        if needs_native {
            let deadline =
                history_observation_deadline(self.config.observation_deadline, Instant::now())?;
            self.services
                .refresh_swaps_history(&mut self.wallet, &mut self.view, deadline)?;
        }
        let funding = needs_native
            .then(|| self.original_swap_funding(trade))
            .transpose()?;
        let native = funding
            .map(|transaction| {
                cec_swap_btc::nam::NativeFunding::verify(
                    &mut self.view,
                    &approved,
                    transaction,
                    cec_nam::note::FieldBytes::new(trade.escrow)
                        .map_err(|_| WalletError::History)?,
                    cec_nam::note::FieldBytes::new(trade.consumption)
                        .map_err(|_| WalletError::History)?,
                )
                .map_err(external_boundary_error)
            })
            .transpose()?;
        let mut response =
            serde_json::json!({"trade_id_hex":hex::encode(trade.id),"backend":"bitcoin"});
        match operation {
            External::PrepareBitcoin { action } => {
                if matches!(action, cec_swap_btc::nam::ExternalAction::Claim { .. }) {
                    adapter
                        .discover_funding()
                        .map_err(external_boundary_error)?;
                }
                let id = adapter
                    .prepare(action, native.as_ref())
                    .map_err(external_boundary_error)?;
                prepared_attempt = Some(id);
                response["attempt_id_hex"] = hex::encode(id).into();
            }
            External::ReplaceBitcoin {
                attempt_id_hex,
                fee_sats,
            } => {
                let id = adapter
                    .prepare_replacement(full_id(&attempt_id_hex)?, fee_sats, native.as_ref())
                    .map_err(external_boundary_error)?;
                prepared_attempt = Some(id);
                response["attempt_id_hex"] = hex::encode(id).into();
            }
            External::SignBitcoin {
                attempt_id_hex,
                preimage_hex,
            } => {
                let preimage = preimage_hex
                    .as_deref()
                    .map(full_id)
                    .transpose()?
                    .map(zeroize::Zeroizing::new);
                let transaction = adapter
                    .sign_original(
                        full_id(&attempt_id_hex)?,
                        preimage.as_deref(),
                        native.as_ref(),
                    )
                    .map_err(external_boundary_error)?;
                response["transaction_id_hex"] = hex::encode(transaction).into();
            }
            External::Submit { attempt_id_hex } => {
                let transaction = adapter
                    .submit_original(full_id(&attempt_id_hex)?, native.as_ref())
                    .map_err(external_boundary_error)?;
                response["transaction_id_hex"] = hex::encode(transaction).into();
            }
            External::Query { attempt_id_hex } => {
                response["canonical_charge"] = serde_json::to_value(
                    adapter
                        .query_original(full_id(&attempt_id_hex)?)
                        .map_err(external_boundary_error)?,
                )
                .map_err(|_| WalletError::Artifact)?;
            }
            External::ContinueOriginal { attempt_id_hex } => {
                let transaction = adapter
                    .continue_original(full_id(&attempt_id_hex)?, native.as_ref())
                    .map_err(external_boundary_error)?;
                response["transaction_id_hex"] = hex::encode(transaction).into();
            }
            External::VerifyDelivery {
                transaction_id_hex,
                action,
            } => {
                let class = match action {
                    cec_swap_base::nam::ExternalAction::Fund => {
                        cec_swap_btc::nam::FeeClass::Funding
                    }
                    cec_swap_base::nam::ExternalAction::Claim => cec_swap_btc::nam::FeeClass::Claim,
                    cec_swap_base::nam::ExternalAction::Refund => {
                        cec_swap_btc::nam::FeeClass::Refund
                    }
                    _ => return Err(WalletError::Request),
                };
                response["checked_delivery"] = serde_json::to_value(
                    adapter
                        .verify_delivery(full_id(&transaction_id_hex)?, class)
                        .map_err(external_boundary_error)?,
                )
                .map_err(|_| WalletError::Artifact)?;
            }
            External::TrackFunding { transaction_id_hex } => {
                adapter
                    .track_funding(full_id(&transaction_id_hex)?)
                    .map_err(external_boundary_error)?;
                response["external_funding_checked"] = true.into();
            }
            External::Observe => {
                if let Some(observed) = adapter.scan_preimages().map_err(external_boundary_error)? {
                    use cec_swap_btc::bitcoin::hashes::Hash;
                    response["observed_preimage_transaction_id_hex"] =
                        hex::encode(observed.transaction.compute_txid().to_byte_array()).into();
                }
            }
            External::Abort => {
                response["abort_observation"] = abort.ok_or(WalletError::History)?;
            }
            External::Status => {
                adapter.reconcile().map_err(external_boundary_error)?;
            }
            External::Prepare { .. } | External::Sign { .. } => return Err(WalletError::Request),
        }
        drop(native);
        if let Some(id) = prepared_attempt {
            if reserve_bitcoin_attempt(&mut self.wallet.store, &adapter, trade.approval, id)? {
                self.wallet.refresh_view(&mut self.view)?;
            }
        }
        response["attempt_ids_hex"] = serde_json::to_value(
            adapter
                .attempt_ids()
                .into_iter()
                .map(hex::encode)
                .collect::<Vec<_>>(),
        )
        .map_err(|_| WalletError::Artifact)?;
        response["possibly_exposed"] = adapter.possibly_exposed().into();
        response["accounting"] = serde_json::to_value(
            [
                cec_swap_btc::nam::FeeClass::Funding,
                cec_swap_btc::nam::FeeClass::Claim,
                cec_swap_btc::nam::FeeClass::Refund,
            ]
            .into_iter()
            .map(|class| adapter.accounting(class))
            .collect::<cec_swap_core::Result<Vec<_>>>()
            .map_err(external_boundary_error)?,
        )
        .map_err(|_| WalletError::Artifact)?;
        let mut result = RuntimeResponse::new(ResponseStatus::Observed);
        result.swap = Some(response);
        Ok(result)
    }
}

/// One command owns one finite observation sequence. The clock seam is available
/// only in fault-test builds and only from a genuine authless component view.
#[derive(Default)]
pub(crate) struct AbortClock {
    #[cfg(feature = "local-fault-tests")]
    pub(crate) component: Option<cec_swap_base::nam::ComponentClock>,
    #[cfg(test)]
    pub(crate) after_external: std::cell::RefCell<Option<Box<dyn FnMut()>>>,
    #[cfg(test)]
    pub(crate) after_native_verify: std::cell::RefCell<Option<Box<dyn FnMut()>>>,
    #[cfg(test)]
    pub(crate) late_schedule_sent: std::cell::Cell<bool>,
    #[cfg(test)]
    pub(crate) late_schedule_fixture:
        std::cell::RefCell<Option<Box<dyn FnMut() -> cec_swap_core::Result<()>>>>,
}
impl AbortClock {
    // The selected native wallet fixture owns this lane; SDK/library builds do
    // not expose it. It schedules Core only and never calls NativeReadyHook.
    #[cfg(test)]
    fn schedule_external(&self, trade: &TradeData, deadline: Instant) -> cec_swap_core::Result<()> {
        if self.late_schedule_sent.get() {
            return Ok(());
        }
        if let Some(mut fixture) = self.late_schedule_fixture.borrow_mut().take() {
            #[cfg(feature = "local-fault-tests")]
            if self.component.is_some() {
                self.late_schedule_sent.set(true);
                return fixture();
            }
            return Err(cec_swap_core::Error::Terms);
        }
        let fd = std::env::var("CEC_SWAPS_S08_ABORT_SCHEDULE_FD").ok();
        let raw = std::env::var("CEC_SWAPS_S08_ABORT_SCHEDULE_SCOPE").ok();
        if fd.is_none() && raw.is_none() {
            return Ok(());
        }
        // One clock is shared by both finite selections. A second selection
        // reuses only the scheduling decision; all currentness checks still run.
        if self.late_schedule_sent.replace(true) {
            return Ok(());
        }
        let run = || -> Option<()> {
            let raw = raw?;
            let scope: serde_json::Value = serde_json::from_str(&raw).ok()?;
            let root = std::path::Path::new(cec_core::pndr_swaps_s08_binding::RUN_ROOT);
            let request = root.join("requests/final-external-bob.json");
            let request_bytes = std::fs::read(&request).ok()?;
            let request_value: serde_json::Value = serde_json::from_slice(&request_bytes).ok()?;
            let expected = serde_json::json!({"schema":"cec-swaps-s08-command-v1","owner":1,
                "label":"final-external-bob","drop_native_ack":false,
                "operation":{"op":"external","trade_id_hex":hex::encode(trade.id),
                    "operation":{"operation":"abort"}}});
            let digest_file = |name: &str| -> Option<String> {
                Some(hex::encode(Sha256::digest(std::fs::read(name).ok()?)))
            };
            let selected =
                cec_core::pndr_swaps_s08_extension::OperationalExecutionPaths::selected().ok()?;
            if scope["schema"] != "cec-swaps-s08-late-abort-schedule-v1"
                || scope["owner"] != 1
                || scope["run_ordinal"] != selected.ordinal
                || !matches!(selected.ordinal, 21 | 22 | 23 | 24)
                || scope["trade_id_hex"] != hex::encode(trade.id)
                || scope["request_path"] != request.to_str()?
                || scope["request_sha256"] != hex::encode(Sha256::digest(&request_bytes))
                || request_value != expected
                || scope["selected_clock_path"] != root.join(&selected.clock).to_str()?
                || scope["selection_path"] != root.join(&selected.selection).to_str()?
                || scope["selected_clock_sha256"]
                    != digest_file(scope["selected_clock_path"].as_str()?)?
                || scope["selection_sha256"] != digest_file(scope["selection_path"].as_str()?)?
                || scope["service_identity_sha256"].as_str()?.len() != 64
                || std::env::var_os("CEC_NAM_NATIVE_READY_FD").is_some()
            {
                return None;
            }
            let client = &scope["original_client_identity"];
            let local_id = client["local_request_id"].as_str()?;
            if local_id != "f53c14a9e64e914d6361022d6bb7768a"
                || std::fs::read(root.join("requests/final-external-bob.retained")).ok()?
                    != local_id.as_bytes()
                || client["command_sha256_hex"]
                    != digest_file(
                        root.join("restored/bob/owner/client")
                            .join(format!("{local_id}.request.json"))
                            .to_str()?,
                    )?
            {
                return None;
            }
            for revision in if selected.ordinal == 24 {
                &[22, 23, 26][..]
            } else {
                &[22, 23][..]
            } {
                for suffix in ["used", "json"] {
                    // OBS5's consumed r26 pair exists only in the preserved guest
                    // view. Its absence at a host alias must never restore permission.
                    let prior_root = if *revision == 26 {
                        root.join("observation-evidence/obs5-r26-a0ec947b6ffd5853820401fe8bdc151fc84b03bd77ad51a026ce4550430fa687/service-view/root")
                    } else {
                        root.to_owned()
                    };
                    let observed = digest_file(
                        prior_root
                            .join(format!("s08-intake-core-freshness-r{revision}.{suffix}"))
                            .to_str()?,
                    )?;
                    let expected_r26 = if suffix == "used" {
                        "534066055253d40f0a7518447ce2631c884aae5a858c43c08f93836031c83472"
                    } else {
                        "f6f81e926a654cc6b415e4099ba24654f8fa8b2de2767f9fe0ba361916a3586e"
                    };
                    if scope["prior_freshness_sha256"][format!("r{revision}_{suffix}")] != observed
                        || (*revision == 26 && observed != expected_r26)
                    {
                        return None;
                    }
                }
            }
            let end = scope["deadline_monotonic_ns"].as_u64()?;
            if std::env::var("CEC_NAM_PHASE_DEADLINE_NS")
                .ok()?
                .parse::<u64>()
                .ok()?
                != end
            {
                return None;
            }
            let mut clock: libc::timespec = unsafe { std::mem::zeroed() };
            if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut clock) } != 0
                || clock.tv_sec < 0
                || clock.tv_nsec < 0
            {
                return None;
            }
            let now = (clock.tv_sec as u128) * 1_000_000_000 + clock.tv_nsec as u128;
            if now >= u128::from(end) || Instant::now() >= deadline {
                return None;
            }
            late_abort_schedule_request(fd?.parse().ok()?, &raw, deadline).ok()
        };
        run().ok_or(cec_swap_core::Error::Deadline)
    }
    fn verify_public<'a>(
        &self,
        view: &'a mut cec_abci::incremental::ObservedIncremental,
        approved: &ApprovedNativeIntent,
        funding: Id,
        trade: &TradeData,
    ) -> cec_swap_core::Result<cec_swap_base::nam::NativeAbortObservation<'a>> {
        let c = cec_nam::note::FieldBytes::new(trade.escrow)
            .map_err(|_| cec_swap_core::Error::Terms)?;
        let n = cec_nam::note::FieldBytes::new(trade.consumption)
            .map_err(|_| cec_swap_core::Error::Terms)?;
        #[cfg(feature = "local-fault-tests")]
        if let Some(clock) = &self.component {
            return cec_swap_base::nam::NativeAbortObservation::verify_component(
                view, approved, funding, c, n, clock,
            );
        }
        cec_swap_base::nam::NativeAbortObservation::verify(view, approved, funding, c, n)
    }
    #[cfg(test)]
    fn verify<'a>(
        &self,
        view: &'a mut VerifiedIncremental,
        approved: &ApprovedNativeIntent,
        funding: Id,
        trade: &TradeData,
    ) -> cec_swap_core::Result<cec_swap_base::nam::NativeFunding<'a>> {
        let c = cec_nam::note::FieldBytes::new(trade.escrow)
            .map_err(|_| cec_swap_core::Error::Terms)?;
        let n = cec_nam::note::FieldBytes::new(trade.consumption)
            .map_err(|_| cec_swap_core::Error::Terms)?;
        #[cfg(feature = "local-fault-tests")]
        if let Some(clock) = &self.component {
            return cec_swap_base::nam::NativeFunding::verify_component(
                view, approved, funding, c, n, clock,
            );
        }
        cec_swap_base::nam::NativeFunding::verify(view, approved, funding, c, n)
    }
}

#[cfg(test)]
pub(crate) fn late_abort_schedule_request(
    fd: i32,
    scope: &str,
    deadline: Instant,
) -> cec_swap_core::Result<()> {
    use std::{
        io::{Read, Write},
        os::fd::FromRawFd,
        os::unix::net::UnixStream,
    };
    let run = || -> Option<()> {
        if fd < 3 {
            return None;
        }
        let mut peer: libc::ucred = unsafe { std::mem::zeroed() };
        let mut size = std::mem::size_of_val(&peer) as libc::socklen_t;
        if unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut peer as *mut libc::ucred).cast(),
                &mut size,
            )
        } != 0
            || peer.uid != unsafe { libc::geteuid() }
            || peer.pid != unsafe { libc::getppid() }
        {
            return None;
        }
        let mut stream = unsafe { UnixStream::from_raw_fd(fd) };
        let left = deadline.checked_duration_since(Instant::now())?;
        stream.set_read_timeout(Some(left)).ok()?;
        stream.set_write_timeout(Some(left)).ok()?;
        let mut frame = vec![b'A'];
        frame.extend_from_slice(&Sha256::digest(scope.as_bytes()));
        stream.write_all(&frame).ok()?;
        let mut reply = vec![0; frame.len()];
        stream.read_exact(&mut reply).ok()?;
        (reply == frame && Instant::now() < deadline).then_some(())
    };
    run().ok_or(cec_swap_core::Error::Deadline)
}

// Two source selections at most, under the single original parent. A stale
// unchanged source is refused; this never redispatches a command or financial job.
const ABORT_OBSERVATION_SELECTIONS: usize = 2;

// Snapshots own only public identities and attempted-work counters. The lease
// remains authoritative; these measurements also refuse accidental old-path work.
#[derive(serde::Serialize)]
struct AbortPublicEffects {
    height: u64,
    generation: u64,
    selection_sha256_hex: String,
    public_record_sha256_hex: String,
    private_archive_builds: u64,
    joint_work: cec_abci::joint_head::Work,
}
impl AbortPublicEffects {
    fn capture(wallet: &crate::wallet_v2::WalletV2) -> Result<Self> {
        let head = wallet.store.joint_head()?;
        Ok(Self {
            height: head.replay_height().map_err(|_| WalletError::History)?,
            generation: head.generation().map_err(|_| WalletError::History)?,
            selection_sha256_hex: hex::encode(
                head.selection_hash().map_err(|_| WalletError::History)?,
            ),
            public_record_sha256_hex: hex::encode(
                head.public_record_hash()
                    .map_err(|_| WalletError::History)?,
            ),
            private_archive_builds: crate::indexed_store::observation_archive_build_count(),
            joint_work: head.work(),
        })
    }
    fn check(
        &self,
        wallet: &crate::wallet_v2::WalletV2,
        attempt: usize,
        stage: &str,
    ) -> Result<()> {
        let after = Self::capture(wallet)?;
        let unchanged = self.height == after.height
            && self.generation == after.generation
            && self.selection_sha256_hex == after.selection_sha256_hex
            && self.public_record_sha256_hex == after.public_record_sha256_hex
            && self.private_archive_builds == after.private_archive_builds
            && self.joint_work.archive_verification_calls
                == after.joint_work.archive_verification_calls
            && self.joint_work.provider_archive_publications
                == after.joint_work.provider_archive_publications
            && self.joint_work.native_joint_head_selections
                == after.joint_work.native_joint_head_selections;
        eprintln!(
            "SWAP_ABORT_PUBLIC stage=Effects evidence={}",
            serde_json::json!({
                "attempt":attempt,"boundary":stage,"before":self,"after":after,"unchanged":unchanged,
                "archive_build_scope":"calling thread; both synchronous constructors",
                "joint_work_scope":"exact protected owner head"
            })
        );
        if unchanged {
            Ok(())
        } else {
            Err(WalletError::History)
        }
    }
}

pub(crate) fn observe_bitcoin_abort(
    wallet: &mut crate::wallet_v2::WalletV2,
    trade: &TradeData,
    approved: &ApprovedNativeIntent,
    funding: Id,
    adapter: &mut cec_swap_btc::nam::LocalNamAdapter,
    deadline: Instant,
    mut fetch: impl FnMut(
        &crate::wallet_v2::WalletV2,
        Instant,
    ) -> Result<cec_abci::incremental::ObservedIncremental>,
    clock: &AbortClock,
) -> Result<serde_json::Value> {
    let mut stale_cursor = None;
    for attempt in 0..ABORT_OBSERVATION_SELECTIONS {
        if Instant::now() >= deadline {
            return Err(WalletError::History);
        }
        if wallet.store.swap_approval(&trade.approval)? != trade.approval_data() {
            return Err(WalletError::History);
        }
        let effects = AbortPublicEffects::capture(wallet)?;
        let started = Instant::now();
        let fetched = fetch(wallet, deadline);
        // Include failed downloads/replays in the same measured effect scope.
        effects.check(wallet, attempt + 1, "FetchReturn")?;
        let mut observed = fetched?;
        let cursor = (
            observed.height(),
            observed
                .consensus_time()
                .ok_or(WalletError::History)?
                .seconds,
        );
        let operation = (|| -> Result<cec_swap_core::Result<serde_json::Value>> {
            observed.check_current().map_err(|_| WalletError::History)?;
            let actual =
                crate::swap_owner::native_context_for_descriptor(observed.network_descriptor())?;
            let (checked, _) = trade.restore(&actual, wallet.nam_owner()?.bytes())?;
            if checked.intent() != approved.intent() {
                return Err(WalletError::History);
            }
            if stale_cursor.is_some_and(|(height, time)| cursor.0 <= height || cursor.1 <= time) {
                return Ok(Err(cec_swap_core::Error::Stale));
            }
            if Instant::now() >= deadline {
                return Err(WalletError::History);
            }
            let target_block = observed
                .authenticated_native_cursor()
                .map_err(|_| WalletError::History)?
                .0;
            let provenance = serde_json::json!({
                "kind":"unselected_public_suffix",
                "protected_base_height":observed.source_height(),
                "protected_base_generation":effects.generation,
                "protected_base_state_hash_hex":hex::encode(observed.source_app_hash()),
                "protected_base_selection_sha256_hex":hex::encode(observed.source_selection_hash()),
                "protected_base_public_record_sha256_hex":hex::encode(observed.source_public_record_hash()),
                "observed_target_height":observed.height(),
                "observed_target_consensus_seconds":cursor.1,
                "observed_target_block_hash_hex":hex::encode(target_block),
                "observed_target_state_hash_hex":hex::encode(observed.app_hash()),
                "signed_successor_height":observed.successor_height(),
                "signed_successor_block_hash_hex":hex::encode(observed.successor_block_hash()),
                "selected_into_wallet":false
            });
            eprintln!("SWAP_ABORT_PUBLIC stage=Identity evidence={provenance}");
            let verify_started = Instant::now();
            let native = match clock.verify_public(&mut observed, approved, funding, trade) {
                Ok(native) => native,
                Err(error) => return Ok(Err(error)),
            };
            eprintln!(
                "SWAP_ABORT_PUBLIC stage=FundChecks elapsed_us={} proof_checks={}",
                verify_started.elapsed().as_micros(),
                native.funding_proof_checks()
            );
            Ok(finish_bitcoin_abort(
                AbortNative::Public(native),
                cursor.0,
                trade,
                approved,
                adapter,
                deadline,
                clock,
            )
            .map(|mut result| {
                result["native_observation_provenance"] = provenance;
                result
            }))
        })();
        // Recheck even after a refusing Bitcoin/native operation. Public replay
        // must never outlive the exact private/public owner base it was minted on.
        observed.check_current().map_err(|_| WalletError::History)?;
        if wallet.store.swap_approval(&trade.approval)? != trade.approval_data() {
            return Err(WalletError::History);
        }
        observed.check_current().map_err(|_| WalletError::History)?;
        eprintln!(
            "SWAP_ABORT_PUBLIC stage=Target attempt={} native_height={} native_consensus_seconds={} elapsed_us={} ok={}",
            attempt + 1,
            cursor.0,
            cursor.1,
            started.elapsed().as_micros(),
            matches!(&operation, Ok(Ok(_)))
        );
        effects.check(wallet, attempt + 1, "TargetReturn")?;
        observed.check_current().map_err(|_| WalletError::History)?;
        match operation? {
            Ok(result) if Instant::now() < deadline => return Ok(result),
            Ok(_) => return Err(WalletError::History),
            Err(cec_swap_core::Error::Stale) if attempt + 1 < ABORT_OBSERVATION_SELECTIONS => {
                stale_cursor = Some(cursor)
            }
            Err(error) => return Err(external_boundary_error(error)),
        }
    }
    Err(external_boundary_error(cec_swap_core::Error::Stale))
}

#[cfg(test)]
pub(crate) fn observe_bitcoin_abort_selected_sequence(
    wallet: &mut crate::wallet_v2::WalletV2,
    view: &mut VerifiedIncremental,
    trade: &TradeData,
    approved: &ApprovedNativeIntent,
    funding: Id,
    adapter: &mut cec_swap_btc::nam::LocalNamAdapter,
    deadline: Instant,
    mut refresh: impl FnMut(
        &mut crate::wallet_v2::WalletV2,
        &mut VerifiedIncremental,
        Instant,
    ) -> Result<()>,
    clock: &AbortClock,
) -> Result<serde_json::Value> {
    let mut stale_cursor = None;
    for attempt in 0..ABORT_OBSERVATION_SELECTIONS {
        if Instant::now() >= deadline {
            return Err(WalletError::History);
        }
        let started = Instant::now();
        refresh(wallet, view, deadline)?;
        eprintln!(
            "SWAP_ABORT_OBSERVATION stage=ProtectedHistory attempt={} elapsed_us={}",
            attempt + 1,
            started.elapsed().as_micros()
        );
        if Instant::now() >= deadline {
            return Err(WalletError::History);
        }
        let actual = crate::swap_owner::native_context(view)?;
        let (checked, _) = trade.restore(&actual, wallet.nam_owner()?.bytes())?;
        if checked.intent() != approved.intent() {
            return Err(WalletError::History);
        }
        let cursor = (
            view.height(),
            view.consensus_time().ok_or(WalletError::History)?.seconds,
        );
        if stale_cursor.is_some_and(|(height, time)| cursor.0 <= height || cursor.1 <= time) {
            return Err(external_boundary_error(cec_swap_core::Error::Stale));
        }
        let result = observe_bitcoin_abort_selected(
            view, trade, approved, funding, adapter, deadline, clock,
        );
        eprintln!(
            "SWAP_ABORT_OBSERVATION stage=Selection attempt={} native_height={} native_consensus_seconds={} elapsed_us={} ok={}",
            attempt + 1,
            cursor.0,
            cursor.1,
            started.elapsed().as_micros(),
            result.is_ok()
        );
        match result {
            Ok(result) => return Ok(result),
            Err(cec_swap_core::Error::Stale) if attempt + 1 < ABORT_OBSERVATION_SELECTIONS => {
                stale_cursor = Some(cursor)
            }
            Err(error) => return Err(external_boundary_error(error)),
        }
    }
    Err(external_boundary_error(cec_swap_core::Error::Stale))
}

// A closed local enum factors final observation checks without exposing a
// trusted-source trait or allowing informational evidence into financial APIs.
enum AbortNative<'a> {
    Public(cec_swap_base::nam::NativeAbortObservation<'a>),
    #[cfg(test)]
    Selected(cec_swap_base::nam::NativeFunding<'a>),
}
impl AbortNative<'_> {
    fn transaction(&self) -> Id {
        match self {
            Self::Public(v) => v.transaction(),
            #[cfg(test)]
            Self::Selected(v) => v.transaction(),
        }
    }
    fn native_time(&self) -> u64 {
        match self {
            Self::Public(v) => v.native_time(),
            #[cfg(test)]
            Self::Selected(v) => v.native_time(),
        }
    }
    fn check_abort_observation(&self, terms: Id) -> cec_swap_core::Result<()> {
        match self {
            Self::Public(v) => v.check_abort_observation(terms),
            #[cfg(test)]
            Self::Selected(v) => v.check_abort_observation(terms),
        }
    }
    fn current_consumption_with_latest(&self) -> cec_swap_core::Result<(u64, Option<Id>)> {
        match self {
            Self::Public(v) => v.current_consumption_with_latest(),
            #[cfg(test)]
            Self::Selected(v) => v.current_consumption_with_latest(),
        }
    }
}

/// The original single-selection caller, shared by the finite production
/// sequence and the delayed-baseline regression. No parallel test algorithm.
#[cfg(test)]
pub(crate) fn observe_bitcoin_abort_selected(
    view: &mut VerifiedIncremental,
    trade: &TradeData,
    approved: &ApprovedNativeIntent,
    funding: Id,
    adapter: &mut cec_swap_btc::nam::LocalNamAdapter,
    deadline: Instant,
    clock: &AbortClock,
) -> cec_swap_core::Result<serde_json::Value> {
    if Instant::now() >= deadline {
        return Err(cec_swap_core::Error::Deadline);
    }
    let native_height = view.height();
    let native = clock.verify(view, approved, funding, trade)?;
    finish_bitcoin_abort(
        AbortNative::Selected(native),
        native_height,
        trade,
        approved,
        adapter,
        deadline,
        clock,
    )
}

fn finish_bitcoin_abort(
    native: AbortNative<'_>,
    native_height: u64,
    trade: &TradeData,
    approved: &ApprovedNativeIntent,
    adapter: &mut cec_swap_btc::nam::LocalNamAdapter,
    deadline: Instant,
    clock: &AbortClock,
) -> cec_swap_core::Result<serde_json::Value> {
    #[cfg(not(test))]
    let _ = clock;
    #[cfg(test)]
    if let Some(mut delay) = clock.after_native_verify.borrow_mut().take() {
        delay();
    }
    if Instant::now() >= deadline {
        return Err(cec_swap_core::Error::Deadline);
    }
    #[cfg(test)]
    clock.schedule_external(trade, deadline)?;
    let started = Instant::now();
    let external = adapter.observe_abort()?;
    if Instant::now() >= deadline {
        return Err(cec_swap_core::Error::Deadline);
    }
    adapter.check_abort_observation(&external)?;
    #[cfg(test)]
    if let Some(mut delay) = clock.after_external.borrow_mut().take() {
        delay();
    }
    eprintln!(
        "SWAP_ABORT_OBSERVATION stage=External elapsed_us={}",
        started.elapsed().as_micros()
    );
    if Instant::now() >= deadline {
        return Err(cec_swap_core::Error::Deadline);
    }
    let final_started = Instant::now();
    native.check_abort_observation(approved.intent().terms)?;
    let (latest, consumed) = native.current_consumption_with_latest()?;
    adapter.check_abort_observation_age(&external, latest)?;
    if Instant::now() >= deadline {
        return Err(cec_swap_core::Error::Deadline);
    }
    eprintln!(
        "SWAP_ABORT_PUBLIC stage=FinalJoin elapsed_us={}",
        final_started.elapsed().as_micros()
    );
    let decision = bitcoin_abort_decision(consumed.is_some(), &external);
    Ok(serde_json::json!({
        "decision":decision,
        "native_funding_transaction_id_hex":hex::encode(native.transaction()),
        "native_escrow_commitment_hex":hex::encode(trade.escrow),
        "native_consumption_hex":hex::encode(trade.consumption),
        "native_verified_height":native_height,"native_consensus_time":native.native_time(),
        "native_refund_after":approved.intent().refund_after,
        "native_refund_mature":native.native_time()>=approved.intent().refund_after,
        "native_consumed_by_transaction_id_hex":consumed.map(hex::encode),
        "external":external,"financial_effects":false
    }))
}

fn bitcoin_abort_decision(
    native_consumed: bool,
    external: &cec_swap_btc::nam::ExternalAbortObservation,
) -> Option<crate::swap_owner::AbortDecision> {
    use crate::swap_owner::AbortDecision as Decision;
    use cec_swap_btc::nam::ExternalAbortState as State;
    if native_consumed {
        return Some(Decision::NativeResolved);
    }
    if external.possibly_exposed || matches!(external.state, State::Claimed) {
        return Some(Decision::ProtectiveResolutionRequired);
    }
    match external.state {
        State::NoFunding => Some(Decision::NativeOnlyFunded),
        State::Unspent | State::Pending => Some(Decision::BothFundedWithoutLocallyKnownExposure),
        State::Refunded => Some(Decision::ExternalRefundedNativeRefundPending),
        State::Claimed => Some(Decision::ProtectiveResolutionRequired),
        State::Unknown => None,
    }
}

fn bitcoin_signer(key: &[u8; 32]) -> Result<cec_swap_btc::SoftwareSigner> {
    Ok(cec_swap_btc::SoftwareSigner::new(
        cec_swap_btc::bitcoin::secp256k1::SecretKey::from_slice(key)
            .map_err(|_| WalletError::Artifact)?,
    ))
}

fn bitcoin_outpoint_scope(outpoint: &cec_swap_btc::bitcoin::OutPoint) -> Id {
    cec_nam::digest(
        b"CEC/SWAP/bitcoin-outpoint/v1",
        &[&cec_swap_btc::bitcoin::consensus::serialize(outpoint)],
    )
}
fn bitcoin_approval_scopes(
    signed: &nam_terms::SignedTerms,
    selected: &crate::swap_owner::BitcoinSelection,
    role: nam_terms::Role,
) -> Result<Vec<Id>> {
    selected
        .policy
        .check(&signed.offer.terms)
        .map_err(external_boundary_error)?;
    let script = selected
        .policy
        .script_template()
        .map_err(external_boundary_error)?;
    let fee = match role {
        nam_terms::Role::NativeContributor => selected.policy.claim_fee_reserve,
        nam_terms::Role::ExternalContributor => selected.policy.refund_fee_reserve,
    };
    Ok(vec![
        cec_nam::digest(b"CEC/SWAP/bitcoin-script/v1", &[&script]),
        cec_nam::digest(
            b"CEC/SWAP/bitcoin-secret/v1",
            &[&signed.offer.terms.hashlock],
        ),
        bitcoin_outpoint_scope(&fee),
    ])
}
fn reserve_bitcoin_attempt(
    store: &mut crate::wallet_store::WalletStore,
    adapter: &cec_swap_btc::nam::LocalNamAdapter,
    approval: Id,
    attempt: Id,
) -> Result<bool> {
    let scopes = adapter
        .attempt_outpoints(attempt)
        .map_err(external_boundary_error)?
        .iter()
        .map(bitcoin_outpoint_scope)
        .collect::<Vec<_>>();
    store.reserve_bitcoin_inputs(approval, &scopes)
}
