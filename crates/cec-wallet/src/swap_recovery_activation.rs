//! Activation is separate from package authentication. The caller selects all
//! runtime locations; native writer authority comes only from original FENCE.
use crate::swap_recovery::{CaptureInputs, InactivePackage, NativeExpectation};
use crate::wallet_store::swap_owner_store::{
    ExternalHistoryData, ExternalRecoveryData, NativeRecoveryState,
};
use crate::{Id, Result, WalletError};
use cec_swap_core::nam_terms::{ExpectedTerms, Role, SignedTerms};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

fn require(ok: bool) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(WalletError::RecoveryGuarded)
    }
}
fn external<T>(r: cec_swap_core::Result<T>) -> Result<T> {
    r.map_err(|_| WalletError::RecoveryGuarded)
}
pub(crate) fn validate_native_snapshot(
    bytes: &[u8],
    owner: Id,
    trade: Id,
    role: Role,
    checkpoint: Id,
) -> Result<()> {
    let state = NativeRecoveryState::from_canonical(bytes)?;
    require(
        state.owner == owner
            && state.trade.id == trade
            && state.trade.role == role
            && state.checkpoint_identity()? == checkpoint,
    )
}
pub(crate) fn validate_native_inputs(bytes: &[u8], inputs: &CaptureInputs) -> Result<()> {
    let state = NativeRecoveryState::from_canonical(bytes)?;
    require(
        state.owner == inputs.owner
            && state.trade.id == inputs.trade
            && state.trade.role == inputs.role
            && state.trade.identity == inputs.identity
            && state.trade.native == inputs.native_context
            && cec_api::decode(&state.trade.agreement, 32768).map_err(|_| WalletError::Artifact)?
                == inputs.signed_terms
            && cec_api::decode(&state.trade.expected, 256).map_err(|_| WalletError::Artifact)?
                == inputs.expected_terms,
    )
}

/// Independent caller selections. These bytes and locations are never taken
/// from the imported package as current runtime authority.
pub struct ExternalActivation {
    pub selection: Vec<u8>,
    pub selection_path: PathBuf,
    pub signer_path: PathBuf,
    pub directory: PathBuf,
    pub keyring: PathBuf,
}
pub enum ActivatedExternal {
    Bitcoin(cec_swap_btc::nam::LocalNamAdapter),
    Evm(cec_swap_base::nam::LocalNamAdapter),
}
fn private_directory(path: &Path) -> Result<()> {
    crate::pndr_owner_setup::private_directory(path)
}
fn selected_dependency(
    package: &InactivePackage,
    runtime: &ExternalActivation,
) -> Result<ExternalHistoryData> {
    let inputs = package.inputs();
    let owner = runtime
        .selection_path
        .parent()
        .ok_or(WalletError::Permissions)?;
    let parent = owner.join("swap-external");
    require(
        runtime.selection.len() <= 32768
            && runtime.selection_path == owner.join("swap-external-selection.json")
            && runtime.signer_path == owner.join("swap-external-key")
            && runtime.directory == parent.join(hex::encode(inputs.trade))
            && runtime.keyring == parent.join(format!("{}-keyring", hex::encode(inputs.trade))),
    )?;
    private_directory(owner)?;
    Ok(ExternalHistoryData {
        schema: "cec-swap-external-history-dependency-v1".into(),
        trade: inputs.trade,
        approval: external(cec_swap_core::nam_intent::native_intent(
            &external(SignedTerms::from_canonical(&inputs.signed_terms))?
                .offer
                .terms,
        ))?
        .digest()
        .map_err(|_| WalletError::Artifact)?,
        owner: inputs.owner,
        role: inputs.role,
        selection: Sha256::digest(&runtime.selection).into(),
        selection_path: runtime.selection_path.clone(),
        signer_key_path: runtime.signer_path.clone(),
        directory: runtime.directory.clone(),
        keyring: runtime.keyring.clone(),
    })
}
/// Publish the complete original append-chain, key and selected configuration,
/// then authenticate real chain/service identity through the normal adapter.
/// A partial installation is retained and ordinary opening refuses it.
pub fn activate_external(
    package: &InactivePackage,
    runtime: &ExternalActivation,
) -> Result<ActivatedExternal> {
    // Original native ownership must first pass the genuine takeover below.
    // Only test-gated synthetic-native component packages have no snapshot.
    require(package.native_snapshot().is_none())?;
    install_external(package, runtime)
}
fn install_external(
    package: &InactivePackage,
    runtime: &ExternalActivation,
) -> Result<ActivatedExternal> {
    install_external_records(package, runtime, None)
}
fn install_external_records(
    package: &InactivePackage,
    runtime: &ExternalActivation,
    records: Option<&crate::protected_records::SelectedRecordKey>,
) -> Result<ActivatedExternal> {
    let dependency = selected_dependency(package, runtime)?;
    let selected: crate::swap_owner::ExternalSelection =
        serde_json::from_slice(&runtime.selection).map_err(|_| WalletError::Artifact)?;
    let original: crate::swap_owner::ExternalSelection =
        serde_json::from_slice(package.selection()).map_err(|_| WalletError::Artifact)?;
    let inputs = package.inputs();
    let signed = external(SignedTerms::from_canonical(&inputs.signed_terms))?;
    let expected = external(ExpectedTerms::decode_private(
        &inputs.expected_terms,
        inputs.role,
        inputs.identity,
    ))?;
    let signer_digest = hex::encode(Sha256::digest(package.signer()));
    let pin = match &selected {
        crate::swap_owner::ExternalSelection::Bitcoin(s) => &s.signer_key,
        crate::swap_owner::ExternalSelection::Evm(s) => &s.signer_key,
    };
    require(pin.path == runtime.signer_path && pin.sha256_hex == signer_digest)?;
    // Validate original policy/history before publishing any new location.
    match (&original, &selected) {
        (
            crate::swap_owner::ExternalSelection::Bitcoin(o),
            crate::swap_owner::ExternalSelection::Bitcoin(s),
        ) => {
            external(cec_swap_btc::nam::LocalNamAdapter::validate_portable(
                package.journal(),
                &signed,
                &expected,
                &inputs.native_context,
                &o.policy,
            ))?;
            let mut same = s.policy.clone();
            same.bitcoind = o.policy.bitcoind.clone();
            same.bitcoin_cli = o.policy.bitcoin_cli.clone();
            same.datadir = o.policy.datadir.clone();
            same.port = o.policy.port;
            require(same == o.policy)?;
        }
        (
            crate::swap_owner::ExternalSelection::Evm(o),
            crate::swap_owner::ExternalSelection::Evm(s),
        ) => {
            require(
                s.policy == o.policy
                    && s.emergency_reserve == o.emergency_reserve
                    && s.rpc.ip().is_loopback()
                    && s.rpc.port() != 0,
            )?;
            external(cec_swap_base::nam::LocalNamAdapter::validate_portable(
                package.journal(),
                &signed,
                &expected,
                &inputs.native_context,
                &o.policy,
                o.emergency_reserve,
            ))?;
        }
        _ => return Err(WalletError::RecoveryGuarded),
    }
    // No automatic repair, overwrite or empty-history recreation on collision.
    require(
        !runtime.directory.exists()
            && !runtime.keyring.exists()
            && !runtime.signer_path.exists()
            && !runtime.selection_path.exists(),
    )?;
    let parent = runtime.directory.parent().ok_or(WalletError::Permissions)?;
    if !parent.exists() {
        crate::pndr_owner_restore::directory(parent)?;
    }
    private_directory(parent)?;
    external(
        package
            .journal()
            .restore(&runtime.directory, &runtime.keyring),
    )?;
    let write = |path: &Path, raw: &[u8], cap| -> Result<()> {
        match records {
            None => crate::pndr_owner_restore::write(path, raw),
            Some(records) => {
                crate::private_authority_store::accept_protected(path, raw, cap, records, |old| {
                    if old.is_some() {
                        return Err(std::io::Error::other("SWAP_RECOVERY_COLLISION"));
                    }
                    Ok(())
                })
                .map_err(|_| WalletError::RecoveryGuarded)
            }
        }
    };
    write(&runtime.signer_path, package.signer(), 32)?;
    write(&runtime.selection_path, &runtime.selection, 32768)?;
    let selected_digest: Id = Sha256::digest(&runtime.selection).into();
    require(dependency.selection == selected_digest)?;
    match selected {
        crate::swap_owner::ExternalSelection::Bitcoin(s) => {
            let key = cec_swap_btc::bitcoin::secp256k1::SecretKey::from_slice(package.signer())
                .map_err(|_| WalletError::Artifact)?;
            let signer = cec_swap_btc::SoftwareSigner::new(key);
            let rpc = cec_swap_btc::rpc::CoreRpc {
                bitcoin_cli: s.policy.bitcoin_cli.clone(),
                datadir: s.policy.datadir.clone(),
                port: s.policy.port,
            };
            let process = crate::pndr_owner_backend::bitcoin::s18_current_core_process(
                &s.policy,
                records.is_some()
                    && runtime.selection_path.parent()
                        == Some(Path::new(
                            cec_core::pndr_swaps_s18_binding::RESTORED_OWNER_ROOT,
                        )),
            )?;
            let adapter = match process {
                Some(process) => {
                    cec_swap_btc::nam::LocalNamAdapter::open_relocated_with_core_process(
                        rpc,
                        &signed,
                        &expected,
                        &inputs.native_context,
                        s.policy,
                        Some(signer),
                        &runtime.directory,
                        &runtime.keyring,
                        process,
                    )
                }
                None => cec_swap_btc::nam::LocalNamAdapter::open_relocated(
                    rpc,
                    &signed,
                    &expected,
                    &inputs.native_context,
                    s.policy,
                    Some(signer),
                    &runtime.directory,
                    &runtime.keyring,
                ),
            };
            Ok(ActivatedExternal::Bitcoin(external(adapter)?))
        }
        crate::swap_owner::ExternalSelection::Evm(s) => {
            let signer = cec_swap_base::transaction::address_for_key(package.signer())
                .map_err(|_| WalletError::Artifact)?;
            let rpc = cec_swap_base::local_rpc::LocalRpc::retained(s.rpc)
                .map_err(|_| WalletError::Artifact)?;
            Ok(ActivatedExternal::Evm(external(
                cec_swap_base::nam::LocalNamAdapter::open_relocated(
                    rpc,
                    &signed,
                    &expected,
                    &inputs.native_context,
                    s.policy,
                    signer,
                    s.emergency_reserve,
                    &runtime.directory,
                    &runtime.keyring,
                ),
            )?))
        }
    }
}
/// Materialize only authenticated original factors into independently selected
/// staging; the existing engine still authenticates the kit against trust.
pub fn materialize_native_originals(
    package: &InactivePackage,
    kit: &Path,
    card: &Path,
) -> Result<()> {
    require(package.native_snapshot().is_some())?;
    crate::pndr_owner_restore::write(kit, package.kit().ok_or(WalletError::RecoveryGuarded)?)?;
    crate::pndr_owner_restore::write(card, package.card().ok_or(WalletError::RecoveryGuarded)?)
}

pub fn activate_native(
    package: &InactivePackage,
    request: crate::pndr_owner_restore::OwnerRestoreRequest,
    runtime: ExternalActivation,
    resume: bool,
) -> Result<crate::pndr_owner_restore::OwnerRestoreReport> {
    let snapshot = NativeRecoveryState::from_canonical(
        package
            .native_snapshot()
            .ok_or(WalletError::RecoveryGuarded)?,
    )?;
    validate_native_inputs(
        package
            .native_snapshot()
            .ok_or(WalletError::RecoveryGuarded)?,
        package.inputs(),
    )?;
    let NativeExpectation::Original {
        trust,
        expected,
        checkpoint,
        ..
    } = package.native_expectation()
    else {
        return Err(WalletError::RecoveryGuarded);
    };
    require(
        snapshot.checkpoint_identity()? == *checkpoint
            && expected.owner == snapshot.owner
            && &request.kit.trust == trust
            && runtime.selection_path.parent()
                == Some(request.destination.join("restored").as_path()),
    )?;
    let kit_bytes = crate::pndr_owner_setup::read(&request.kit.kit, 3 * 1024 * 1024)?;
    require(kit_bytes.as_slice() == package.kit().ok_or(WalletError::RecoveryGuarded)?)?;
    let receipt = package
        .validated_receipt()
        .ok_or(WalletError::RecoveryGuarded)?;
    require(receipt.preview == *package.summary())?;
    let mut first = true;
    let mut relocated = false;
    let report =
        crate::pndr_owner_restore::restore_swaps_s08_selected(request, resume, &mut |store| {
            // The recovered-store callback is read-only: its public view is
            // still held by the engine. Local package additions are selected
            // atomically only at the second, actual disk-reopened boundary.
            if first {
                store.check_swap_recovery_snapshot(&snapshot)?;
                first = false;
                return Ok(());
            }
            let external = install_external(package, &runtime)?;
            // Drop the external sole-writer before the normal owner may open it.
            drop(external);
            let relocation = ExternalRecoveryData {
                schema: "cec-swap-external-relocation-v1".into(),
                trade: snapshot.trade.id,
                original: snapshot.external.clone(),
                current: selected_dependency(package, &runtime)?,
                receipt: receipt.clone(),
                native_checkpoint: *checkpoint,
                external_checkpoint: package.summary().journal,
            };
            store.activate_swap_recovery(&snapshot, &relocation)?;
            store.audit_swap_owner()?;
            relocated = true;
            Ok(())
        })?;
    require(!first && relocated && report.disk_reopened)?;
    Ok(report)
}

/// Attach the authenticated external checkpoint to an already recovered native
/// owner. The caller must hold that owner's real wallet writer and record key;
/// the original engine still owns FENCE and current native history validation.
pub(crate) fn attach_selected_external(
    package: &InactivePackage,
    runtime: &ExternalActivation,
    store: &mut crate::wallet_store::WalletStore,
    records: &crate::protected_records::SelectedRecordKey,
) -> Result<()> {
    let snapshot = NativeRecoveryState::from_canonical(
        package
            .native_snapshot()
            .ok_or(WalletError::RecoveryGuarded)?,
    )?;
    validate_native_inputs(
        package
            .native_snapshot()
            .ok_or(WalletError::RecoveryGuarded)?,
        package.inputs(),
    )?;
    require(
        records.root()
            == std::path::Path::new(cec_core::pndr_swaps_s18_binding::RESTORED_OWNER_ROOT)
            && runtime.selection_path.parent() == Some(records.root())
            && snapshot.monitor.is_none()
            && snapshot.monitor_enrollment.is_none()
            && snapshot.commands.is_empty(),
    )?;
    store.check_swap_recovery_snapshot(&snapshot)?;
    let receipt = package
        .validated_receipt()
        .ok_or(WalletError::RecoveryGuarded)?;
    require(receipt.preview == *package.summary())?;
    let external = install_external_records(package, runtime, Some(records))?;
    drop(external);
    let relocation = ExternalRecoveryData {
        schema: "cec-swap-external-relocation-v1".into(),
        trade: snapshot.trade.id,
        original: snapshot.external.clone(),
        current: selected_dependency(package, runtime)?,
        receipt: receipt.clone(),
        native_checkpoint: package.summary().native_checkpoint,
        external_checkpoint: package.summary().journal,
    };
    store.activate_swap_recovery(&snapshot, &relocation)?;
    store.audit_swap_owner()
}
