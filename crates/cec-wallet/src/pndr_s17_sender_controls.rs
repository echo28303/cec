//! Fixed assertions at real legacy/native helpers. This module returns only
//! fixed classes; runtime assertions are counted by the owning S17 fixture.
use crate::{Id, PaymentRequest, Result, WalletError, wallet_v2::WalletV2};
use cec_abci::incremental::VerifiedIncremental;
use cec_crypto::NativeCrypto;
use sha2::{Digest, Sha256};

fn refused<T>(result: Result<T>) -> Result<()> {
    if matches!(result, Err(WalletError::Network)) {
        Ok(())
    } else {
        Err(WalletError::Artifact)
    }
}
/// These are actual source entrypoints which could otherwise reinterpret a new
/// outbox as legacy Submission, create Recovery-kind work or schedule controls.
/// All must refuse the selected candidate profile before any proof or mutation.
pub(crate) fn legacy_and_unsupported_controls(
    wallet: &mut WalletV2,
    view: &mut VerifiedIncremental,
    crypto: &NativeCrypto,
    command: Id,
    request: &PaymentRequest,
) -> Result<()> {
    let before = wallet.store.financial_metadata_bytes()?;
    let generation = wallet.store.generation();
    let intent = wallet.store.intent_data(&command)?;
    let locks = intent
        .inputs
        .iter()
        .map(|nf| {
            wallet
                .store
                .lock_data(nf)
                .map(|l| l.map(|v| (v.original, v.current_child)))
        })
        .collect::<Result<Vec<_>>>()?;
    let mut h = Sha256::new();
    h.update(b"CEC-PNDR-S17-REFUSED-COMMAND-v1");
    h.update(command);
    let other: Id = h.finalize().into();
    refused(wallet.select_payment(view, other, request))?;
    refused(wallet.retry_reserved(view, command))?;
    refused(wallet.selected_outbox(crypto, view, command))?;
    refused(wallet.select_recovery(crypto, view, other, command))?;
    refused(wallet.recovery_control_work(crypto, view, None, 1))?;
    let c = view.context();
    let fee = wallet
        .store
        .metadata()?
        .binding
        .as_ref()
        .ok_or(WalletError::NotSynchronized)?
        .fee;
    let terms = cec_crypto::swap::SwapPublicTerms {
        context: cec_crypto::PaymentContext {
            network_id: c.network,
            config_hash: c.config,
            profile_id: c.profile,
            fee,
        },
        genesis_hash: view.genesis_hash(),
        capability_version: cec_crypto::swap::SWAP_CAPABILITY_VERSION,
        nonce: [0x17; 32],
        secret_hash: [0x18; 32],
        expiry_unix_seconds: 100,
        activation_cutoff_unix_seconds: 50,
        minimum_remaining_seconds: 10,
        fee_policy_id: [0x19; 32],
        private_terms_commitment: [0x1a; 32],
    };
    refused(wallet.reserve_swap_proof(view, other, &terms, request, request))?;
    refused(wallet.retry_swap_proof(view, other))?;
    let after_locks = intent
        .inputs
        .iter()
        .map(|nf| {
            wallet
                .store
                .lock_data(nf)
                .map(|l| l.map(|v| (v.original, v.current_child)))
        })
        .collect::<Result<Vec<_>>>()?;
    if generation != wallet.store.generation()
        || before.as_slice() != wallet.store.financial_metadata_bytes()?.as_slice()
        || locks != after_locks
    {
        return Err(WalletError::Artifact);
    }
    Ok(())
}

/// Consumes an owned disposable candidate branch and invokes the real normal
/// runtime constructor. Its profile refusal precedes any scheduler persistence.
pub(crate) fn legacy_runtime_factory_refused(
    wallet: WalletV2,
    view: VerifiedIncremental,
    config: crate::runtime_backend::RuntimeBackendConfig,
    crypto: std::sync::Arc<NativeCrypto>,
) -> Result<()> {
    match crate::runtime_backend::RuntimeBackend::new(wallet, view, config, crypto) {
        Err(crate::runtime_actor::ActorError::Backend) => Ok(()),
        _ => Err(WalletError::Artifact),
    }
}
