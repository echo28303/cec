//! Narrow local contact-history custody before or after original enrollment. This opens
//! the existing encrypted financial index; it issues no operational owner,
//! replay, runtime, proof, signing or spending capability.
use super::*;
use crate::{wallet_store::WalletStore, wallet_v2::WalletV2};
use std::sync::Arc;

pub(crate) struct RecipientTrustCustody {
    pub(crate) wallet: WalletV2,
    pub(crate) context: cec_crypto::pndr_contacts::RequestContext,
    pub(crate) owner: Id,
    pub(crate) wallet_id: Id,
    pub(crate) own_root: Id,
    pub(crate) change_root: Id,
    configuration: Arc<dyn Fn() -> bool + Send + Sync>,
    _lease: File,
}
impl RecipientTrustCustody {
    pub(crate) fn current_guard(&self) -> Arc<dyn Fn() -> bool + Send + Sync> {
        self.configuration.clone()
    }
    pub(crate) fn check_current(&self) -> Result<()> {
        if !(self.configuration)() {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(())
    }
}
impl ProtectedSetup {
    pub(crate) fn open_recipient_trust(
        &self,
        current: Credential<'_>,
    ) -> Result<RecipientTrustCustody> {
        self.vault
            .authenticate_current(current.unlock())
            .map_err(vault_error)?;
        let configuration = self.configuration_check()?;
        let data = self.load()?;
        let material = data.material.as_ref().ok_or(WalletError::RecoveryGuarded)?;
        // Operational publication retains its own selected-owner opener. This
        // local capability must never replace its service/writer admission.
        // A completed original enrollment keeps its operation as durable
        // history. It does not make local recipient acceptance a service or
        // financial action. Unfinished enrollment and every restore still
        // require their owning continuation and cannot use this local opener.
        if material.phase != FinancialPhase::Initialized
            || material
                .operation
                .as_ref()
                .is_some_and(|operation| !operation.original_enrolled())
        {
            return Err(WalletError::RecoveryGuarded);
        }
        if material.operation.is_some()
            && (material.association == [0; 32]
                || material.request.is_empty()
                || material.request.len() > 32768
                || <Id>::from(Sha256::digest(&material.request)) != material.request_digest)
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let original = material
            .original
            .as_deref()
            .ok_or(WalletError::RecoveryGuarded)?;
        if original.len() != 160 || material.secrets.len() != 224 {
            return Err(WalletError::RecoveryGuarded);
        }
        let field = |at: usize| -> Result<Id> {
            original[at..at + 32]
                .try_into()
                .map_err(|_| WalletError::Artifact)
        };
        let context = cec_abci::joint_head::Context {
            network: field(0)?,
            config: field(32)?,
            profile: field(64)?,
            genesis: field(96)?,
        };
        if material.backend.configuration != context.config
            || material.backend.profile != context.profile
            || material.backend.genesis != context.genesis
        {
            return Err(WalletError::Network);
        }
        // Original160 ends in the independent wallet ID, not a NAM owner.
        // Financial identity remains derived from the original terminal seed.
        if field(128)? != material.wallet_id {
            return Err(WalletError::RecoveryGuarded);
        }
        let owner = crate::nam_owner_from_seed(
            material.secrets[..32]
                .try_into()
                .map_err(|_| WalletError::Artifact)?,
        )?;
        let own_root: Id = material.secrets[128..160]
            .try_into()
            .map_err(|_| WalletError::Artifact)?;
        let change_root: Id = material.secrets[192..224]
            .try_into()
            .map_err(|_| WalletError::Artifact)?;
        // Authenticate the retained contact public keys against their original
        // canonical recovery scalars, without producing a signature.
        for (secret, public) in [(96, own_root), (160, change_root)] {
            cec_crypto::pndr_contacts::ContactIssuer::import_owner_recovery(
                cec_crypto::pndr_contacts::OwnerRecoveryMaterial::from_owner_recovery_bytes(
                    material.secrets[secret..secret + 32]
                        .try_into()
                        .map_err(|_| WalletError::Artifact)?,
                ),
                cec_crypto::pndr_contacts::ContactPublicKey::parse(public)
                    .map_err(|_| WalletError::Artifact)?,
            )
            .map_err(|_| WalletError::RecoveryGuarded)?;
        }
        let directory = self.directory.join("account");
        require_marker(&directory, self.id)?;
        require_marker(&directory.join("keyring"), self.id)?;
        let lease = setup::protected_setup_lease(&directory, self.id)?;
        let identity: x25519::Identity = std::str::from_utf8(&material.wrapping)
            .map_err(|_| WalletError::Artifact)?
            .parse()
            .map_err(|_| WalletError::Artifact)?;
        let head = crate::financial_custody::open_joint_head(
            &directory.join("wallet"),
            &directory.join("keyring"),
            context.clone(),
            material.wallet_id,
            &identity,
            false,
            None,
        )?;
        let mut store =
            WalletStore::open_joint(&directory.join("wallet/indexed-objects-v2"), head)?;
        if store.seed_copy()?.as_slice() != &material.secrets[..32]
            || crate::wallet_store::pndr_recovery::joint_enrollment(&mut store)?
                .0
                .as_slice()
                != original
        {
            return Err(WalletError::RecoveryGuarded);
        }
        store.check_native_writable()?;
        let result = RecipientTrustCustody {
            wallet: WalletV2::from_store(store),
            context: cec_crypto::pndr_contacts::RequestContext {
                network: context.network,
                config: context.config,
                profile: context.profile,
                genesis: context.genesis,
            },
            owner,
            wallet_id: material.wallet_id,
            own_root,
            change_root,
            configuration,
            _lease: lease,
        };
        result.check_current()?;
        Ok(result)
    }
}
