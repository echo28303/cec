//! Contact confirmation on the existing encrypted owner wallet. No parallel
//! payment ledger: workflow rows bind intent; native wallet history determines
//! every financial projection.
use crate::{
    Id, Result, WalletError,
    pndr_api::{self as api, *},
    pndr_send_contact::{CheckedReceivingPolicy, PinnedContactWorker},
    wallet_store::pndr_workflow_store::{RequestDisposition, WorkflowOperation, WorkflowRequest},
    wallet_v2::{WalletV2, pndr_send::PndrBegin},
};
use cec_abci::incremental::VerifiedIncremental;
use cec_crypto::{
    NativeCrypto,
    pndr_contacts::{ContactPublicKey, RequestContext, SignedPaymentRequest},
    pndr_nd1::{Context, Purpose},
};
use sha2::{Digest, Sha256};

pub(crate) struct ContactRuntime {
    pub(crate) own_root: Id,
    pub(crate) change_root: Id,
    pub(crate) context: RequestContext,
    pub(crate) worker: PinnedContactWorker,
}
fn id<const N: usize>(value: &str) -> Result<[u8; N]> {
    if !api::hex_id(value, N * 2) {
        return Err(WalletError::Request);
    }
    hex::decode(value)
        .map_err(|_| WalletError::Request)?
        .try_into()
        .map_err(|_| WalletError::Request)
}
fn digest_quote(quote: &Quote) -> Result<String> {
    let mut canonical = quote.clone();
    canonical.quote_id.clear();
    let mut hash = Sha256::new();
    hash.update(b"CEC-PNDR-NAM-QUOTE\x01");
    hash.update(serde_json::to_vec(&canonical).map_err(|_| WalletError::Artifact)?);
    Ok(hex::encode(hash.finalize()))
}
/// Owner-private command association. The quote retains both memo and request
/// identity; current NAM output payloads intentionally carry no request reference.
pub(crate) fn payment_memo(quote: &Quote) -> Result<Vec<u8>> {
    Ok(quote.memo.as_bytes().to_vec())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn quote_identity_binds_exact_asset_amount_fee_recipient_and_context() {
        let quote = Quote {
            quote_id: String::new(),
            root_hex: "11".repeat(32),
            bundle_id_hex: "22".repeat(32),
            policy_commitment_hex: "33".repeat(32),
            network_hex: "44".repeat(32),
            config_hex: "55".repeat(32),
            profile_hex: "66".repeat(32),
            genesis_hex: "77".repeat(32),
            asset_hex: "aa".repeat(32),
            amount: 100,
            fee: 7,
            memo: "private".into(),
            request_id: Some("88".repeat(32)),
            valid_until: 200,
            service_allowance: ServiceAllowance::Covered,
        };
        let identity = digest_quote(&quote).unwrap();
        for field in 0..12 {
            let mut changed = quote.clone();
            match field {
                0 => changed.asset_hex = "bb".repeat(32),
                1 => changed.amount += 1,
                2 => changed.fee += 1,
                3 => changed.root_hex = "99".repeat(32),
                4 => changed.bundle_id_hex = "99".repeat(32),
                5 => changed.policy_commitment_hex = "99".repeat(32),
                6 => changed.network_hex = "99".repeat(32),
                7 => changed.config_hex = "99".repeat(32),
                8 => changed.profile_hex = "99".repeat(32),
                9 => changed.genesis_hex = "99".repeat(32),
                10 => changed.memo.push('!'),
                _ => changed.request_id = None,
            }
            assert_ne!(digest_quote(&changed).unwrap(), identity);
        }
    }
}
impl ContactRuntime {
    fn context(&self, role: u8) -> Result<Context> {
        Context::new(
            self.context.network,
            self.context.config,
            self.context.profile,
            self.context.genesis,
            Purpose::Delivery,
            role,
            1,
        )
        .map_err(|_| WalletError::Network)
    }
    pub(crate) fn selected(
        &self,
        wallet: &mut WalletV2,
        root: Id,
        role: u8,
        now: u64,
    ) -> Result<CheckedReceivingPolicy> {
        if root != self.own_root
            && root != self.change_root
            && wallet.store.pndr_workflow_contact(&root)?.is_none()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        wallet.pndr_current_contact(&self.worker, root, &self.context(role)?, now)
    }
    pub(crate) fn verify_contact(
        &self,
        wallet: &mut WalletV2,
        root_hex: &str,
        label: &str,
        history_b64: &[String],
        now: u64,
    ) -> Result<ContactView> {
        let command = Command::VerifyContact {
            root_hex: root_hex.into(),
            label: label.into(),
            history_b64: history_b64.into(),
        };
        if !command.valid() {
            return Err(WalletError::Request);
        }
        let root = id(root_hex)?;
        let history = history_b64
            .iter()
            .map(|b| cec_api::decode(b, 4096).map_err(|_| WalletError::Request))
            .collect::<Result<Vec<_>>>()?;
        let partial = if wallet.store.pndr_workflow_contact(&root)?.is_none() {
            wallet
                .store
                .pndr_contact(&root)?
                .is_some_and(|retained| retained.conflict.is_none() && retained.history == history)
        } else {
            false
        };
        let context = self.context(if root == self.change_root { 2 } else { 1 })?;
        // The owner explicitly confirms the entire independent root. The
        // existing contact-history verifier preserves monotonic floors.
        let policy = if partial {
            // The exact history publication survived before the explicit trust
            // label did. Reauthenticate its current validity, then finish only
            // that trust event without replacing the retained time floor.
            wallet.pndr_current_contact(&self.worker, root, &context, now)?
        } else {
            wallet.pndr_check_contact_history(&self.worker, root, &context, &history, now)?
        };
        wallet.store.pndr_workflow_trust(root, label.to_owned())?;
        Ok(contact_view(&policy, label))
    }
    pub(crate) fn contact(
        &self,
        wallet: &mut WalletV2,
        root_hex: &str,
        now: u64,
    ) -> Result<ContactView> {
        let root = id(root_hex)?;
        let trusted = wallet
            .store
            .pndr_workflow_contact(&root)?
            .ok_or(WalletError::RecoveryGuarded)?;
        let policy = self.selected(
            wallet,
            root,
            if root == self.change_root { 2 } else { 1 },
            now,
        )?;
        Ok(contact_view(&policy, &trusted.label))
    }
    fn check_request(
        &self,
        wallet: &mut WalletV2,
        request_id: &str,
        policy: &CheckedReceivingPolicy,
        asset: Id,
        amount: u64,
        memo: &str,
        now: u64,
    ) -> Result<WorkflowRequest> {
        let request = wallet
            .store
            .pndr_workflow_request(&id(request_id)?)?
            .ok_or(WalletError::UnknownOperation)?;
        let signed = request.parsed()?;
        self.verify_request(&signed, policy, now)?;
        let b = signed.body();
        if b.asset != asset
            || b.amount != amount
            || b.memo != memo.as_bytes()
            || request.disposition == RequestDisposition::Dismissed
        {
            return Err(WalletError::Request);
        }
        Ok(request)
    }
    pub(crate) fn verify_request(
        &self,
        request: &SignedPaymentRequest,
        policy: &CheckedReceivingPolicy,
        now: u64,
    ) -> Result<()> {
        request
            .verify_for(
                ContactPublicKey::parse(policy.root()).map_err(|_| WalletError::Request)?,
                &self.context,
                ContactPublicKey::parse(self.own_root).map_err(|_| WalletError::Request)?,
                now,
            )
            .map_err(|_| WalletError::Request)?;
        let b = request.body();
        if b.receiving_bundle_id != policy.bundle_id()
            || b.receiving_bundle_generation != policy.generation()
            || b.receiving_policy_commitment != policy.policy_commitment()
            || b.destination != policy.destination()
            || b.expires_at > policy.valid_until()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(())
    }
    pub(crate) fn quote(
        &self,
        wallet: &mut WalletV2,
        view: &VerifiedIncremental,
        root_hex: &str,
        asset: Id,
        amount: u64,
        fee: u64,
        memo: &str,
        request_id: Option<String>,
        now: u64,
    ) -> Result<Quote> {
        if !(Command::Quote {
            root_hex: root_hex.into(),
            asset_hex: hex::encode(asset),
            amount,
            fee,
            memo: memo.into(),
            request_id: request_id.clone(),
        })
        .valid()
        {
            return Err(WalletError::Request);
        }
        if asset != cec_nam::note::NATIVE
            && !view
                .network_descriptor()
                .nam_genesis()
                .registry()
                .tokens()
                .contains_key(&asset)
        {
            return Err(WalletError::Request);
        }
        let policy = self.selected(wallet, id(root_hex)?, 1, now)?;
        let mut until = now
            .checked_add(300)
            .ok_or(WalletError::Arithmetic)?
            .min(policy.valid_until());
        if let Some(request_id) = &request_id {
            let request =
                self.check_request(wallet, request_id, &policy, asset, amount, memo, now)?;
            until = until.min(request.parsed()?.body().expires_at);
        }
        if view.context().network != self.context.network
            || view.context().config != self.context.config
            || view.context().profile != self.context.profile
            || view.genesis_hash() != self.context.genesis
        {
            return Err(WalletError::Network);
        }
        let mut quote = Quote {
            quote_id: String::new(),
            root_hex: root_hex.into(),
            bundle_id_hex: hex::encode(policy.bundle_id()),
            policy_commitment_hex: hex::encode(policy.policy_commitment()),
            network_hex: hex::encode(self.context.network),
            config_hex: hex::encode(self.context.config),
            profile_hex: hex::encode(self.context.profile),
            genesis_hex: hex::encode(self.context.genesis),
            asset_hex: hex::encode(asset),
            amount,
            fee,
            memo: memo.into(),
            request_id,
            valid_until: until,
            service_allowance: ServiceAllowance::Covered,
        };
        quote.quote_id = digest_quote(&quote)?;
        Ok(quote)
    }
    fn revalidate(
        &self,
        wallet: &mut WalletV2,
        view: &VerifiedIncremental,
        quote: &Quote,
        now: u64,
    ) -> Result<CheckedReceivingPolicy> {
        if now >= quote.valid_until {
            return Err(WalletError::Request);
        }
        self.revalidate_current_policy(wallet, view, quote, now)
    }
    fn revalidate_current_policy(
        &self,
        wallet: &mut WalletV2,
        view: &VerifiedIncremental,
        quote: &Quote,
        now: u64,
    ) -> Result<CheckedReceivingPolicy> {
        if !quote.valid() || digest_quote(quote)? != quote.quote_id {
            return Err(WalletError::Request);
        }
        let mut current = self.quote(
            wallet,
            view,
            &quote.root_hex,
            id(&quote.asset_hex)?,
            quote.amount,
            quote.fee,
            &quote.memo,
            quote.request_id.clone(),
            now,
        )?;
        if quote.valid_until > current.valid_until {
            return Err(WalletError::RecoveryGuarded);
        }
        current.valid_until = quote.valid_until;
        current.quote_id = digest_quote(&current)?;
        if &current != quote {
            return Err(WalletError::RecoveryGuarded);
        }
        self.selected(wallet, id(&quote.root_hex)?, 1, now)
    }
    fn check_accepted_operation(
        &self,
        wallet: &mut WalletV2,
        operation: &WorkflowOperation,
    ) -> Result<()> {
        // Only the selected authenticated operation, including its retained
        // audit copy, context and reverse mapping, proves earlier admission.
        let retained = wallet
            .store
            .pndr_workflow_operation(&operation.command)?
            .ok_or(WalletError::RecoveryGuarded)?;
        if retained != *operation {
            return Err(WalletError::Request);
        }
        Ok(())
    }
    pub(crate) fn accepted_request_expiry(
        &self,
        wallet: &mut WalletV2,
        operation: &WorkflowOperation,
        now: u64,
    ) -> Result<u64> {
        self.check_accepted_operation(wallet, operation)?;
        let quote = &operation.quote;
        let recipient = self.selected(wallet, id(&quote.root_hex)?, 1, now)?;
        let request = self.check_request(
            wallet,
            quote.request_id.as_deref().ok_or(WalletError::Request)?,
            &recipient,
            id(&quote.asset_hex)?,
            quote.amount,
            &quote.memo,
            now,
        )?;
        if request.disposition
            != (RequestDisposition::Approved {
                command: operation.command,
            })
        {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(request.parsed()?.body().expires_at)
    }
    pub(crate) fn confirm(
        &self,
        wallet: &mut WalletV2,
        view: &VerifiedIncremental,
        command_id: &str,
        quote: &Quote,
        now: u64,
    ) -> Result<(WorkflowOperation, bool)> {
        let command = id(command_id)?;
        if let Some(old) = wallet.store.pndr_workflow_operation(&command)? {
            if old.quote != *quote {
                return Err(WalletError::Request);
            }
            return Ok((old, false));
        }
        self.revalidate(wallet, view, quote, now)?;
        let mut hash = Sha256::new();
        hash.update(b"CEC-PNDR-NAM-NATIVE-COMMAND\x01");
        hash.update(self.context.network);
        hash.update(self.context.genesis);
        hash.update(self.own_root);
        hash.update(command);
        wallet
            .store
            .pndr_workflow_confirm(command, quote, hash.finalize().into())
    }
    pub(crate) fn begin_confirmed(
        &self,
        wallet: &mut WalletV2,
        view: &mut VerifiedIncremental,
        operation: &WorkflowOperation,
        now: u64,
    ) -> Result<PndrBegin> {
        self.check_accepted_operation(wallet, operation)?;
        if wallet
            .store
            .pndr_outbox(&operation.native_command)?
            .is_some()
        {
            return Ok(PndrBegin::Retained);
        }
        // The quote's initial-admission expiry was checked before this exact
        // operation became durable. Current policy/request validity still runs.
        let recipient = self.revalidate_current_policy(wallet, view, &operation.quote, now)?;
        let sender = self.selected(wallet, self.change_root, 2, now)?;
        let request = crate::NamPaymentRequest {
            network: self.context.network,
            asset: id(&operation.quote.asset_hex)?,
            amount: operation.quote.amount,
            fee: operation.quote.fee,
            receiver: cec_nam::note::FieldBytes::new(recipient.destination())
                .map_err(|_| WalletError::Address)?,
        };
        if wallet
            .store
            .pndr_send_request(&operation.native_command)?
            .is_some()
        {
            return wallet
                .pndr_resume_owner_contact_send(
                    view,
                    operation,
                    &request,
                    &recipient,
                    &sender,
                    now,
                    &payment_memo(&operation.quote)?,
                )
                .map(PndrBegin::Proof);
        }
        wallet.pndr_begin_contact_send(
            view,
            operation.native_command,
            &request,
            &recipient,
            &sender,
            now,
            &payment_memo(&operation.quote)?,
        )
    }
    /// A continuation cannot admit a quote or create an operation. The selected
    /// wallet row and its audit/reverse associations are the earlier approval.
    pub(crate) fn continue_operation(
        &self,
        wallet: &mut WalletV2,
        view: &VerifiedIncremental,
        command_id: &str,
    ) -> Result<WorkflowOperation> {
        let operation = wallet
            .store
            .pndr_workflow_operation(&id(command_id)?)?
            .ok_or(WalletError::UnknownOperation)?;
        let quote = &operation.quote;
        if digest_quote(quote)? != quote.quote_id
            || quote.network_hex != hex::encode(self.context.network)
            || quote.config_hex != hex::encode(self.context.config)
            || quote.profile_hex != hex::encode(self.context.profile)
            || quote.genesis_hex != hex::encode(self.context.genesis)
            || view.context().network != self.context.network
            || view.context().config != self.context.config
            || view.context().profile != self.context.profile
            || view.genesis_hash() != self.context.genesis
        {
            return Err(WalletError::Network);
        }
        Ok(operation)
    }
    pub(crate) fn activity(
        &self,
        wallet: &mut WalletV2,
        view: &mut VerifiedIncremental,
        crypto: &NativeCrypto,
        operation: &WorkflowOperation,
    ) -> Result<ActivityItem> {
        let outbox = wallet.store.pndr_outbox(&operation.native_command)?;
        let finality = if outbox.is_some() {
            match wallet.pndr_inspect_inclusion(view, crypto, operation.native_command) {
                Ok(_) => true,
                Err(WalletError::NotSynchronized) => false,
                Err(error) => return Err(error),
            }
        } else {
            false
        };
        let protected = wallet
            .store
            .pndr_workflow_initial_protection(&operation.native_command)?;
        let initial = if protected {
            InitialProtection::Established
        } else {
            InitialProtection::NotEstablished
        };
        let financial = if finality {
            FinancialState::VerifiedFinal
        } else if outbox.is_some() {
            FinancialState::OutcomeUncertain
        } else if wallet
            .store
            .pndr_send_request(&operation.native_command)?
            .is_some()
        {
            FinancialState::Preparing
        } else {
            FinancialState::IntentRetained
        };
        Ok(ActivityItem {
            activity_id: format!("outgoing:{}", hex::encode(operation.command)),
            direction: ActivityDirection::Outgoing,
            command_id: Some(hex::encode(operation.command)),
            sender_identity: SenderIdentity::Unverified,
            transaction_id_hex: outbox.map(|o| hex::encode(o.tx)),
            root_hex: operation.quote.root_hex.clone(),
            asset_hex: operation.quote.asset_hex.clone(),
            amount: operation.quote.amount,
            fee: Some(operation.quote.fee),
            request_id: operation.quote.request_id.clone(),
            financial,
            delivery: if protected {
                DeliveryState::Protected
            } else {
                DeliveryState::NotDispatched
            },
            // A retained initial observation is not a fresh service-health proof.
            protection: if protected {
                ProtectionState::Protected
            } else {
                ProtectionState::NotEstablished
            },
            initial_protection: initial,
            display: project_display(financial, initial),
            freshness: Freshness::Cached,
            verified_height: view.height(),
        })
    }
}
fn contact_view(policy: &CheckedReceivingPolicy, label: &str) -> ContactView {
    ContactView {
        root_hex: hex::encode(policy.root()),
        label: label.into(),
        bundle_id_hex: hex::encode(policy.bundle_id()),
        policy_commitment_hex: hex::encode(policy.policy_commitment()),
        bundle_generation: policy.generation(),
        valid_until: policy.valid_until(),
    }
}
