//! Contact confirmation on the existing encrypted owner wallet. No parallel
//! payment ledger: workflow rows bind intent; native wallet history determines
//! every financial projection.
use crate::{
    Id, Result, WalletError,
    pndr_api::{self as api, *},
    pndr_owner_services::PndrOwnerServices,
    pndr_send_contact::{CheckedReceivingPolicy, PinnedContactWorker},
    wallet_store::pndr_workflow_store::{
        OwnerRecoveryPermit, RequestDisposition, WorkflowOperation, WorkflowPaymentRequest,
    },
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
pub(crate) fn digest_quote(quote: &Quote) -> Result<String> {
    let mut canonical = quote.clone();
    canonical.quote_id.clear();
    let mut hash = Sha256::new();
    hash.update(b"CEC-PNDR-NAM-QUOTE\x02");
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
    fn authenticated_contact_lookup_distinguishes_absence_from_corrupt_present_records() {
        use crate::wallet_store::{self, Admission, BindingData, CompletionBudget, Metadata};
        use std::os::unix::fs::PermissionsExt;
        let root = [11; 32];
        let scratch = crate::tests::scratch();
        let executable = scratch.join("unused-contact-worker");
        let bytes = b"#!/bin/false\n";
        std::fs::write(&executable, bytes).unwrap();
        std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o500)).unwrap();
        let runtime = ContactRuntime {
            own_root: root,
            change_root: [12; 32],
            context: RequestContext {
                network: [1; 32],
                config: [3; 32],
                profile: [2; 32],
                genesis: [4; 32],
            },
            worker: PinnedContactWorker::pin(&executable, Sha256::digest(bytes).into()).unwrap(),
        };
        let metadata: Metadata = serde_json::from_value(serde_json::json!({
            "schema": wallet_store::DOMAIN,
            "seed": vec![0u8; 32],
            "network": vec![1u8; 32],
            "profile": vec![2u8; 32],
            "binding": BindingData { config: [3; 32], genesis: [4; 32] },
            "seed_only_guard": false,
            "contradiction_guard": false,
            "contradiction": null,
            "observed_floor": null,
            "private_floor": null,
            "operation_count": 0,
            "receipt_count": 0,
            "event_count": 0,
            "intent_count": 0,
            "public_scan_count": 0,
            "active_ordinary": 0,
            "admission": Admission { ordinary_active: 4 },
            "completion": CompletionBudget::default()
        }))
        .unwrap();
        let metadata =
            serde_json::to_vec(&serde_json::json!({"schema":wallet_store::DOMAIN,"data":metadata}))
                .unwrap();
        let current = crate::indexed_store::CurrentIndexKey::new(
            &[b"s25-contact/".as_slice(), &root].concat(),
        )
        .unwrap();
        for (rows,absent) in [
            (vec![(b"p/unrelated".to_vec(),vec![1])],true),
            (vec![(current.as_bytes().to_vec(),b"corrupt-present-contact".to_vec())],false),
            (vec![(current.as_bytes().to_vec(),serde_json::to_vec(&serde_json::json!({"schema":wallet_store::DOMAIN,"data":{"root":root,"label":"retained but missing immutable trust evidence"}})).unwrap())],false),
        ] {
            let (directory,engine)=crate::indexed_store::tests::workflow_audit_snapshot(metadata.clone(),[12;32],[13;32],rows);
            let store=wallet_store::pndr_recovery::retained_projection_store(engine).unwrap();
            let mut wallet=WalletV2::from_store(store);
            let result=runtime.lookup_contact(&mut wallet,&hex::encode(root),150);
            if absent {assert!(matches!(result,Ok(None)));} else {assert!(result.is_err());}
            drop(wallet);std::fs::remove_dir_all(directory).unwrap();
        }
        std::fs::remove_dir_all(scratch).unwrap();
    }
    #[test]
    fn quote_identity_binds_exact_asset_amount_fee_recipient_and_context() {
        let mut quote = Quote {
            admission: None,
            reviewed_changes: None,
            legs: vec![crate::pndr_api::QuoteLeg {
                payment: crate::pndr_api::PaymentLeg {
                    root_hex: "11".repeat(32),
                    asset_hex: "aa".repeat(32),
                    amount: 100,
                },
                bundle_id_hex: "22".repeat(32),
                policy_commitment_hex: "33".repeat(32),
                bundle_generation: 1,
            }],
            sender_bundle_id_hex: "33".repeat(32),
            sender_policy_commitment_hex: "44".repeat(32),
            sender_bundle_generation: 1,
            quote_id: String::new(),

            network_hex: "44".repeat(32),
            config_hex: "55".repeat(32),
            profile_hex: "66".repeat(32),
            genesis_hex: "77".repeat(32),

            fee: 7,
            memo: "private".into(),
            request_id: Some("88".repeat(32)),
            valid_until: 200,
            service_allowance: ServiceAllowance::Covered,
        };
        let mut later = quote.legs[0].clone();
        later.payment.root_hex = "ab".repeat(32);
        later.payment.amount = 200;
        quote.legs.push(later);
        quote.request_id = None;
        let identity = digest_quote(&quote).unwrap();
        for field in 0..20 {
            let mut changed = quote.clone();
            match field {
                0 => changed.legs[0].payment.asset_hex = "bb".repeat(32),
                1 => changed.legs[0].payment.amount += 1,
                2 => changed.fee += 1,
                3 => changed.legs[0].payment.root_hex = "99".repeat(32),
                4 => changed.legs[0].bundle_id_hex = "99".repeat(32),
                5 => changed.legs[0].policy_commitment_hex = "99".repeat(32),
                6 => changed.network_hex = "99".repeat(32),
                7 => changed.config_hex = "99".repeat(32),
                8 => changed.profile_hex = "99".repeat(32),
                9 => changed.genesis_hex = "99".repeat(32),
                10 => changed.memo.push('!'),
                11 => changed.request_id = Some("bb".repeat(32)),
                12 => changed.legs[1].payment.amount += 1,
                13 => changed.legs[1].payment.asset_hex = "bc".repeat(32),
                14 => changed.legs[1].payment.root_hex = "cd".repeat(32),
                15 => changed.legs[1].bundle_generation += 1,
                16 => changed.legs[1].policy_commitment_hex = "de".repeat(32),
                17 => changed.legs.swap(0, 1),
                18 => changed.sender_bundle_generation += 1,
                _ => changed.sender_policy_commitment_hex = "ef".repeat(32),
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
            && wallet
                .store
                .pndr_workflow_contact(&root)?
                .and_then(|t| t.exact)
                .is_none()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        wallet.pndr_current_contact(&self.worker, root, &self.context(role)?, now)
    }
    /// V3 requests use the actual enrolled native receiving original. Owning
    /// custody need not be imported as a third-party accepted contact first.
    pub(crate) fn native_own_receiving_for_request(
        &self,
        wallet: &mut WalletV2,
        services: &PndrOwnerServices,
        now: u64,
    ) -> Result<CheckedReceivingPolicy> {
        let signed = services.native_receiving_bundle()?;
        self.native_owned_policy(wallet, self.own_root, 1, &signed, now)
    }
    fn native_owned_policy(
        &self,
        wallet: &mut WalletV2,
        root: Id,
        role: u8,
        signed: &[u8],
        now: u64,
    ) -> Result<CheckedReceivingPolicy> {
        let policy = if wallet.store.pndr_contact(&root)?.is_some() {
            // Preserve existing signed history and time floors.
            let selected = self.selected(wallet, root, role, now)?;
            if selected.signed_bundle() != signed {
                return Err(WalletError::RecoveryGuarded);
            }
            selected
        } else {
            // Native enrollment has generation 1. Later generations need
            // retained ancestry and cannot be established from this record.
            CheckedReceivingPolicy::verify(signed, root, &self.context(role)?, now)?
        };
        if policy.destination() != wallet.nam_owner()?.bytes() {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(policy)
    }
    fn offered_history(
        root_hex: &str,
        label: &str,
        history_b64: &[String],
    ) -> Result<(Id, Vec<Vec<u8>>)> {
        if !(Command::PreviewContact {
            root_hex: root_hex.into(),
            label: label.into(),
            history_b64: history_b64.into(),
        })
        .valid()
        {
            return Err(WalletError::Request);
        }
        Ok((
            id(root_hex)?,
            history_b64
                .iter()
                .map(|b| cec_api::decode(b, 4096).map_err(|_| WalletError::Request))
                .collect::<Result<Vec<_>>>()?,
        ))
    }
    fn review(
        &self,
        policy: &CheckedReceivingPolicy,
        history: &[Vec<u8>],
    ) -> Result<ContactReview> {
        Ok(ContactReview {
            accepting_owner_root_hex: hex::encode(self.own_root),
            root_hex: hex::encode(policy.root()),
            network_hex: hex::encode(self.context.network),
            config_hex: hex::encode(self.context.config),
            profile_hex: hex::encode(self.context.profile),
            genesis_hex: hex::encode(self.context.genesis),
            destination_hex: hex::encode(policy.destination()),
            bundle_id_hex: hex::encode(policy.bundle_id()),
            bundle_generation: policy.generation(),
            parent_hex: hex::encode(policy.parent()),
            policy_commitment_hex: hex::encode(policy.policy_commitment()),
            directory_hex: hex::encode(policy.directory_root()),
            arrangement_hex: hex::encode(policy.arrangement_root()),
            locator_hex: hex::encode(policy.locator()),
            delivery_generation: policy.context().generation(),
            recovery_generation: policy.recovery_generation(),
            delivery_key_digest_hex: hex::encode(Sha256::digest(policy.delivery_key())),
            recovery_key_digest_hex: hex::encode(Sha256::digest(policy.recovery_key())),
            issued_at: policy.issued_at(),
            valid_until: policy.valid_until(),
            history_id_hex: hex::encode(crate::pndr_send_contact::contact_history_id(history)?),
        })
    }
    /// Signature authentication does not appoint a payee. A detected conflict
    /// remains durably retained by the existing history owner.
    pub(crate) fn preview_contact(
        &self,
        wallet: &mut WalletV2,
        root_hex: &str,
        label: &str,
        history_b64: &[String],
        now: u64,
    ) -> Result<(ContactReview, ContactAcceptanceState)> {
        let (root, history) = Self::offered_history(root_hex, label, history_b64)?;
        let context = self.context(if root == self.change_root { 2 } else { 1 })?;
        let (_, policy) = wallet.pndr_prepare_contact_history(
            &self.worker,
            root,
            &context,
            &history,
            now,
            None,
        )?;
        policy.contact_valid_at(now)?;
        let acceptance = match wallet.store.pndr_workflow_contact(&root)? {
            None => ContactAcceptanceState::Unaccepted,
            Some(trusted) => match trusted.exact {
                None => ContactAcceptanceState::RequiresNewAcceptance,
                Some(exact)
                    if exact.destination == policy.destination()
                        && exact.bundle_id == policy.bundle_id()
                        && exact.bundle_generation == policy.generation()
                        && exact.policy_commitment == policy.policy_commitment() =>
                {
                    ContactAcceptanceState::CurrentAccepted
                }
                Some(_) => ContactAcceptanceState::RequiresNewAcceptance,
            },
        };
        Ok((self.review(&policy, &history)?, acceptance))
    }
    pub(crate) fn accept_contact(
        &self,
        wallet: &mut WalletV2,
        acceptance_id_hex: &str,
        expected: &ContactReview,
        label: &str,
        history_b64: &[String],
        now: u64,
    ) -> Result<ContactReview> {
        self.accept_contact_guarded(
            wallet,
            acceptance_id_hex,
            expected,
            label,
            history_b64,
            now,
            |commit| commit(),
        )
    }
    /// Read only the committed exact result. Its original policy can be
    /// reported after expiration or a change in the currently trusted policy.
    pub(crate) fn lookup_contact_acceptance(
        &self,
        wallet: &mut WalletV2,
        acceptance_id_hex: &str,
        request_digest_hex: &str,
    ) -> Result<Option<ContactReview>> {
        let Some(original) = wallet.store.pndr_workflow_acceptance(&id(acceptance_id_hex)?)? else {
            return Ok(None);
        };
        let exact = original.exact.as_ref().ok_or(WalletError::Artifact)?;
        if exact.request_hash != id(request_digest_hex)? {
            return Err(WalletError::RecoveryGuarded);
        }
        let policy = crate::pndr_send_contact::accepted_policy(original.root, exact)?;
        let review = self.review(&policy, &exact.history)?;
        let command = Command::AcceptContact {
            acceptance_id_hex: acceptance_id_hex.into(),
            review: review.clone(),
            label: original.label,
            history_b64: exact.history.iter().map(|record| cec_api::encode(record)).collect(),
        };
        if command.contact_acceptance_digest()? != exact.request_hash {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(Some(review))
    }
    pub(crate) fn accept_contact_guarded(
        &self,
        wallet: &mut WalletV2,
        acceptance_id_hex: &str,
        expected: &ContactReview,
        label: &str,
        history_b64: &[String],
        now: u64,
        publish: impl FnOnce(&mut dyn FnMut() -> Result<()>) -> Result<()>,
    ) -> Result<ContactReview> {
        let command = Command::AcceptContact {
            acceptance_id_hex: acceptance_id_hex.into(),
            review: expected.clone(),
            label: label.into(),
            history_b64: history_b64.into(),
        };
        if !command.valid()
            || expected.accepting_owner_root_hex != hex::encode(self.own_root)
            || expected.network_hex != hex::encode(self.context.network)
            || expected.config_hex != hex::encode(self.context.config)
            || expected.profile_hex != hex::encode(self.context.profile)
            || expected.genesis_hex != hex::encode(self.context.genesis)
        {
            return Err(WalletError::Request);
        }
        let (root, history) = Self::offered_history(&expected.root_hex, label, history_b64)?;
        let request_id = id(acceptance_id_hex)?;
        let request_hash = command.contact_acceptance_digest()?;
        let context = self.context(if root == self.change_root { 2 } else { 1 })?;
        wallet.pndr_accept_contact_history_guarded(
            &self.worker,
            root,
            &context,
            &history,
            now,
            label.into(),
            request_id,
            request_hash,
            |policy| {
                if self.review(policy, &history)? != *expected {
                    return Err(WalletError::RecoveryGuarded);
                }
                Ok(())
            },
            publish,
        )?;
        Ok(expected.clone())
    }
    /// The historical command is maintenance only. Neither its filename nor a
    /// friendly label constitutes exact first-use or changed-target acceptance.
    pub(crate) fn verify_contact(
        &self,
        wallet: &mut WalletV2,
        root_hex: &str,
        label: &str,
        history_b64: &[String],
        now: u64,
    ) -> Result<ContactView> {
        self.verify_contact_guarded(wallet, root_hex, label, history_b64, now, |_, commit| {
            commit()
        })
    }
    pub(crate) fn verify_contact_guarded(
        &self,
        wallet: &mut WalletV2,
        root_hex: &str,
        label: &str,
        history_b64: &[String],
        now: u64,
        publish: impl FnOnce(u64, &mut dyn FnMut() -> Result<()>) -> Result<()>,
    ) -> Result<ContactView> {
        let (root, history) = Self::offered_history(root_hex, label, history_b64)?;
        let trusted = wallet
            .store
            .pndr_workflow_contact(&root)?
            .ok_or(WalletError::RecoveryGuarded)?;
        if trusted.exact.is_none() {
            return Err(WalletError::RecoveryGuarded);
        }
        let context = self.context(if root == self.change_root { 2 } else { 1 })?;
        let policy = wallet.pndr_check_contact_history_guarded(
            &self.worker,
            root,
            &context,
            &history,
            now,
            |until, commit| {
                if now >= until {
                    return Err(WalletError::ContactExpired);
                }
                publish(until, commit)
            },
        )?;
        Ok(contact_view(&policy, &trusted.label))
    }
    pub(crate) fn contact(
        &self,
        wallet: &mut WalletV2,
        root_hex: &str,
        now: u64,
    ) -> Result<ContactView> {
        self.lookup_contact(wallet, root_hex, now)?
            .ok_or(WalletError::RecoveryGuarded)
    }
    /// Absence is established only by a successful authenticated owning read.
    /// Existing records still require current policy authentication; malformed,
    /// conflicting, expired and unavailable observations propagate their error.
    pub(crate) fn lookup_contact(
        &self,
        wallet: &mut WalletV2,
        root_hex: &str,
        now: u64,
    ) -> Result<Option<ContactView>> {
        let root = id(root_hex)?;
        let Some(trusted) = wallet.store.pndr_workflow_contact(&root)? else {
            return Ok(None);
        };
        let policy = self.selected(
            wallet,
            root,
            if root == self.change_root { 2 } else { 1 },
            now,
        )?;
        Ok(Some(contact_view(&policy, &trusted.label)))
    }
    pub(crate) fn check_request(
        &self,
        wallet: &mut WalletV2,
        request_id: &str,
        policy: &CheckedReceivingPolicy,
        asset: Id,
        amount: u64,
        memo: &str,
        now: u64,
    ) -> Result<WorkflowPaymentRequest> {
        let request = wallet
            .store
            .pndr_workflow_payment_request_from(&id(request_id)?, Some(policy.root()))?
            .ok_or(WalletError::UnknownOperation)?;
        match &request {
            WorkflowPaymentRequest::Legacy(r) => self.verify_request(&r.parsed()?, policy, now)?,
            WorkflowPaymentRequest::Fixed(r) => {
                self.verify_fixed_request(&r.parsed()?, policy, now)?
            }
        }
        let b = request.terms()?;
        if b.asset != asset
            || b.amount != amount
            || b.memo != memo.as_bytes()
            || request.disposition() == &RequestDisposition::Dismissed
        {
            return Err(WalletError::Request);
        }
        Ok(request)
    }
    pub(crate) fn verify_fixed_request(
        &self,
        request: &cec_crypto::pndr_contacts::SignedFixedRequest,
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
    pub(crate) fn import_fixed_request(
        &self,
        wallet: &mut WalletV2,
        signed: &[u8],
        now: u64,
    ) -> Result<(Id, Option<[u8; 16]>)> {
        use cec_crypto::pndr_contacts::SignedFixedRequest;
        let request = SignedFixedRequest::parse(signed).map_err(|_| WalletError::Request)?;
        let b = request.body();
        // Retained lookup is allowed after expiry; authenticity/context/payer
        // remain mandatory. Issuance is the signed valid boundary, not a clock renewal.
        request
            .verify_for(
                b.requester,
                &self.context,
                ContactPublicKey::parse(self.own_root).map_err(|_| WalletError::Request)?,
                b.issued_at,
            )
            .map_err(|_| WalletError::Request)?;
        if let Some(old) = wallet.store.pndr_workflow_payment_request_from(
            &b.request_id,
            Some(b.requester.contact_exchange_bytes()),
        )? {
            match &old {
                WorkflowPaymentRequest::Fixed(r)
                    if r.parsed()?
                        .check_duplicate(&request)
                        .map_err(|_| WalletError::Request)? =>
                {
                    ()
                }
                _ => return Err(WalletError::Request),
            }
            let original = wallet.store.pndr_workflow_payment_original(&old)?;
            return Ok((b.request_id, original.map(|o| o.command)));
        }
        let policy = self.selected(wallet, b.requester.contact_exchange_bytes(), 1, now)?;
        self.verify_fixed_request(&request, &policy, now)?;
        wallet.store.pndr_workflow_receive_fixed_request(&request)?;
        Ok((b.request_id, None))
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
        legs: &[PaymentLeg],
        fee: u64,
        memo: &str,
        request_id: Option<String>,
        now: u64,
    ) -> Result<Quote> {
        self.quote_with_policies(wallet, view, legs, fee, memo, request_id, now)
            .map(|(quote, _, _)| quote)
    }
    fn quote_with_policies(
        &self,
        wallet: &mut WalletV2,
        view: &VerifiedIncremental,
        legs: &[PaymentLeg],
        fee: u64,
        memo: &str,
        request_id: Option<String>,
        now: u64,
    ) -> Result<(Quote, Vec<CheckedReceivingPolicy>, CheckedReceivingPolicy)> {
        self.delivery_with_policies(wallet, view, legs, fee, memo, request_id, now, false)
    }
    pub(crate) fn delivery_with_policies(
        &self,
        wallet: &mut WalletV2,
        view: &VerifiedIncremental,
        legs: &[PaymentLeg],
        fee: u64,
        memo: &str,
        request_id: Option<String>,
        now: u64,
        supply: bool,
    ) -> Result<(Quote, Vec<CheckedReceivingPolicy>, CheckedReceivingPolicy)> {
        self.delivery_with_sender(wallet, view, legs, fee, memo, request_id, now, supply, None)
    }
    fn delivery_with_sender(
        &self,
        wallet: &mut WalletV2,
        view: &VerifiedIncremental,
        legs: &[PaymentLeg],
        fee: u64,
        memo: &str,
        request_id: Option<String>,
        now: u64,
        supply: bool,
        enrolled_change: Option<&PndrOwnerServices>,
    ) -> Result<(Quote, Vec<CheckedReceivingPolicy>, CheckedReceivingPolicy)> {
        if !(supply && legs.is_empty() && memo.is_empty() && request_id.is_none())
            && !(Command::Quote {
                legs: legs.to_vec(),
                fee,
                memo: memo.into(),
                request_id: request_id.clone(),
            })
            .valid()
        {
            return Err(WalletError::Request);
        }
        if view.context().network != self.context.network
            || view.context().config != self.context.config
            || view.context().profile != self.context.profile
            || view.genesis_hash() != self.context.genesis
        {
            return Err(WalletError::Network);
        }
        let sender = match enrolled_change {
            Some(services) => {
                let signed = services.native_change_bundle()?;
                self.native_owned_policy(wallet, self.change_root, 2, &signed, now)?
            }
            None => self.selected(wallet, self.change_root, 2, now)?,
        };
        let mut request_valid_until = None;
        let mut selected = std::collections::BTreeMap::new();
        let mut policies = Vec::with_capacity(legs.len());
        for leg in legs {
            let asset = id(&leg.asset_hex)?;
            if asset != cec_nam::note::NATIVE
                && !view
                    .nam_registry()
                    .map_err(|_| WalletError::History)?
                    .tokens()
                    .contains_key(&asset)
            {
                return Err(WalletError::Request);
            }
            let root = id(&leg.root_hex)?;
            if !selected.contains_key(&root) {
                selected.insert(root, self.selected(wallet, root, 1, now)?);
            }
            let policy = selected.get(&root).ok_or(WalletError::Artifact)?;
            if let Some(request_id) = &request_id {
                let request =
                    self.check_request(wallet, request_id, policy, asset, leg.amount, memo, now)?;
                request_valid_until = Some(request.terms()?.expires_at);
            }
            policies.push(policy.clone());
        }
        let quote = self.assemble_quote(
            legs,
            &policies,
            &sender,
            fee,
            memo,
            request_id,
            request_valid_until,
            now,
        )?;
        Ok((quote, policies, sender))
    }

    /// Encode a proposal after its owning caller has already validated all
    /// ordered legs and checked the exact current receiving policies.
    pub(crate) fn assemble_quote(
        &self,
        legs: &[PaymentLeg],
        policies: &[CheckedReceivingPolicy],
        sender: &CheckedReceivingPolicy,
        fee: u64,
        memo: &str,
        request_id: Option<String>,
        request_valid_until: Option<u64>,
        now: u64,
    ) -> Result<Quote> {
        if legs.len() != policies.len() {
            return Err(WalletError::Artifact);
        }
        let mut valid_until = now
            .checked_add(300)
            .ok_or(WalletError::Arithmetic)?
            .min(sender.valid_until())
            .min(request_valid_until.unwrap_or(u64::MAX));
        let mut quoted = Vec::with_capacity(legs.len());
        for (leg, policy) in legs.iter().zip(policies) {
            valid_until = valid_until.min(policy.valid_until());
            quoted.push(QuoteLeg {
                payment: leg.clone(),
                bundle_id_hex: hex::encode(policy.bundle_id()),
                policy_commitment_hex: hex::encode(policy.policy_commitment()),
                bundle_generation: policy.generation(),
            });
        }
        let mut quote = Quote {
            admission: None,
            reviewed_changes: None,
            quote_id: String::new(),
            legs: quoted,
            sender_bundle_id_hex: hex::encode(sender.bundle_id()),
            sender_policy_commitment_hex: hex::encode(sender.policy_commitment()),
            sender_bundle_generation: sender.generation(),
            network_hex: hex::encode(self.context.network),
            config_hex: hex::encode(self.context.config),
            profile_hex: hex::encode(self.context.profile),
            genesis_hex: hex::encode(self.context.genesis),
            fee,
            memo: memo.into(),
            request_id,
            valid_until,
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
    ) -> Result<(Vec<CheckedReceivingPolicy>, CheckedReceivingPolicy)> {
        if now >= quote.valid_until {
            return Err(WalletError::Request);
        }
        self.revalidate_current_policy(wallet, view, quote, now)
    }
    pub(crate) fn revalidate_current_policy(
        &self,
        wallet: &mut WalletV2,
        view: &VerifiedIncremental,
        quote: &Quote,
        now: u64,
    ) -> Result<(Vec<CheckedReceivingPolicy>, CheckedReceivingPolicy)> {
        self.revalidate_delivery_policy(
            wallet,
            view,
            quote,
            now,
            &cec_nam::operation::Kind::Transfer,
        )
    }
    pub(crate) fn revalidate_swap_policy(
        &self,
        wallet: &mut WalletV2,
        view: &VerifiedIncremental,
        quote: &Quote,
        now: u64,
    ) -> Result<(Vec<CheckedReceivingPolicy>, CheckedReceivingPolicy)> {
        self.revalidate_delivery_policy(
            wallet,
            view,
            quote,
            now,
            &cec_nam::operation::Kind::Swap {
                statement: Vec::new(),
            },
        )
    }
    fn revalidate_delivery_policy(
        &self,
        wallet: &mut WalletV2,
        view: &VerifiedIncremental,
        quote: &Quote,
        now: u64,
        kind: &cec_nam::operation::Kind,
    ) -> Result<(Vec<CheckedReceivingPolicy>, CheckedReceivingPolicy)> {
        crate::check_wallet_admission(quote.admission, view.network_descriptor(), kind)?;
        if !quote.valid() || digest_quote(quote)? != quote.quote_id {
            return Err(WalletError::Request);
        }
        let (mut current, recipients, sender) = self.quote_with_policies(
            wallet,
            view,
            &quote.payments(),
            quote.fee,
            &quote.memo,
            quote.request_id.clone(),
            now,
        )?;
        if quote.valid_until > current.valid_until {
            return Err(WalletError::RecoveryGuarded);
        }
        current.valid_until = quote.valid_until;
        current.admission = quote.admission;
        if quote.reviewed_changes.is_some() {
            if !matches!(kind, cec_nam::operation::Kind::Transfer) {
                return Err(WalletError::Request);
            }
            // Current policy recomputes the delivery terms. The exact change
            // stays bound to the approved quote and is checked against actual
            // selection at the native reservation boundary.
            current.reviewed_changes.clone_from(&quote.reviewed_changes);
        }
        current.quote_id = digest_quote(&current)?;
        if &current != quote {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok((recipients, sender))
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
        let quote = operation.payment_quote()?;
        let leg = quote
            .legs
            .first()
            .filter(|_| quote.legs.len() == 1)
            .ok_or(WalletError::Request)?;
        let recipient = self.selected(wallet, id(&leg.payment.root_hex)?, 1, now)?;
        let request = self.check_request(
            wallet,
            quote.request_id.as_deref().ok_or(WalletError::Request)?,
            &recipient,
            id(&leg.payment.asset_hex)?,
            leg.payment.amount,
            &quote.memo,
            now,
        )?;
        if request.disposition()
            != &(RequestDisposition::Approved {
                command: operation.command,
            })
        {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(request.terms()?.expires_at)
    }
    pub(crate) fn confirm(
        &self,
        wallet: &mut WalletV2,
        view: &VerifiedIncremental,
        command_id: &str,
        quote: &Quote,
        now: u64,
    ) -> Result<(WorkflowOperation, bool)> {
        self.confirm_payment(wallet, view, command_id, quote, now, false)
    }
    pub(crate) fn confirm_payment(
        &self,
        wallet: &mut WalletV2,
        view: &VerifiedIncremental,
        command_id: &str,
        quote: &Quote,
        now: u64,
        reserve_only: bool,
    ) -> Result<(WorkflowOperation, bool)> {
        let command = id(command_id)?;
        if let Some(old) = wallet.store.pndr_workflow_operation(&command)? {
            if old.payment_quote()? != quote || old.reserve_only() != reserve_only {
                return Err(WalletError::Request);
            }
            return Ok((old, false));
        }
        // Resolve a previous financial obligation before checking a fresh fee,
        // policy or expiry. A new click/command cannot replace that original.
        if let Some(request_id) = &quote.request_id {
            let root = quote
                .legs
                .first()
                .filter(|_| quote.legs.len() == 1)
                .ok_or(WalletError::Request)?
                .payment
                .root_hex
                .as_str();
            if let Some(request) = wallet
                .store
                .pndr_workflow_payment_request_from(&id(request_id)?, Some(id(root)?))?
            {
                if wallet
                    .store
                    .pndr_workflow_payment_original(&request)?
                    .is_some()
                {
                    return Err(WalletError::RecoveryGuarded);
                }
            }
        }
        self.revalidate(wallet, view, quote, now)?;
        let mut hash = Sha256::new();
        hash.update(b"CEC-PNDR-NAM-NATIVE-COMMAND\x01");
        hash.update(self.context.network);
        hash.update(self.context.genesis);
        hash.update(self.own_root);
        hash.update(command);
        wallet.store.pndr_workflow_confirm_payment(
            command,
            quote,
            hash.finalize().into(),
            reserve_only,
        )
    }
    pub(crate) fn supply_authority(
        &self,
        view: &VerifiedIncremental,
        request: &SupplyRequest,
    ) -> Result<(String, u64)> {
        Self::supply_authority_for(view, request)
    }
    /// Shared read-only checker; profile, current issuer, nonce and supply
    /// arithmetic remain identical for advisory inspection and exact approval.
    pub(crate) fn supply_authority_for(
        view: &VerifiedIncremental,
        request: &SupplyRequest,
    ) -> Result<(String, u64)> {
        Self::supply_request_admitted(view, request)?;
        let registry = view.nam_registry().map_err(|_| WalletError::History)?;
        Self::supply_authority_at_registry(view, request, &registry)
    }
    fn supply_request_admitted(view: &VerifiedIncremental, request: &SupplyRequest) -> Result<()> {
        if !request.valid() {
            return Err(WalletError::Request);
        }
        let admission = request.selected_admission(view.network_descriptor())?;
        // Family/profile admission is checked before selecting authority or
        // retaining a nonce. A local quote timeout grants no native permission.
        let kind = request.kind(if matches!(request, SupplyRequest::Register { .. }) {
            0
        } else {
            1
        })?;
        crate::check_wallet_admission(admission, view.network_descriptor(), &kind)?;
        Ok(())
    }
    pub(crate) fn supply_authority_at_registry(
        view: &VerifiedIncremental,
        request: &SupplyRequest,
        registry: &cec_nam::registry::Registry,
    ) -> Result<(String, u64)> {
        Self::supply_request_admitted(view, request)?;
        if registry.context() != view.network_descriptor().nam_context() {
            return Err(WalletError::Network);
        }
        let asset = id(request.asset_hex())?;
        if matches!(request, SupplyRequest::Register { .. }) {
            if registry.tokens().contains_key(&asset) {
                return Err(WalletError::Request);
            }
            return Ok((hex::encode(registry.admission_key()), 0));
        }
        let record = registry.tokens().get(&asset).ok_or(WalletError::Request)?;
        match request {
            SupplyRequest::Mint { .. } => record
                .check_mint_amount(request.amount().ok_or(WalletError::Arithmetic)?)
                .map_err(|_| WalletError::Request)?,
            SupplyRequest::Burn { amount, .. }
                if *amount > record.outstanding().map_err(|_| WalletError::History)? =>
            {
                return Err(WalletError::Request);
            }
            _ => (),
        }
        Ok((
            hex::encode(record.issuer),
            record.next_nonce().map_err(|_| WalletError::Arithmetic)?,
        ))
    }
    /// The command approves exact public terms. The actor separately requires its purpose-bound private key.
    pub(crate) fn confirm_supply(
        &self,
        wallet: &mut WalletV2,
        view: &VerifiedIncremental,
        command_id: &str,
        request: &SupplyRequest,
        now: u64,
    ) -> Result<(WorkflowOperation, bool)> {
        let command = id(command_id)?;
        if let Some(old) = wallet.store.pndr_workflow_operation(&command)? {
            if old.supply().is_none_or(|s| s.request != *request) {
                return Err(WalletError::Request);
            }
            return Ok((old, false));
        }
        let (signer_hex, nonce) = self.supply_authority(view, request)?;
        let (mut delivery, _, _) = self.delivery_with_policies(
            wallet,
            view,
            &request.payments(),
            request.fee(),
            "",
            None,
            now,
            true,
        )?;
        delivery.admission = request.selected_admission(view.network_descriptor())?;
        delivery.quote_id = digest_quote(&delivery)?;
        let approval = SupplyApproval {
            format_version: 1,
            request: request.clone(),
            signer_hex,
            nonce,
            delivery,
        };
        if !approval.valid() {
            return Err(WalletError::Artifact);
        }
        let mut hash = Sha256::new();
        hash.update(b"CEC-PNDR-NAM-SUPPLY-COMMAND\x01");
        hash.update(self.context.network);
        hash.update(self.context.genesis);
        hash.update(self.own_root);
        hash.update(command);
        wallet
            .store
            .pndr_workflow_confirm_supply(command, &approval, hash.finalize().into())
    }
    pub(crate) fn confirm_contribution(
        &self,
        wallet: &mut WalletV2,
        view: &mut VerifiedIncremental,
        command_id: &str,
        request: &ContributionRequest,
        now: u64,
        authorization: Option<(
            &crate::interactive_authority::InteractiveAuthority,
            &crate::interactive_authority::WireAuthorization,
            &PndrOwnerServices,
        )>,
        reviewed: Option<Quote>,
    ) -> Result<(WorkflowOperation, bool)> {
        let command = id(command_id)?;
        let budgeted = wallet.store.pndr_contribution_scope(view)?;
        if budgeted && (request.review.is_some() || reviewed.is_some()) {
            return Err(WalletError::Request);
        }
        if reviewed.is_some() && request.review.is_none() {
            return Err(WalletError::Artifact);
        }
        if let Some(old) = wallet.store.pndr_workflow_operation(&command)? {
            if old.contribution().is_none_or(|s| s.request != *request) {
                return Err(WalletError::Request);
            }
            if budgeted {
                wallet.store.pndr_require_budgeted_original(&old)?;
            }
            return Ok((old, false));
        }
        let authorization = if budgeted {
            let authorization = authorization.ok_or(WalletError::RecoveryGuarded)?;
            wallet
                .store
                .pndr_contribution_limits()?
                .ok_or(WalletError::ContributionLimitsRequired)?;
            Some(authorization)
        } else {
            None
        };
        let delivery = if let Some(delivery) = reviewed {
            delivery
        } else if request.review.is_some() {
            self.contribution_review_terms(wallet, view, request, now)?
                .delivery
        } else {
            wallet.pndr_preflight_contribution_funding(view, request)?;
            self.contribution_delivery_with_sender(
                wallet,
                view,
                request,
                now,
                authorization.map(|(_, _, services)| services),
            )?
        };
        let approval = ContributionApproval {
            request: request.clone(),
            delivery,
        };
        if !approval.valid() {
            return Err(WalletError::Artifact);
        }
        let mut hash = Sha256::new();
        hash.update(b"CEC-PNDR-NAM-CONTRIBUTION-COMMAND\x01");
        hash.update(self.context.network);
        hash.update(self.context.genesis);
        hash.update(self.own_root);
        hash.update(command);
        let native_command = hash.finalize().into();
        if let Some((gate, wire, _)) = authorization {
            wallet.refresh_view(view)?;
            gate.publish_wire(wire, || {
                wallet.store.pndr_workflow_confirm_contribution(
                    command,
                    &approval,
                    native_command,
                    Some(view),
                )
            })
            .map_err(|_| WalletError::RecoveryGuarded)?
        } else {
            wallet.store.pndr_workflow_confirm_contribution(
                command,
                &approval,
                native_command,
                Some(view),
            )
        }
    }
    pub(crate) fn contribution_delivery(
        &self,
        wallet: &mut WalletV2,
        view: &VerifiedIncremental,
        request: &ContributionRequest,
        now: u64,
    ) -> Result<Quote> {
        self.contribution_delivery_with_sender(wallet, view, request, now, None)
    }
    fn contribution_delivery_with_sender(
        &self,
        wallet: &mut WalletV2,
        view: &VerifiedIncremental,
        request: &ContributionRequest,
        now: u64,
        enrolled_change: Option<&PndrOwnerServices>,
    ) -> Result<Quote> {
        let (mut delivery, _, _) = self.delivery_with_sender(
            wallet,
            view,
            &[],
            request.fee,
            "",
            None,
            now,
            true,
            enrolled_change,
        )?;
        delivery.admission = request.selected_admission(view.network_descriptor())?;
        if let Some(binding) = &request.review {
            if now >= binding.valid_until || binding.valid_until > delivery.valid_until {
                return Err(WalletError::RecoveryGuarded);
            }
            delivery.valid_until = binding.valid_until;
        }
        delivery.quote_id = digest_quote(&delivery)?;
        Ok(delivery)
    }
    pub(crate) fn contribution_policy(
        &self,
        wallet: &mut WalletV2,
        view: &mut VerifiedIncremental,
        approval: &ContributionApproval,
        now: u64,
        services: Option<&PndrOwnerServices>,
    ) -> Result<CheckedReceivingPolicy> {
        if !approval.valid() || digest_quote(&approval.delivery)? != approval.delivery.quote_id {
            return Err(WalletError::Artifact);
        }
        if approval.request.review.is_some() && now >= approval.delivery.valid_until {
            return Err(WalletError::RecoveryGuarded);
        }
        WalletV2::pndr_check_contribution_target(view, &approval.request)?;
        let enrolled_change = if view.network_descriptor().dpos_s02_candidate() {
            Some(services.ok_or(WalletError::RecoveryGuarded)?)
        } else {
            None
        };
        let (mut current, _, sender) = self.delivery_with_sender(
            wallet,
            view,
            &[],
            approval.request.fee,
            "",
            None,
            now,
            true,
            enrolled_change,
        )?;
        if approval.delivery.valid_until > current.valid_until {
            return Err(WalletError::RecoveryGuarded);
        }
        current.valid_until = approval.delivery.valid_until;
        current.admission = approval
            .request
            .selected_admission(view.network_descriptor())?;
        current.quote_id = digest_quote(&current)?;
        if current != approval.delivery {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(sender)
    }
    pub(crate) fn supply_policies(
        &self,
        wallet: &mut WalletV2,
        view: &VerifiedIncremental,
        approval: &SupplyApproval,
        now: u64,
    ) -> Result<(Vec<CheckedReceivingPolicy>, CheckedReceivingPolicy)> {
        if !approval.valid() || digest_quote(&approval.delivery)? != approval.delivery.quote_id {
            return Err(WalletError::Artifact);
        }
        let (signer, nonce) = self.supply_authority(view, &approval.request)?;
        if signer != approval.signer_hex || nonce != approval.nonce {
            return Err(WalletError::RecoveryGuarded);
        }
        let (mut current, recipients, sender) = self.delivery_with_policies(
            wallet,
            view,
            &approval.request.payments(),
            approval.request.fee(),
            "",
            None,
            now,
            true,
        )?;
        if approval.delivery.valid_until > current.valid_until {
            return Err(WalletError::RecoveryGuarded);
        }
        current.valid_until = approval.delivery.valid_until;
        current.admission = approval
            .request
            .selected_admission(view.network_descriptor())?;
        current.quote_id = digest_quote(&current)?;
        if current != approval.delivery {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok((recipients, sender))
    }
    pub(crate) fn begin_confirmed(
        &self,
        wallet: &mut WalletV2,
        view: &mut VerifiedIncremental,
        operation: &WorkflowOperation,
        now: u64,
    ) -> Result<PndrBegin> {
        self.begin_confirmed_inner(wallet, view, operation, now, None)
    }
    pub(crate) fn resume_owner_authorized_contact(
        &self,
        wallet: &mut WalletV2,
        view: &mut VerifiedIncremental,
        operation: &WorkflowOperation,
        now: u64,
        permit: OwnerRecoveryPermit,
    ) -> Result<PndrBegin> {
        if !permit.is_contact_transfer() || !permit.matches(operation) {
            return Err(WalletError::RecoveryGuarded);
        }
        self.begin_confirmed_inner(wallet, view, operation, now, Some(permit))
    }
    fn begin_confirmed_inner(
        &self,
        wallet: &mut WalletV2,
        view: &mut VerifiedIncremental,
        operation: &WorkflowOperation,
        now: u64,
        permit: Option<OwnerRecoveryPermit>,
    ) -> Result<PndrBegin> {
        self.check_accepted_operation(wallet, operation)
            .inspect_err(|_error| {
                #[cfg(test)]
                eprintln!("PNDR_PREPARE stage=ACCEPTED_OPERATION class={_error}");
            })?;
        if wallet
            .store
            .pndr_outbox(&operation.native_command)
            .inspect_err(|_error| {
                #[cfg(test)]
                eprintln!("PNDR_PREPARE stage=EXISTING_OUTBOX class={_error}");
            })?
            .is_some()
        {
            if permit.is_some() {
                return Err(WalletError::RecoveryGuarded);
            }
            return Ok(PndrBegin::Retained);
        }
        // The quote's initial-admission expiry was checked before this exact
        // operation became durable. Current policy/request validity still runs.
        let (recipients, sender) = self
            .revalidate_current_policy(wallet, view, operation.payment_quote()?, now)
            .inspect_err(|_error| {
                #[cfg(test)]
                eprintln!("PNDR_PREPARE stage=CURRENT_APPROVAL_POLICIES class={_error}");
            })?;
        let request = crate::NamPaymentRequest {
            admission: operation.payment_quote()?.admission,
            network: self.context.network,
            legs: operation
                .payment_quote()?
                .legs
                .iter()
                .zip(&recipients)
                .map(|(leg, recipient)| {
                    Ok(crate::NamPaymentLeg {
                        asset: id(&leg.payment.asset_hex)?,
                        amount: leg.payment.amount,
                        receiver: cec_nam::note::FieldBytes::new(recipient.destination())
                            .map_err(|_| WalletError::Address)?,
                    })
                })
                .collect::<Result<Vec<_>>>()
                .inspect_err(|_error| {
                    #[cfg(test)]
                    eprintln!("PNDR_PREPARE stage=APPROVED_PAYMENT_LEGS class={_error}");
                })?,
            fee: operation.payment_quote()?.fee,
        };
        if wallet
            .store
            .pndr_send_request(&operation.native_command)
            .inspect_err(|_error| {
                #[cfg(test)]
                eprintln!("PNDR_PREPARE stage=EXISTING_SEND_REQUEST class={_error}");
            })?
            .is_some()
        {
            if let Some(permit) = permit {
                return wallet
                    .pndr_resume_owner_authorized_contact_send(
                        view,
                        operation,
                        &request,
                        &recipients,
                        &sender,
                        now,
                        &payment_memo(operation.payment_quote()?)?,
                        permit,
                    )
                    .map(PndrBegin::Proof);
            }
            return wallet
                .pndr_resume_owner_contact_send(
                    view,
                    operation,
                    &request,
                    &recipients,
                    &sender,
                    now,
                    &payment_memo(operation.payment_quote()?)?,
                )
                .map(PndrBegin::Proof);
        }
        if permit.is_some() {
            return Err(WalletError::RecoveryGuarded);
        }
        wallet.pndr_begin_contact_send(
            view,
            operation.native_command,
            &request,
            &recipients,
            &sender,
            now,
            &payment_memo(operation.payment_quote()?)?,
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
        self.retained_original(wallet, view, command_id)
    }

    pub(crate) fn retained_original(
        &self,
        wallet: &mut WalletV2,
        view: &VerifiedIncremental,
        command_id: &str,
    ) -> Result<WorkflowOperation> {
        Self::retained_original_at_context(wallet, view, &self.context, command_id)
    }

    pub(crate) fn retained_original_at_context(
        wallet: &mut WalletV2,
        view: &VerifiedIncremental,
        context: &RequestContext,
        command_id: &str,
    ) -> Result<WorkflowOperation> {
        let operation = wallet
            .store
            .pndr_workflow_operation(&id(command_id)?)?
            .ok_or(WalletError::UnknownOperation)?;
        let quote = operation.delivery();
        if digest_quote(quote)? != quote.quote_id
            || quote.network_hex != hex::encode(context.network)
            || quote.config_hex != hex::encode(context.config)
            || quote.profile_hex != hex::encode(context.profile)
            || quote.genesis_hex != hex::encode(context.genesis)
            || view.context().network != context.network
            || view.context().config != context.config
            || view.context().profile != context.profile
            || view.genesis_hash() != context.genesis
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
        if operation.contribution().is_some() {
            wallet.pndr_reconcile_contribution(view, operation.native_command)?;
        }
        self.retained_activity(wallet, view, crypto, operation)
    }

    /// Restricted recovered readers have no authority to rewrite local guards.
    pub(crate) fn retained_activity(
        &self,
        wallet: &mut WalletV2,
        view: &mut VerifiedIncremental,
        _crypto: &NativeCrypto,
        operation: &WorkflowOperation,
    ) -> Result<ActivityItem> {
        let outbox = wallet.store.pndr_outbox(&operation.native_command)?;
        let retired = wallet
            .store
            .conditional_retirement(operation.native_command)?
            .is_some();
        let finality = match &outbox {
            Some(row) if !retired => wallet.pndr_retained_inclusion_height(view, row)?.is_some(),
            _ => false,
        };
        Self::retained_activity_at_cut(
            wallet,
            view.height(),
            operation,
            outbox.map(|row| row.tx),
            retired,
            finality,
        )
    }

    pub(crate) fn retained_activity_at_cut(
        wallet: &mut WalletV2,
        height: u64,
        operation: &WorkflowOperation,
        transaction: Option<Id>,
        retired: bool,
        finality: bool,
    ) -> Result<ActivityItem> {
        let protected = wallet
            .store
            .pndr_workflow_initial_protection(&operation.native_command)?;
        let initial = if protected {
            InitialProtection::Established
        } else {
            InitialProtection::NotEstablished
        };
        let financial = if retired {
            FinancialState::RetiredUncollected
        } else if finality {
            FinancialState::VerifiedFinal
        } else if transaction.is_some() {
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
            original_request_sha256_hex: if operation.payment_quote().is_ok()
                || operation.contribution().is_some()
            {
                Some(operation.fee_original_hash()?)
            } else {
                None
            },
            activity_id: format!("outgoing:{}", hex::encode(operation.command)),
            direction: ActivityDirection::Outgoing,
            command_id: Some(hex::encode(operation.command)),
            sender_identity: SenderIdentity::Unverified,
            transaction_id_hex: transaction.map(hex::encode),
            legs: operation.delivery().payments(),
            supply: operation.supply().map(|s| s.request.clone()),
            contribution: operation.contribution().map(|s| s.request.clone()),
            reserve_only: operation.reserve_only(),
            fee: Some(operation.delivery().fee),
            request_id: operation.delivery().request_id.clone(),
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
            verified_height: height,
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
