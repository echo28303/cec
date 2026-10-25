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
    hash.update(b"CEC-PNDR-S25-QUOTE\x01");
    hash.update(serde_json::to_vec(&canonical).map_err(|_| WalletError::Artifact)?);
    Ok(hex::encode(hash.finalize()))
}
/// Private memo association. It authenticates no claimed sender identity; the
/// receiver still verifies the note/transaction and its locally retained request.
pub(crate) fn payment_memo(quote: &Quote) -> Result<Vec<u8>> {
    let Some(request) = &quote.request_id else {
        return Ok(quote.memo.as_bytes().to_vec());
    };
    let mut memo = b"PNDRS25A\x01".to_vec();
    memo.extend(id::<32>(request)?);
    memo.extend(
        u16::try_from(quote.memo.len())
            .map_err(|_| WalletError::Limit)?
            .to_be_bytes(),
    );
    memo.extend(quote.memo.as_bytes());
    if memo.len() > 512 {
        return Err(WalletError::Limit);
    }
    Ok(memo)
}
pub(crate) fn request_association(memo: &[u8; 512]) -> Result<Option<(Id, &str)>> {
    if !memo.starts_with(b"PNDRS25A\x01") {
        return Ok(None);
    }
    let request = memo[9..41].try_into().map_err(|_| WalletError::Artifact)?;
    let size =
        u16::from_be_bytes(memo[41..43].try_into().map_err(|_| WalletError::Artifact)?) as usize;
    if size > 256 || memo[43 + size..].iter().any(|b| *b != 0) {
        return Err(WalletError::Artifact);
    }
    Ok(Some((
        request,
        std::str::from_utf8(&memo[43..43 + size]).map_err(|_| WalletError::Artifact)?,
    )))
}
/// Optional memo metadata cannot hide an independently authenticated payment.
pub(crate) fn optional_request_association(memo: &[u8; 512]) -> Option<(Id, &str)> {
    request_association(memo).ok().flatten()
}
#[cfg(test)]
mod tests {
    #[test]
    #[ignore = "current offline fixture, genuine signed policies/request and native reservation; no proof or network"]
    fn accepted_expired_quote_preserves_exact_operation_and_real_creation_horizons() {
        use super::*;
        use crate::{
            pndr_s17_fixture::{EnrollmentRefs, read_private},
            wallet_v2::pndr_send::PndrBegin,
        };
        use cec_crypto::pndr_contacts::{ContactIssuer, PaymentRequestBody};
        use std::{
            path::PathBuf,
            time::{Duration, Instant},
        };

        let f = crate::pndr_current_state_tests::load().expect("ACCEPTED_QUOTE_FIXTURE");
        let mut owner = f
            .fresh_sender("accepted-quote-owner")
            .expect("ACCEPTED_QUOTE_OWNER");
        let public = read_private(
            &PathBuf::from(
                std::env::var_os("CEC_PNDR_S21_PUBLIC_BUNDLE").expect("ACCEPTED_QUOTE_PUBLIC"),
            ),
            cec_crypto::pndr_contacts::BUNDLE_BODY_LEN + 64,
        )
        .expect("ACCEPTED_QUOTE_PUBLIC_READ");
        assert!(
            public.len() == cec_crypto::pndr_contacts::BUNDLE_BODY_LEN + 64
                && public.starts_with(b"PNDRS08B\x01")
        );
        let refs = EnrollmentRefs {
            recovery_key: public[1503..2719].try_into().unwrap(),
            directory: [1; 32],
            arrangement: [2; 32],
            policy: [3; 32],
            locator: [4; 32],
        };
        let recipient_issuer = ContactIssuer::generate().expect("ACCEPTED_QUOTE_RECIPIENT_ISSUER");
        let sender_issuer = ContactIssuer::generate().expect("ACCEPTED_QUOTE_SENDER_ISSUER");
        let recipient = f
            .original_policy_with_issuer(
                2,
                1,
                &public[279..1495],
                &refs,
                &f.cases.join("accepted-recipient"),
                100,
                900,
                &recipient_issuer,
            )
            .expect("ACCEPTED_QUOTE_RECIPIENT");
        let sender = f
            .original_policy_with_issuer(
                1,
                2,
                &public[279..1495],
                &refs,
                &f.cases.join("accepted-sender"),
                100,
                600,
                &sender_issuer,
            )
            .expect("ACCEPTED_QUOTE_SENDER");
        let worker_path = PathBuf::from(
            std::env::var_os("CEC_PNDR_S21_CONTACT_WORKER").expect("ACCEPTED_QUOTE_WORKER"),
        );
        let worker_sha = hex::decode(
            std::env::var("CEC_PNDR_S21_CONTACT_WORKER_SHA256").expect("ACCEPTED_QUOTE_WORKER_SHA"),
        )
        .unwrap()
        .try_into()
        .unwrap();
        let c = f.genesis.ledger().context();
        let runtime = ContactRuntime {
            own_root: sender.root(),
            change_root: sender.root(),
            context: RequestContext {
                network: c.network,
                config: c.config,
                profile: c.profile,
                genesis: f.genesis.ledger().genesis_hash(),
            },
            worker: PinnedContactWorker::pin(&worker_path, worker_sha)
                .expect("ACCEPTED_QUOTE_WORKER_PIN"),
        };
        for policy in [&recipient, &sender] {
            runtime
                .verify_contact(
                    &mut owner.wallet,
                    &hex::encode(policy.root()),
                    "accepted quote contact",
                    &[cec_api::encode(policy.signed_bundle())],
                    100,
                )
                .expect("ACCEPTED_QUOTE_CONTACT");
        }
        owner.wallet.refresh_view(&mut owner.view).unwrap();
        let root = hex::encode(recipient.root());
        let memo = "accepted exact payment";
        let quote = runtime
            .quote(&mut owner.wallet, &owner.view, &root, 500, memo, None, 100)
            .unwrap();
        assert!(quote.valid_until == 400);
        let (operation, _) = runtime
            .confirm(
                &mut owner.wallet,
                &owner.view,
                &"11".repeat(16),
                &quote,
                101,
            )
            .unwrap();
        owner.wallet.refresh_view(&mut owner.view).unwrap();
        let signed_request = recipient_issuer
            .sign_payment_request(PaymentRequestBody {
                context: runtime.context.clone(),
                requester: recipient_issuer.public_key(),
                intended_payer: sender_issuer.public_key(),
                receiving_bundle_id: recipient.bundle_id(),
                receiving_bundle_generation: recipient.generation(),
                receiving_policy_commitment: recipient.policy_commitment(),
                destination: recipient.destination(),
                amount: 500,
                memo: memo.as_bytes().to_vec(),
                request_id: PaymentRequestBody::unpredictable_id().unwrap(),
                issued_at: 100,
                expires_at: 500,
            })
            .unwrap();
        runtime
            .verify_request(&signed_request, &recipient, 100)
            .unwrap();
        owner
            .wallet
            .store
            .pndr_workflow_receive_request(&signed_request)
            .unwrap();
        owner.wallet.refresh_view(&mut owner.view).unwrap();
        let request_quote = runtime
            .quote(
                &mut owner.wallet,
                &owner.view,
                &root,
                500,
                memo,
                Some(hex::encode(signed_request.body().request_id)),
                100,
            )
            .unwrap();
        let (requested, _) = runtime
            .confirm(
                &mut owner.wallet,
                &owner.view,
                &"22".repeat(16),
                &request_quote,
                101,
            )
            .unwrap();
        owner.wallet.refresh_view(&mut owner.view).unwrap();
        let selected = owner
            .wallet
            .store
            .joint_head()
            .unwrap()
            .selection_hash()
            .unwrap();
        assert!(
            runtime
                .confirm(
                    &mut owner.wallet,
                    &owner.view,
                    &"33".repeat(16),
                    &quote,
                    450
                )
                .is_err()
        );
        let mut changed = operation.clone();
        changed.quote.memo.push('x');
        assert!(
            runtime
                .begin_confirmed(&mut owner.wallet, &mut owner.view, &changed, 450)
                .is_err()
        );
        let mut missing = operation.clone();
        missing.command = [4; 16];
        assert!(
            runtime
                .begin_confirmed(&mut owner.wallet, &mut owner.view, &missing, 450)
                .is_err()
        );
        let mut changed_native = operation.clone();
        changed_native.native_command[0] ^= 1;
        assert!(
            runtime
                .begin_confirmed(&mut owner.wallet, &mut owner.view, &changed_native, 450)
                .is_err()
        );
        // The request expires while both policies remain valid; the sender
        // policy expires separately on the operation without a request.
        assert!(
            runtime
                .accepted_request_expiry(&mut owner.wallet, &requested, 450)
                .unwrap()
                == 500
        );
        assert!(
            runtime
                .accepted_request_expiry(&mut owner.wallet, &requested, 500)
                .is_err()
        );
        assert!(
            runtime
                .begin_confirmed(&mut owner.wallet, &mut owner.view, &requested, 500)
                .is_err()
        );
        assert!(
            runtime
                .begin_confirmed(&mut owner.wallet, &mut owner.view, &operation, 650)
                .is_err()
        );
        assert!(
            owner
                .wallet
                .store
                .joint_head()
                .unwrap()
                .selection_hash()
                .unwrap()
                == selected
        );
        assert!(
            owner
                .wallet
                .store
                .inspection_notes_and_locks()
                .unwrap()
                .1
                .is_empty()
        );
        assert!(matches!(
            runtime
                .begin_confirmed(&mut owner.wallet, &mut owner.view, &operation, 450)
                .unwrap(),
            PndrBegin::Proof(_)
        ));
        // Match the owner backend: reservation selects a new private head.
        owner.wallet.refresh_view(&mut owner.view).unwrap();
        let saved = owner
            .wallet
            .store
            .pndr_send_request(&operation.native_command)
            .unwrap()
            .unwrap();
        let inputs = owner
            .wallet
            .store
            .intent_data(&operation.native_command)
            .unwrap()
            .inputs;
        assert!(
            inputs.len() == 1
                && owner
                    .wallet
                    .store
                    .inspection_notes_and_locks()
                    .unwrap()
                    .1
                    .len()
                    == 1
        );
        let mut resumed = match runtime
            .begin_confirmed(&mut owner.wallet, &mut owner.view, &operation, 460)
            .unwrap()
        {
            PndrBegin::Proof(intent) => intent,
            _ => panic!("ACCEPTED_QUOTE_RESUME_INTENT"),
        };
        assert!(
            owner
                .wallet
                .store
                .pndr_send_request(&operation.native_command)
                .unwrap()
                .as_ref()
                == Some(&saved)
        );
        assert!(
            owner
                .wallet
                .store
                .intent_data(&operation.native_command)
                .unwrap()
                .inputs
                == inputs
        );
        assert!(
            owner
                .wallet
                .store
                .pndr_workflow_operation(&operation.command)
                .unwrap()
                .as_ref()
                == Some(&operation)
        );
        assert!(
            !owner
                .wallet
                .pndr_owner_proof_dispatched(operation.native_command)
                .unwrap()
        );
        owner
            .wallet
            .pndr_prepare_current_proof(
                &mut owner.view,
                &mut resumed,
                460,
                Instant::now() + Duration::from_secs(180),
            )
            .unwrap();
        assert!(
            owner
                .wallet
                .store
                .inspection_notes_and_locks()
                .unwrap()
                .1
                .len()
                == 1
        );
        assert!(
            owner
                .wallet
                .store
                .pndr_outbox(&operation.native_command)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    #[ignore = "existing current offline fixture and pinned contact worker; no providers or financial network"]
    fn genuine_partial_contact_completion_preserves_floor_and_refuses_invalid_history_or_time() {
        use super::*;
        use crate::pndr_s17_fixture::EnrollmentRefs;
        use std::path::PathBuf;

        let f = crate::pndr_current_state_tests::load().expect("CONTACT_PARTIAL_FIXTURE");
        let mut owner = f
            .fresh_sender("partial-contact-owner")
            .expect("CONTACT_PARTIAL_OWNER");
        // Public keys only; this bundle supplies no fixture context, root trust
        // or private authority. original_policy below uses the maintained codec
        // and a fresh issuer, and the actual contact worker checks these keys.
        let public_bundle = crate::pndr_s17_fixture::read_private(
            &PathBuf::from(
                std::env::var_os("CEC_PNDR_S21_PUBLIC_BUNDLE")
                    .expect("CONTACT_PARTIAL_PUBLIC_BUNDLE"),
            ),
            cec_crypto::pndr_contacts::BUNDLE_BODY_LEN + 64,
        )
        .expect("CONTACT_PARTIAL_PUBLIC_BUNDLE_READ");
        assert!(
            public_bundle.len() == cec_crypto::pndr_contacts::BUNDLE_BODY_LEN + 64
                && public_bundle.starts_with(b"PNDRS08B\x01")
        );
        let refs = EnrollmentRefs {
            recovery_key: public_bundle[1503..2719]
                .try_into()
                .expect("CONTACT_PARTIAL_RECOVERY_LENGTH"),
            directory: [1; 32],
            arrangement: [2; 32],
            policy: [3; 32],
            locator: [4; 32],
        };
        let policy = f
            .original_policy(
                2,
                1,
                &public_bundle[279..1495],
                &refs,
                &f.cases.join("partial-contact-policy"),
                100,
                200,
            )
            .expect("CONTACT_PARTIAL_SIGNED_POLICY");
        let worker_path = PathBuf::from(
            std::env::var_os("CEC_PNDR_S21_CONTACT_WORKER").expect("CONTACT_PARTIAL_WORKER"),
        );
        let worker_sha = hex::decode(
            std::env::var("CEC_PNDR_S21_CONTACT_WORKER_SHA256")
                .expect("CONTACT_PARTIAL_WORKER_SHA"),
        )
        .expect("CONTACT_PARTIAL_WORKER_SHA_HEX")
        .try_into()
        .expect("CONTACT_PARTIAL_WORKER_SHA_LENGTH");
        let c = f.genesis.ledger().context();
        let runtime = ContactRuntime {
            own_root: policy.root(),
            change_root: [0; 32],
            context: RequestContext {
                network: c.network,
                config: c.config,
                profile: c.profile,
                genesis: f.genesis.ledger().genesis_hash(),
            },
            worker: PinnedContactWorker::pin(&worker_path, worker_sha)
                .expect("CONTACT_PARTIAL_WORKER_PIN"),
        };
        let root = policy.root();
        let root_hex = hex::encode(root);
        let history = vec![policy.signed_bundle().to_vec()];
        owner
            .wallet
            .pndr_check_contact_history(
                &runtime.worker,
                root,
                &runtime.context(1).unwrap(),
                &history,
                100,
            )
            .expect("CONTACT_PARTIAL_RETAINED_HISTORY");
        let retained = owner.wallet.store.pndr_contact(&root).unwrap().unwrap();
        let head = owner
            .wallet
            .store
            .joint_head()
            .unwrap()
            .selection_hash()
            .unwrap();
        assert!(
            owner
                .wallet
                .store
                .pndr_workflow_contact(&root)
                .unwrap()
                .is_none()
        );
        let encoded = vec![cec_api::encode(&history[0])];
        let mut forged = history[0].clone();
        *forged.last_mut().unwrap() ^= 1;
        for (now, supplied) in [
            (99, encoded.clone()),
            (200, encoded.clone()),
            (150, vec![cec_api::encode(&forged)]),
        ] {
            assert!(
                runtime
                    .verify_contact(
                        &mut owner.wallet,
                        &root_hex,
                        "retained partial contact",
                        &supplied,
                        now
                    )
                    .is_err()
            );
            assert!(
                owner
                    .wallet
                    .store
                    .pndr_workflow_contact(&root)
                    .unwrap()
                    .is_none()
            );
            assert!(owner.wallet.store.pndr_contact(&root).unwrap().as_ref() == Some(&retained));
            assert!(
                owner
                    .wallet
                    .store
                    .joint_head()
                    .unwrap()
                    .selection_hash()
                    .unwrap()
                    == head
            );
        }
        let observed = runtime
            .verify_contact(
                &mut owner.wallet,
                &root_hex,
                "retained partial contact",
                &encoded,
                150,
            )
            .expect("CONTACT_PARTIAL_COMPLETION");
        assert!(observed.root_hex == root_hex && observed.label == "retained partial contact");
        assert!(owner.wallet.store.pndr_contact(&root).unwrap().as_ref() == Some(&retained));
        assert!(
            owner
                .wallet
                .store
                .pndr_workflow_contact(&root)
                .unwrap()
                .unwrap()
                .label
                == "retained partial contact"
        );
        // A fully trusted verification keeps its existing floor-advance semantics.
        runtime
            .verify_contact(
                &mut owner.wallet,
                &root_hex,
                "retained partial contact",
                &encoded,
                160,
            )
            .expect("CONTACT_FULL_VERIFICATION");
        assert!(
            owner
                .wallet
                .store
                .pndr_contact(&root)
                .unwrap()
                .unwrap()
                .highwater
                == 160
        );
    }

    #[test]
    fn malformed_optional_association_is_not_payment_failure() {
        let mut memo = [0u8; 512];
        memo[..9].copy_from_slice(b"PNDRS25A\x01");
        memo[41..43].copy_from_slice(&257u16.to_be_bytes());
        assert!(super::request_association(&memo).is_err());
        assert!(super::optional_request_association(&memo).is_none());
        memo[41..43].copy_from_slice(&1u16.to_be_bytes());
        memo[43] = 0xff;
        assert!(super::optional_request_association(&memo).is_none());
        memo[43] = b'a';
        assert_eq!(
            super::optional_request_association(&memo),
            Some(([0; 32], "a"))
        );
    }
}
impl ContactRuntime {
    fn context(&self, role: u8) -> Result<Context> {
        Context::new(
            self.context.network,
            self.context.config,
            self.context.profile,
            self.context.genesis,
            Purpose::Note,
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
        if b.amount != amount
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
        amount: u64,
        memo: &str,
        request_id: Option<String>,
        now: u64,
    ) -> Result<Quote> {
        if !(Command::Quote {
            root_hex: root_hex.into(),
            amount,
            memo: memo.into(),
            request_id: request_id.clone(),
        })
        .valid()
        {
            return Err(WalletError::Request);
        }
        let policy = self.selected(wallet, id(root_hex)?, 1, now)?;
        let fee = view.network_descriptor().fee();
        let mut until = now
            .checked_add(300)
            .ok_or(WalletError::Arithmetic)?
            .min(policy.valid_until());
        if let Some(request_id) = &request_id {
            let request = self.check_request(wallet, request_id, &policy, amount, memo, now)?;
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
            amount,
            fee,
            total_debit: amount.checked_add(fee).ok_or(WalletError::Arithmetic)?,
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
            quote.amount,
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
        hash.update(b"CEC-PNDR-S25-NATIVE-COMMAND\x01");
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
        let request = crate::PaymentRequest {
            network: self.context.network,
            amount: operation.quote.amount,
            receiver: Option::<cec_crypto::Address>::from(
                cec_crypto::Address::from_raw_address_bytes(&recipient.destination()),
            )
            .ok_or(WalletError::Address)?,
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
            amount: operation.quote.amount,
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
