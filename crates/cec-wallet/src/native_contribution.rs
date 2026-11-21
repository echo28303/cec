//! Exact managed consent for an independent conditional fee contribution.
use super::*;
use crate::{
    native_send_planning::{NativeApprovedSend, SendApprovalFailure},
    native_session_operation_review::original_request_sha256,
    pndr_api::{
        ContributionRequest, ContributionReview, ContributionSlotStatus, FeeContext, FeeCut,
        FeeFundingInput, Response,
    },
};
use std::time::{SystemTime, UNIX_EPOCH};

/// Native DATA for display before explicit approval. The full public target
/// and Reserve bytes are bound through the original request and exclusion IDs.
#[derive(Serialize)]
pub struct NativeContributionView<'a> {
    pub source_account_hex: String,
    pub backend_id_hex: String,
    pub backend_generation: u64,
    pub context: &'a FeeContext,
    pub observation: &'a FeeCut,
    pub original_id: &'a str,
    pub original_request_sha256_hex: String,
    pub target_id_hex: &'a str,
    pub exclusion_id_hex: &'a str,
    pub original_target_fee_atoms: String,
    pub added_fee_atoms: String,
    pub inputs: &'a [FeeFundingInput],
    pub input_total: crate::native_amounts::Amount,
    pub change_atoms: String,
    pub slot: u8,
    pub slot_status: ContributionSlotStatus,
    pub admission: crate::WalletAdmissionPolicy,
    pub cutoff_height: Option<u64>,
    pub valid_until: u64,
    pub disposition: &'static str,
    pub collection_terms: &'static str,
}

/// Exact owner projection and immutable typed original. Renderer data cannot
/// be passed back as consent. This handle is consumed by the approval method.
pub struct NativeContributionReview {
    token: ViewToken,
    account: Id,
    client: Id,
    original_id: String,
    original_sha256: Id,
    operation: Command,
    owner: ContributionReview,
    displayed: bool,
}

impl NativeContributionReview {
    pub fn original_id(&self) -> &str {
        &self.original_id
    }
}

impl std::fmt::Debug for NativeContributionReview {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("NativeContributionReview([REDACTED])")
    }
}

fn contribution_original_id(account: &AccountIdentity, target: Id, slot: u8) -> Result<String> {
    let mut digest = Sha256::new();
    digest.update(b"CEC-NATIVE-FEE-CONTRIBUTION-ORIGINAL-v1");
    // Backend descriptors can be selectable aliases for the same authenticated
    // source allocation. They remain exact route bindings, but cannot mint
    // another original ID for this same source, target, and slot.
    digest.update(encode(&(
        account.custody,
        account.wallet,
        account.origin,
        account.owner,
        account.allocation,
        account.context,
    ))?);
    digest.update(target);
    digest.update([slot]);
    // A changed offer for the same source/target/slot cannot acquire another
    // original. The protected route fixes the first exact approved request.
    Ok(hex::encode(&digest.finalize()[..16]))
}

fn current_review_time(review: &ContributionReview) -> Result<()> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(refused)?
        .as_secs();
    if now >= review.valid_until {
        return Err(WalletError::ContactExpired);
    }
    Ok(())
}

fn check_current_review_cut(
    wallet: &NativeWallet,
    review: &ContributionReview,
    source: Id,
    context: AccountContext,
) -> Result<()> {
    let cut = &review.context.cut;
    require(
        review.context.wallet_id == source
            && cut.network == context.network
            && cut.config == context.configuration
            && cut.profile == context.profile
            && cut.genesis == context.genesis,
    )?;
    wallet
        .authority
        .chain_trust()
        .map_err(refused)?
        .ok_or(WalletError::RecoveryGuarded)?
        .check_fee_cut(&review.context, &review.observation)
        .map_err(refused)?;
    current_review_time(review)
}

fn owner_contribution_review(
    wallet: &NativeWallet,
    client: &RuntimeClient,
    request: ContributionRequest,
    source: Id,
    context: AccountContext,
) -> Result<ContributionReview> {
    let Response::ContributionPreview { review } = client
        .contact_payment(Command::PreviewContribution { request })
        .map_err(refused)?
    else {
        return Err(WalletError::RecoveryGuarded);
    };
    check_current_review_cut(wallet, &review, source, context)?;
    Ok(review)
}

impl NativeNetwork {
    /// Read exact owner-validated terms for a fresh manual positive offer.
    /// An abandoned review produces no approval or financial dispatch.
    pub fn review_contribution(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        client: &Arc<RuntimeClient>,
        mut request: ContributionRequest,
    ) -> Result<NativeContributionReview> {
        self.require_writable()?;
        require(request.review.is_none())?;
        let (token, account_id, source, context) =
            self.ordinary_balance_binding(wallet, session, account)?;
        wallet.check_managed_client(session, client)?;
        let client_id = client.managed_identity().map_err(refused)?;
        let cec_nam::operation::Kind::FeeContribution { target, .. } = request.kind()? else {
            return Err(WalletError::Request);
        };
        let original_id = contribution_original_id(&account.identity, target, request.slot)?;
        if client.has_original_route(&original_id).map_err(refused)? {
            let route =
                self.open_original_with_client(wallet, session, account, client, &original_id)?;
            require(
                route
                    .recorded_response_with_client(client)
                    .map_err(refused)?
                    .is_none(),
            )?;
            let original = route.load_original().map_err(refused)?;
            let TypedRuntimeCommand::ContactPayment {
                operation:
                    Command::Contribute {
                        request: retained, ..
                    },
            } = original.command()
            else {
                return Err(WalletError::RecoveryGuarded);
            };
            let mut approved_terms = retained.clone();
            require(approved_terms.review.take().is_some() && approved_terms == request)?;
            // Re-read current owner facts against the first approval's expiry,
            // authenticated cut and exact funding. Never renew those terms.
            request = retained.clone();
        }
        let owner = owner_contribution_review(wallet, client, request, source, context)?;
        require(hex::encode(target) == owner.target_id_hex)?;
        let operation = Command::Contribute {
            command_id: original_id.clone(),
            request: owner.approved_request(),
        };
        let original_sha256 = original_request_sha256(&operation)?;
        self.ordinary_balance_publish(&token, || NativeContributionReview {
            token: token.clone(),
            account: account_id,
            client: client_id,
            original_id,
            original_sha256,
            operation,
            owner,
            displayed: false,
        })
    }

    /// Publish all exact terms, including amounts when Hide Amounts is enabled.
    /// This callback can only see immutable DATA.
    pub fn publish_contribution_review<T>(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        client: &RuntimeClient,
        review: &mut NativeContributionReview,
        publish: impl FnOnce(&NativeContributionView<'_>) -> T,
    ) -> Result<T> {
        let (_, account_id, source, context) =
            self.ordinary_balance_binding(wallet, session, account)?;
        wallet.check_managed_client(session, client)?;
        require(
            account_id == review.account
                && client.managed_identity().map_err(refused)? == review.client,
        )?;
        self.ordinary_balance_cached(&review.token)?;
        check_current_review_cut(wallet, &review.owner, source, context)?;
        let owner = &review.owner;
        let result = self.ordinary_balance_publish(&review.token, || {
            publish(&NativeContributionView {
                source_account_hex: hex::encode(account_id),
                backend_id_hex: hex::encode(account.identity.backend.opaque_id),
                backend_generation: account.identity.backend.version,
                context: &owner.context,
                observation: &owner.observation,
                original_id: &review.original_id,
                original_request_sha256_hex: hex::encode(review.original_sha256),
                target_id_hex: &owner.target_id_hex,
                exclusion_id_hex: &owner.exclusion_id_hex,
                original_target_fee_atoms: owner.target_fee.to_string(),
                added_fee_atoms: owner.request.fee.to_string(),
                inputs: &owner.inputs,
                input_total: owner.input_total,
                change_atoms: owner.change.to_string(),
                slot: owner.request.slot,
                slot_status: owner.slot_status,
                admission: owner.request.admission,
                cutoff_height: owner.cutoff_height,
                valid_until: owner.valid_until,
                disposition: if owner.request.certify_only {
                    "Acquire a conditional certificate"
                } else {
                    "Acquire a conditional certificate and submit for group selection"
                },
                collection_terms:
                    "The added fee can be collected only with this exact target in one committed checkpoint. The original target fee stays fixed.",
            })
        })?;
        review.displayed = true;
        Ok(result)
    }

    /// Approve the displayed terms once. A new owner read authenticates the
    /// exact bound offer, then the protected route is retained before dispatch.
    pub fn approve_contribution(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        client: &Arc<RuntimeClient>,
        review: NativeContributionReview,
    ) -> std::result::Result<NativeApprovedSend, SendApprovalFailure> {
        let original_id = review.original_id;
        let mut retained_original = None;
        let mut retention_may_have_completed = false;
        let result = (|| {
            self.require_writable()?;
            require(review.displayed)?;
            let (_, account_id, source, context) =
                self.ordinary_balance_binding(wallet, session, account)?;
            wallet.check_managed_client(session, client)?;
            require(
                account_id == review.account
                    && client.managed_identity().map_err(refused)? == review.client,
            )?;
            self.ordinary_balance_cached(&review.token)?;
            current_review_time(&review.owner)?;
            let Command::Contribute { request, .. } = &review.operation else {
                return Err(WalletError::RecoveryGuarded);
            };
            let current =
                owner_contribution_review(wallet, client, request.clone(), source, context)?;
            require(
                current.binding == review.owner.binding
                    && current.inputs == review.owner.inputs
                    && current.input_total == review.owner.input_total
                    && current.change == review.owner.change
                    && current.slot_status == review.owner.slot_status,
            )?;
            self.ordinary_balance_publish(&review.token, || current_review_time(&current))??;
            let command = TypedRuntimeCommand::ContactPayment {
                operation: review.operation,
            };
            // The generic command preview cannot approve a contribution. The
            // native review owns the sole managed exact approval path.
            let preview = wallet
                .authority
                .preview_reviewed_contribution(session, &command, &current.binding)
                .map_err(refused)?;
            let authorization = wallet.approve(session, &preview)?;
            retention_may_have_completed = true;
            retained_original = Some(self.retain_managed_original(
                wallet,
                session,
                &review.token,
                account,
                client,
                command,
            )?);
            self.ordinary_balance_publish(&review.token, || current_review_time(&current))??;
            Ok(authorization)
        })();
        match result {
            Ok(authorization) => Ok(NativeApprovedSend::from_retained(
                retained_original.expect("retained contribution before dispatch grant"),
                authorization,
            )),
            Err(cause) => Err(SendApprovalFailure {
                cause,
                original_id,
                retained_original,
                retention_may_have_completed,
            }),
        }
    }
}
