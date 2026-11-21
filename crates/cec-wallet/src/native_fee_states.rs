//! Protected native fee and funding views for exact retained originals.
use super::*;
use crate::{
    native_amounts::Amount,
    native_privacy_display::DisplayValue,
    pndr_api::{
        ContributionRequest, FeeContext, FeeCut, FeeFacts, FeeFunding, FeeFundingInput,
        FeeRetirement, Response,
    },
    runtime_client::{ClientError, RetainedCommand},
    runtime_ipc::ResponseStatus,
};
use cec_nam::{amount::Atomic, operation::Kind};

/// Protected installation preferences. Store account-bound digests only.
/// Old network records omit this field and keep their original encoding.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AccelerationPreferences {
    #[serde(default, skip_serializing_if = "is_false")]
    disabled: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    dismissed: Vec<Id>,
}

impl AccelerationPreferences {
    pub(super) fn is_default(&self) -> bool {
        !self.disabled && self.dismissed.is_empty()
    }

    pub(super) fn valid(&self) -> bool {
        self.dismissed.iter().all(|key| *key != [0; 32])
            && self.dismissed.windows(2).all(|pair| pair[0] < pair[1])
    }

    fn allows(&self, key: &Id) -> bool {
        !self.disabled && self.dismissed.binary_search(key).is_err()
    }
}

/// This data has no approval or dispatch authority. Hosts call explicitly at
/// the chosen observation boundary and keep ordinary views behind Lock.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AccelerationCheck {
    Unavailable,
    Available,
}

/// These facts can coexist. In particular, the initial IPC outcome can remain
/// Unknown after a later checkpoint establishes collection.
#[derive(Serialize)]
pub struct NativeFeeDisplay {
    pub account: Id,
    #[serde(serialize_with = "serialize_account_context")]
    pub context: AccountContext,
    pub original_id: String,
    pub request_hash: Id,
    pub transaction_id_hex: Option<String>,
    pub contribution_target_id_hex: Option<String>,
    pub approved_fee_cec: DisplayValue<Amount>,
    pub approved_quote_valid_until: Option<u64>,
    pub historical_transport: Option<ResponseStatus>,
    pub outcome_uncertain: bool,
    pub owning_cut: Option<FeeContext>,
    pub checkpoint: Option<FeeCut>,
    pub funding_restriction: Option<DisplayValue<FeeFunding>>,
    pub network_reserve: Option<NativeFeeReserve>,
    pub collection: Option<NativeFeeCollection>,
    pub released_uncollected: Option<NativeFeeRelease>,
    pub pndr_service_funding: PndrServiceFunding,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeFeeStatus {
    Approved,
    Pending,
    Unknown,
    Collected,
    ReleasedUncollected,
}

#[derive(Serialize)]
pub struct NativeFeeReserve {
    pub target_id_hex: String,
    pub exclusion_id_hex: String,
}

#[derive(Serialize)]
pub struct NativeFeeCollection {
    pub checkpoint: FeeCut,
    pub fee_cec: DisplayValue<Amount>,
}

#[derive(Serialize)]
pub struct NativeFeeRelease {
    pub checkpoint: FeeCut,
    pub target_id_hex: String,
    pub target_included_height: Option<u64>,
    pub invalidating_winner_hex: Option<String>,
    pub released_inputs: DisplayValue<Vec<FeeFundingInput>>,
}

impl NativeFeeRelease {
    pub(crate) fn project(value: FeeRetirement, hide: bool) -> Self {
        Self {
            checkpoint: value.checkpoint,
            target_id_hex: value.target_id_hex,
            target_included_height: value.target_included_height,
            invalidating_winner_hex: value.invalidating_winner_hex,
            released_inputs: DisplayValue::project(value.released_inputs, hide),
        }
    }
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PndrServiceFunding {
    Separate,
}

pub(super) struct FeeDisplayOwner<'a> {
    wallet: &'a NativeWallet,
    session: &'a Session,
    source: Id,
    owner_wallet: Id,
    context: AccountContext,
    client: &'a RuntimeClient,
    hide: bool,
}

impl FeeDisplayOwner<'_> {
    pub(super) fn observe(&self, original: &OriginalCommandRoute) -> Result<NativeFeeDisplay> {
        require(original.account_identity() == self.source && original.context() == self.context)?;
        let retained = original.resolve(self.client).map_err(refused)?;
        let receipt = match self.client.recorded_response(&retained) {
            Ok(response) => response.map(|reply| reply.status),
            Err(ClientError::UnknownQueryOriginal) => Some(ResponseStatus::Unknown),
            Err(error) => return Err(refused(error)),
        };
        self.observe_retained(&retained, receipt)
    }

    fn observe_retained(
        &self,
        retained: &RetainedCommand,
        receipt: Option<ResponseStatus>,
    ) -> Result<NativeFeeDisplay> {
        let TypedRuntimeCommand::ContactPayment { operation } = retained.command() else {
            return Err(WalletError::RecoveryGuarded);
        };
        let mut view = NativeFeeDisplay::project(
            retained,
            receipt,
            self.source,
            self.context,
            None,
            self.hide,
        )?;
        if receipt.is_some()
            && let Some(facts) = self.read_facts(operation, retained.local_request_id())?
        {
            view.apply_owner_facts(facts, self.hide);
        }
        Ok(view)
    }

    fn read_facts(&self, original: &Command, id: &str) -> Result<Option<FeeFacts>> {
        let response = self.client.contact_payment(Command::FeeFacts {
            command_id: id.to_owned(),
        });
        match response {
            Ok(Response::FeeFacts { facts }) => {
                require(facts.valid_for_original(original))?;
                self.check_cut(&facts.context, &facts.observation)?;
                Ok(Some(facts))
            }
            Err(error) if facts_unavailable(error) => Ok(None),
            _ => Err(WalletError::RecoveryGuarded),
        }
    }

    fn check_cut(&self, context: &FeeContext, observation: &FeeCut) -> Result<()> {
        require(context.wallet_id == self.owner_wallet)?;
        self.wallet
            .authority
            .check_session(self.session)
            .map_err(refused)?;
        self.wallet
            .authority
            .chain_trust()
            .map_err(refused)?
            .ok_or(WalletError::RecoveryGuarded)?
            .check_fee_cut(context, observation)
            .map_err(refused)
    }
}

impl NativeFeeDisplay {
    /// Existing S06 financial facts are shared with the passive sender view.
    /// Callers obtain and validate their own observation before projection.
    pub(crate) fn project(
        retained: &RetainedCommand,
        receipt: Option<ResponseStatus>,
        source: Id,
        context: AccountContext,
        facts: Option<FeeFacts>,
        hide: bool,
    ) -> Result<Self> {
        let TypedRuntimeCommand::ContactPayment { operation } = retained.command() else {
            return Err(WalletError::RecoveryGuarded);
        };
        let (fee, target, valid_until) = match operation {
            Command::Confirm { quote, .. } | Command::Reserve { quote, .. } => {
                (quote.fee, None, Some(quote.valid_until))
            }
            Command::Contribute { request, .. } => (
                request.fee,
                Some(hex::encode(target_id(request)?)),
                request.review.as_ref().map(|review| review.valid_until),
            ),
            _ => return Err(WalletError::Request),
        };
        let request_hash = hex::decode(retained.request_sha256_hex())
            .map_err(refused)?
            .try_into()
            .map_err(refused)?;
        let mut view = NativeFeeDisplay {
            account: source,
            context,
            original_id: retained.local_request_id().to_owned(),
            request_hash,
            transaction_id_hex: None,
            contribution_target_id_hex: target,
            approved_fee_cec: DisplayValue::project(amount(fee.into()), hide),
            approved_quote_valid_until: valid_until,
            historical_transport: receipt,
            outcome_uncertain: receipt.is_some(),
            owning_cut: None,
            checkpoint: None,
            funding_restriction: None,
            network_reserve: None,
            collection: None,
            released_uncollected: None,
            pndr_service_funding: PndrServiceFunding::Separate,
        };
        if let Some(facts) = facts {
            view.apply_owner_facts(facts, hide);
        }
        Ok(view)
    }

    pub fn status(&self) -> NativeFeeStatus {
        if self.collection.is_some() {
            NativeFeeStatus::Collected
        } else if self.released_uncollected.is_some() {
            NativeFeeStatus::ReleasedUncollected
        } else if self.outcome_uncertain {
            NativeFeeStatus::Unknown
        } else if self.historical_transport.is_some() {
            NativeFeeStatus::Pending
        } else {
            NativeFeeStatus::Approved
        }
    }

    fn apply_owner_facts(&mut self, facts: FeeFacts, hide: bool) {
        self.transaction_id_hex = facts.transaction_id_hex;
        self.outcome_uncertain = facts.outcome_uncertain
            || (self.historical_transport == Some(ResponseStatus::Unknown)
                && facts.collected.is_none()
                && facts.released_uncollected.is_none());
        self.owning_cut = Some(facts.context);
        self.checkpoint = Some(facts.observation);
        self.funding_restriction = facts
            .locked_funding
            .map(|value| DisplayValue::project(value, hide));
        self.network_reserve = facts.reserve.map(|value| NativeFeeReserve {
            target_id_hex: value.target_id_hex,
            exclusion_id_hex: value.exclusion_id_hex,
        });
        self.collection = facts.collected.map(|value| NativeFeeCollection {
            checkpoint: value.checkpoint,
            fee_cec: DisplayValue::project(amount(value.fee.into()), hide),
        });
        self.released_uncollected = facts
            .released_uncollected
            .map(|value| NativeFeeRelease::project(value, hide));
    }
}

fn facts_unavailable(error: ClientError) -> bool {
    matches!(
        error,
        ClientError::RuntimeRefused | ClientError::Deferred | ClientError::UnknownQueryOriginal
    )
}

/// Dismissal and enablement affect suggestions. Manual Check remains available.
impl NativeNetwork {
    pub(super) fn fee_display_owner<'a>(
        &self,
        wallet: &'a NativeWallet,
        session: &'a Session,
        account: &AccountRoute,
        client: &'a RuntimeClient,
    ) -> Result<(ViewToken, FeeDisplayOwner<'a>)> {
        let (token, source, owner_wallet, context) =
            self.ordinary_balance_binding(wallet, session, account)?;
        wallet.check_managed_client(session, client)?;
        Ok((
            token,
            FeeDisplayOwner {
                wallet,
                session,
                source,
                owner_wallet,
                context,
                client,
                hide: self.hide_amounts()?,
            },
        ))
    }

    /// Fee detail for the current account's exact retained original. Selection,
    /// live independent cut, and installation privacy guard its publication.
    pub fn observe_original_fee(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        client: &RuntimeClient,
        original: &OriginalCommandRoute,
    ) -> Result<NativeFeeDisplay> {
        let (token, owner) = self.fee_display_owner(wallet, session, account, client)?;
        let view = owner.observe(original)?;
        self.ordinary_balance_publish(&token, || view)
    }

    /// One explicit owner's read. A positive answer allows opening a separate
    /// exact review. It cannot be replayed as an approval or slot reservation.
    pub fn check_acceleration(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        client: &RuntimeClient,
        request: &ContributionRequest,
    ) -> Result<AccelerationCheck> {
        let (token, owner) = self.fee_display_owner(wallet, session, account, client)?;
        let review = owner.check_acceleration(request)?;
        self.ordinary_balance_publish(&token, || {
            if review.is_some() {
                AccelerationCheck::Available
            } else {
                AccelerationCheck::Unavailable
            }
        })
    }

    /// Check once at a host-selected observation boundary. Disabled or
    /// dismissed targets make no owner request. Hosts need no polling loop.
    pub fn acceleration_suggestion(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        client: &RuntimeClient,
        request: &ContributionRequest,
    ) -> Result<Option<Id>> {
        let (token, owner) = self.fee_display_owner(wallet, session, account, client)?;
        if self.state.acceleration.disabled || request.certify_only || request.review.is_some() {
            return self.ordinary_balance_publish(&token, || None);
        }
        let Ok(target) = target_id(request) else {
            return self.ordinary_balance_publish(&token, || None);
        };
        if !self
            .state
            .acceleration
            .allows(&acceleration_key(owner.source, target)?)
        {
            return self.ordinary_balance_publish(&token, || None);
        }
        let useful = owner
            .check_acceleration(request)?
            .is_some_and(|review| review.useful);
        self.ordinary_balance_publish(&token, || useful.then_some(target))
    }

    pub fn set_acceleration_suggestions(&mut self, operation: Id, enabled: bool) -> Result<()> {
        let mut state = self.state.clone();
        state.acceleration.disabled = !enabled;
        let intent = hash(&encode(&(
            "installation-acceleration-suggestions-v1",
            enabled,
        ))?);
        self.update(operation, intent, state)
    }

    pub fn acceleration_suggestions_enabled(&self) -> Result<bool> {
        require(!self.uncertain)?;
        let (authority, session) = self.native()?;
        authority
            .publish_session_cached(session, || !self.state.acceleration.disabled)
            .map_err(refused)
    }

    /// Dismiss this exact target for this protected account for future passive cues.
    pub fn dismiss_acceleration_suggestion(
        &mut self,
        operation: Id,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        target: Id,
    ) -> Result<()> {
        let (_, source, _, _) = self.ordinary_balance_binding(wallet, session, account)?;
        require(target != [0; 32])?;
        let key = acceleration_key(source, target)?;
        let mut state = self.state.clone();
        if let Err(index) = state.acceleration.dismissed.binary_search(&key) {
            state.acceleration.dismissed.insert(index, key);
        }
        let intent = hash(&encode(&("installation-dismiss-acceleration-v1", key))?);
        self.update(operation, intent, state)
    }
}

impl FeeDisplayOwner<'_> {
    fn check_acceleration(
        &self,
        request: &ContributionRequest,
    ) -> Result<Option<crate::pndr_api::ContributionReview>> {
        if request.review.is_some()
            || !request.valid()
            || request.target()?.body.context.genesis != self.context.genesis
        {
            return Ok(None);
        }
        match self.client.contact_payment(Command::PreviewContribution {
            request: request.clone(),
        }) {
            Ok(Response::ContributionPreview { review }) => {
                self.check_cut(&review.context, &review.observation)?;
                Ok(Some(review))
            }
            Err(error) if facts_unavailable(error) => Ok(None),
            _ => Err(WalletError::RecoveryGuarded),
        }
    }
}

fn acceleration_key(account: Id, target: Id) -> Result<Id> {
    Ok(hash(&encode(&("acceleration-target-v1", account, target))?))
}

fn amount(atoms: u128) -> Amount {
    Atomic(atoms).into()
}

pub(super) fn serialize_account_context<S: serde::Serializer>(
    context: &AccountContext,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    Context::from(*context).serialize(serializer)
}

fn target_id(request: &ContributionRequest) -> Result<Id> {
    match request.kind()? {
        Kind::FeeContribution { target, .. } => Ok(target),
        _ => Err(WalletError::RecoveryGuarded),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pndr_api::FeeCollection;

    #[test]
    fn hidden_fee_view_keeps_collection_and_transport_without_exact_amounts() {
        let context = AccountContext {
            network: [1; 32],
            configuration: [2; 32],
            profile: [3; 32],
            genesis: [4; 32],
        };
        let checkpoint = FeeCut {
            height: 17,
            state_hash_hex: hex::encode([5; 32]),
            block_hash_hex: Some(hex::encode([6; 32])),
        };
        let mut view = NativeFeeDisplay {
            account: [7; 32],
            context,
            original_id: hex::encode([8; 16]),
            request_hash: [9; 32],
            transaction_id_hex: None,
            contribution_target_id_hex: None,
            approved_fee_cec: DisplayValue::Hidden,
            approved_quote_valid_until: None,
            historical_transport: Some(ResponseStatus::Unknown),
            outcome_uncertain: true,
            owning_cut: None,
            checkpoint: None,
            funding_restriction: None,
            network_reserve: None,
            collection: None,
            released_uncollected: None,
            pndr_service_funding: PndrServiceFunding::Separate,
        };
        assert_eq!(view.status(), NativeFeeStatus::Unknown);
        let facts = FeeFacts {
            command_id: view.original_id.clone(),
            native_command_id_hex: hex::encode([10; 32]),
            original_request_sha256_hex: hex::encode(view.request_hash),
            transaction_id_hex: Some(hex::encode([11; 32])),
            context: FeeContext {
                wallet_id: [12; 32],
                cut: crate::ordinary_balances::OrdinaryBalanceCut {
                    cut_id: [13; 32],
                    network: context.network,
                    config: context.configuration,
                    profile: context.profile,
                    genesis: context.genesis,
                    verified_height: 17,
                    private_scan_height: 17,
                    private_generation: 1,
                    public_scan_count: 17,
                },
                nam_context_hex: hex::encode([14; 32]),
                proof_hex: hex::encode([15; 32]),
                policy_hex: hex::encode([16; 32]),
            },
            observation: checkpoint.clone(),
            approved_fee: 7_654_321,
            quote_valid_until: 100,
            target_id_hex: None,
            locked_funding: None,
            reserve: None,
            collected: Some(FeeCollection {
                checkpoint,
                fee: 7_654_321,
            }),
            released_uncollected: None,
            outcome_uncertain: false,
        };
        view.apply_owner_facts(facts, true);
        assert_eq!(view.status(), NativeFeeStatus::Collected);
        assert!(view.historical_transport == Some(ResponseStatus::Unknown));
        let collection = view.collection.as_ref().unwrap();
        assert!(collection.fee_cec.exact().is_none());
        assert_eq!(collection.checkpoint.height, 17);
        assert!(!serde_json::to_string(&view).unwrap().contains("7654321"));
    }

    #[test]
    fn dismissal_digest_scopes_preference_to_exact_account_and_target() {
        let key = acceleration_key([1; 32], [2; 32]).unwrap();
        let mut preferences = AccelerationPreferences {
            dismissed: vec![key],
            disabled: false,
        };
        assert!(preferences.valid());
        assert!(!preferences.allows(&key));
        assert!(preferences.allows(&acceleration_key([3; 32], [2; 32]).unwrap()));
        assert!(preferences.allows(&acceleration_key([1; 32], [4; 32]).unwrap()));
        preferences.disabled = true;
        assert!(!preferences.allows(&acceleration_key([3; 32], [2; 32]).unwrap()));
    }
}
