//! Exact-original sender Activity for protected native presentation.
use super::*;
use crate::{
    native_amounts::Amount,
    native_privacy_display::DisplayValue,
    pndr_api::{
        FeeCut, FinancialState, InitialProtection, PassiveOriginalObservation, ProtectionState,
        Response,
    },
    runtime_client::{ClientError, RetainedCommand},
    runtime_ipc::{ResponseCode, ResponseStatus, RuntimeResponse},
};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeOutgoingStatus {
    PreparingPayment,
    Submitted,
    AwaitingConfirmation,
    Confirmed,
    RetiredUncollected,
    Refused,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeActivityFreshness {
    Current,
    Historical,
    Unavailable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeOutgoingKind {
    Payment,
    ReserveOnly,
    FeeContribution,
    CertifyOnlyContribution,
}

#[derive(PartialEq, Eq, Serialize)]
pub struct NativeActivityCut {
    pub nam_context_hex: String,
    pub proof_hex: String,
    pub policy_hex: String,
    pub checkpoint: FeeCut,
}

#[derive(Serialize)]
pub struct NativeConfirmation {
    pub inclusion: FeeCut,
    pub observation: FeeCut,
}

#[derive(Serialize)]
pub struct NativeActivityAmount {
    pub asset_hex: String,
    pub amount: Amount,
}

/// Unlocked presentation DATA. The exact original command and its owner reply
/// never cross into the host's Activity, detail, copy, or notification DATA.
#[derive(Serialize)]
pub struct NativeOutgoingActivity {
    pub account: Id,
    #[serde(serialize_with = "super::fee_states::serialize_account_context")]
    pub context: AccountContext,
    pub original_id: String,
    pub payment_request_id: Option<String>,
    pub request_hash: Id,
    pub kind: NativeOutgoingKind,
    pub status: NativeOutgoingStatus,
    pub freshness: NativeActivityFreshness,
    pub historical_transport: Option<ResponseStatus>,
    pub approval_retained: bool,
    pub proof_dispatched: bool,
    pub candidate_prepared: bool,
    pub transaction_id_hex: Option<String>,
    pub initial_protection: InitialProtection,
    pub current_protection_health: Option<ProtectionState>,
    pub submitted: bool,
    pub submission_uncertain: bool,
    pub confirmation: Option<NativeConfirmation>,
    pub observation: Option<NativeActivityCut>,
    pub observed_at: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authenticated_settlement_time: Option<cec_core::block_context::ConsensusTime>,
    pub amounts: DisplayValue<Vec<NativeActivityAmount>>,
    pub fees: NativeFeeDisplay,
}

impl std::fmt::Debug for NativeOutgoingActivity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("NativeOutgoingActivity([REDACTED])")
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct ActivitySource {
    pub(super) account: Id,
    pub(super) wallet: Id,
    pub(super) context: AccountContext,
}

#[derive(Ord, PartialOrd, Eq, PartialEq)]
struct FlightKey {
    view: u64,
    account: Id,
    client: Id,
    original: String,
    request_hash: String,
}

pub(super) type Flight = OnceLock<Option<ActivityRead>>;

/// A finished read stays joinable only while an overlapping caller holds it.
/// No completed result or raw owner reply is kept for the next host event.
#[derive(Default)]
pub(super) struct ActivityFlights {
    pending: Mutex<BTreeMap<FlightKey, Weak<Flight>>>,
}

impl ActivityFlights {
    fn join(&self, key: FlightKey) -> Result<Arc<Flight>> {
        let mut pending = self.pending.lock().map_err(refused)?;
        pending.retain(|_, weak| weak.strong_count() != 0);
        if let Some(flight) = pending.get(&key).and_then(Weak::upgrade) {
            return Ok(flight);
        }
        let flight = Arc::new(OnceLock::new());
        pending.insert(key, Arc::downgrade(&flight));
        Ok(flight)
    }
}

/// Opaque, bounded read work. It can move to a background thread without
/// borrowing the native wallet coordinator or carrying financial authority.
pub struct NativeActivityRequest<'a> {
    token: ViewToken,
    source: ActivitySource,
    original: &'a OriginalCommandRoute,
    client: &'a RuntimeClient,
    flight: Arc<Flight>,
}

/// Opaque result. Only the originating live native view can publish it.
pub struct NativeActivityObservation<'a> {
    request: NativeActivityRequest<'a>,
}

impl<'a> NativeActivityRequest<'a> {
    pub fn read(self) -> NativeActivityObservation<'a> {
        self.read_retained(None);
        NativeActivityObservation { request: self }
    }

    fn read_retained(&self, retained: Option<RetainedCommand>) {
        self.flight.get_or_init(|| {
            let retained = match retained {
                Some(retained) => retained,
                None => self.original.resolve(self.client).ok()?,
            };
            ActivityRead::read(self.original, self.client, retained, false).ok()
        });
    }
}

pub(super) struct ActivityRead {
    retained: RetainedCommand,
    historical: Option<ResponseStatus>,
    preforward_refusal: bool,
    observation: Option<Box<PassiveOriginalObservation>>,
}

pub(super) fn preforward_refusal(receipt: &RuntimeResponse) -> bool {
    receipt.status == ResponseStatus::Refused
        && matches!(
            receipt.error_code,
            Some(
                ResponseCode::InvalidFrame
                    | ResponseCode::WrongLane
                    | ResponseCode::UnauthorizedPeer
                    | ResponseCode::ActorUnavailable
            )
        )
}

impl ActivityRead {
    pub(super) fn read(
        original: &OriginalCommandRoute,
        client: &RuntimeClient,
        retained: RetainedCommand,
        owner_indexed: bool,
    ) -> Result<Self> {
        Self::read_with(
            original,
            client,
            retained,
            owner_indexed,
            |retained| match original.observe_resolved_original(client, retained) {
                Ok(response) => match response.contact_payment {
                    Some(Response::PassiveOriginal { observation }) => Ok(Some(observation)),
                    None if matches!(
                        response.status,
                        ResponseStatus::Deferred
                            | ResponseStatus::Unknown
                            | ResponseStatus::Refused
                    ) =>
                    {
                        Ok(None)
                    }
                    _ => Err(WalletError::RecoveryGuarded),
                },
                Err(
                    ClientError::UnknownQueryOriginal
                    | ClientError::Deferred
                    | ClientError::RuntimeRefused,
                ) => Ok(None),
                Err(error) => Err(refused(error)),
            },
        )
    }

    pub(super) fn read_with(
        original: &OriginalCommandRoute,
        client: &RuntimeClient,
        retained: RetainedCommand,
        owner_indexed: bool,
        observe: impl FnOnce(&RetainedCommand) -> Result<Option<Box<PassiveOriginalObservation>>>,
    ) -> Result<Self> {
        let (historical, preforward_refusal) =
            match original.recorded_response_for_resolved_original(client, &retained) {
                Ok(receipt) => (
                    receipt.as_ref().map(|value| value.status),
                    receipt.as_ref().is_some_and(preforward_refusal),
                ),
                Err(ClientError::UnknownQueryOriginal) => (Some(ResponseStatus::Unknown), false),
                Err(error) => return Err(refused(error)),
            };
        let observation = if (historical.is_none() || preforward_refusal) && !owner_indexed {
            None
        } else {
            observe(&retained)?
        };
        Ok(Self {
            retained,
            historical,
            preforward_refusal: preforward_refusal && !owner_indexed,
            observation,
        })
    }

    pub(super) fn matches_snapshot(&self, selection: Id, cut: &FeeCut) -> bool {
        self.observation.as_ref().is_none_or(|observation| {
            observation.private_selection == Some(selection) && &observation.observation == cut
        })
    }

    pub(super) fn operation(&self) -> Result<&Command> {
        match self.retained.command() {
            TypedRuntimeCommand::ContactPayment { operation } => Ok(operation),
            _ => Err(WalletError::Artifact),
        }
    }

    /// Use the exact retained owner command and verified inclusion, before
    /// either is projected into Activity display fields.
    pub(super) fn repeat_payment(&self) -> Option<crate::pndr_api::QuoteLeg> {
        let Command::Confirm { quote, .. } = self.operation().ok()? else {
            return None;
        };
        let observation = self.observation.as_ref()?;
        let inclusion = observation.inclusion.as_ref()?;
        if self.preforward_refusal
            || observation.activity.financial != FinancialState::VerifiedFinal
            || observation.activity.transaction_id_hex.is_none()
            || inclusion.height == 0
            || inclusion.height >= observation.observation.height
            || inclusion.block_hash_hex.is_none()
            || observation.observation.block_hash_hex.is_none()
            || observation.fees.is_none()
        {
            return None;
        }
        let [leg] = quote.legs.as_slice() else {
            return None;
        };
        leg.payment.valid().then(|| leg.clone())
    }

    pub(super) fn project(
        &self,
        source: ActivitySource,
        wallet: &NativeWallet,
        hide: bool,
    ) -> Result<NativeOutgoingActivity> {
        let TypedRuntimeCommand::ContactPayment { operation } = self.retained.command() else {
            return Err(WalletError::RecoveryGuarded);
        };
        let (kind, payments) = match operation {
            Command::Confirm { quote, .. } => (NativeOutgoingKind::Payment, quote.payments()),
            Command::Reserve { quote, .. } => (NativeOutgoingKind::ReserveOnly, quote.payments()),
            Command::Contribute { request, .. } if request.certify_only => {
                (NativeOutgoingKind::CertifyOnlyContribution, Vec::new())
            }
            Command::Contribute { .. } => (NativeOutgoingKind::FeeContribution, Vec::new()),
            _ => return Err(WalletError::Request),
        };
        let payment_request_id = match operation {
            Command::Confirm { quote, .. } | Command::Reserve { quote, .. } => {
                quote.request_id.clone()
            }
            _ => None,
        };
        let observation = self.observation.as_deref();
        let current = match observation {
            Some(owner) => source.check_cut(wallet, owner)?,
            None => false,
        };
        let confirmation = observation.and_then(|owner| {
            owner
                .inclusion
                .as_ref()
                .map(|inclusion| NativeConfirmation {
                    inclusion: inclusion.clone(),
                    observation: owner.observation.clone(),
                })
        });
        let submitted = observation.is_some_and(|owner| owner.submitted);
        let candidate = observation.and_then(|owner| owner.activity.transaction_id_hex.clone());
        let financial = observation.map(|owner| owner.activity.financial);
        let status = project_status(
            financial,
            confirmation.is_some(),
            submitted,
            current,
            self.preforward_refusal,
        );
        let freshness = if current {
            NativeActivityFreshness::Current
        } else if observation.is_some() {
            NativeActivityFreshness::Historical
        } else {
            NativeActivityFreshness::Unavailable
        };
        let allowed_to_submit = matches!(
            kind,
            NativeOutgoingKind::Payment | NativeOutgoingKind::FeeContribution
        );
        let submission_uncertain = allowed_to_submit
            && !submitted
            && !matches!(
                status,
                NativeOutgoingStatus::Confirmed
                    | NativeOutgoingStatus::RetiredUncollected
                    | NativeOutgoingStatus::Refused
            )
            && (self.historical == Some(ResponseStatus::Unknown) || candidate.is_some());
        let facts = observation.and_then(|owner| owner.fees.clone());
        let fees = NativeFeeDisplay::project(
            &self.retained,
            self.historical,
            source.account,
            source.context,
            facts,
            hide,
        )?;
        let amounts = if hide {
            DisplayValue::Hidden
        } else {
            DisplayValue::Visible {
                value: payments
                    .into_iter()
                    .map(|leg| NativeActivityAmount {
                        asset_hex: leg.asset_hex,
                        amount: cec_nam::amount::Atomic(u128::from(leg.amount)).into(),
                    })
                    .collect(),
            }
        };
        Ok(NativeOutgoingActivity {
            account: source.account,
            context: source.context,
            original_id: fees.original_id.clone(),
            payment_request_id,
            request_hash: fees.request_hash,
            kind,
            status,
            freshness,
            historical_transport: self.historical,
            approval_retained: observation.is_some(),
            proof_dispatched: observation.is_some_and(|owner| owner.proof_dispatched),
            candidate_prepared: candidate.is_some(),
            transaction_id_hex: candidate,
            initial_protection: observation.map_or(InitialProtection::NotEstablished, |owner| {
                owner.activity.initial_protection
            }),
            current_protection_health: None,
            submitted,
            submission_uncertain,
            confirmation,
            observation: observation.map(|owner| NativeActivityCut {
                nam_context_hex: owner.context.nam_context_hex.clone(),
                proof_hex: owner.context.proof_hex.clone(),
                policy_hex: owner.context.policy_hex.clone(),
                checkpoint: owner.observation.clone(),
            }),
            observed_at: observation.map(|owner| owner.observed_at),
            authenticated_settlement_time: observation
                .and_then(|owner| owner.authenticated_settlement_time),
            amounts,
            fees,
        })
    }
}

fn project_status(
    financial: Option<FinancialState>,
    included: bool,
    submitted: bool,
    current: bool,
    preforward_refusal: bool,
) -> NativeOutgoingStatus {
    if included {
        NativeOutgoingStatus::Confirmed
    } else if financial == Some(FinancialState::RetiredUncollected) {
        NativeOutgoingStatus::RetiredUncollected
    } else if submitted && current {
        NativeOutgoingStatus::AwaitingConfirmation
    } else if submitted {
        NativeOutgoingStatus::Submitted
    } else if current && financial == Some(FinancialState::Preparing) {
        NativeOutgoingStatus::PreparingPayment
    } else if preforward_refusal {
        NativeOutgoingStatus::Refused
    } else {
        NativeOutgoingStatus::Unknown
    }
}

impl ActivitySource {
    pub(super) fn check_owner(
        &self,
        owner: &crate::pndr_api::OwnerPaymentObservationContext,
    ) -> Result<()> {
        let selection = &owner.selection;
        require(
            owner.wallet_id == self.wallet
                && selection.network == self.context.network
                && selection.config == self.context.configuration
                && selection.profile == self.context.profile
                && selection.genesis == self.context.genesis,
        )
    }
    fn check_cut(&self, wallet: &NativeWallet, owner: &PassiveOriginalObservation) -> Result<bool> {
        self.check_owner(&owner.context)?;
        wallet
            .authority
            .chain_trust()
            .map_err(refused)?
            .map_or(Ok(false), |chain| {
                chain
                    .check_passive_original_cut(&owner.context, &owner.observation)
                    .map_err(refused)
            })
    }
}

impl NativeNetwork {
    pub(super) fn activity_binding(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        client: &RuntimeClient,
    ) -> Result<(ViewToken, ActivitySource)> {
        let (token, account, wallet_id, context) =
            self.ordinary_balance_binding(wallet, session, account)?;
        wallet.check_managed_client(session, client)?;
        Ok((
            token,
            ActivitySource {
                account,
                wallet: wallet_id,
                context,
            },
        ))
    }

    fn prepare_original_activity<'a>(
        &self,
        token: ViewToken,
        source: ActivitySource,
        account: &AccountRoute,
        client: &'a RuntimeClient,
        original: &'a OriginalCommandRoute,
    ) -> Result<NativeActivityRequest<'a>> {
        self.ordinary_balance_cached(&token)?;
        let binding = original.account_binding();
        require(
            original.account_identity() == source.account
                && binding.backend == account.identity.backend
                && binding.context == source.context,
        )?;
        original.check_route_client(client).map_err(refused)?;
        let key = FlightKey {
            view: token.generation,
            account: source.account,
            client: client.managed_identity().map_err(refused)?,
            original: original.local_request_id().to_owned(),
            request_hash: original.request_sha256_hex().to_owned(),
        };
        Ok(NativeActivityRequest {
            token,
            source,
            original,
            client,
            flight: self.activity.join(key)?,
        })
    }

    pub(super) fn acquire_original_activity(
        &self,
        token: &ViewToken,
        source: ActivitySource,
        account: &AccountRoute,
        client: &RuntimeClient,
        original: &OriginalCommandRoute,
        retained: RetainedCommand,
    ) -> Result<Arc<Flight>> {
        let request =
            self.prepare_original_activity(token.clone(), source, account, client, original)?;
        request.read_retained(Some(retained));
        Ok(request.flight)
    }

    /// Capture exact original, managed client, and visible native scope before
    /// the host schedules a bounded background Activity read.
    pub fn begin_original_activity<'a>(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        client: &'a RuntimeClient,
        original: &'a OriginalCommandRoute,
    ) -> Result<NativeActivityRequest<'a>> {
        let (token, source) = self.activity_binding(wallet, session, account, client)?;
        self.prepare_original_activity(token, source, account, client, original)
    }

    /// Publish the opaque background result after revalidating the exact
    /// active session, account, managed route, selection and privacy policy.
    pub fn finish_original_activity(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        observation: NativeActivityObservation<'_>,
    ) -> Result<NativeOutgoingActivity> {
        let request = observation.request;
        account.check_wallet(wallet, session)?;
        wallet.check_managed_client(session, request.client)?;
        let (authority, _) = self.native()?;
        let (wallet_id, owner, context) = wallet.ordinary_balance_source(session)?;
        require(
            Arc::ptr_eq(authority, &wallet.authority)
                && account.identity.owner == owner
                && account.digest()? == request.source.account
                && wallet_id == request.source.wallet
                && context == request.source.context,
        )?;
        request
            .original
            .check_route_client(request.client)
            .map_err(refused)?;
        let read = read_flight(&request.flight)?;
        self.publish_activity(&request.token, |hide| {
            read.project(request.source, wallet, hide)
        })?
    }

    /// A bounded passive observation at a host-selected Activity or service
    /// availability event. Automatic and manual Check share one in-flight read.
    pub fn observe_original_activity(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        client: &RuntimeClient,
        original: &OriginalCommandRoute,
    ) -> Result<NativeOutgoingActivity> {
        let observation = self
            .begin_original_activity(wallet, session, account, client, original)?
            .read();
        self.finish_original_activity(wallet, session, account, observation)
    }

    /// Inspect the exact retained original on the same passive path used by
    /// host-driven observation. This grants no recovery or financial authority.
    pub fn check_original_status(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        client: &RuntimeClient,
        original: &OriginalCommandRoute,
    ) -> Result<NativeOutgoingActivity> {
        self.observe_original_activity(wallet, session, account, client, original)
    }
}

pub(super) fn read_flight(flight: &Flight) -> Result<&ActivityRead> {
    flight
        .get()
        .and_then(Option::as_ref)
        .ok_or(WalletError::RecoveryGuarded)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pndr_api as api;
    use std::sync::{
        Barrier,
        atomic::{AtomicU64, Ordering},
    };

    fn key(hash: &str) -> FlightKey {
        FlightKey {
            view: 1,
            account: [1; 32],
            client: [2; 32],
            original: "original".to_owned(),
            request_hash: hash.to_owned(),
        }
    }

    #[test]
    fn overlapping_checks_share_one_read_and_release_finished_results() {
        let flights = ActivityFlights::default();
        let invoked = AtomicU64::new(0);
        let overlap = Barrier::new(2);
        let first = flights.join(key("first")).unwrap();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                first.get_or_init(|| {
                    invoked.fetch_add(1, Ordering::Relaxed);
                    overlap.wait();
                    None
                });
            });
            let second = flights.join(key("first")).unwrap();
            let foreign = flights.join(key("other")).unwrap();
            assert!(Arc::ptr_eq(&first, &second));
            assert!(!Arc::ptr_eq(&first, &foreign));
            overlap.wait();
            second.get_or_init(|| {
                invoked.fetch_add(1, Ordering::Relaxed);
                None
            });
        });
        assert_eq!(invoked.load(Ordering::Relaxed), 1);
        drop(first);
        assert!(flights.join(key("first")).unwrap().get().is_none());
    }

    // These are typed component inputs for the selector. The native S13
    // fixture independently establishes the financial and signed-history facts.
    fn repeat_source_read(quote: api::Quote, reserve_only: bool) -> ActivityRead {
        let command_id = "11".repeat(16);
        let operation = if reserve_only {
            Command::Reserve {
                command_id: command_id.clone(),
                quote: quote.clone(),
            }
        } else {
            Command::Confirm {
                command_id: command_id.clone(),
                quote: quote.clone(),
            }
        };
        let retained = RetainedCommand::for_activity_test(operation.clone());
        let context = api::PassiveOriginalContext {
            wallet_id: [5; 32],
            selection: cec_abci::joint_head::Context {
                network: [1; 32],
                config: [2; 32],
                profile: [3; 32],
                genesis: [4; 32],
            },
            nam_context_hex: "66".repeat(32),
            proof_hex: quote.profile_hex.clone(),
            policy_hex: "77".repeat(32),
        };
        let cut = |height, byte: &str| FeeCut {
            height,
            state_hash_hex: byte.repeat(32),
            block_hash_hex: Some(byte.repeat(32)),
        };
        let inclusion = cut(5, "55");
        let observation = cut(6, "66");
        let transaction_id_hex = Some("88".repeat(32));
        let request_hash = retained.request_sha256_hex().to_owned();
        let fees = api::FeeFacts {
            command_id: command_id.clone(),
            native_command_id_hex: "aa".repeat(32),
            original_request_sha256_hex: request_hash.clone(),
            transaction_id_hex: transaction_id_hex.clone(),
            context: api::FeeContext {
                wallet_id: context.wallet_id,
                cut: crate::ordinary_balances::OrdinaryBalanceCut {
                    cut_id: [9; 32],
                    network: context.selection.network,
                    config: context.selection.config,
                    profile: context.selection.profile,
                    genesis: context.selection.genesis,
                    verified_height: observation.height,
                    private_scan_height: observation.height,
                    private_generation: 1,
                    public_scan_count: 0,
                },
                nam_context_hex: context.nam_context_hex.clone(),
                proof_hex: context.proof_hex.clone(),
                policy_hex: context.policy_hex.clone(),
            },
            observation: observation.clone(),
            approved_fee: quote.fee,
            quote_valid_until: quote.valid_until,
            target_id_hex: None,
            locked_funding: None,
            reserve: None,
            collected: Some(api::FeeCollection {
                checkpoint: inclusion.clone(),
                fee: quote.fee,
            }),
            released_uncollected: None,
            outcome_uncertain: false,
        };
        let observation = PassiveOriginalObservation {
            activity: api::ActivityItem {
                activity_id: format!("outgoing:{command_id}"),
                direction: api::ActivityDirection::Outgoing,
                command_id: Some(command_id),
                original_request_sha256_hex: Some(request_hash),
                sender_identity: api::SenderIdentity::Unverified,
                transaction_id_hex,
                legs: quote.payments(),
                supply: None,
                contribution: None,
                reserve_only,
                fee: Some(quote.fee),
                request_id: quote.request_id,
                financial: FinancialState::VerifiedFinal,
                delivery: api::DeliveryState::Protected,
                protection: ProtectionState::Protected,
                initial_protection: InitialProtection::Established,
                display: api::DisplayState::Sent,
                freshness: api::Freshness::Cached,
                verified_height: observation.height,
            },
            context,
            observation,
            private_selection: Some([8; 32]),
            inclusion: Some(inclusion),
            authenticated_settlement_time: None,
            fees: Some(fees),
            proof_dispatched: true,
            submitted: !reserve_only,
            observed_at: 100,
        };
        assert!(observation.valid_for_original(&operation));
        ActivityRead {
            retained,
            historical: Some(ResponseStatus::Accepted),
            preforward_refusal: false,
            observation: Some(Box::new(observation)),
        }
    }

    #[test]
    fn repeat_source_requires_single_payment_with_complete_owner_evidence() {
        let payment = api::PaymentLeg {
            root_hex: "12".repeat(32),
            asset_hex: "ab".repeat(32),
            amount: 9_007_199_254_740_993,
        };
        let quote = api::Quote {
            admission: None,
            quote_id: "13".repeat(32),
            legs: vec![api::QuoteLeg {
                payment: payment.clone(),
                bundle_id_hex: "14".repeat(32),
                policy_commitment_hex: "15".repeat(32),
                bundle_generation: 1,
            }],
            reviewed_changes: None,
            sender_bundle_id_hex: "16".repeat(32),
            sender_policy_commitment_hex: "17".repeat(32),
            sender_bundle_generation: 1,
            network_hex: "01".repeat(32),
            config_hex: "02".repeat(32),
            profile_hex: "03".repeat(32),
            genesis_hex: "04".repeat(32),
            fee: 1,
            memo: "historical message".into(),
            request_id: None,
            valid_until: 200,
            service_allowance: api::ServiceAllowance::Covered,
        };
        let mut read = repeat_source_read(quote.clone(), false);
        assert!(read.repeat_payment() == quote.legs.first().cloned());

        let observation = read.observation.take().unwrap();
        read.historical = Some(ResponseStatus::Unknown);
        assert!(read.repeat_payment().is_none());
        read.observation = Some(observation.clone());
        read.preforward_refusal = true;
        assert!(read.repeat_payment().is_none());
        read.preforward_refusal = false;

        type EvidenceChange = fn(&mut PassiveOriginalObservation);
        let refusals: [(&str, EvidenceChange); 6] = [
            ("unknown outcome", |o| {
                o.activity.financial = FinancialState::OutcomeUncertain
            }),
            ("missing inclusion", |o| o.inclusion = None),
            ("missing successor", |o| {
                o.inclusion = Some(o.observation.clone())
            }),
            ("missing inclusion block", |o| {
                o.inclusion.as_mut().unwrap().block_hash_hex = None
            }),
            ("missing observation block", |o| {
                o.observation.block_hash_hex = None
            }),
            ("missing fee evidence", |o| o.fees = None),
        ];
        for (case, change) in refusals {
            let mut incomplete = observation.clone();
            change(&mut incomplete);
            read.observation = Some(incomplete);
            assert!(read.repeat_payment().is_none(), "{case}");
        }

        assert!(
            repeat_source_read(quote.clone(), true)
                .repeat_payment()
                .is_none()
        );
        let mut multi = quote;
        let mut second = multi.legs[0].clone();
        second.payment.root_hex = "18".repeat(32);
        multi.legs.push(second);
        assert!(repeat_source_read(multi, false).repeat_payment().is_none());
    }

    #[test]
    fn labels_require_independent_checked_facts() {
        use NativeOutgoingStatus::*;
        assert_eq!(
            project_status(
                Some(FinancialState::IntentRetained),
                false,
                false,
                true,
                false
            ),
            Unknown
        );
        assert_eq!(
            project_status(Some(FinancialState::Preparing), false, false, true, false),
            PreparingPayment
        );
        assert_eq!(
            project_status(
                Some(FinancialState::OutcomeUncertain),
                false,
                false,
                true,
                false
            ),
            Unknown
        );
        assert_eq!(
            project_status(
                Some(FinancialState::OutcomeUncertain),
                false,
                true,
                false,
                false
            ),
            Submitted
        );
        assert_eq!(
            project_status(
                Some(FinancialState::OutcomeUncertain),
                false,
                true,
                true,
                false
            ),
            AwaitingConfirmation
        );
        assert_eq!(
            project_status(
                Some(FinancialState::VerifiedFinal),
                true,
                false,
                false,
                false
            ),
            Confirmed
        );
    }
}
