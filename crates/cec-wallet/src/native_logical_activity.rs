//! Selected-owner Activity over bounded passive reads and protected personal DATA.
use super::*;
use crate::{
    WalletAdmissionPolicy,
    native_amounts::Amount,
    native_privacy_display::DisplayValue,
    native_retained_activity::{NativeRetainedActivityOwner, NativeRetainedActivityRead},
    native_session::PersonalRecords,
    pndr_api::{
        FeeCut, InitialProtection, PassiveActivityItem, PassiveActivityKind, PassiveActivityPage,
    },
    protected_setup::personal::PersonalSelection,
    runtime_ipc::ResponseStatus,
};
use activity::{ActivityRead, ActivitySource};
use activity_annotations::{ActivityAnnotationKey, ActivityAnnotationKind};
use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet},
};

#[path = "native_logical_activity/export.rs"]
mod export;
#[path = "native_logical_activity/export_file.rs"]
mod export_file;
#[path = "native_logical_activity/history_export.rs"]
mod history_export;
#[path = "native_logical_activity/receipt_proof.rs"]
mod receipt_proof;
#[path = "native_logical_activity/repeat.rs"]
mod repeat;

pub use export::{
    NativeActivityExportAction, NativeActivityExportOriginal, NativeActivityExportPreview,
    NativeActivityExportReadback, NativeActivityExportSaved,
};
pub use history_export::{NativeHistoryExportFormat, NativeHistoryExportScope};
pub(super) use repeat::RepeatOrigin;
pub use repeat::{NativeRepeatDraft, NativeRepeatDraftId, NativeRepeatError};

/// The owner page and the displayed page are each bounded independently.
pub const NATIVE_ACTIVITY_PAGE_MAX: u16 = crate::pndr_api::MAX_ACTIVITY;
const SEARCH_BYTES_MAX: usize = 256;
const MAX_OWNER_PAGES: usize = 32;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct NativeActivityKey(#[serde(serialize_with = "serialize_key")] Id);

fn serialize_key<S: serde::Serializer>(
    id: &Id,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    serializer.serialize_str(&hex::encode(id))
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeLogicalActivityKind {
    Payment,
    SplitPayment,
    Incoming,
    ReserveOnly,
    FeeContribution,
    CertifyOnlyContribution,
    Supply,
    Staking,
    Swap,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeActivityDirection {
    Sent,
    Received,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeLogicalActivityStatus {
    Preparing,
    Submitted,
    AwaitingConfirmation,
    Confirmed,
    RetiredUncollected,
    Refused,
    Unknown,
    Partial,
    Received,
    AvailableAtCut,
    Unavailable,
}

impl From<NativeOutgoingStatus> for NativeLogicalActivityStatus {
    fn from(value: NativeOutgoingStatus) -> Self {
        match value {
            NativeOutgoingStatus::PreparingPayment => Self::Preparing,
            NativeOutgoingStatus::Submitted => Self::Submitted,
            NativeOutgoingStatus::AwaitingConfirmation => Self::AwaitingConfirmation,
            NativeOutgoingStatus::Confirmed => Self::Confirmed,
            NativeOutgoingStatus::RetiredUncollected => Self::RetiredUncollected,
            NativeOutgoingStatus::Refused => Self::Refused,
            NativeOutgoingStatus::Unknown => Self::Unknown,
        }
    }
}

#[derive(Clone, Copy, Default, Serialize)]
pub struct NativeActivityDates {
    /// Authenticated local route-retention clock when the route recorded it.
    pub retained_at_local_unix: Option<u64>,
    /// Local time of this owner observation. Never an ordering input.
    pub observed_at_local_unix: Option<u64>,
    /// Independently checked inclusion/recipient receipt checkpoint.
    pub authenticated_height: Option<u64>,
    /// Signed consensus time of exact inclusion, when retained by the profile.
    pub authenticated_settlement_time: Option<cec_core::block_context::ConsensusTime>,
}

#[derive(Serialize)]
pub struct NativeActivityRow {
    pub key: NativeActivityKey,
    #[serde(skip)]
    pub batch_id: Option<Id>,
    pub direction: NativeActivityDirection,
    pub kind: NativeLogicalActivityKind,
    pub status: NativeLogicalActivityStatus,
    pub original_id: Option<String>,
    pub transaction_id: Option<String>,
    pub assets: Vec<String>,
    pub dates: NativeActivityDates,
}

#[derive(Serialize)]
pub struct NativeActivityRecipient {
    pub recipient_root: String,
    pub asset: String,
    pub amount: DisplayValue<Amount>,
    pub advisory_contact_name: Option<String>,
}

#[derive(Serialize)]
pub struct NativeActivityFunding {
    pub restricted_inputs: Vec<NativeActivityAmount>,
    pub principal: Vec<NativeActivityAmount>,
    pub change: Vec<NativeActivityAmount>,
}

#[derive(Serialize)]
pub struct NativeLogicalActivityFees {
    #[serde(skip)]
    owning_cut: Option<crate::pndr_api::FeeContext>,
    pub approved_cec: DisplayValue<Amount>,
    pub approved_quote_valid_until_local_unix: Option<u64>,
    pub collected: Option<NativeFeeCollection>,
    pub released_uncollected_at: Option<FeeCut>,
    pub funding_restriction: Option<DisplayValue<NativeActivityFunding>>,
    pub network_reserve_observed: bool,
    pub contribution_target_transaction: Option<String>,
    pub pndr_service_funding: PndrServiceFunding,
}

#[derive(Serialize)]
pub struct NativeActivityOutgoingDetail {
    #[serde(serialize_with = "serialize_key")]
    pub request_hash: Id,
    pub payment_request_id: Option<String>,
    pub recipients: Vec<NativeActivityRecipient>,
    pub retained_admission_policy: Option<WalletAdmissionPolicy>,
    pub fees: NativeLogicalActivityFees,
    pub initial_protection: InitialProtection,
    pub current_protection_health: Option<crate::pndr_api::ProtectionState>,
    pub confirmation: Option<NativeConfirmation>,
    pub observation: Option<NativeActivityCut>,
    pub freshness_at_acquisition: NativeActivityFreshness,
    pub historical_transport: Option<ResponseStatus>,
    pub proof_dispatched: bool,
    pub submitted: bool,
    pub submission_uncertain: bool,
    /// This names an existing passive read. It carries no Continue or Send grant.
    pub can_check_this_original: bool,
}

#[derive(Serialize)]
pub struct NativeActivitySplitPart {
    pub assigned_part: usize,
    pub original_id: String,
    #[serde(serialize_with = "serialize_optional_key")]
    pub request_hash: Option<Id>,
    pub state: NativeActivitySplitPartState,
    pub operation: Option<Box<NativeLogicalActivityDetail>>,
}

fn serialize_optional_key<S: serde::Serializer>(
    id: &Option<Id>,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    id.as_ref().map(hex::encode).serialize(serializer)
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeActivitySplitPartState {
    Unapproved,
    OriginalUnavailable,
    Observed,
}

#[derive(Serialize)]
pub struct NativeActivitySplitDetail {
    #[serde(skip)]
    batch_id: Id,
    pub parts: Vec<NativeActivitySplitPart>,
    /// Present only after collection and initial protection for every part.
    pub collected_fee_cec: Option<DisplayValue<Amount>>,
}

impl NativeActivitySplitDetail {
    /// Internal owning group bound to the exact Activity detail publication.
    pub fn batch_id(&self) -> Id {
        self.batch_id
    }
}

#[derive(Serialize)]
#[serde(tag = "kind", content = "evidence", rename_all = "snake_case")]
pub enum NativeActivityBody {
    Outgoing(NativeActivityOutgoingDetail),
    Split(NativeActivitySplitDetail),
    Incoming(NativeIncomingActivity),
    Unavailable(NativeActivityGap),
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeActivityGap {
    ExactOriginalUnavailable,
    RecipientEvidenceUnavailable,
    SupplyOwnerUnavailable,
    StakingOwnerUnavailable,
    SwapOwnerUnavailable,
}

#[derive(Serialize)]
pub struct NativeLogicalActivityDetail {
    pub row: NativeActivityRow,
    pub body: NativeActivityBody,
    pub annotation: DisplayValue<Option<ActivityAnnotation>>,
    pub follow_ups: Vec<NativeLogicalActivityDetail>,
    #[serde(skip)]
    annotation_key: Option<ActivityAnnotationKey>,
    #[serde(skip)]
    repeat_source: Option<crate::pndr_api::QuoteLeg>,
}

impl NativeLogicalActivityDetail {
    /// Availability of the explicit action from this native Activity view.
    /// The current receiving policy is resolved when the owner chooses Repeat.
    pub fn repeat_available(&self) -> bool {
        self.repeat_source.is_some()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeActivityStatusFilter {
    Pending,
    NeedsAttention,
    Confirmed,
    Received,
}

#[derive(Default, Serialize)]
pub struct NativeActivityFilter {
    pub search: String,
    pub direction: Option<NativeActivityDirection>,
    pub kind: Option<NativeLogicalActivityKind>,
    pub status: Option<NativeActivityStatusFilter>,
    pub account: Option<Id>,
    #[serde(serialize_with = "serialize_optional_context")]
    pub context: Option<AccountContext>,
    pub asset: Option<Id>,
    pub local_from_unix: Option<u64>,
    pub local_through_unix: Option<u64>,
}

fn serialize_optional_context<S: serde::Serializer>(
    context: &Option<AccountContext>,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    context
        .map(|c| [c.network, c.configuration, c.profile, c.genesis])
        .serialize(serializer)
}

/// Host-native handles. No renderer input can deserialize them into authority.
pub struct NativeActivityWindow(Id);
#[derive(Clone)]
pub struct NativeActivityCursor {
    window: Id,
    filter: Id,
    through: usize,
}

#[derive(Clone, Serialize)]
pub struct NativeActivityCoverage {
    pub checkpoint: Option<FeeCut>,
    pub may_have_more_owner_history: bool,
    pub traversal_limit_reached: bool,
    pub exact_originals_partial: bool,
    pub incoming_partial: bool,
    pub staking: NativeActivityGap,
    pub swaps: NativeActivityGap,
    pub supply: NativeActivityGap,
}

#[derive(Serialize)]
pub struct NativeLogicalActivityPage<'a> {
    #[serde(serialize_with = "serialize_key")]
    pub account: Id,
    #[serde(serialize_with = "super::fee_states::serialize_account_context")]
    pub context: AccountContext,
    pub coverage: &'a NativeActivityCoverage,
    pub rows: Vec<&'a NativeActivityRow>,
    #[serde(skip)]
    pub next: Option<NativeActivityCursor>,
}

struct ActivityData {
    id: Id,
    token: ViewToken,
    source: ActivitySource,
    client: Id,
    personal: Option<Arc<PersonalSelection>>,
    coverage: NativeActivityCoverage,
    owner: ActivityOwnerSnapshot,
    rows: Vec<NativeLogicalActivityDetail>,
    hide_amounts: bool,
    pending_export: Arc<Mutex<Option<export::PreparedExport>>>,
}

impl ActivityData {
    fn has_incoming_availability(&self) -> bool {
        self.rows.iter().any(|detail| {
            matches!(&detail.body, NativeActivityBody::Incoming(view) if view.availability_cut.is_some())
        })
    }

    fn refresh_incoming_availability(&mut self, current_chain_epoch: Option<u64>) {
        for detail in &mut self.rows {
            if let NativeActivityBody::Incoming(view) = &mut detail.body {
                view.refresh_availability(current_chain_epoch);
                detail.row.status = incoming_status(view);
            }
        }
    }
}

#[derive(Default)]
pub(super) struct ActivityWindows {
    data: Arc<Mutex<Option<ActivityData>>>,
    registered: Mutex<bool>,
}

impl ActivityWindows {
    pub(super) fn clear(&self) {
        if let Ok(mut data) = self.data.lock() {
            *data = None;
        }
    }

    fn register(&self, authority: &InteractiveAuthority) -> Result<()> {
        let mut registered = self.registered.lock().map_err(refused)?;
        if !*registered {
            let weak = Arc::downgrade(&self.data);
            authority
                .on_revoke(Arc::new(move || {
                    if let Some(data) = weak.upgrade() {
                        if let Ok(mut data) = data.lock() {
                            *data = None;
                        }
                    }
                }))
                .map_err(refused)?;
            *registered = true;
        }
        Ok(())
    }
}

fn matches_status(status: NativeLogicalActivityStatus, filter: NativeActivityStatusFilter) -> bool {
    use NativeLogicalActivityStatus as State;
    match filter {
        NativeActivityStatusFilter::Pending => matches!(
            status,
            State::Preparing | State::Submitted | State::AwaitingConfirmation
        ),
        NativeActivityStatusFilter::NeedsAttention => matches!(
            status,
            State::Unknown | State::Partial | State::Refused | State::Unavailable
        ),
        NativeActivityStatusFilter::Confirmed => status == State::Confirmed,
        NativeActivityStatusFilter::Received => {
            matches!(status, State::Received | State::AvailableAtCut)
        }
    }
}

fn contains_label(value: &str, query: &str) -> bool {
    value.to_lowercase().contains(query)
}

impl NativeLogicalActivityDetail {
    fn related(&self) -> impl Iterator<Item = &Self> {
        let parts = match &self.body {
            NativeActivityBody::Split(split) => split.parts.as_slice(),
            _ => &[],
        };
        parts
            .iter()
            .filter_map(|part| part.operation.as_deref())
            .chain(&self.follow_ups)
    }

    fn matches_text(&self, query: &str) -> bool {
        let row = &self.row;
        let matches_id = |id: &String| id.contains(query);
        row.original_id.as_ref().is_some_and(matches_id)
            || row.transaction_id.as_ref().is_some_and(matches_id)
            || row.assets.iter().any(matches_id)
            || (row
                .assets
                .iter()
                .any(|asset| asset == &hex::encode(cec_nam::note::NATIVE))
                && "cec".contains(query))
            || match &self.body {
                NativeActivityBody::Outgoing(outgoing) => {
                    hex::encode(outgoing.request_hash).contains(query)
                        || outgoing.payment_request_id.as_ref().is_some_and(matches_id)
                        || outgoing
                            .fees
                            .contribution_target_transaction
                            .as_ref()
                            .is_some_and(matches_id)
                        || outgoing.recipients.iter().any(|recipient| {
                            recipient
                                .advisory_contact_name
                                .as_ref()
                                .is_some_and(|name| contains_label(name, query))
                        })
                }
                NativeActivityBody::Split(split) => split
                    .parts
                    .iter()
                    .any(|part| part.original_id.contains(query)),
                _ => false,
            }
            || matches!(
                self.annotation.exact(),
                Some(Some(ActivityAnnotation::Present { text, .. }))
                    if text.friendly_label.as_ref().is_some_and(|label| contains_label(label, query))
            )
    }

    fn find(&self, key: NativeActivityKey) -> Option<&Self> {
        if self.row.key == key {
            Some(self)
        } else {
            self.related().find_map(|child| child.find(key))
        }
    }

    fn matches_filter(
        &self,
        filter: &NativeActivityFilter,
        query: &str,
        asset: Option<&str>,
    ) -> bool {
        let row = &self.row;
        let matches_row = filter.direction.is_none_or(|kind| kind == row.direction)
            && filter.kind.is_none_or(|kind| row.kind == kind)
            && filter
                .status
                .is_none_or(|status| matches_status(row.status, status))
            && asset.is_none_or(|asset| row.assets.iter().any(|value| value == asset))
            && filter.local_from_unix.is_none_or(|from| {
                row.dates
                    .retained_at_local_unix
                    .is_some_and(|date| date >= from)
            })
            && filter.local_through_unix.is_none_or(|through| {
                row.dates
                    .retained_at_local_unix
                    .is_some_and(|date| date <= through)
            })
            && (query.is_empty() || self.matches_text(query));
        matches_row
            || self
                .related()
                .any(|child| child.matches_filter(filter, query, asset))
    }
}

fn sort_recent_first(rows: &mut [NativeLogicalActivityDetail]) {
    rows.sort_by_key(|detail| {
        let row = &detail.row;
        (
            Reverse(row.dates.retained_at_local_unix),
            Reverse(row.dates.authenticated_height),
            row.key,
        )
    });
}

fn row_key(account: Id, domain: &[u8], original: &[u8]) -> NativeActivityKey {
    let mut hasher = Sha256::new();
    hasher.update(b"CEC-S01-activity-row-v1");
    hasher.update(account);
    hasher.update([domain.len() as u8]);
    hasher.update(domain);
    hasher.update(original);
    NativeActivityKey(hasher.finalize().into())
}

fn authored_status(
    dates: NativeActivityDates,
    view: &NativeOutgoingActivity,
) -> (NativeActivityDates, NativeLogicalActivityStatus) {
    (
        NativeActivityDates {
            observed_at_local_unix: view.observed_at,
            authenticated_height: view
                .confirmation
                .as_ref()
                .map(|confirmed| confirmed.inclusion.height),
            authenticated_settlement_time: view.authenticated_settlement_time,
            ..dates
        },
        view.status.into(),
    )
}

fn project_outgoing(
    account: &AccountRoute,
    source: ActivitySource,
    wallet: &NativeWallet,
    read: &ActivityRead,
    retained_at: Option<u64>,
    hide: bool,
    repeat_source: Option<crate::pndr_api::QuoteLeg>,
) -> Result<NativeLogicalActivityDetail> {
    let view = read.project(source, wallet, hide)?;
    let (kind, annotation_kind) = match view.kind {
        NativeOutgoingKind::Payment => (
            NativeLogicalActivityKind::Payment,
            ActivityAnnotationKind::Outgoing,
        ),
        NativeOutgoingKind::ReserveOnly => (
            NativeLogicalActivityKind::ReserveOnly,
            ActivityAnnotationKind::Outgoing,
        ),
        NativeOutgoingKind::FeeContribution => (
            NativeLogicalActivityKind::FeeContribution,
            ActivityAnnotationKind::FeeContribution,
        ),
        NativeOutgoingKind::CertifyOnlyContribution => (
            NativeLogicalActivityKind::CertifyOnlyContribution,
            ActivityAnnotationKind::FeeContribution,
        ),
    };
    let (payments, admission) = match read.operation()? {
        Command::Confirm { quote, .. } | Command::Reserve { quote, .. } => {
            (quote.payments(), quote.admission)
        }
        Command::Contribute { request, .. } => (Vec::new(), Some(request.admission)),
        _ => return Err(WalletError::Artifact),
    };
    let recipients: Vec<_> = payments
        .into_iter()
        .map(|payment| NativeActivityRecipient {
            recipient_root: payment.root_hex,
            asset: payment.asset_hex,
            amount: DisplayValue::project(
                cec_nam::amount::Atomic(u128::from(payment.amount)).into(),
                hide,
            ),
            advisory_contact_name: None,
        })
        .collect();
    let assets = if matches!(
        kind,
        NativeLogicalActivityKind::FeeContribution
            | NativeLogicalActivityKind::CertifyOnlyContribution
    ) {
        vec![hex::encode(cec_nam::note::NATIVE)]
    } else {
        recipients
            .iter()
            .map(|leg| leg.asset.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    };
    require(crate::pndr_api::hex_id(&view.original_id, 32))?;
    let mut original = hex::decode(&view.original_id).map_err(refused)?;
    original.extend_from_slice(&view.request_hash);
    let annotation_key = ActivityAnnotationKey::new(account, annotation_kind, &original)?;
    let (dates, status) = authored_status(
        NativeActivityDates {
            retained_at_local_unix: retained_at,
            ..Default::default()
        },
        &view,
    );
    let fees = view.fees;
    let funding_restriction = fees.funding_restriction.map(|funding| match funding {
        DisplayValue::Hidden => DisplayValue::Hidden,
        DisplayValue::Visible { value } => {
            let mut inputs = BTreeMap::<String, u128>::new();
            for input in value.inputs {
                *inputs.entry(input.asset_hex).or_default() += u128::from(input.amount);
            }
            let amounts = |rows: Vec<crate::pndr_api::FeeAmount>| {
                rows.into_iter()
                    .map(|row| NativeActivityAmount {
                        asset_hex: row.asset_hex,
                        amount: row.amount,
                    })
                    .collect()
            };
            DisplayValue::Visible {
                value: NativeActivityFunding {
                    restricted_inputs: inputs
                        .into_iter()
                        .map(|(asset_hex, amount)| NativeActivityAmount {
                            asset_hex,
                            amount: cec_nam::amount::Atomic(amount).into(),
                        })
                        .collect(),
                    principal: amounts(value.principal),
                    change: amounts(value.change),
                },
            }
        }
    });
    Ok(NativeLogicalActivityDetail {
        row: NativeActivityRow {
            key: row_key(source.account, b"outgoing", &original),
            batch_id: None,
            direction: NativeActivityDirection::Sent,
            kind,
            status,
            original_id: Some(view.original_id),
            transaction_id: view.transaction_id_hex,
            assets,
            dates,
        },
        body: NativeActivityBody::Outgoing(NativeActivityOutgoingDetail {
            request_hash: view.request_hash,
            payment_request_id: view.payment_request_id,
            recipients,
            retained_admission_policy: admission,
            fees: NativeLogicalActivityFees {
                owning_cut: fees.owning_cut,
                approved_cec: fees.approved_fee_cec,
                approved_quote_valid_until_local_unix: fees.approved_quote_valid_until,
                collected: fees.collection,
                released_uncollected_at: fees
                    .released_uncollected
                    .map(|release| release.checkpoint),
                funding_restriction,
                network_reserve_observed: fees.network_reserve.is_some(),
                contribution_target_transaction: fees.contribution_target_id_hex,
                pndr_service_funding: fees.pndr_service_funding,
            },
            initial_protection: view.initial_protection,
            current_protection_health: view.current_protection_health,
            confirmation: view.confirmation,
            observation: view.observation,
            freshness_at_acquisition: view.freshness,
            historical_transport: view.historical_transport,
            proof_dispatched: view.proof_dispatched,
            submitted: view.submitted,
            submission_uncertain: view.submission_uncertain,
            can_check_this_original: true,
        }),
        annotation: DisplayValue::project(None, hide),
        follow_ups: Vec::new(),
        annotation_key: Some(annotation_key),
        repeat_source,
    })
}

fn decode_id(value: &str) -> Option<Id> {
    hex::decode(value).ok()?.try_into().ok()
}

struct ActivityScope<'a> {
    wallet: &'a NativeWallet,
    session: &'a Session,
    account: &'a AccountRoute,
    client: &'a Arc<RuntimeClient>,
    token: ViewToken,
    source: ActivitySource,
    client_id: Id,
    hide: bool,
}

enum ActivityReader<'a> {
    Live,
    Retained(&'a mut NativeRetainedActivityRead),
}

impl ActivityReader<'_> {
    fn paging(
        &mut self,
        scope: &ActivityScope<'_>,
        after: Option<&str>,
    ) -> Result<PassiveActivityPage> {
        let result = match self {
            Self::Live => scope
                .client
                .passive_activity_page(after.map(str::to_owned), NATIVE_ACTIVITY_PAGE_MAX)
                .map_err(refused),
            Self::Retained(owner) => owner.activity_page(after, NATIVE_ACTIVITY_PAGE_MAX),
        }?;
        scope.source.check_owner(&result.context)?;
        Ok(result)
    }

    fn read_original(
        &mut self,
        scope: &ActivityScope<'_>,
        route: &OriginalCommandRoute,
        retained: crate::runtime_client::RetainedCommand,
        owner_indexed: bool,
    ) -> Result<ActivityRead> {
        match self {
            Self::Live => ActivityRead::read(route, scope.client, retained, owner_indexed),
            Self::Retained(owner) => {
                ActivityRead::read_with(route, scope.client, retained, owner_indexed, |retained| {
                    let observation = owner
                        .observe_original(route.local_request_id(), route.request_sha256_hex())?;
                    if let Some(observation) = &observation {
                        let TypedRuntimeCommand::ContactPayment { operation } = retained.command()
                        else {
                            return Err(WalletError::Artifact);
                        };
                        require(observation.valid_for_original(operation))?;
                    }
                    Ok(observation.map(Box::new))
                })
            }
        }
    }
}

struct ActivityOwnerSnapshot {
    keyring: PathBuf,
    selection: Id,
    cut: FeeCut,
    context: crate::pndr_api::PassiveOriginalContext,
    retained: bool,
}

impl ActivityOwnerSnapshot {
    fn check(&self) -> Result<()> {
        cec_abci::joint_head::check_retained_selection(&self.keyring, self.selection)
            .map_err(refused)
    }
}

struct CollectedActivities {
    rows: Vec<NativeLogicalActivityDetail>,
    coverage: NativeActivityCoverage,
    owner: ActivityOwnerSnapshot,
}

struct OutgoingReference {
    expected: Option<Id>,
    kind: Option<PassiveActivityKind>,
    owner_indexed: bool,
}

impl NativeNetwork {
    fn logical_activity_scope<'a>(
        &self,
        wallet: &'a NativeWallet,
        session: &'a Session,
        account: &'a AccountRoute,
        client: &'a Arc<RuntimeClient>,
    ) -> Result<ActivityScope<'a>> {
        wallet.check_account_capability_scope()?;
        self.require_writable()?;
        let (token, source) = self.activity_binding(wallet, session, account, client)?;
        Ok(ActivityScope {
            wallet,
            session,
            account,
            client,
            token,
            source,
            client_id: client.managed_identity().map_err(refused)?,
            hide: self.state.hide_amounts,
        })
    }

    /// Acquire one passive page and hydrate its bounded logical operations.
    /// Subsequent render/filter/detail calls reuse this captured window.
    pub fn acquire_logical_activity(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        client: &Arc<RuntimeClient>,
        personal: Option<&PersonalRecords>,
    ) -> Result<NativeActivityWindow> {
        let scope = self.logical_activity_scope(wallet, session, account, client)?;
        let collected = self.collect_activities(&scope, &mut ActivityReader::Live)?;
        self.install_activity_window(scope, personal, collected)
    }

    /// Use the same projection over independently authenticated stopped owner
    /// files and retained checkpoints. Fresh recipient availability requires
    /// the live owner.
    pub fn acquire_retained_activity(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        client: &Arc<RuntimeClient>,
        personal: Option<&PersonalRecords>,
        owner: &NativeRetainedActivityOwner<'_>,
    ) -> Result<NativeActivityWindow> {
        let scope = self.logical_activity_scope(wallet, session, account, client)?;
        owner.check_scope(wallet, session)?;
        let collected = owner.with_read(|reader| {
            self.collect_activities(&scope, &mut ActivityReader::Retained(reader))
        })?;
        self.install_activity_window(scope, personal, collected)
    }

    fn collect_activities(
        &self,
        scope: &ActivityScope<'_>,
        reader: &mut ActivityReader<'_>,
    ) -> Result<CollectedActivities> {
        let retained = matches!(reader, ActivityReader::Retained(_));
        let mut page = reader.paging(scope, None)?;
        let owner = ActivityOwnerSnapshot {
            keyring: scope.wallet.selected(scope.session)?.financial_keyring(),
            selection: page.private_selection,
            cut: page.observation.clone(),
            context: page.context.clone(),
            retained,
        };
        let mut originals = BTreeMap::new();
        let mut incoming = BTreeSet::new();
        // Collect the bounded roster before hydration and ordering. Its
        // command/nullifier cursor is an index order, never a display order.
        for index in 0..MAX_OWNER_PAGES {
            require(
                page.private_selection == owner.selection
                    && page.observation == owner.cut
                    && page.context == owner.context,
            )?;
            for item in std::mem::take(&mut page.items) {
                match item {
                    PassiveActivityItem::Outgoing {
                        command_id,
                        request_hash,
                        kind,
                    } => {
                        require(
                            originals
                                .insert(
                                    command_id,
                                    OutgoingReference {
                                        expected: request_hash,
                                        kind: Some(kind),
                                        owner_indexed: true,
                                    },
                                )
                                .is_none(),
                        )?;
                    }
                    PassiveActivityItem::Incoming { tx_id_hex } => {
                        incoming.insert(tx_id_hex);
                    }
                }
            }
            let Some(after) = page.next_after.as_deref() else {
                break;
            };
            if index + 1 == MAX_OWNER_PAGES {
                break;
            }
            page = reader.paging(scope, Some(after))?;
        }
        let bounded = page.next_after.is_some();
        let mut coverage = NativeActivityCoverage {
            checkpoint: Some(owner.cut.clone()),
            may_have_more_owner_history: bounded,
            traversal_limit_reached: bounded,
            exact_originals_partial: false,
            incoming_partial: retained,
            staking: NativeActivityGap::StakingOwnerUnavailable,
            swaps: NativeActivityGap::SwapOwnerUnavailable,
            supply: NativeActivityGap::SupplyOwnerUnavailable,
        };
        let mut rows = Vec::new();
        if !retained {
            for tx_id in incoming {
                let view = self.observe_selected_incoming_activity(
                    scope.wallet,
                    scope.session,
                    scope.account,
                    scope.client,
                    &tx_id,
                    Some((owner.selection, &owner.cut)),
                );
                match view {
                    Ok(view) if !view.outputs.is_empty() => {
                        rows.push(project_incoming(scope, view)?)
                    }
                    Ok(_) | Err(WalletError::UnknownOperation) => coverage.incoming_partial = true,
                    Err(error) => return Err(error),
                }
            }
        }
        // The protected client can retain an exact intent before owner
        // admission. One bounded census covers those local originals.
        let (ids, complete) = scope
            .client
            .activity_local_original_ids()
            .map_err(refused)?;
        coverage.exact_originals_partial |= !complete;
        for id in ids {
            originals.entry(id).or_insert(OutgoingReference {
                expected: None,
                kind: None,
                owner_indexed: false,
            });
        }
        let batch_records = self.activity_batch_records(&scope.token, scope.source.account)?;
        for record in batch_records {
            let assignments = record
                .parts
                .iter()
                .enumerate()
                .map(|(index, part)| {
                    let id = record.child_id(index).ok_or(WalletError::Artifact)?;
                    Ok((index, id, part.request_hash))
                })
                .collect::<Result<Vec<_>>>()?;
            let mut parts = Vec::new();
            for (index, id, request_hash) in assignments {
                let owner_reference = originals.remove(&id);
                let operation = if let Some(request) = request_hash {
                    let reference = OutgoingReference {
                        expected: Some(request),
                        kind: Some(PassiveActivityKind::Payment),
                        owner_indexed: owner_reference
                            .as_ref()
                            .is_some_and(|owner| owner.owner_indexed),
                    };
                    require(
                        owner_reference
                            .is_none_or(|owner| owner.expected.is_none_or(|hash| hash == request)),
                    )?;
                    let operation = self.logical_original(
                        scope,
                        reader,
                        &owner,
                        &id,
                        &reference,
                        Some((record, index)),
                    )?;
                    coverage.exact_originals_partial |= operation.is_none();
                    operation.map(Box::new)
                } else {
                    // A failed association has no group grant. Keep any
                    // independently authenticated original visible separately.
                    if let Some(reference) = owner_reference {
                        originals.insert(id.clone(), reference);
                        coverage.exact_originals_partial = true;
                    }
                    None
                };
                parts.push(NativeActivitySplitPart {
                    assigned_part: index + 1,
                    original_id: id,
                    request_hash,
                    state: match (request_hash, operation.is_some()) {
                        (None, _) => NativeActivitySplitPartState::Unapproved,
                        (Some(_), false) => NativeActivitySplitPartState::OriginalUnavailable,
                        (Some(_), true) => NativeActivitySplitPartState::Observed,
                    },
                    operation,
                });
            }
            rows.push(project_split(scope, record.id, parts)?);
        }
        for (id, reference) in originals {
            let detail = self.logical_original(scope, reader, &owner, &id, &reference, None)?;
            match detail {
                Some(detail) => rows.push(detail),
                None if reference.owner_indexed => {
                    coverage.exact_originals_partial = true;
                    rows.push(unavailable_outgoing(scope, id.clone(), reference.kind)?);
                }
                None => {
                    coverage.exact_originals_partial = true;
                    continue;
                }
            }
        }
        attach_fee_followups(&mut rows);
        coverage.exact_originals_partial |= rows
            .iter()
            .any(NativeLogicalActivityDetail::outgoing_unavailable);
        if coverage.exact_originals_partial || coverage.traversal_limit_reached {
            for row in &mut rows {
                row.repeat_source = None;
            }
        }
        sort_recent_first(&mut rows);
        Ok(CollectedActivities {
            rows,
            coverage,
            owner,
        })
    }

    fn logical_original(
        &self,
        scope: &ActivityScope<'_>,
        reader: &mut ActivityReader<'_>,
        owner: &ActivityOwnerSnapshot,
        id: &str,
        reference: &OutgoingReference,
        batch: Option<(&crate::protected_setup::network_store::BatchRecord, usize)>,
    ) -> Result<Option<NativeLogicalActivityDetail>> {
        if matches!(
            reference.kind,
            Some(PassiveActivityKind::Supply | PassiveActivityKind::Swap)
        ) {
            return unavailable_outgoing(scope, id.to_owned(), reference.kind).map(Some);
        }
        let opened = self.open_activity_original(
            scope.wallet,
            scope.session,
            scope.account,
            scope.client,
            id,
        );
        let Some((route, command)) = (match opened {
            Err(error) => {
                if let Some(expected) = batch.and(reference.expected) {
                    if scope
                        .client
                        .batch_original_incomplete(id, expected)
                        .map_err(refused)?
                    {
                        return Ok(None);
                    }
                }
                return Err(error);
            }
            Ok(opened) => opened,
        }) else {
            return Ok(None);
        };
        require(
            reference
                .expected
                .is_none_or(|hash| hex::encode(hash) == route.request_sha256_hex()),
        )?;
        if let Some((batch, index)) = batch {
            Self::check_activity_batch_child(batch, index, &command)?;
        }
        let kind = match command.command() {
            TypedRuntimeCommand::ContactPayment {
                operation: Command::Confirm { .. },
            } => PassiveActivityKind::Payment,
            TypedRuntimeCommand::ContactPayment {
                operation: Command::Reserve { .. },
            } => PassiveActivityKind::ReserveOnly,
            TypedRuntimeCommand::ContactPayment {
                operation: Command::Contribute { request, .. },
            } if request.certify_only => PassiveActivityKind::CertifyOnlyContribution,
            TypedRuntimeCommand::ContactPayment {
                operation: Command::Contribute { .. },
            } => PassiveActivityKind::FeeContribution,
            _ if reference.kind.is_none() => return Ok(None),
            _ => return Err(WalletError::Artifact),
        };
        require(reference.kind.is_none_or(|expected| kind == expected))?;
        let retained_at = route.retained_at_unix();
        let read = reader.read_original(scope, &route, command, reference.owner_indexed)?;
        require(read.matches_snapshot(owner.selection, &owner.cut))?;
        let repeat_source = if !scope.hide
            && batch.is_none()
            && reference.owner_indexed
            && reference.expected.is_some()
            && reference.kind == Some(PassiveActivityKind::Payment)
        {
            read.repeat_payment()
        } else {
            None
        };
        project_outgoing(
            scope.account,
            scope.source,
            scope.wallet,
            &read,
            retained_at,
            scope.hide,
            repeat_source,
        )
        .map(Some)
    }

    fn install_activity_window(
        &self,
        scope: ActivityScope<'_>,
        personal: Option<&PersonalRecords>,
        mut collected: CollectedActivities,
    ) -> Result<NativeActivityWindow> {
        self.logical_activity.register(&scope.wallet.authority)?;
        let _current = crate::protected_setup::current_read_lease(&scope.wallet.directory)?;
        let store = personal
            .map(|records| {
                scope
                    .wallet
                    .checked_activity_personal_store(scope.session, records)
            })
            .transpose()?;
        let captured = if let Some(store) = store {
            let mut keys = Vec::new();
            for row in &collected.rows {
                row.collect_annotation_keys(&mut keys);
            }
            let personal = activity_annotations::activity_annotations(store, scope.account, &keys)?;
            let mut annotations = personal.annotations;
            for row in &mut collected.rows {
                row.apply_personal(&mut annotations, &personal.contact_names, scope.hide);
            }
            Some(Arc::new(personal.selection))
        } else {
            None
        };
        let id = random()?;
        scope.account.check_wallet(scope.wallet, scope.session)?;
        scope
            .wallet
            .check_managed_client(scope.session, scope.client)?;
        let publish = || {
            self.publish_activity(&scope.token, |_| {
                collected.owner.check()?;
                let mut current = self.logical_activity.data.lock().map_err(refused)?;
                *current = Some(ActivityData {
                    id,
                    token: scope.token.clone(),
                    source: scope.source,
                    client: scope.client_id,
                    personal: captured.clone(),
                    coverage: collected.coverage,
                    owner: collected.owner,
                    rows: collected.rows,
                    hide_amounts: scope.hide,
                    pending_export: Arc::default(),
                });
                Ok(NativeActivityWindow(id))
            })?
        };
        match (store, &captured) {
            (Some(store), Some(selection)) => {
                store.publish_activity_snapshot(selection, publish)?
            }
            (None, None) => publish(),
            _ => Err(WalletError::RecoveryGuarded),
        }
    }
}

impl NativeLogicalActivityDetail {
    fn outgoing_unavailable(&self) -> bool {
        match &self.body {
            NativeActivityBody::Outgoing(outgoing) => {
                outgoing.freshness_at_acquisition == NativeActivityFreshness::Unavailable
            }
            NativeActivityBody::Unavailable(_) => true,
            _ => self.related().any(Self::outgoing_unavailable),
        }
    }

    fn collect_annotation_keys(&self, keys: &mut Vec<ActivityAnnotationKey>) {
        keys.extend(self.annotation_key);
        for related in self.related() {
            related.collect_annotation_keys(keys);
        }
    }

    fn apply_personal(
        &mut self,
        annotations: &mut BTreeMap<ActivityAnnotationKey, ActivityAnnotation>,
        contacts: &BTreeMap<Id, String>,
        hide: bool,
    ) {
        self.annotation = DisplayValue::project(
            self.annotation_key.and_then(|key| annotations.remove(&key)),
            hide,
        );
        match &mut self.body {
            NativeActivityBody::Outgoing(outgoing) if !hide => {
                for recipient in &mut outgoing.recipients {
                    recipient.advisory_contact_name = decode_id(&recipient.recipient_root)
                        .and_then(|root| contacts.get(&root))
                        .cloned();
                }
            }
            NativeActivityBody::Split(split) => {
                for part in &mut split.parts {
                    if let Some(operation) = &mut part.operation {
                        operation.apply_personal(annotations, contacts, hide);
                    }
                }
            }
            _ => {}
        }
        for child in &mut self.follow_ups {
            child.apply_personal(annotations, contacts, hide);
        }
    }
}

fn unavailable_outgoing(
    scope: &ActivityScope<'_>,
    id: String,
    kind: Option<PassiveActivityKind>,
) -> Result<NativeLogicalActivityDetail> {
    let (kind, gap) = match kind {
        Some(PassiveActivityKind::Supply) => (
            NativeLogicalActivityKind::Supply,
            NativeActivityGap::SupplyOwnerUnavailable,
        ),
        Some(PassiveActivityKind::Swap) => (
            NativeLogicalActivityKind::Swap,
            NativeActivityGap::SwapOwnerUnavailable,
        ),
        Some(PassiveActivityKind::ReserveOnly) => (
            NativeLogicalActivityKind::ReserveOnly,
            NativeActivityGap::ExactOriginalUnavailable,
        ),
        Some(PassiveActivityKind::FeeContribution) => (
            NativeLogicalActivityKind::FeeContribution,
            NativeActivityGap::ExactOriginalUnavailable,
        ),
        Some(PassiveActivityKind::CertifyOnlyContribution) => (
            NativeLogicalActivityKind::CertifyOnlyContribution,
            NativeActivityGap::ExactOriginalUnavailable,
        ),
        _ => (
            NativeLogicalActivityKind::Payment,
            NativeActivityGap::ExactOriginalUnavailable,
        ),
    };
    require(crate::pndr_api::hex_id(&id, 32))?;
    Ok(NativeLogicalActivityDetail {
        row: NativeActivityRow {
            key: row_key(scope.source.account, b"unavailable", id.as_bytes()),
            batch_id: None,
            direction: NativeActivityDirection::Sent,
            kind,
            status: NativeLogicalActivityStatus::Unavailable,
            original_id: Some(id),
            transaction_id: None,
            assets: Vec::new(),
            dates: NativeActivityDates::default(),
        },
        body: NativeActivityBody::Unavailable(gap),
        annotation: DisplayValue::project(None, scope.hide),
        follow_ups: Vec::new(),
        annotation_key: None,
        repeat_source: None,
    })
}

fn incoming_status(view: &NativeIncomingActivity) -> NativeLogicalActivityStatus {
    if view.availability_cut.is_some()
        && view
            .outputs
            .iter()
            .all(|output| output.status == NativeIncomingStatus::Available)
    {
        NativeLogicalActivityStatus::AvailableAtCut
    } else {
        NativeLogicalActivityStatus::Received
    }
}

fn project_incoming(
    scope: &ActivityScope<'_>,
    view: NativeIncomingActivity,
) -> Result<NativeLogicalActivityDetail> {
    let id = decode_id(&view.transaction_id_hex).ok_or(WalletError::Artifact)?;
    let assets = view
        .outputs
        .iter()
        .map(|output| hex::encode(output.asset))
        .collect::<BTreeSet<_>>();
    let authenticated_height = view
        .outputs
        .iter()
        .map(|output| output.received_height)
        .max();
    Ok(NativeLogicalActivityDetail {
        row: NativeActivityRow {
            key: row_key(scope.source.account, b"incoming", &id),
            batch_id: None,
            direction: NativeActivityDirection::Received,
            kind: NativeLogicalActivityKind::Incoming,
            status: incoming_status(&view),
            original_id: None,
            transaction_id: Some(view.transaction_id_hex.clone()),
            assets: assets.into_iter().collect(),
            dates: NativeActivityDates {
                authenticated_height,
                ..Default::default()
            },
        },
        body: NativeActivityBody::Incoming(view),
        annotation: DisplayValue::project(None, scope.hide),
        follow_ups: Vec::new(),
        annotation_key: Some(ActivityAnnotationKey::new(
            scope.account,
            ActivityAnnotationKind::Incoming,
            &id,
        )?),
        repeat_source: None,
    })
}

fn project_split(
    scope: &ActivityScope<'_>,
    id: Id,
    parts: Vec<NativeActivitySplitPart>,
) -> Result<NativeLogicalActivityDetail> {
    let operations: Vec<_> = parts
        .iter()
        .filter_map(|part| part.operation.as_deref())
        .collect();
    let dates = NativeActivityDates {
        retained_at_local_unix: operations
            .iter()
            .filter_map(|child| child.row.dates.retained_at_local_unix)
            .min(),
        ..Default::default()
    };
    let assets = operations
        .iter()
        .flat_map(|child| child.row.assets.iter().cloned())
        .collect::<BTreeSet<_>>();
    let confirmed = operations.len() == parts.len()
        && operations.iter().all(|child| {
            child.row.status == NativeLogicalActivityStatus::Confirmed
                && matches!(&child.body, NativeActivityBody::Outgoing(detail)
                if detail.initial_protection == InitialProtection::Established)
        });
    let collected_fee_cec = if confirmed {
        let mut total = 0_u128;
        let mut all_collected = true;
        let mut accounting_cut = None;
        for child in operations {
            let NativeActivityBody::Outgoing(outgoing) = &child.body else {
                return Err(WalletError::Artifact);
            };
            if let Some(cut) = outgoing.fees.owning_cut.as_ref() {
                all_collected &= *accounting_cut.get_or_insert(cut) == cut;
            } else {
                all_collected = false;
            }
            match &outgoing.fees.collected {
                Some(fee) => {
                    if let Some(amount) = fee.fee_cec.exact() {
                        total = total
                            .checked_add(amount.atomic().0)
                            .ok_or(WalletError::Limit)?;
                    } else {
                        require(scope.hide)?;
                    }
                }
                None => all_collected = false,
            }
        }
        all_collected
            .then(|| DisplayValue::project(cec_nam::amount::Atomic(total).into(), scope.hide))
    } else {
        None
    };
    Ok(NativeLogicalActivityDetail {
        row: NativeActivityRow {
            key: row_key(scope.source.account, b"split", &id),
            batch_id: Some(id),
            direction: NativeActivityDirection::Sent,
            kind: if parts.len() == 1 {
                NativeLogicalActivityKind::Payment
            } else {
                NativeLogicalActivityKind::SplitPayment
            },
            status: if confirmed {
                NativeLogicalActivityStatus::Confirmed
            } else {
                NativeLogicalActivityStatus::Partial
            },
            original_id: None,
            transaction_id: None,
            assets: assets.into_iter().collect(),
            dates,
        },
        body: NativeActivityBody::Split(NativeActivitySplitDetail {
            batch_id: id,
            parts,
            collected_fee_cec,
        }),
        annotation: DisplayValue::project(None, scope.hide),
        follow_ups: Vec::new(),
        annotation_key: Some(ActivityAnnotationKey::new(
            scope.account,
            ActivityAnnotationKind::Split,
            &id,
        )?),
        repeat_source: None,
    })
}

fn candidate_targets(
    row: &NativeLogicalActivityDetail,
    targets: &mut BTreeMap<String, (u8, Option<NativeActivityKey>)>,
) {
    let priority = match row.row.kind {
        NativeLogicalActivityKind::Payment => 2,
        NativeLogicalActivityKind::ReserveOnly => 1,
        _ => 0,
    };
    if let Some(tx) = row.row.transaction_id.as_ref().filter(|_| priority > 0) {
        targets
            .entry(tx.clone())
            .and_modify(|(rank, key)| {
                if priority > *rank {
                    *rank = priority;
                    *key = Some(row.row.key);
                } else if priority == *rank {
                    *key = None;
                }
            })
            .or_insert((priority, Some(row.row.key)));
    }
    for child in row.related() {
        candidate_targets(child, targets);
    }
}

fn attach_fee_followups(rows: &mut Vec<NativeLogicalActivityDetail>) {
    let mut targets = BTreeMap::new();
    for row in rows.iter() {
        candidate_targets(row, &mut targets);
    }
    let mut fees = BTreeMap::<NativeActivityKey, Vec<NativeLogicalActivityDetail>>::new();
    let mut main = Vec::new();
    for row in std::mem::take(rows) {
        let target = match &row.body {
            NativeActivityBody::Outgoing(detail) => {
                detail.fees.contribution_target_transaction.as_ref()
            }
            _ => None,
        };
        if let Some(key) = target
            .and_then(|id| targets.get(id))
            .and_then(|(_, key)| *key)
        {
            fees.entry(key).or_default().push(row);
        } else {
            main.push(row);
        }
    }
    for row in &mut main {
        join_fee_followups(row, &mut fees);
    }
    *rows = main;
}

fn join_fee_followups(
    row: &mut NativeLogicalActivityDetail,
    fees: &mut BTreeMap<NativeActivityKey, Vec<NativeLogicalActivityDetail>>,
) {
    if let Some(followups) = fees.remove(&row.row.key) {
        row.follow_ups = followups;
        sort_recent_first(&mut row.follow_ups);
    }
    if let NativeActivityBody::Split(split) = &mut row.body {
        for child in split
            .parts
            .iter_mut()
            .filter_map(|part| part.operation.as_deref_mut())
        {
            join_fee_followups(child, fees);
        }
    }
}

fn query_page<'a>(
    details: &'a [NativeLogicalActivityDetail],
    window: Id,
    filter: &NativeActivityFilter,
    limit: u16,
    cursor: Option<&NativeActivityCursor>,
) -> Result<(Vec<&'a NativeActivityRow>, Option<NativeActivityCursor>)> {
    if limit == 0
        || limit > NATIVE_ACTIVITY_PAGE_MAX
        || filter.search.len() > SEARCH_BYTES_MAX
        || filter.search.chars().any(char::is_control)
        || matches!((filter.local_from_unix, filter.local_through_unix), (Some(from), Some(through)) if from > through)
    {
        return Err(WalletError::Request);
    }
    let query = filter.search.trim().to_lowercase();
    let asset = filter.asset.map(hex::encode);
    let filter_id = hash(&encode(filter)?);
    let offset = if let Some(cursor) = cursor {
        require(cursor.window == window && cursor.filter == filter_id)?;
        cursor.through
    } else {
        0
    };
    let limit = usize::from(limit);
    let mut rows = details
        .iter()
        .filter(|row| row.matches_filter(filter, &query, asset.as_deref()))
        .skip(offset)
        .take(limit + 1)
        .map(|row| &row.row)
        .collect::<Vec<_>>();
    let next = (rows.len() > limit).then(|| {
        rows.pop();
        NativeActivityCursor {
            window,
            filter: filter_id,
            through: offset + limit,
        }
    });
    Ok((rows, next))
}

fn with_activity_personal_scope<T>(
    wallet: &NativeWallet,
    session: &Session,
    selection: Option<Arc<PersonalSelection>>,
    personal: Option<&PersonalRecords>,
    publish: impl FnOnce() -> Result<T>,
) -> Result<T> {
    match (selection, personal) {
        (Some(selection), Some(personal)) => {
            let store = wallet.checked_activity_personal_store(session, personal)?;
            store.publish_activity_snapshot(&selection, publish)?
        }
        (None, None) => publish(),
        _ => Err(WalletError::RecoveryGuarded),
    }
}

impl NativeNetwork {
    fn activity_cached_binding(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        client: &RuntimeClient,
        window: &NativeActivityWindow,
    ) -> Result<(ViewToken, Option<Arc<PersonalSelection>>)> {
        wallet.check_account_capability_scope()?;
        account.check_wallet(wallet, session)?;
        wallet.check_managed_client(session, client)?;
        let (authority, _) = self.native()?;
        let (selected_wallet, owner, context) = wallet.ordinary_balance_source(session)?;
        require(Arc::ptr_eq(authority, &wallet.authority) && account.identity.owner == owner)?;
        let account_id = account.digest()?;
        let client_id = client.managed_identity().map_err(refused)?;
        let data = self.logical_activity.data.lock().map_err(refused)?;
        let data = data.as_ref().ok_or(WalletError::RecoveryGuarded)?;
        require(
            data.id == window.0
                && data.source.account == account_id
                && data.source.wallet == selected_wallet
                && data.source.context == context
                && data.client == client_id,
        )?;
        self.ordinary_balance_cached(&data.token)?;
        Ok((data.token.clone(), data.personal.clone()))
    }

    fn with_activity_window<T>(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        client: &RuntimeClient,
        personal: Option<&PersonalRecords>,
        window: &NativeActivityWindow,
        present: impl FnOnce(&ActivityData) -> Result<T>,
    ) -> Result<T> {
        let _current = crate::protected_setup::current_read_lease(&wallet.directory)?;
        let (token, selection) =
            self.activity_cached_binding(wallet, session, account, client, window)?;
        let publish = || {
            self.publish_activity(&token, |_| {
                let mut data = self.logical_activity.data.lock().map_err(refused)?;
                let data = data.as_mut().ok_or(WalletError::RecoveryGuarded)?;
                require(data.id == window.0)?;
                if !data.has_incoming_availability() {
                    data.owner.check()?;
                    return present(data);
                }
                // Reuse the acquired outputs, but requalify the owning cut
                // and eligibility lifetime on each publication. A busy head
                // or replaced trust can still leave an authenticated receipt.
                let owner = &data.owner;
                let head = cec_abci::joint_head::lease_retained_publication(
                    &owner.keyring,
                    owner.selection,
                )
                .ok();
                if head.is_none() {
                    owner.check()?;
                }
                let current_epoch = if head.is_some() && !wallet.runtime_is_finished() {
                    let current = wallet
                        .authority
                        .chain_trust()
                        .map_err(refused)?
                        .as_ref()
                        .map(|chain| chain.check_owner_payment_cut(&owner.context, &owner.cut))
                        .transpose()
                        .map_err(refused)?
                        .unwrap_or(false);
                    if current {
                        wallet.authority.chain_epoch().ok()
                    } else {
                        None
                    }
                } else {
                    None
                };
                data.refresh_incoming_availability(current_epoch);
                present(data)
            })?
        };
        with_activity_personal_scope(wallet, session, selection, personal, publish)
    }

    /// Hold Home's CURRENT, grant, selection and Activity fences until
    /// publication. The callback must avoid reentering native authority.
    pub(super) fn publish_home_activity<T>(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        expected_grants: local_apps::LocalAppGrantRevision,
        activity: presentation::ActivityPresentation<'_>,
        present: impl FnOnce(
            presentation::RecentActivityPage,
            presentation::VerifiedAttention,
        ) -> Result<T>,
    ) -> Result<T> {
        use presentation::{
            RecentActivityFreshness, RecentActivityPage, RecentActivityRow, RecentActivitySource,
            VerifiedAttention,
        };
        const HOME_ACTIVITY_LIMIT: usize = 5;
        let _current = crate::protected_setup::current_read_lease(&wallet.directory)?;
        let (token, personal_selection) = self.activity_cached_binding(
            wallet,
            session,
            account,
            activity.client,
            activity.window,
        )?;
        let protection = activity
            .protection
            .and_then(crate::native_protection::NativeProtectionDisplay::home_attention);
        if let Some(protection) = protection {
            self.ordinary_balance_cached(&protection.token)?;
        }
        let publish = || {
            self.ordinary_balance_cached(&token)?;
            let (authority, attached) = self.native()?;
            let render = || {
                self.with_presentation_selection(account, |grants| {
                    require(grants == expected_grants)?;
                    let mut data = self.logical_activity.data.lock().map_err(refused)?;
                    let data = data.as_mut().ok_or(WalletError::RecoveryGuarded)?;
                    require(data.id == activity.window.0)?;
                    let owner = &data.owner;
                    require(!owner.retained || wallet.runtime_is_finished())?;
                    let _owner_publication = cec_abci::joint_head::lease_retained_publication(
                        &owner.keyring,
                        owner.selection,
                    )
                    .map_err(refused)?;
                    let current = authority
                        .chain_trust()
                        .map_err(refused)?
                        .as_ref()
                        .map(|chain| {
                            chain.check_presentation_activity_cut(&owner.context, &owner.cut)
                        })
                        .transpose()
                        .map_err(refused)?
                        .unwrap_or(false);
                    if data.has_incoming_availability() {
                        let current_epoch = if current && !wallet.runtime_is_finished() {
                            authority.chain_epoch().ok()
                        } else {
                            None
                        };
                        data.refresh_incoming_availability(current_epoch);
                    }
                    let owner = &data.owner;
                    let page = RecentActivityPage {
                        source: if owner.retained {
                            RecentActivitySource::StoppedRetainedOwner
                        } else {
                            RecentActivitySource::ManagedOwner
                        },
                        freshness: if current {
                            RecentActivityFreshness::MatchedNativeCutAtPublication
                        } else {
                            RecentActivityFreshness::LastVerifiedOwnerCut
                        },
                        coverage: data.coverage.clone(),
                        rows: data
                            .rows
                            .iter()
                            .take(HOME_ACTIVITY_LIMIT)
                            .map(|detail| RecentActivityRow::from(&detail.row))
                            .collect(),
                        more_in_window: data.rows.len() > HOME_ACTIVITY_LIMIT,
                    };
                    let attention = match protection {
                        Some(protection) => {
                            require(
                                current
                                    && !owner.retained
                                    && !wallet.runtime_is_finished()
                                    && protection.is_latest_reply()
                                    && protection.account == data.source.account
                                    && protection.context == data.source.context
                                    && protection.client == data.client
                                    && protection.native_head == owner.selection
                                    && protection.public_height == owner.cut.height
                                    && protection.chain_epoch == authority.chain_epoch().ok(),
                            )?;
                            let mut original = hex::decode(&protection.request.original_command_id)
                                .map_err(refused)?;
                            original.extend_from_slice(
                                &hex::decode(&protection.request.original_request_sha256_hex)
                                    .map_err(refused)?,
                            );
                            VerifiedAttention::original_protection_assurance_elapsed(row_key(
                                data.source.account,
                                b"outgoing",
                                &original,
                            ))
                        }
                        None => VerifiedAttention::unavailable(),
                    };
                    present(page, attention)
                })
            };
            match protection {
                Some(protection) => authority.publish_session_with_protection_ticket(
                    attached,
                    &protection.request,
                    render,
                ),
                None => authority.publish_session(attached, render),
            }
            .map_err(refused)?
        };
        with_activity_personal_scope(
            wallet,
            session,
            personal_selection,
            activity.personal,
            publish,
        )
    }

    /// Render one recent-first page from the captured window. The callback must
    /// not reenter native authority. A cursor belongs to this filter and window.
    pub fn publish_logical_activity_page<T>(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        client: &RuntimeClient,
        personal: Option<&PersonalRecords>,
        window: &NativeActivityWindow,
        filter: &NativeActivityFilter,
        limit: u16,
        cursor: Option<&NativeActivityCursor>,
        present: impl FnOnce(NativeLogicalActivityPage<'_>) -> T,
    ) -> Result<T> {
        self.with_activity_window(wallet, session, account, client, personal, window, |data| {
            require(
                filter.account.is_none_or(|id| id == data.source.account)
                    && filter
                        .context
                        .is_none_or(|context| context == data.source.context),
            )?;
            let (rows, next) = query_page(&data.rows, window.0, filter, limit, cursor)?;
            Ok(present(NativeLogicalActivityPage {
                account: data.source.account,
                context: data.source.context,
                coverage: &data.coverage,
                rows,
                next,
            }))
        })
    }

    /// Resolve the exact logical key from this captured window. Children can
    /// also be opened by the key presented in the parent detail.
    pub fn publish_logical_activity_detail<T>(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        client: &RuntimeClient,
        personal: Option<&PersonalRecords>,
        window: &NativeActivityWindow,
        key: &NativeActivityKey,
        present: impl FnOnce(&NativeLogicalActivityDetail) -> T,
    ) -> Result<T> {
        self.with_activity_window(wallet, session, account, client, personal, window, |data| {
            let detail = data
                .rows
                .iter()
                .find_map(|row| row.find(*key))
                .ok_or(WalletError::UnknownOperation)?;
            Ok(present(detail))
        })
    }

    /// Explicit metadata-only CAS. Retry the same edit and request identity
    /// with a fresh authenticated window if the reply was lost.
    pub fn edit_activity_annotation(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        client: &RuntimeClient,
        personal: &PersonalRecords,
        window: &NativeActivityWindow,
        key: &NativeActivityKey,
        edit: &ActivityAnnotationEdit,
    ) -> Result<DisplayValue<ActivityAnnotationMutation>> {
        let _current = crate::protected_setup::current_read_lease(&wallet.directory)?;
        let (token, _) = self.activity_cached_binding(wallet, session, account, client, window)?;
        let annotation_key = self.activity_annotation_key(window, key)?;
        let store = wallet.checked_activity_personal_store(session, personal)?;
        let prepared = activity_annotations::prepare_activity_annotation(
            store,
            account,
            annotation_key,
            edit,
        )?;
        self.commit_activity_annotation(&token, window, prepared)
    }

    /// Explicit cold recovery with the exact single mutation already sealed by
    /// the authenticated personal owner. An unrelated candidate stays pending.
    pub fn recover_activity_annotation(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        client: &RuntimeClient,
        personal: &PersonalRecords,
        window: &NativeActivityWindow,
        key: &NativeActivityKey,
    ) -> Result<Option<DisplayValue<ActivityAnnotationMutation>>> {
        let _current = crate::protected_setup::current_read_lease(&wallet.directory)?;
        let (token, _) = self.activity_cached_binding(wallet, session, account, client, window)?;
        require(!self.hide_amounts()?)?;
        let annotation_key = self.activity_annotation_key(window, key)?;
        let store = wallet.checked_activity_personal_store(session, personal)?;
        activity_annotations::prepare_activity_annotation_recovery(store, account, annotation_key)?
            .map(|prepared| self.commit_activity_annotation(&token, window, prepared))
            .transpose()
    }

    fn activity_annotation_key(
        &self,
        window: &NativeActivityWindow,
        key: &NativeActivityKey,
    ) -> Result<ActivityAnnotationKey> {
        let data = self.logical_activity.data.lock().map_err(refused)?;
        let data = data
            .as_ref()
            .filter(|data| data.id == window.0)
            .ok_or(WalletError::RecoveryGuarded)?;
        data.rows
            .iter()
            .find_map(|row| row.find(*key))
            .and_then(|row| row.annotation_key)
            .ok_or(WalletError::UnknownOperation)
    }

    fn commit_activity_annotation(
        &self,
        token: &ViewToken,
        window: &NativeActivityWindow,
        prepared: activity_annotations::PreparedActivityAnnotation<'_>,
    ) -> Result<DisplayValue<ActivityAnnotationMutation>> {
        self.publish_activity(token, |hide| {
            let mut data = self.logical_activity.data.lock().map_err(refused)?;
            let current = data
                .as_ref()
                .filter(|data| data.id == window.0)
                .ok_or(WalletError::RecoveryGuarded)?;
            current.owner.check()?;
            *data = None;
            prepared
                .commit()
                .map(|result| DisplayValue::project(result, hide))
        })?
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn home_suggestion_limit_preserves_all_verified_duties() {
        use crate::native_network::presentation::{
            AttentionReason, HomeSuggestion, VerifiedAttention, VerifiedAttentionItem,
        };

        let first = NativeActivityKey([1; 32]);
        let second = NativeActivityKey([2; 32]);
        let mut attention = VerifiedAttention::original_protection_assurance_elapsed(first);
        attention.items.push(VerifiedAttentionItem {
            original: second,
            reason: AttentionReason::OriginalProtectionAssuranceElapsed,
        });
        assert_eq!(
            HomeSuggestion::for_attention(&attention),
            Some(HomeSuggestion::InspectProtection(first))
        );
        assert_eq!(attention.items.len(), 2);
        assert!(attention.items[0].original == first && attention.items[1].original == second);
    }

    use super::*;

    fn row(order: u8, local: Option<u64>, height: Option<u64>) -> NativeLogicalActivityDetail {
        NativeLogicalActivityDetail {
            row: NativeActivityRow {
                key: NativeActivityKey([order; 32]),
                batch_id: None,
                direction: NativeActivityDirection::Sent,
                kind: NativeLogicalActivityKind::Payment,
                status: NativeLogicalActivityStatus::Unknown,
                original_id: Some(format!("{order:032x}")),
                transaction_id: None,
                assets: Vec::new(),
                dates: NativeActivityDates {
                    retained_at_local_unix: local,
                    authenticated_height: height,
                    observed_at_local_unix: Some(900_001 + u64::from(order)),
                    ..Default::default()
                },
            },
            body: NativeActivityBody::Unavailable(NativeActivityGap::ExactOriginalUnavailable),
            annotation: DisplayValue::Hidden,
            follow_ups: Vec::new(),
            annotation_key: None,
            repeat_source: None,
        }
    }

    #[test]
    fn logical_activity_page_bounds_sort_consistently_and_bind_filters() {
        let mut rows = (1..=35)
            .rev()
            .map(|id| row(id, Some(120), Some(10)))
            .collect::<Vec<_>>();
        rows.push(row(40, None, Some(1000)));
        rows.push(row(41, None, None));
        rows.push(row(42, Some(121), None));
        sort_recent_first(&mut rows);
        let filter = NativeActivityFilter::default();
        let window = [100; 32];
        let (first, next) = query_page(&rows, window, &filter, 32, None).unwrap();
        assert_eq!(first.len(), 32);
        assert!(first[0].key == NativeActivityKey([42; 32]));
        assert!(first[1].key == NativeActivityKey([1; 32]));
        assert!(first[31].key == NativeActivityKey([31; 32]));
        let (second, end) = query_page(&rows, window, &filter, 32, next.as_ref()).unwrap();
        assert!(end.is_none());
        assert_eq!(
            second.iter().map(|row| row.key.0[0]).collect::<Vec<_>>(),
            [32, 33, 34, 35, 40, 41],
        );
        let changed = NativeActivityFilter {
            status: Some(NativeActivityStatusFilter::NeedsAttention),
            ..Default::default()
        };
        assert!(query_page(&rows, window, &changed, 32, next.as_ref()).is_err());
        assert!(query_page(&rows, [101; 32], &filter, 32, next.as_ref()).is_err());
        assert!(query_page(&rows, window, &filter, 33, None).is_err());
        let local_observation = NativeActivityFilter {
            search: "900043".into(),
            ..Default::default()
        };
        assert!(
            query_page(&rows, window, &local_observation, 32, None)
                .unwrap()
                .0
                .is_empty()
        );
    }
    #[test]
    fn logical_activity_nested_fee_filter_returns_one_parent() {
        let mut split = row(1, None, None);
        split.row.kind = NativeLogicalActivityKind::SplitPayment;
        split.row.status = NativeLogicalActivityStatus::Confirmed;
        let mut child = row(2, None, None);
        child.row.status = NativeLogicalActivityStatus::Confirmed;
        let mut contribution = row(3, Some(500), None);
        contribution.row.kind = NativeLogicalActivityKind::FeeContribution;
        contribution.row.status = NativeLogicalActivityStatus::AwaitingConfirmation;
        contribution.row.assets = vec![hex::encode(cec_nam::note::NATIVE)];
        child.follow_ups.push(contribution);
        split.body = NativeActivityBody::Split(NativeActivitySplitDetail {
            batch_id: [3; 32],
            parts: vec![NativeActivitySplitPart {
                assigned_part: 1,
                original_id: child.row.original_id.clone().unwrap(),
                request_hash: None,
                state: NativeActivitySplitPartState::Observed,
                operation: Some(Box::new(child)),
            }],
            collected_fee_cec: None,
        });
        let filter = NativeActivityFilter {
            kind: Some(NativeLogicalActivityKind::FeeContribution),
            status: Some(NativeActivityStatusFilter::Pending),
            asset: Some(cec_nam::note::NATIVE),
            local_from_unix: Some(500),
            ..Default::default()
        };
        let rows = [split];
        let (matches, more) = query_page(&rows, [99; 32], &filter, 32, None).unwrap();
        assert_eq!(matches.len(), 1);
        assert!(matches[0].key == NativeActivityKey([1; 32]));
        assert!(more.is_none());
        let split_child_reference = NativeActivityFilter {
            search: format!("{:032x}", 2),
            ..filter
        };
        assert!(
            query_page(&rows, [99; 32], &split_child_reference, 32, None)
                .unwrap()
                .0
                .is_empty()
        );
    }
}
