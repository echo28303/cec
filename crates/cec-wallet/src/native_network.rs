//! Local network presentation and private drafts. Installed descriptors are
//! trusted host DATA; they never authenticate a chain or start a wallet actor.
use crate::interactive_authority::{
    ActionPreview, InteractiveAuthority, Session, WireAuthorization,
};
use crate::native_network_input::{self as input, BatchObservation, InputRoute, SignedInput};
use crate::native_session::NativeWallet;
use crate::pndr_api::{Command, PaymentLeg};
use crate::protected_records::SelectedRecordKey;
use crate::protected_setup::{
    Credential, ProtectedSetup,
    network_store::{NetworkSnapshot, NetworkStore},
};
use crate::runtime_client::{OriginalCommandRoute, RuntimeClient};
use crate::runtime_ipc::TypedRuntimeCommand;
use crate::wallet_accounts::{AccountBinding, AccountContext};
use crate::{Id, Result, WalletError};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    path::{Path, PathBuf},
    sync::{Arc, Mutex, OnceLock, Weak},
};

#[cfg(test)]
#[path = "native_network_tests.rs"]
pub(crate) mod tests;

#[path = "native_share_intake.rs"]
mod share_intake;
pub use input::FixedRequestDraftInput;
pub use share_intake::{
    PreparedFixedRequestDraft, PreparedReceivingDraftEdit, ReceivingDraftEdit, ShareDraftChoice,
    ShareDraftOutcome, ShareIntake,
};

#[path = "native_batch_editor.rs"]
mod batch_editor;
pub use batch_editor::*;

#[path = "native_contribution.rs"]
mod contribution;
pub use contribution::{NativeContributionReview, NativeContributionView};

#[path = "native_activity.rs"]
mod activity;
pub use activity::*;

#[path = "native_incoming_activity.rs"]
mod incoming_activity;
pub use incoming_activity::*;

#[path = "native_logical_activity.rs"]
mod logical_activity;
pub use logical_activity::*;

#[path = "native_activity_annotations.rs"]
mod activity_annotations;
pub use activity_annotations::{
    ActivityAnnotation, ActivityAnnotationEdit, ActivityAnnotationMutation, ActivityAnnotationText,
};

#[path = "native_network/local_apps.rs"]
pub mod local_apps;

#[path = "native_presentation.rs"]
pub mod presentation;

#[path = "native_account_capabilities.rs"]
mod account_capabilities;
pub use account_capabilities::{
    AccountCapabilities, CapabilityEvidence, CapabilityGap, CapabilityRole, LocalSelection,
    SendPrecondition,
};

pub const MAX_NETWORKS: usize = 8;
pub const MAX_DRAFTS: usize = 16;
pub const MAX_DRAFT_BYTES: usize = 64 * 1024;
/// Installation-local preferences across all retained runtime contexts.
pub const MAX_ASSET_FOLLOWS: usize = 128;

fn require(ok: bool) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(WalletError::RecoveryGuarded)
    }
}
fn refused<T>(_: T) -> WalletError {
    WalletError::RecoveryGuarded
}
fn encode<T: Serialize>(v: &T) -> Result<Vec<u8>> {
    serde_json::to_vec(v).map_err(refused)
}
fn hash(bytes: &[u8]) -> Id {
    Sha256::digest(bytes).into()
}
fn random() -> Result<Id> {
    crate::wallet_recovery_package::portable::random_package_id()
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Context {
    network: Id,
    configuration: Id,
    profile: Id,
    genesis: Id,
}
impl From<AccountContext> for Context {
    fn from(c: AccountContext) -> Self {
        Self {
            network: c.network,
            configuration: c.configuration,
            profile: c.profile,
            genesis: c.genesis,
        }
    }
}
impl From<Context> for AccountContext {
    fn from(c: Context) -> Self {
        Self {
            network: c.network,
            configuration: c.configuration,
            profile: c.profile,
            genesis: c.genesis,
        }
    }
}
fn context_valid(c: AccountContext) -> bool {
    [c.network, c.configuration, c.profile, c.genesis]
        .iter()
        .all(|x| *x != [0; 32])
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkKind {
    Mainnet,
    Testnet,
}
/// Supplied by independently selected release configuration, never decoded input.
#[derive(Clone)]
pub struct InstalledNetwork {
    pub id: Id,
    pub label: String,
    pub context: AccountContext,
    pub kind: NetworkKind,
    pub enabled: bool,
    pub release_qualified: bool,
}
#[derive(Clone, Copy)]
pub enum ReleaseDefault {
    Production { mainnet: Id },
    PublicTestnet { testnet: Id },
}
#[derive(Clone)]
pub struct NetworkConfiguration {
    installed: Vec<InstalledNetwork>,
    default: Id,
}
impl NetworkConfiguration {
    pub fn new(installed: Vec<InstalledNetwork>, release: ReleaseDefault) -> Result<Self> {
        let (default, kind) = match release {
            ReleaseDefault::Production { mainnet } => (mainnet, NetworkKind::Mainnet),
            ReleaseDefault::PublicTestnet { testnet } => (testnet, NetworkKind::Testnet),
        };
        Self::checked(installed, default, kind)
    }

    /// One exact independently installed isolated context. The caller
    /// authenticates its native inputs before configuring the local view.
    pub fn new_isolated(id: Id, label: String, context: AccountContext) -> Result<Self> {
        Self::checked(
            vec![InstalledNetwork {
                id,
                label,
                context,
                kind: NetworkKind::Testnet,
                enabled: true,
                release_qualified: true,
            }],
            id,
            NetworkKind::Testnet,
        )
    }

    fn checked(installed: Vec<InstalledNetwork>, default: Id, kind: NetworkKind) -> Result<Self> {
        require(!installed.is_empty() && installed.len() <= MAX_NETWORKS)?;
        for (i, n) in installed.iter().enumerate() {
            require(
                n.id != [0; 32]
                    && context_valid(n.context)
                    && !n.label.is_empty()
                    && n.label.len() <= 64
                    && !n.label.chars().any(char::is_control),
            )?;
            require(
                installed[..i]
                    .iter()
                    .all(|p| p.id != n.id && p.context != n.context),
            )?;
        }
        require(
            installed
                .iter()
                .any(|n| n.id == default && n.kind == kind && n.enabled && n.release_qualified),
        )?;
        Ok(Self { installed, default })
    }
    fn default_selection(&self) -> Selection {
        let n = self
            .installed
            .iter()
            .find(|n| n.id == self.default)
            .expect("checked configuration");
        Selection {
            id: n.id,
            context: n.context.into(),
        }
    }
    pub(crate) fn default_context(&self) -> AccountContext {
        self.default_selection().context.into()
    }

    pub(crate) fn default_id(&self) -> Id {
        self.default
    }
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    id: Id,
    context: Context,
}
impl Selection {
    fn intent(&self) -> Result<Id> {
        Ok(hash(&encode(&("selection-v1", self))?))
    }
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AccountIdentity {
    custody: Id,
    wallet: Id,
    origin: Id,
    owner: Id,
    allocation: Id,
    backend: cec_wallet_catalog::BackendReference,
    context: Context,
}
impl AccountIdentity {
    // A host-selected backend descriptor is not another source account. An
    // allocation without an enrolled backend may authenticate several descriptors.
    fn same_source(&self, other: &Self) -> bool {
        self.custody == other.custody
            && self.wallet == other.wallet
            && self.origin == other.origin
            && self.owner == other.owner
            && self.allocation == other.allocation
            && self.context == other.context
    }
}
/// Authenticated local allocation plus independently configured operating tuple.
/// Not financial readiness or a selected operational account capability.
pub struct AccountRoute {
    identity: AccountIdentity,
    key: SelectedRecordKey,
    current: Arc<dyn Fn() -> bool + Send + Sync>,
    allocation_revision: u64,
    initialized_backend: bool,
    verified_at: std::time::SystemTime,
}
impl AccountRoute {
    pub fn authenticate(custody: &ProtectedSetup, binding: &AccountBinding) -> Result<Self> {
        let b = custody.network_account_binding(binding)?;
        Ok(Self {
            identity: AccountIdentity {
                custody: b.custody,
                wallet: b.wallet,
                origin: b.origin,
                owner: b.owner,
                allocation: b.allocation,
                backend: b.backend,
                context: b.context.into(),
            },
            key: b.key,
            current: b.current,
            allocation_revision: b.allocation_revision,
            initialized_backend: b.initialized_backend,
            verified_at: std::time::SystemTime::now(),
        })
    }
    pub fn context(&self) -> AccountContext {
        self.identity.context.into()
    }
    #[cfg(all(target_os = "linux", feature = "s10-local-node-test"))]
    pub(crate) fn operator_record_key(&self) -> &SelectedRecordKey {
        &self.key
    }
    fn digest(&self) -> Result<Id> {
        Ok(hash(&encode(&self.identity)?))
    }
    fn binding(&self) -> AccountBinding {
        AccountBinding {
            backend: self.identity.backend.clone(),
            context: self.context(),
        }
    }
    fn check(&self) -> Result<()> {
        require((self.current)())
    }
    fn check_wallet(&self, wallet: &NativeWallet, session: &Session) -> Result<()> {
        self.check()?;
        require(wallet.directory == self.key.root() && wallet.vault_id == self.identity.custody)?;
        wallet.authority.check_session(session).map_err(refused)
    }
    pub(crate) fn authenticate_external_swap_source(&self, custody: &ProtectedSetup) -> Result<()> {
        let fresh = Self::authenticate(custody, &self.binding())?;
        require(
            fresh.identity == self.identity
                && fresh.allocation_revision == self.allocation_revision,
        )
    }
}
/// Private unapproved input, retaining exact original rows and user terms.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DraftRow {
    pub input: Vec<u8>,
    pub payment: PaymentLeg,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DraftFields {
    pub rows: Vec<DraftRow>,
    /// Optional payment-wide recipient-visible message.
    pub memo: String,
    /// Installation-local annotation. Never projected into a financial command,
    /// signed request, delivery or personal-record synchronization.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub private_note: String,
    pub request_id: Option<String>,
    pub fee: u64,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Draft {
    id: Id,
    revision: Id,
    parent: Option<Id>,
    account: AccountIdentity,
    fields: DraftFields,
    // Omission preserves existing canonical draft and mutation bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    batch: Option<BatchDraft>,
    #[serde(default, skip_serializing_if = "is_false")]
    repeat_payment: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    repeat_origin: Option<logical_activity::RepeatOrigin>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    receiving_input: Option<ReceivingDraftInput>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    fixed_request_input: Option<FixedRequestDraftInput>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    composition: Option<batch_editor::ManagedBatchProvenance>,
}

/// Independently checked receiving terms retained with the unchanged signed
/// input. The selected account supplies context and the payment leg the root.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceivingDraftInput {
    pub destination: Id,
    pub delivery_generation: u64,
}

#[derive(Clone, Copy)]
pub enum DraftFormat {
    VerifiedReceiving(ReceivingDraftInput),
    VerifiedRepeat(ReceivingDraftInput, logical_activity::NativeActivityKey),
    VerifiedFixedRequest(FixedRequestDraftInput),
    ExternalApp,
    Repeat,
    Request,
    Batch,
    ManagedBatch,
    Other,
}

#[derive(Clone, Copy)]
enum VerifiedDraftInput {
    Receiving(ReceivingDraftInput),
    FixedRequest(FixedRequestDraftInput),
}

impl Draft {
    fn verified_input(&self) -> Option<VerifiedDraftInput> {
        self.receiving_input
            .map(VerifiedDraftInput::Receiving)
            .or_else(|| {
                self.fixed_request_input
                    .map(VerifiedDraftInput::FixedRequest)
            })
    }

    fn batch_receiving_inputs(&self) -> Option<&[ReceivingDraftInput]> {
        self.batch.as_ref()?.receiving_inputs.as_deref()
    }

    fn selected_fee(&self) -> Option<u64> {
        self.batch.as_ref().map_or_else(
            // Old zero-fee DATA did not distinguish an explicit zero from
            // an unset field. Keep the bytes and leave that selection unknown.
            || (self.fields.fee != 0).then_some(self.fields.fee),
            |batch| batch.fee_selected.then_some(self.fields.fee),
        )
    }
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BatchDraft {
    fee_selected: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    receiving_inputs: Option<Vec<ReceivingDraftInput>>,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AssetFollow {
    context: Context,
    asset: Id,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LockedReceivingConsent {
    selection: Selection,
    account: AccountIdentity,
}
fn is_false(value: &bool) -> bool {
    !*value
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    version: u8,
    selected: Selection,
    testnet_enabled: bool,
    drafts: Vec<Draft>,
    // Omission preserves the original canonical body and initial digest when
    // no preferences exist. This local DATA is never a portable wallet record.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    follows: Vec<AssetFollow>,
    #[serde(default, skip_serializing_if = "is_false")]
    hide_amounts: bool,
    #[serde(default, skip_serializing_if = "AccelerationPreferences::is_default")]
    acceleration: AccelerationPreferences,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    locked_receiving: Option<LockedReceivingConsent>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    history_routes: Vec<service_routes::ServicePreference>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    app_drafts: Vec<local_apps::AppDraftReceipt>,
}
impl State {
    fn validate(&self) -> Result<()> {
        require(
            self.version == 1
                && context_valid(self.selected.context.into())
                && self.selected.id != [0; 32]
                && self.drafts.len() <= MAX_DRAFTS
                && self.acceleration.valid(),
        )?;
        service_routes::validate_preferences(&self.history_routes)?;
        local_apps::validate_receipts(&self.app_drafts, &self.drafts)?;
        if let Some(consent) = &self.locked_receiving {
            require(
                consent.selection == self.selected
                    && consent.account.context == consent.selection.context
                    && context_valid(consent.account.context.into())
                    && [
                        consent.account.custody,
                        consent.account.wallet,
                        consent.account.origin,
                        consent.account.owner,
                        consent.account.allocation,
                    ]
                    .iter()
                    .all(|id| *id != [0; 32]),
            )?;
        }
        let mut contexts = vec![self.selected.context];
        for (i, d) in self.drafts.iter().enumerate() {
            require(
                d.id != [0; 32]
                    && d.revision != [0; 32]
                    && d.parent != Some(d.revision)
                    && self.drafts[..i]
                        .iter()
                        .all(|p| p.id != d.id && !p.account.same_source(&d.account))
                    && context_valid(d.account.context.into())
                    && (!d.repeat_payment || d.batch.is_none())
                    && d.repeat_origin.as_ref().is_none_or(|origin| {
                        d.composition.is_none() && origin.structurally_valid(d)
                    })
                    && d.receiving_input.is_none_or(|input| {
                        input.destination != [0; 32]
                            && input.delivery_generation != 0
                            && (!d.repeat_payment || d.repeat_origin.is_some())
                            && d.batch.is_none()
                            && d.fields.request_id.is_none()
                            && d.fields.fee == 0
                            && matches!(d.fields.rows.as_slice(), [row] if row.payment.valid())
                    })
                    && d.fixed_request_input.is_none_or(|input| {
                        let request_id = hex::encode(input.request_id);
                        input.issuer != [0; 32]
                            && input.request_id != [0; 32]
                            && input.content_id != [0; 32]
                            && input.payer != [0; 32]
                            && input.destination != [0; 32]
                            && input.delivery_generation != 0
                            && input.verified_at != 0
                            && input.current(input.verified_at)
                            && d.receiving_input.is_none()
                            && !d.repeat_payment
                            && d.batch.is_none()
                            && d.fields.request_id.as_deref() == Some(request_id.as_str())
                            && d.fields.fee == 0
                            && matches!(d.fields.rows.as_slice(), [row]
                                if row.payment.valid()
                                    && row.payment.root_hex == hex::encode(input.issuer)
                                    && row.input.len() <= crate::native_share::MAX_COMPLETE_BYTES
                                    && input.envelope_digest
                                        == FixedRequestDraftInput::content_digest(&row.input))
                    })
                    && batch_editor::batch_draft_storage_fits(
                        &d.fields,
                        d.batch_receiving_inputs(),
                    )?
                    && batch_editor::managed_composition_draft_valid(d)?
                    && match &d.batch {
                        None => d.fields.rows.len() <= input::MAX_INPUT_ROWS,
                        Some(batch) => {
                            !d.fields.rows.is_empty()
                                && d.fields.rows.len() <= MAX_BATCH_ROWS
                                && d.fields.request_id.is_none()
                                && (batch.fee_selected || d.fields.fee == 0)
                                && batch.receiving_inputs.as_ref().is_none_or(|expected| {
                                    expected.len() > 1
                                        && expected.len() == d.fields.rows.len()
                                        && d.receiving_input.is_none()
                                        && d.fields.rows.iter().zip(expected).all(|(row, input)| {
                                            row.payment.valid()
                                            && row.input.len()
                                                <= crate::native_share::MAX_COMPLETE_RECEIVING_BYTES
                                            && input.destination != [0; 32]
                                            && input.delivery_generation != 0
                                        })
                                })
                        }
                    },
            )?;
            if !contexts.contains(&d.account.context) {
                contexts.push(d.account.context);
            }
        }
        if self.follows.len() > MAX_ASSET_FOLLOWS {
            return Err(WalletError::Limit);
        }
        for (i, follow) in self.follows.iter().enumerate() {
            require(
                context_valid(follow.context.into())
                    && self.follows[..i].iter().all(|previous| previous != follow),
            )?;
            if !contexts.contains(&follow.context) {
                contexts.push(follow.context);
            }
        }
        if contexts.len() > MAX_NETWORKS {
            return Err(WalletError::Limit);
        }
        Ok(())
    }
}
/// Allowlisted renderer projection, with unavailable retained selection explicit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetworkChoice {
    pub id: Id,
    pub label: String,
    pub selectable: bool,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetworkView {
    pub selected: Id,
    pub available: bool,
    pub generation: u64,
    pub testnet_enabled: bool,
    pub choices: Vec<NetworkChoice>,
    pub account_facts_loading: bool,
    pub imported_routes_supported: bool,
}
/// Opaque publication token, not approval or writer authority.
#[derive(Clone)]
pub struct ViewToken {
    instance: Id,
    generation: u64,
    selection: Selection,
}
pub struct DraftView {
    pub id: Id,
    pub revision: Id,
    pub parent: Option<Id>,
    pub fields: DraftFields,
    pub selected_fee: Option<u64>,
    pub app_source: Option<local_apps::LocalAppDraftSource>,
    pub format: DraftFormat,
}

impl DraftView {
    /// Reference captured from the authenticated historical activity. Earlier
    /// Repeat records have no such association and are not inferred from terms.
    pub fn repeat_source(&self) -> Option<logical_activity::NativeActivityKey> {
        match self.format {
            DraftFormat::VerifiedRepeat(_, source) => Some(source),
            _ => None,
        }
    }

    /// Borrow the exact signed input from a selected verified receiving draft.
    /// Each financial use also checks this input against its own protected read
    /// of the slot. The view and input alone carry no operating authority.
    pub fn signed_receiving_input(&self, account: &AccountRoute) -> Result<SignedInput<'_>> {
        let (
            DraftFormat::VerifiedReceiving(expected) | DraftFormat::VerifiedRepeat(expected, _),
            [row],
        ) = (self.format, self.fields.rows.as_slice())
        else {
            return Err(WalletError::Request);
        };
        require(self.app_source.is_none() && self.fields.request_id.is_none())?;
        Ok(SignedInput::ReceivingEnvelope(
            input::ReceivingEnvelopeInput::new(
                &row.input,
                &row.payment.root_hex,
                account.context(),
                expected.destination,
                expected.delivery_generation,
            )?,
        ))
    }

    /// Borrow the complete original from a protected v3 request draft. Legacy
    /// request drafts lack the independently captured payer and cannot use it.
    pub fn signed_fixed_request_input(&self, account: &AccountRoute) -> Result<SignedInput<'_>> {
        let (DraftFormat::VerifiedFixedRequest(expected), [row]) =
            (self.format, self.fields.rows.as_slice())
        else {
            return Err(WalletError::Request);
        };
        require(self.app_source.is_none())?;
        Ok(SignedInput::FixedRequestEnvelope(
            input::FixedRequestEnvelopeInput::new(
                &row.input,
                &row.payment.root_hex,
                account.context(),
                expected,
            )?,
        ))
    }

    /// Authenticate the saved terms at their original verification time.
    /// Any payment use must independently check freshness at the current time.
    pub fn verify_retained_fixed_request(
        &self,
        account: &AccountRoute,
    ) -> Result<crate::native_share::VerifiedShareProposal> {
        let DraftFormat::VerifiedFixedRequest(expected) = self.format else {
            return Err(WalletError::Request);
        };
        let input = self.signed_fixed_request_input(account)?;
        let proposal = input.verify_fixed_request_envelope(expected.verified_at)?;
        require(input.matches_payment(
            &self.fields.rows[0].payment,
            self.fields.request_id.as_deref(),
            &self.fields.memo,
        ))?;
        Ok(proposal)
    }
}

/// Opaque native receipt identity for a local unapproved draft mutation.
/// It retains the exact submitted intent without retaining its private text.
#[derive(Clone, Copy)]
pub struct DraftMutation {
    operation: Id,
    source: Id,
    intent: Id,
}

impl DraftMutation {
    pub fn operation(&self) -> Id {
        self.operation
    }
}

enum OpenOriginal<'a> {
    Required(Id),
    Draft(DraftMutation),
    InterruptedLocalChange {
        wallet: &'a NativeWallet,
        session: &'a Session,
        account: &'a AccountRoute,
        expected_network: Id,
        payer: Option<Id>,
        recover_service_selection: bool,
    },
}
pub struct BatchPreparation {
    token: ViewToken,
    draft: Id,
    revision: Id,
    binding: Id,
    account: AccountIdentity,
    preview: ActionPreview,
    authority: Arc<InteractiveAuthority>,
    session: Session,
}
impl BatchPreparation {
    pub fn authorization_preview(&self) -> &ActionPreview {
        &self.preview
    }
}
/// A consumed local preparation, deliberately carrying no financial grant.
pub struct PreparedBatch {
    quote_request: Command,
}
impl PreparedBatch {
    pub fn quote_request(&self) -> &Command {
        &self.quote_request
    }
}

pub struct NativeNetwork {
    store: Option<NetworkStore>,
    snapshot: Option<NetworkSnapshot>,
    current: Arc<dyn Fn() -> bool + Send + Sync>,
    state: State,
    configuration: NetworkConfiguration,
    instance: Id,
    generation: u64,
    directory: PathBuf,
    share_generation: u64,
    batch_generation: u64,
    vault: Id,
    native: Option<(Arc<InteractiveAuthority>, Session)>,
    activity: activity::ActivityFlights,
    logical_activity: logical_activity::ActivityWindows,
    installed_service_routes: Option<Id>,
    uncertain: bool,
}
// Only a revocation bit escapes to the public RAM publisher. The registry is
// installation-local, contains no authority, and never polls private disk.
type PublicSignals = std::collections::BTreeMap<(PathBuf, Id), Vec<Weak<Mutex<bool>>>>;
fn public_signals() -> &'static Mutex<PublicSignals> {
    static SIGNALS: OnceLock<Mutex<PublicSignals>> = OnceLock::new();
    SIGNALS.get_or_init(|| Mutex::new(PublicSignals::new()))
}
impl NativeNetwork {
    /// Authenticate/initialize local DATA first, then open a fresh method session
    /// and attach it. No actor, provider or account initialization is performed.
    pub fn open(
        custody: &mut ProtectedSetup,
        current: Credential<'_>,
        configuration: NetworkConfiguration,
    ) -> Result<Self> {
        Self::open_inner(custody, current, configuration, None).map(|(network, _)| network)
    }
    /// Fixed host-selected read-only presentation for an already authenticated
    /// custody. This creates no installation state and never opens, repairs or
    /// resets a persisted network view. Selection is the supplied configuration's
    /// default for this open only; drafts, follows, saved originals and mutation
    /// operations are unavailable. Open another view to inspect another context.
    /// Existing or partial saved selection refuses. Later initialization revokes
    /// this view; CURRENT/account/lifecycle/publication checks are unchanged.
    pub fn open_read_only(
        custody: &ProtectedSetup,
        configuration: NetworkConfiguration,
    ) -> Result<Self> {
        let current = custody.absent_network_view_check()?;
        require(current())?;
        let key = custody.exchange_record_key()?;
        let state = Self::initial_state(&configuration);
        state.validate()?;
        require(current())?;
        Ok(Self {
            store: None,
            snapshot: None,
            current,
            state,
            configuration,
            instance: random()?,
            generation: 0,
            share_generation: 0,
            batch_generation: 0,
            directory: key.root().to_owned(),
            vault: key.vault_id(),
            native: None,
            activity: activity::ActivityFlights::default(),
            logical_activity: logical_activity::ActivityWindows::default(),
            installed_service_routes: None,
            uncertain: false,
        })
    }
    /// Fresh authentication and exact-operation reconciliation after a local
    /// candidate/selection interruption. This cannot reset missing state.
    pub fn open_saved(
        directory: &Path,
        vault: Id,
        current: Credential<'_>,
        configuration: NetworkConfiguration,
        original: Option<Id>,
    ) -> Result<Self> {
        let mut custody = ProtectedSetup::open_network_view_custody(
            directory,
            vault,
            borrow_credential(&current),
        )?;
        Self::open_inner(
            &mut custody,
            current,
            configuration,
            original.map(OpenOriginal::Required),
        )
        .map(|(network, _)| network)
    }

    /// Reconcile only this original. If the authenticated store can establish
    /// its absence, open the current snapshot for an exact receipt query.
    pub fn open_saved_reconciling(
        directory: &Path,
        vault: Id,
        current: Credential<'_>,
        configuration: NetworkConfiguration,
        mutation: DraftMutation,
    ) -> Result<Self> {
        let mut custody = ProtectedSetup::open_network_view_custody(
            directory,
            vault,
            borrow_credential(&current),
        )?;
        Self::open_inner(
            &mut custody,
            current,
            configuration,
            Some(OpenOriginal::Draft(mutation)),
        )
        .map(|(network, _)| network)
    }

    /// Recover an admitted verified draft or local app proposal interrupted
    /// after its authenticated candidate was recorded. Requires a freshly
    /// selected operational account and the independently intended installed
    /// network. Refuses unrelated pending operations and never creates a new
    /// intent. An app request keeps its receipt, independent of owner edits.
    #[allow(clippy::too_many_arguments)]
    pub fn open_saved_recover_draft(
        directory: &Path,
        vault: Id,
        current: Credential<'_>,
        configuration: NetworkConfiguration,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        expected_network: Id,
    ) -> Result<(Self, Option<DraftMutation>)> {
        Self::open_saved_recover_pending(
            directory,
            vault,
            current,
            configuration,
            wallet,
            session,
            account,
            expected_network,
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn open_saved_recover_pending(
        directory: &Path,
        vault: Id,
        current: Credential<'_>,
        configuration: NetworkConfiguration,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        expected_network: Id,
        recover_service_selection: bool,
    ) -> Result<(Self, Option<DraftMutation>)> {
        account.check_wallet(wallet, session)?;
        let selected = wallet.selected(session)?;
        require(
            account.identity.custody == vault
                && account.key.root() == directory
                && configuration.installed.iter().any(|network| {
                    network.id == expected_network
                        && network.context == account.context()
                        && network.enabled
                        && (network.kind != NetworkKind::Testnet || network.release_qualified)
                }),
        )?;
        let mut custody = ProtectedSetup::open_network_view_custody(
            directory,
            vault,
            borrow_credential(&current),
        )?;
        Self::open_inner(
            &mut custody,
            current,
            configuration,
            Some(OpenOriginal::InterruptedLocalChange {
                wallet,
                session,
                account,
                expected_network,
                payer: selected
                    .fixed_request_payer(account.context(), account.identity.owner)
                    .ok(),
                recover_service_selection,
            }),
        )
    }
    fn open_inner(
        custody: &mut ProtectedSetup,
        current: Credential<'_>,
        configuration: NetworkConfiguration,
        original: Option<OpenOriginal<'_>>,
    ) -> Result<(Self, Option<DraftMutation>)> {
        let initial = Self::initial_state(&configuration);
        let store = custody.open_network_view(current, &encode(&initial)?)?;
        let (snapshot, recovered) = match original {
            Some(OpenOriginal::InterruptedLocalChange {
                wallet,
                session,
                account,
                expected_network,
                payer,
                recover_service_selection,
            }) => {
                let service_selection = if recover_service_selection {
                    wallet
                        .authority
                        .publish_session(session, || {
                            account.check()?;
                            store.pending_service_selection(account, expected_network)
                        })
                        .map_err(refused)??
                } else {
                    None
                };
                if let Some(pending) = service_selection {
                    let snapshot = wallet.with_stopped_service_owner(session, || {
                        wallet
                            .authority
                            .publish_session(session, || {
                                account.check()?;
                                store.reconcile_service_selection(pending)
                            })
                            .map_err(refused)?
                    })?;
                    (snapshot, None)
                } else {
                    wallet
                        .authority
                        .publish_session(session, || {
                            account.check()?;
                            store.reconcile_verified_draft(account, expected_network, payer)
                        })
                        .map_err(refused)??
                }
            }
            Some(OpenOriginal::Required(id)) => {
                require(store.reconcile(id)?.is_some())?;
                (store.snapshot()?, None)
            }
            Some(OpenOriginal::Draft(mutation)) => {
                store.reconcile_intent(mutation.operation, mutation.intent)?;
                (store.snapshot()?, None)
            }
            None => (store.snapshot()?, None),
        };
        let state: State = serde_json::from_slice(snapshot.bytes()).map_err(refused)?;
        state.validate()?;
        require(encode(&state)? == snapshot.bytes())?;
        let key = custody.exchange_record_key()?;
        let network = Self {
            current: store.current(),
            store: Some(store),
            snapshot: Some(snapshot),
            state,
            configuration,
            instance: random()?,
            generation: 0,
            share_generation: 0,
            batch_generation: 0,
            directory: key.root().to_owned(),
            vault: key.vault_id(),
            native: None,
            activity: activity::ActivityFlights::default(),
            logical_activity: logical_activity::ActivityWindows::default(),
            installed_service_routes: None,
            uncertain: false,
        };
        Ok((network, recovered))
    }

    pub(crate) fn recognize_interrupted_app_draft(
        selected: &[u8],
        candidate: &[u8],
        account: &AccountRoute,
        expected_network: Id,
        operation: Id,
        intent: Id,
    ) -> Result<bool> {
        let before: State = serde_json::from_slice(selected).map_err(refused)?;
        let after: State = serde_json::from_slice(candidate).map_err(refused)?;
        if before.app_drafts == after.app_drafts {
            return Ok(false);
        }
        before.validate()?;
        require(
            encode(&before)? == selected
                && !before.hide_amounts
                && before.selected.id == expected_network
                && before.selected.context == account.identity.context
                && !before
                    .drafts
                    .iter()
                    .any(|draft| draft.account == account.identity)
                && after
                    .drafts
                    .last()
                    .is_some_and(|draft| draft.account == account.identity)
                && local_apps::pending_draft_revision(selected, candidate, operation, intent)?
                    == Some(operation),
        )?;
        Ok(true)
    }

    pub(crate) fn recognize_verified_draft_candidate(
        selected: &[u8],
        candidate: &[u8],
        account: &AccountRoute,
        expected_network: Id,
        operation: Id,
        intent: Id,
        payer: Option<Id>,
    ) -> Result<DraftMutation> {
        let mut before: State = serde_json::from_slice(selected).map_err(refused)?;
        let mut after: State = serde_json::from_slice(candidate).map_err(refused)?;
        before.validate()?;
        after.validate()?;
        let uncertain = || WalletError::PersistenceUncertain;
        if encode(&before)? != selected
            || encode(&after)? != candidate
            || before.hide_amounts
            || before.selected.id != expected_network
            || before.selected.context != account.identity.context
        {
            return Err(uncertain());
        }
        let source_entry = |state: &mut State| {
            state
                .drafts
                .iter()
                .position(|draft| draft.account == account.identity)
                .map(|index| (index, state.drafts.remove(index)))
        };
        let old = source_entry(&mut before);
        let new = source_entry(&mut after);
        if before != after {
            return Err(uncertain());
        }
        let is_app_draft = |id| before.app_drafts.iter().any(|receipt| receipt.id == id);
        let exact = if let Some((index, next)) = new {
            if is_app_draft(next.id) {
                let receipt = local_apps::owner_draft_edit_receipt(account, &next)?;
                if old.as_ref().is_some_and(|(old_index, old)| {
                    index == *old_index && local_apps::owner_draft_successor(old, &next)
                }) && receipt.operation == operation && receipt.intent == intent
                {
                    return Ok(receipt);
                }
                return Err(uncertain());
            }
            let current_position = old
                .as_ref()
                .map_or(before.drafts.len(), |(index, _)| *index);
            if let Some(origin) = &next.repeat_origin {
                let expected = match &old {
                    None => next.parent.is_none(),
                    Some((_, old)) => {
                        old.id == next.id
                            && next.parent == Some(old.revision)
                            && old
                                .receiving_input
                                .zip(next.receiving_input)
                                .is_some_and(|(old, next)| old.destination == next.destination)
                            && old
                                .repeat_origin
                                .as_ref()
                                .is_some_and(|old| old.same_history(origin))
                    }
                };
                let receipt = Self::repeat_draft_mutation(account, &next)?;
                if !expected
                    || index != current_position
                    || receipt.operation != operation
                    || receipt.intent != intent
                {
                    return Err(uncertain());
                }
                origin.authenticate(&next, account)?;
                return Ok(receipt);
            }
            if next.revision == operation
                && index == current_position
                && batch_editor::managed_draft_successor(
                    old.as_ref().map(|(_, draft)| draft),
                    &next,
                )
                && Self::managed_batch_draft_intent(&next)? == intent
            {
                return Ok(DraftMutation {
                    operation,
                    source: account.digest()?,
                    intent,
                });
            }
            if next.composition.is_some() {
                return Err(uncertain());
            }
            let next_input = next.verified_input().ok_or_else(uncertain)?;
            let expected = match (&old, next_input) {
                (None, VerifiedDraftInput::Receiving(_)) => {
                    index == before.drafts.len() && next.parent.is_none()
                }
                (None, VerifiedDraftInput::FixedRequest(_)) => {
                    Self::authenticate_retained_request(&next, account, payer)?;
                    index == before.drafts.len()
                        && next.parent.is_none()
                        && next.id == Self::share_draft_id(account)?
                }
                (Some((old_index, old)), VerifiedDraftInput::Receiving(_)) => {
                    old.receiving_input.is_some()
                        && !old.repeat_payment
                        && *old_index == index
                        && old.id == next.id
                        && next.parent == Some(old.revision)
                }
                (Some(_), VerifiedDraftInput::FixedRequest(_)) => false,
            };
            if !expected || next.revision != operation {
                return Err(uncertain());
            }
            Self::draft_edit_intent(
                account,
                next.id,
                next.parent,
                next.revision,
                &next.fields,
                Some(next_input),
            )?
        } else if let Some((_, old)) = old {
            if old.verified_input().is_none()
                && old.batch_receiving_inputs().is_none()
                && !old.repeat_payment
                && !is_app_draft(old.id)
            {
                return Err(uncertain());
            }
            if old.fixed_request_input.is_some() {
                Self::authenticate_retained_request(&old, account, payer)?;
            }
            Self::draft_discard_intent(account, old.id, old.revision)?
        } else {
            return Err(uncertain());
        };
        if exact != intent {
            return Err(uncertain());
        }
        Ok(DraftMutation {
            operation,
            source: account.digest()?,
            intent,
        })
    }

    fn authenticate_retained_request(
        draft: &Draft,
        account: &AccountRoute,
        payer: Option<Id>,
    ) -> Result<()> {
        let (Some(expected), [row]) = (draft.fixed_request_input, draft.fields.rows.as_slice())
        else {
            return Err(WalletError::PersistenceUncertain);
        };
        let input = SignedInput::FixedRequestEnvelope(input::FixedRequestEnvelopeInput::new(
            &row.input,
            &row.payment.root_hex,
            account.context(),
            expected,
        )?);
        require(
            payer == Some(expected.payer)
                && input.matches_payment(
                    &row.payment,
                    draft.fields.request_id.as_deref(),
                    &draft.fields.memo,
                ),
        )?;
        input.verify_fixed_request_envelope(expected.verified_at)?;
        Ok(())
    }
    fn initial_state(configuration: &NetworkConfiguration) -> State {
        let selected = configuration.default_selection();
        let testnet_enabled = configuration
            .installed
            .iter()
            .any(|n| n.id == selected.id && n.kind == NetworkKind::Testnet);
        State {
            version: 1,
            selected,
            testnet_enabled,
            drafts: Vec::new(),
            follows: Vec::new(),
            hide_amounts: false,
            acceleration: AccelerationPreferences::default(),
            locked_receiving: None,
            history_routes: Vec::new(),
            app_drafts: Vec::new(),
        }
    }
    fn require_writable(&self) -> Result<()> {
        require(self.store.is_some() && self.snapshot.is_some())
    }
    pub fn attach_native(&mut self, wallet: &NativeWallet, session: &Session) -> Result<()> {
        require(
            self.native.is_none()
                && wallet.directory == self.directory
                && wallet.vault_id == self.vault,
        )?;
        wallet.authority.check_session(session).map_err(refused)?;
        self.native = Some((wallet.authority.clone(), session.clone()));
        self.sample_current()
    }
    fn native(&self) -> Result<&(Arc<InteractiveAuthority>, Session)> {
        self.native.as_ref().ok_or(WalletError::RecoveryGuarded)
    }
    fn revoke_public_receiving(&self) {
        self.logical_activity.clear();
        if let Ok(mut signals) = public_signals().lock() {
            if let Some(signals) = signals.get_mut(&(self.directory.clone(), self.vault)) {
                signals.retain(|signal| {
                    if let Some(signal) = signal.upgrade() {
                        *signal
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner()) = false;
                        true
                    } else {
                        false
                    }
                });
            }
        }
    }
    /// Explicit host acquisition. Pure cached rendering never polls CURRENT.
    pub fn sample_current(&self) -> Result<()> {
        require(!self.uncertain)?;
        let (a, s) = self.native()?;
        a.check_session(s).map_err(refused)?;
        if !(self.current)() {
            self.revoke_public_receiving();
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(())
    }
    fn selectable(&self, n: &InstalledNetwork) -> bool {
        n.enabled
            && n.release_qualified
            && (n.kind != NetworkKind::Testnet || self.state.testnet_enabled)
    }
    fn selected(&self) -> Option<&InstalledNetwork> {
        self.configuration.installed.iter().find(|n| {
            n.id == self.state.selected.id
                && Context::from(n.context) == self.state.selected.context
                && self.selectable(n)
        })
    }
    pub fn cached_view(&self) -> Result<NetworkView> {
        require(!self.uncertain)?;
        let (a, s) = self.native()?;
        a.publish_session_cached(s, || NetworkView {
            selected: self.state.selected.id,
            available: self.selected().is_some(),
            generation: self.generation,
            testnet_enabled: self.state.testnet_enabled,
            choices: self
                .configuration
                .installed
                .iter()
                .filter(|n| n.kind != NetworkKind::Testnet || self.state.testnet_enabled)
                .map(|n| NetworkChoice {
                    id: n.id,
                    label: n.label.clone(),
                    selectable: self.selectable(n),
                })
                .collect(),
            account_facts_loading: true,
            imported_routes_supported: false,
        })
        .map_err(refused)
    }
    pub fn token(&self) -> Result<ViewToken> {
        self.sample_current()?;
        require(self.selected().is_some())?;
        Ok(ViewToken {
            instance: self.instance,
            generation: self.generation,
            selection: self.state.selected.clone(),
        })
    }
    fn token_matches(&self, token: &ViewToken) -> Result<()> {
        require(
            token.instance == self.instance
                && token.generation == self.generation
                && token.selection == self.state.selected
                && self.selected().is_some(),
        )
    }
    /// Rechecks CURRENT and lifecycle at publication. The closure must not
    /// reenter native authority or mutate routing; it only publishes acquired data.
    pub fn publish<T>(&self, token: &ViewToken, publish: impl FnOnce() -> T) -> Result<T> {
        self.ordinary_balance_sample()?;
        self.token_matches(token)?;
        let (a, s) = self.native()?;
        a.publish_session(s, publish).map_err(refused)
    }
    /// Owning recipient review uses the actual current selected full context.
    /// An opaque token retains the selection generation, including A -> B -> A.
    pub(crate) fn recipient_trust_context(
        &self,
        token: &ViewToken,
        wallet: &NativeWallet,
    ) -> Result<AccountContext> {
        self.ordinary_balance_sample()?;
        self.token_matches(token)?;
        let (authority, attached) = self.native()?;
        require(Arc::ptr_eq(authority, &wallet.authority))?;
        authority.check_session(attached).map_err(refused)?;
        Ok(self.state.selected.context.into())
    }
    /// Receiving is a read of authenticated original custody, not a financial
    /// owner startup. Bind its actual account and full context even when this
    /// native session deliberately holds no operational capability.
    pub(crate) fn receiving_binding(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
    ) -> Result<(ViewToken, Id, AccountBinding, Id)> {
        self.ordinary_balance_sample()?;
        account.check_wallet(wallet, session)?;
        let (authority, attached) = self.native()?;
        require(Arc::ptr_eq(authority, &wallet.authority))?;
        authority.check_session(attached).map_err(refused)?;
        require(account.identity.context == self.state.selected.context)?;
        Ok((
            self.token()?,
            account.digest()?,
            account.binding(),
            account.identity.owner,
        ))
    }
    /// Exact original Derived allocation and installed CEC context for local
    /// external custody. This issues no actor, payment or chain authority.
    pub(crate) fn external_swap_binding(
        &self,
        token: &ViewToken,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
    ) -> Result<(Id, Id)> {
        self.ordinary_balance_sample()?;
        self.external_swap_cached_binding(token, wallet, session, account)
    }

    pub(crate) fn external_swap_cached_binding(
        &self,
        token: &ViewToken,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
    ) -> Result<(Id, Id)> {
        self.ordinary_balance_cached(token)?;
        self.writable_source_account(wallet, session, account)
    }

    fn writable_source_account(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
    ) -> Result<(Id, Id)> {
        self.require_writable()?;
        account.check_wallet(wallet, session)?;
        let (authority, attached) = self.native()?;
        require(
            Arc::ptr_eq(authority, &wallet.authority)
                && account.identity.context == self.state.selected.context,
        )?;
        authority.check_session(attached).map_err(refused)?;
        Ok((account.digest()?, account.identity.owner))
    }
    pub(crate) fn external_swap_selection_pin(&self, token: &ViewToken) -> Result<Id> {
        self.token_matches(token)?;
        self.snapshot
            .as_ref()
            .ok_or(WalletError::RecoveryGuarded)?
            .external_swap_pin()
    }
    /// Native current selection/account binding for the ordinary read cache.
    pub(crate) fn ordinary_balance_binding(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
    ) -> Result<(ViewToken, Id, Id, AccountContext)> {
        self.ordinary_balance_sample()?;
        let (account_id, wallet_id, context) =
            self.selected_account_binding(wallet, session, account)?;
        Ok((self.token()?, account_id, wallet_id, context))
    }

    fn selected_account_binding(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
    ) -> Result<(Id, Id, AccountContext)> {
        account.check_wallet(wallet, session)?;
        let (authority, attached) = self.native()?;
        require(Arc::ptr_eq(authority, &wallet.authority))?;
        authority.check_session(attached).map_err(refused)?;
        let (wallet_id, owner, context) = wallet.ordinary_balance_source(session)?;
        require(
            account.identity.owner == owner
                && account.context() == context
                && account.identity.context == self.state.selected.context,
        )?;
        Ok((account.digest()?, wallet_id, context))
    }

    pub(crate) fn original_protection_binding(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        client: &RuntimeClient,
        original: &OriginalCommandRoute,
    ) -> Result<(Id, AccountContext)> {
        let (account_id, _, context) = self.selected_account_binding(wallet, session, account)?;
        wallet.check_managed_client(session, client)?;
        let binding = original.account_binding();
        require(
            original.account_identity() == account_id
                && binding.context == context
                && binding.backend == account.identity.backend,
        )?;
        original.check_route_client(client).map_err(refused)?;
        Ok((account_id, context))
    }

    pub(crate) fn original_protection_lease(
        &self,
        token: &ViewToken,
    ) -> Result<Arc<dyn Fn() -> Result<std::fs::File> + Send + Sync>> {
        self.ordinary_balance_cached(token)?;
        let store = self.store.clone().ok_or(WalletError::RecoveryGuarded)?;
        let snapshot = self.snapshot.clone().ok_or(WalletError::RecoveryGuarded)?;
        Ok(Arc::new(move || store.lease_snapshot(&snapshot)))
    }

    #[cfg(feature = "s10-local-node-test")]
    pub(crate) fn local_node_selection(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
    ) -> Result<(Id, Id, AccountContext)> {
        let token = self.token()?;
        let (account, _) = self.writable_source_account(wallet, session, account)?;
        let snapshot = self.snapshot.as_ref().ok_or(WalletError::RecoveryGuarded)?;
        let pin = cec_nam::digest(
            b"CEC/S10/local-node-wallet-selection/v1",
            &[
                &token.instance,
                &token.generation.to_le_bytes(),
                &token.selection.id,
                &snapshot.digest(),
                &account,
            ],
        );
        Ok((pin, account, self.state.selected.context.into()))
    }

    #[cfg(feature = "s10-local-node-test")]
    pub(crate) fn lease_local_node_selection(&self) -> Result<std::fs::File> {
        let store = self.store.as_ref().ok_or(WalletError::RecoveryGuarded)?;
        let snapshot = self.snapshot.as_ref().ok_or(WalletError::RecoveryGuarded)?;
        store.lease_snapshot(snapshot)
    }

    fn ordinary_balance_sample(&self) -> Result<()> {
        self.sample_current()?;
        // A different native selector can edit the same authenticated store.
        // Revision/history equality catches external A→B→A without polling in
        // cached rendering or serializing the held immutable snapshot again.
        let result = match (&self.store, &self.snapshot) {
            (Some(store), Some(snapshot)) => store
                .snapshot()
                .and_then(|current| require(current == *snapshot)),
            (None, None) => Ok(()),
            _ => Err(WalletError::RecoveryGuarded),
        };
        if result.is_err() {
            self.revoke_public_receiving();
        }
        result
    }
    pub(crate) fn ordinary_balance_publish<T>(
        &self,
        token: &ViewToken,
        publish: impl FnOnce() -> T,
    ) -> Result<T> {
        self.ordinary_balance_sample()?;
        self.token_matches(token)?;
        let (authority, session) = self.native()?;
        authority.publish_session(session, publish).map_err(refused)
    }
    pub(crate) fn ordinary_balance_cached(&self, token: &ViewToken) -> Result<()> {
        require(!self.uncertain)?;
        self.token_matches(token)
    }

    pub(super) fn publish_activity<T>(
        &self,
        token: &ViewToken,
        publish: impl FnOnce(bool) -> T,
    ) -> Result<T> {
        self.publish_selected(token, || publish(self.state.hide_amounts))
    }

    // Lock session first, then the same authenticated revision lease used by
    // the writers. A concurrent selection/privacy change cannot slip between
    // the revision check and release of scoped DATA.
    pub(crate) fn publish_selected<T>(
        &self,
        token: &ViewToken,
        publish: impl FnOnce() -> T,
    ) -> Result<T> {
        self.ordinary_balance_cached(token)?;
        let (authority, session) = self.native()?;
        authority
            .publish_session(session, || self.publish_selected_snapshot(publish))
            .map_err(refused)?
    }

    fn publish_selected_snapshot<T>(&self, publish: impl FnOnce() -> T) -> Result<T> {
        match (&self.store, &self.snapshot) {
            (Some(store), Some(snapshot)) => store.publish_snapshot(snapshot, publish),
            (None, None) if (self.current)() => Ok(publish()),
            _ => Err(WalletError::RecoveryGuarded),
        }
    }
    fn replay(&mut self, operation: Id, intent: Id) -> Result<bool> {
        self.require_writable()?;
        self.sample_current()?;
        self.revoke_public_receiving();
        self.uncertain = true;
        let (authority, session) = self.native()?.clone();
        let replay = authority
            .publish_session(&session, || {
                self.store
                    .as_ref()
                    .ok_or(WalletError::RecoveryGuarded)?
                    .retry_intent(operation, intent)
            })
            .map_err(refused)??;
        if let Some(snapshot) = replay {
            self.state = serde_json::from_slice(snapshot.bytes()).map_err(refused)?;
            self.state.validate()?;
            self.snapshot = Some(snapshot);
            self.generation = self.generation.checked_add(1).ok_or(WalletError::Limit)?;
            self.uncertain = false;
            self.sample_current()?;
            Ok(true)
        } else {
            self.uncertain = false;
            Ok(false)
        }
    }
    fn update(&mut self, operation: Id, intent: Id, state: State) -> Result<()> {
        self.require_writable()?;
        self.sample_current()?;
        if self.replay(operation, intent)? {
            return Ok(());
        }
        self.commit(operation, intent, state)
    }
    // Caller already checked exact replay and command-specific CAS. The same
    // lifecycle lock owns publication and the durable local write.
    fn commit(&mut self, operation: Id, intent: Id, state: State) -> Result<()> {
        self.commit_guarded(operation, intent, state, || Ok(()))
    }

    fn commit_guarded<G>(
        &mut self,
        operation: Id,
        intent: Id,
        state: State,
        check: impl FnOnce() -> Result<G>,
    ) -> Result<()> {
        self.commit_checked_draft(operation, intent, state, check, None, None)
    }

    fn commit_checked_draft<G>(
        &mut self,
        operation: Id,
        intent: Id,
        state: State,
        check: impl FnOnce() -> Result<G>,
        handoff: Option<send_handoff::ReceivingSendRoute<'_>>,
        fixed_request: Option<FixedRequestDraftInput>,
    ) -> Result<()> {
        state.validate()?;
        let next_generation = self.generation.checked_add(1).ok_or(WalletError::Limit)?;
        let bytes = encode(&state)?;
        let (authority, session) = self.native()?.clone();
        let snapshot = authority
            .publish_session(&session, || {
                let _guard = check()?;
                // Conceal cached DATA before a write whose reply could be lost.
                // Reopen reconciles the exact candidate if publication fails.
                self.generation = next_generation;
                self.logical_activity.clear();
                self.uncertain = true;
                self.store
                    .as_ref()
                    .ok_or(WalletError::RecoveryGuarded)?
                    .update_intent_checked(
                        operation,
                        self.snapshot
                            .as_ref()
                            .ok_or(WalletError::RecoveryGuarded)?
                            .digest(),
                        intent,
                        &bytes,
                        || {
                            if let Some(route) = handoff {
                                route.require_absent()?;
                            }
                            if let Some(request) = fixed_request {
                                let time = std::time::SystemTime::now()
                                    .duration_since(std::time::UNIX_EPOCH)
                                    .map_err(refused)?
                                    .as_secs();
                                if !request.current(time) {
                                    return Err(WalletError::ContactExpired);
                                }
                            }
                            Ok(())
                        },
                    )
            })
            .map_err(refused)??;
        self.state = serde_json::from_slice(snapshot.bytes()).map_err(refused)?;
        self.snapshot = Some(snapshot);
        self.state.validate()?;
        self.uncertain = false;
        self.sample_current()
    }
    pub fn select(&mut self, operation: Id, network: Id) -> Result<()> {
        self.require_writable()?;
        self.sample_current()?;
        let n = self
            .configuration
            .installed
            .iter()
            .find(|n| n.id == network && self.selectable(n))
            .ok_or(WalletError::Network)?;
        let mut state = self.state.clone();
        state.selected = Selection {
            id: n.id,
            context: n.context.into(),
        };
        state.locked_receiving = None;
        let intent = state.selected.intent()?;
        self.update(operation, intent, state)
    }
    pub fn enable_testnet(&mut self, operation: Id, enabled: bool) -> Result<()> {
        self.require_writable()?;
        let mut state = self.state.clone();
        state.testnet_enabled = enabled;
        let intent = hash(&encode(&("testnet-visibility-v1", enabled))?);
        self.update(operation, intent, state)
    }
    /// Installation-local display policy. This RAM read does not open custody;
    /// final display publication still checks CURRENT and external revisions.
    pub fn hide_amounts(&self) -> Result<bool> {
        require(!self.uncertain)?;
        let (authority, session) = self.native()?;
        authority
            .publish_session_cached(session, || self.state.hide_amounts)
            .map_err(refused)
    }
    /// Durable exact-operation mutation; not synchronized or portable material.
    pub fn set_hide_amounts(&mut self, operation: Id, hidden: bool) -> Result<()> {
        self.require_writable()?;
        let mut state = self.state.clone();
        state.hide_amounts = hidden;
        let intent = hash(&encode(&("installation-hide-amounts-v1", hidden))?);
        self.update(operation, intent, state)
    }
    /// Explicit consent for one authenticated selected account and full context.
    /// No import, backup, sync or account switch creates this consent.
    pub fn set_locked_receiving(
        &mut self,
        operation: Id,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        enabled: bool,
    ) -> Result<()> {
        self.require_writable()?;
        self.receiving_binding(wallet, session, account)?;
        let consent = LockedReceivingConsent {
            selection: self.state.selected.clone(),
            account: account.identity.clone(),
        };
        let intent = hash(&encode(&(
            "installation-locked-receiving-v1",
            &consent,
            enabled,
        ))?);
        let mut state = self.state.clone();
        state.locked_receiving = enabled.then_some(consent);
        self.update(operation, intent, state)
    }
    pub fn locked_receiving_enabled(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
    ) -> Result<bool> {
        self.receiving_binding(wallet, session, account)?;
        Ok(self.state.locked_receiving.as_ref().is_some_and(|consent| {
            consent.selection == self.state.selected && consent.account == account.identity
        }))
    }
    pub(crate) fn locked_receiving_permit(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
    ) -> Result<crate::native_locked_receiving::LockedReceivingPermit> {
        require(self.locked_receiving_enabled(wallet, session, account)?)?;
        let valid = Arc::new(Mutex::new(true));
        let mut signals = public_signals().lock().map_err(refused)?;
        let signals = signals
            .entry((self.directory.clone(), self.vault))
            .or_default();
        signals.retain(|signal| signal.strong_count() != 0);
        signals.push(Arc::downgrade(&valid));
        Ok(crate::native_locked_receiving::LockedReceivingPermit {
            context: account.context(),
            valid,
        })
    }
    /// Deliberate installation-local visibility preference, never token
    /// admission or financial authority. Unknown full IDs remain unresolved.
    /// Unfollowing cannot hide CEC or genuine holdings from the asset collector.
    pub fn set_asset_follow(
        &mut self,
        token: &ViewToken,
        operation: Id,
        asset: Id,
        followed: bool,
    ) -> Result<()> {
        self.require_writable()?;
        self.sample_current()?;
        self.token_matches(token)?;
        let follow = AssetFollow {
            context: self.state.selected.context,
            asset,
        };
        let intent = hash(&encode(&("asset-follow-v1", &follow, followed))?);
        if self.replay(operation, intent)? {
            return Ok(());
        }
        let mut state = self.state.clone();
        if followed {
            if !state.follows.contains(&follow) {
                if state.follows.len() == MAX_ASSET_FOLLOWS {
                    return Err(WalletError::Limit);
                }
                state.follows.push(follow);
            }
        } else {
            state.follows.retain(|previous| previous != &follow);
        }
        self.update(operation, intent, state)
    }
    fn selected_follows(&self) -> Vec<Id> {
        let mut assets: Vec<_> = self
            .state
            .follows
            .iter()
            .filter(|follow| follow.context == self.state.selected.context)
            .map(|follow| follow.asset)
            .collect();
        assets.sort_unstable();
        assets
    }
    /// Explicit protected acquisition for the selected full runtime context.
    /// Requires a live session and rechecks external selected-store revisions.
    /// Obtain a ViewToken with this acquisition and use it at final publication.
    pub fn followed_assets(&self) -> Result<Vec<Id>> {
        self.require_writable()?;
        self.ordinary_balance_sample()?;
        require(self.selected().is_some())?;
        let (authority, session) = self.native()?;
        authority
            .publish_session(session, || self.selected_follows())
            .map_err(refused)
    }
    /// RAM-only display under the acquisition token. No file/CURRENT polling.
    /// Explicit acquisition/publication still owns external revision checks.
    pub fn cached_followed_assets(&self, token: &ViewToken) -> Result<Vec<Id>> {
        self.require_writable()?;
        self.ordinary_balance_cached(token)?;
        let (authority, session) = self.native()?;
        authority
            .publish_session_cached(session, || self.selected_follows())
            .map_err(refused)
    }
    /// Replacing host configuration preserves selected tuple and every draft.
    /// A same-ID replacement with another genesis becomes unavailable.
    pub fn replace_configuration(&mut self, configuration: NetworkConfiguration) -> Result<()> {
        self.sample_current()?;
        self.revoke_public_receiving();
        self.generation = self.generation.checked_add(1).ok_or(WalletError::Limit)?;
        self.configuration = configuration;
        Ok(())
    }
    fn draft_scope(&self, token: &ViewToken, account: &AccountRoute) -> Result<()> {
        self.require_writable()?;
        self.sample_current()?;
        self.token_matches(token)?;
        account.check()?;
        // The protected selector owns installation scope. A deliberately
        // selected source account may have separate independently authenticated
        // custody, as with the existing account financial preparation path.
        require(account.identity.context == self.state.selected.context)
    }
    /// Deliberate edited fields autosave only the exact selected unapproved
    /// revision. A second ID for the same source account refuses.
    pub fn edit_draft(
        &mut self,
        token: &ViewToken,
        account: &AccountRoute,
        id: Id,
        parent: Option<Id>,
        revision: Id,
        fields: DraftFields,
    ) -> Result<()> {
        self.edit_draft_inner(
            token,
            account,
            id,
            parent,
            revision,
            fields,
            None,
            false,
            || Ok(()),
        )
        .map(|_| ())
    }
    fn draft_edit_intent(
        account: &AccountRoute,
        id: Id,
        parent: Option<Id>,
        revision: Id,
        fields: &DraftFields,
        verified_input: Option<VerifiedDraftInput>,
    ) -> Result<Id> {
        let body = match verified_input {
            Some(VerifiedDraftInput::Receiving(input)) => encode(&(
                "receiving-draft-edit-v1",
                &account.identity,
                id,
                parent,
                revision,
                fields,
                input,
            ))?,
            Some(VerifiedDraftInput::FixedRequest(input)) => encode(&(
                "fixed-request-draft-create-v1",
                &account.identity,
                id,
                parent,
                revision,
                fields,
                input,
            ))?,
            None => encode(&(
                "draft-edit-v1",
                &account.identity,
                id,
                parent,
                revision,
                fields,
            ))?,
        };
        Ok(hash(&body))
    }
    #[allow(clippy::too_many_arguments)]
    fn edit_draft_inner(
        &mut self,
        token: &ViewToken,
        account: &AccountRoute,
        id: Id,
        parent: Option<Id>,
        revision: Id,
        fields: DraftFields,
        verified_input: Option<VerifiedDraftInput>,
        replace_batch_from_share: bool,
        permit_write: impl FnOnce() -> Result<()>,
    ) -> Result<bool> {
        self.draft_scope(token, account)?;
        require(id != [0; 32] && revision != [0; 32] && parent != Some(revision))?;
        let intent =
            Self::draft_edit_intent(account, id, parent, revision, &fields, verified_input)?;
        if self.replay(revision, intent)? {
            return Ok(true);
        }
        require(
            !self
                .state
                .drafts
                .iter()
                .any(|draft| draft.id == id && draft.repeat_payment),
        )?;
        if !replace_batch_from_share
            && self
                .state
                .drafts
                .iter()
                .any(|draft| draft.id == id && draft.batch.is_some())
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let handoff = self
            .state
            .drafts
            .iter()
            .find(|draft| draft.id == id)
            .map(|draft| send_handoff::ReceivingSendRoute::for_draft(account, draft))
            .transpose()?
            .flatten();
        if let Some(route) = &handoff {
            route.require_absent()?;
        }
        self.install_draft_guarded(
            revision,
            intent,
            Draft {
                id,
                revision,
                parent,
                account: account.identity.clone(),
                fields,
                batch: None,
                repeat_payment: false,
                repeat_origin: None,
                receiving_input: match verified_input {
                    Some(VerifiedDraftInput::Receiving(input)) => Some(input),
                    _ => None,
                },
                fixed_request_input: match verified_input {
                    Some(VerifiedDraftInput::FixedRequest(input)) => Some(input),
                    _ => None,
                },
                composition: None,
            },
            permit_write,
            handoff,
        )?;
        Ok(false)
    }
    fn install_draft(&mut self, revision: Id, intent: Id, next: Draft) -> Result<()> {
        self.install_draft_guarded(revision, intent, next, || Ok(()), None)
    }
    fn install_draft_guarded(
        &mut self,
        revision: Id,
        intent: Id,
        next: Draft,
        permit_write: impl FnOnce() -> Result<()>,
        handoff: Option<send_handoff::ReceivingSendRoute<'_>>,
    ) -> Result<()> {
        let source = hash(&encode(&next.account)?);
        let fixed_request = next.fixed_request_input;
        let mut state = self.state.clone();
        require(!state.app_drafts.iter().any(|receipt| receipt.id == next.id))?;
        let snapshot = self.snapshot.as_ref().ok_or(WalletError::RecoveryGuarded)?;
        if let Some(old) = state.drafts.iter_mut().find(|d| d.id == next.id) {
            require(old.account == next.account && next.parent == Some(old.revision))?;
            require(snapshot.batch(source, old.id, old.revision).is_none())?;
            // Preserve the independently checked receiving expectations and
            // provenance when a different editor targets this working slot.
            require(old.receiving_input.is_some() == next.receiving_input.is_some())?;
            require(old.repeat_payment == next.repeat_payment)?;
            require(match (&old.repeat_origin, &next.repeat_origin) {
                (Some(old), Some(next)) => old.same_history(next),
                (None, None) => true,
                _ => false,
            })?;
            require(
                old.fixed_request_input.is_none()
                    && next.fixed_request_input.is_none()
                    && old.batch_receiving_inputs().is_none()
                    && next.batch_receiving_inputs().is_none(),
            )?;
            require(old.receiving_input.is_none() || handoff.is_some())?;
            *old = next;
        } else {
            require(next.parent.is_none())?;
            state.drafts.push(next);
        }
        // The same state validation and store CAS own occupancy for all formats.
        self.commit_checked_draft(
            revision,
            intent,
            state,
            permit_write,
            handoff,
            fixed_request,
        )
    }
    /// Discover the selected account's current draft after navigation or cold
    /// reopen. Absence is explicit and never manufactures a fresh draft.
    pub fn working_draft(
        &self,
        token: &ViewToken,
        account: &AccountRoute,
    ) -> Result<Option<DraftView>> {
        self.publish_draft(token, account, false, |draft| draft)
    }

    /// Publish editor data only while ordinary display privacy permits it.
    /// The callback runs under the selected native session and store snapshot.
    pub fn publish_working_draft<T>(
        &self,
        token: &ViewToken,
        account: &AccountRoute,
        publish: impl FnOnce(Option<DraftView>) -> T,
    ) -> Result<T> {
        self.publish_draft(token, account, true, publish)
    }

    fn publish_draft<T>(
        &self,
        token: &ViewToken,
        account: &AccountRoute,
        respect_privacy: bool,
        publish: impl FnOnce(Option<DraftView>) -> T,
    ) -> Result<T> {
        self.draft_scope(token, account)?;
        let draft = self
            .state
            .drafts
            .iter()
            .find(|d| d.account.same_source(&account.identity));
        if let Some(draft) = draft {
            require(draft.account == account.identity)?;
        }
        let app_draft = draft.filter(|draft| {
            self.state.app_drafts.iter().any(|receipt| receipt.id == draft.id)
        });
        let format = draft.map(|d| {
            if app_draft.is_some() {
                DraftFormat::ExternalApp
            } else if let (Some(origin), Some(input)) = (&d.repeat_origin, d.receiving_input) {
                DraftFormat::VerifiedRepeat(input, origin.key())
            } else if d.repeat_payment {
                DraftFormat::Repeat
            } else if let Some(input) = d.fixed_request_input {
                DraftFormat::VerifiedFixedRequest(input)
            } else if d.fields.request_id.is_some() {
                DraftFormat::Request
            } else if d.batch_receiving_inputs().is_some() {
                DraftFormat::ManagedBatch
            } else if d.batch.is_some() {
                DraftFormat::Batch
            } else if let Some(input) = d.receiving_input {
                DraftFormat::VerifiedReceiving(input)
            } else {
                DraftFormat::Other
            }
        });
        let project = |app_source| {
            account.check()?;
            require(!respect_privacy || !self.state.hide_amounts)?;
            Ok(publish(draft.zip(format).map(|(d, format)| DraftView {
                id: d.id,
                revision: d.revision,
                parent: d.parent,
                fields: d.fields.clone(),
                selected_fee: d.selected_fee(),
                app_source,
                format,
            })))
        };
        if let Some(draft) = app_draft {
            self.ordinary_balance_cached(token)?;
            let (authority, session) = self.native()?;
            return authority.publish_session(session, || {
                self.publish_local_app_draft_source(account, draft.id, |source| {
                    self.publish_selected_snapshot(|| project(source))?
                })
            }).map_err(refused)?;
        }
        self.publish_selected(token, || project(None))?
    }
    pub fn draft(&self, token: &ViewToken, account: &AccountRoute, id: Id) -> Result<DraftView> {
        let draft = self
            .working_draft(token, account)?
            .ok_or(WalletError::RecoveryGuarded)?;
        require(draft.id == id)?;
        Ok(draft)
    }
    /// Remove only an exact current unapproved local draft. The operation ID
    /// permits same-original lost-ack reconciliation without deleting a successor.
    /// Financial originals are owned by separate stores and are never addressed.
    pub fn discard_draft(
        &mut self,
        token: &ViewToken,
        account: &AccountRoute,
        id: Id,
        parent: Id,
        operation: Id,
    ) -> Result<()> {
        self.discard_draft_guarded(token, account, id, parent, operation, || Ok(()))
    }

    /// As with the ordinary exact discard, a replay only acknowledges the
    /// original. A new write first needs the host's last non-reentrant check.
    pub fn discard_draft_guarded(
        &mut self,
        token: &ViewToken,
        account: &AccountRoute,
        id: Id,
        parent: Id,
        operation: Id,
        permit_write: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        self.discard_draft_after_resolution(
            token,
            account,
            id,
            parent,
            operation,
            false,
            permit_write,
        )
    }

    fn discard_draft_after_resolution(
        &mut self,
        token: &ViewToken,
        account: &AccountRoute,
        id: Id,
        parent: Id,
        operation: Id,
        resolved: bool,
        permit_write: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let intent = self
            .draft_discard_receipt(token, account, id, parent, operation)?
            .intent;
        if self.replay(operation, intent)? {
            return Ok(());
        }
        let mut state = self.state.clone();
        let index = state
            .drafts
            .iter()
            .position(|d| d.id == id && d.account == account.identity)
            .ok_or(WalletError::RecoveryGuarded)?;
        require(state.drafts[index].revision == parent)?;
        require(!state.drafts[index].repeat_payment || !self.state.hide_amounts)?;
        require(
            !self.state.hide_amounts
                || !state.app_drafts.iter().any(|receipt| receipt.id == id),
        )?;
        if state.drafts[index].batch.is_some() {
            require(!resolved && !self.state.hide_amounts)?;
            self.require_batch_unhanded(account, id, parent)?;
        }
        let handoff = if resolved {
            None
        } else {
            send_handoff::ReceivingSendRoute::for_draft(account, &state.drafts[index])?
        };
        if let Some(route) = &handoff {
            route.require_absent()?;
        }
        state.drafts.remove(index);
        self.commit_checked_draft(operation, intent, state, permit_write, handoff, None)
    }

    /// Capture the exact discard intent before attempting its ordinary CAS.
    pub fn draft_discard_receipt(
        &self,
        token: &ViewToken,
        account: &AccountRoute,
        id: Id,
        parent: Id,
        operation: Id,
    ) -> Result<DraftMutation> {
        self.draft_scope(token, account)?;
        require(id != [0; 32] && parent != [0; 32] && operation != [0; 32])?;
        Ok(DraftMutation {
            operation,
            source: account.digest()?,
            intent: Self::draft_discard_intent(account, id, parent)?,
        })
    }

    fn draft_discard_intent(account: &AccountRoute, id: Id, parent: Id) -> Result<Id> {
        Ok(hash(&encode(&(
            "draft-discard-v1",
            &account.identity,
            id,
            parent,
        ))?))
    }

    /// Read the exact original from authenticated operation history. This
    /// does not create or retry a mutation when its original is absent.
    pub fn query_draft_mutation(
        &self,
        token: &ViewToken,
        account: &AccountRoute,
        receipt: DraftMutation,
    ) -> Result<bool> {
        self.draft_scope(token, account)?;
        require(receipt.source == account.digest()?)?;
        let snapshot = self.snapshot.as_ref().ok_or(WalletError::RecoveryGuarded)?;
        self.publish_selected(token, || {
            snapshot.has_intent(receipt.operation, receipt.intent)
        })?
    }
    fn input_routes(&self) -> Vec<InputRoute> {
        self.configuration
            .installed
            .iter()
            .map(|n| InputRoute {
                id: n.id,
                context: n.context,
                enabled: self.selectable(n),
            })
            .collect()
    }
    pub fn inspect_inputs(
        &self,
        token: &ViewToken,
        inputs: &[SignedInput<'_>],
        trusted_now: u64,
    ) -> Result<BatchObservation> {
        self.sample_current()?;
        self.token_matches(token)?;
        let result = input::validate_batch(
            &self.input_routes(),
            &self.state.selected.context.into(),
            inputs,
            trusted_now,
        )?;
        self.publish(token, || result)
    }
    pub(crate) fn checked_draft(
        &self,
        token: &ViewToken,
        account: &AccountRoute,
        id: Id,
        revision: Id,
        inputs: &[SignedInput<'_>],
        trusted_now: u64,
    ) -> Result<Command> {
        self.sample_current()?;
        self.token_matches(token)?;
        account.check()?;
        let d = self
            .state
            .drafts
            .iter()
            .find(|d| d.id == id && d.revision == revision && d.account == account.identity)
            .ok_or(WalletError::RecoveryGuarded)?;
        require(
            d.account.context == self.state.selected.context
                && !self.state.app_drafts.iter().any(|receipt| receipt.id == id)
                && inputs.len() == d.fields.rows.len()
                && (d.batch.is_none() || d.fields.rows.len() == 1)
                && (!d.repeat_payment || d.repeat_origin.is_some()),
        )?;
        if let Some(expected) = d.fixed_request_input {
            let ([SignedInput::FixedRequestEnvelope(input)], [row]) =
                (inputs, d.fields.rows.as_slice())
            else {
                return Err(WalletError::Request);
            };
            let protected = input::FixedRequestEnvelopeInput::new(
                &row.input,
                &row.payment.root_hex,
                account.context(),
                expected,
            )?;
            require(*input == protected)?;
        } else if let Some(expected) = d.receiving_input {
            let ([SignedInput::ReceivingEnvelope(input)], [row]) =
                (inputs, d.fields.rows.as_slice())
            else {
                return Err(WalletError::Request);
            };
            let protected = input::ReceivingEnvelopeInput::new(
                &row.input,
                &row.payment.root_hex,
                account.context(),
                expected.destination,
                expected.delivery_generation,
            )?;
            require(*input == protected)?;
        } else {
            require(inputs.iter().zip(&d.fields.rows).all(|(input, row)| {
                !matches!(
                    input,
                    SignedInput::ReceivingEnvelope(_) | SignedInput::FixedRequestEnvelope(_)
                ) && input.raw_input_bytes() == row.input
            }))?;
        }
        require(
            self.inspect_inputs(token, inputs, trusted_now)?
                .all_valid_for_selected(),
        )?;
        require(inputs.iter().zip(&d.fields.rows).all(|(i, row)| {
            i.matches_payment(&row.payment, d.fields.request_id.as_deref(), &d.fields.memo)
        }))?;
        let command = Command::Quote {
            legs: d.fields.rows.iter().map(|r| r.payment.clone()).collect(),
            memo: d.fields.memo.clone(),
            request_id: d.fields.request_id.clone(),
            fee: d.fields.fee,
        };
        require(command.valid())?;
        Ok(command)
    }
    /// All rows are freshly validated before ordinary local approval is offered.
    pub fn prepare_batch(
        &self,
        token: &ViewToken,
        account: &AccountRoute,
        id: Id,
        revision: Id,
        inputs: &[SignedInput<'_>],
        trusted_now: u64,
        wallet: &NativeWallet,
        session: &Session,
    ) -> Result<BatchPreparation> {
        self.require_writable()?;
        account.check_wallet(wallet, session)?;
        require(
            self.state
                .drafts
                .iter()
                .find(|d| d.id == id)
                .is_some_and(|d| {
                    d.verified_input().is_none()
                        && d.batch.as_ref().is_none_or(|batch| batch.fee_selected)
                        && (!d.repeat_payment || d.selected_fee().is_some())
                }),
        )?;
        let command = self.checked_draft(token, account, id, revision, inputs, trusted_now)?;
        let binding = hash(&encode(&(
            self.instance,
            self.generation,
            id,
            revision,
            account.digest()?,
            &command,
        ))?);
        let preview = wallet
            .authority
            .preview_network_preparation(session, &binding)
            .map_err(refused)?;
        self.publish(token, || BatchPreparation {
            token: token.clone(),
            draft: id,
            revision,
            binding,
            account: account.identity.clone(),
            preview,
            authority: wallet.authority.clone(),
            session: session.clone(),
        })
    }
    /// Revalidate at consumption (including expiry); this ends at local
    /// preparation. The ordinary runtime quote/Confirm flow still owns consent.
    pub fn approve_batch(
        &self,
        prepared: BatchPreparation,
        account: &AccountRoute,
        inputs: &[SignedInput<'_>],
        trusted_now: u64,
        approval: &WireAuthorization,
    ) -> Result<PreparedBatch> {
        self.require_writable()?;
        require(prepared.account == account.identity)?;
        let command = self.checked_draft(
            &prepared.token,
            account,
            prepared.draft,
            prepared.revision,
            inputs,
            trusted_now,
        )?;
        prepared
            .authority
            .check_preview_authorization(&prepared.session, &prepared.preview, approval)
            .map_err(refused)?;
        prepared
            .authority
            .consume_network_preparation(approval, &prepared.binding)
            .map_err(refused)?;
        self.publish(&prepared.token, || PreparedBatch {
            quote_request: command,
        })
    }
    /// Retains NOT_DISPATCHED contact payment DATA using the actual client codec.
    /// Full account and socket route are pinned before the request is retained.
    pub fn retain_original(
        &self,
        token: &ViewToken,
        account: &AccountRoute,
        socket: &Path,
        state_directory: &Path,
        command: TypedRuntimeCommand,
    ) -> Result<OriginalCommandRoute> {
        self.require_writable()?;
        self.sample_current()?;
        self.token_matches(token)?;
        account.check()?;
        require(account.identity.context == self.state.selected.context)?;
        let client = Arc::new(
            RuntimeClient::open_protected(socket, state_directory, account.key.clone())
                .map_err(refused)?,
        );
        let (a, s) = self.native()?;
        client
            .retain_bound(&account.binding(), account.digest()?, command)
            .map_err(refused)?
            .guard_observation(a.clone(), s.clone())
            .map_err(refused)
    }
    /// Exact original discovery is independent of the visible network. Missing
    /// full-context adjuncts remain guarded; selection cannot backfill them.
    pub fn open_original(
        &self,
        account: &AccountRoute,
        socket: &Path,
        state_directory: &Path,
        id: &str,
    ) -> Result<OriginalCommandRoute> {
        self.require_writable()?;
        self.sample_current()?;
        account.check()?;
        let client = Arc::new(
            RuntimeClient::open_protected(socket, state_directory, account.key.clone())
                .map_err(refused)?,
        );
        let (a, s) = self.native()?;
        client
            .load_original_route(&account.binding(), account.digest()?, id)
            .map_err(refused)?
            .guard_observation(a.clone(), s.clone())
            .map_err(refused)
    }
    /// Reopen an existing original through this authenticated native owner.
    /// Discovery follows the captured account/context, not the visible network.
    /// This cannot create or backfill a missing original route.
    pub fn open_original_with_client(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        client: &Arc<RuntimeClient>,
        id: &str,
    ) -> Result<OriginalCommandRoute> {
        self.require_writable()?;
        account.check_wallet(wallet, session)?;
        wallet.check_managed_client(session, client)?;
        client
            .load_original_route(&account.binding(), account.digest()?, id)
            .map_err(refused)?
            .guard_observation(wallet.authority.clone(), session.clone())
            .map_err(refused)
    }
    /// The exact financial caller has already checked the current quote and
    /// native consent. Persist through the existing protected original codec.
    /// Do not hold a publication mutex while entering the managed client.
    pub(crate) fn retain_managed_original(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        token: &ViewToken,
        account: &AccountRoute,
        client: &Arc<RuntimeClient>,
        command: TypedRuntimeCommand,
    ) -> Result<OriginalCommandRoute> {
        self.ordinary_balance_sample()?;
        self.retain_managed_original_at_snapshot(wallet, session, token, account, client, command)
    }

    pub(crate) fn retain_managed_original_at_snapshot(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        token: &ViewToken,
        account: &AccountRoute,
        client: &Arc<RuntimeClient>,
        command: TypedRuntimeCommand,
    ) -> Result<OriginalCommandRoute> {
        self.require_writable()?;
        self.ordinary_balance_cached(token)?;
        self.selected_account_binding(wallet, session, account)?;
        wallet.check_managed_client(session, client)?;
        client
            .retain_bound(&account.binding(), account.digest()?, command)
            .map_err(refused)?
            .guard_observation(wallet.authority.clone(), session.clone())
            .map_err(refused)
    }
}
macro_rules! redact { ($($t:ty),*) => {$ (impl std::fmt::Debug for $t {fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result {f.write_str(concat!(stringify!($t),"([REDACTED])"))}})*}; }
redact!(
    InstalledNetwork,
    NetworkConfiguration,
    AccountRoute,
    DraftRow,
    DraftFields,
    DraftView,
    ViewToken,
    BatchPreparation,
    PreparedBatch,
    NativeNetwork
);

#[path = "native_service_routes.rs"]
mod service_routes;
#[cfg(feature = "pndr-local-network-candidate")]
pub(crate) use service_routes::stored_direct_service_binding;
pub(crate) use service_routes::stored_tor_required;
pub use service_routes::*;

#[path = "native_batch_send.rs"]
mod batch_send;
#[cfg(test)]
pub(crate) use batch_send::classify_batch_child;
pub use batch_send::*;

#[path = "native_send_handoff.rs"]
mod send_handoff;

#[path = "native_fee_states.rs"]
mod fee_states;
use fee_states::AccelerationPreferences;
pub use fee_states::*;

fn borrow_credential<'a>(credential: &'a Credential<'a>) -> Credential<'a> {
    match credential {
        Credential::Password { slot, password } => Credential::Password {
            slot: *slot,
            password,
        },
        Credential::Hardware {
            operation_id,
            material,
        } => Credential::Hardware {
            operation_id: *operation_id,
            material,
        },
        Credential::Passkey {
            operation_id,
            material,
        } => Credential::Passkey {
            operation_id: *operation_id,
            material,
        },
        Credential::Unprotected => Credential::Unprotected,
    }
}
