//! Trusted native scanner inputs, exact sensitive actions and inactive results.
use super::*;
use crate::{
    paired_exchange::{
        ExchangeKind, MAX_CARRIER_BYTES, MAX_EXPECTATIONS, OpenedCarrier, PairingConfirmation,
        PairingRequest, open_carrier, seal_carrier,
    },
    pndr_owner_runtime::ServiceSettings,
    protected_setup::{ImportedSpending, ImportedViewing, imports::ExchangeReceiver},
    wallet_recovery_package::{OfflineChecker, RecoveryPreview, files, portable::InactiveImport},
};
use age::x25519;
use cec_disclosure::account_view::PinnedHelpers;
use exchange_selected::{SelectedExchangeExpectation, SelectedExchangePreview, view_expectations};
use portable::{
    FullWalletExchangeCapture, FullWalletExchangeExpectation, FullWalletExchangeFrozen,
};
use std::{
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};

#[path = "native_known_access.rs"]
mod known_access;
#[path = "native_exchange_records.rs"]
mod records;
pub use known_access::*;
use records::{BoundPath, ExchangeRecords, ExportRecord, LiveReceive, ReceiveRecord};

pub enum ExchangeSource<'a> {
    FullWallet {
        own_original: Option<&'a setup::CreateWallet>,
        checker: &'a OfflineChecker,
        helpers: Option<&'a PinnedHelpers>,
    },
    Spending {
        request: &'a setup::CreateWallet,
        minimum_required_until: u64,
        checker: &'a OfflineChecker,
    },
    Viewing {
        request: &'a setup::CreateWallet,
        env: &'a setup::SetupEnvironment<'a>,
        settings: &'a ServiceSettings,
        history: &'a Path,
        helpers: &'a PinnedHelpers,
    },
}
pub struct ExchangeCheckers<'a> {
    pub checker: &'a OfflineChecker,
    pub helpers: Option<&'a PinnedHelpers>,
}
pub enum ExchangePreview {
    FullWallet(Box<RecoveryPreview>),
    Selected(SelectedExchangePreview),
}

pub struct ExchangeExportAction {
    session: Session,
    approval: ActionPreview,
    record: ExportRecord,
    candidate_digest: Option<Id>,
}
impl ExchangeExportAction {
    pub fn peer_request(&self) -> &PairingRequest {
        &self.record.request
    }
    fn is_resend(&self) -> bool {
        self.candidate_digest.is_some()
    }
    pub fn authorization_preview(&self) -> &ActionPreview {
        &self.approval
    }
}
pub struct ExchangeImportAction {
    session: Session,
    approval: ActionPreview,
    request_id: Id,
    confirmation: PairingConfirmation,
    saved: Option<BoundPath>,
    reconcile: bool,
    binding: Id,
    offered: ExchangePreview,
}
impl ExchangeImportAction {
    /// Exact original paired request; contains no peer credential.
    pub fn request_id(&self) -> Id {
        self.request_id
    }
    pub fn confirmation(&self) -> &PairingConfirmation {
        &self.confirmation
    }
    pub fn authorization_preview(&self) -> &ActionPreview {
        &self.approval
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExchangeReceipt {
    pub request_id: Id,
    pub kind: ExchangeKind,
    pub carrier_digest: Id,
    pub result_id: Id,
    pub receipt_id: Id,
}
pub enum ExchangePayload {
    Spending(ImportedSpending),
    Viewing(ImportedViewing),
    FullWallet(InactiveImport),
}
pub struct ExchangeResult {
    session: Session,
    receipt: ExchangeReceipt,
    payload: ExchangePayload,
}
impl ExchangeResult {
    pub fn receipt(&self) -> &ExchangeReceipt {
        &self.receipt
    }
}

pub(super) struct LivePairing {
    id: Id,
    deadline: Instant,
    role: LiveRole,
    _expiry: std::sync::mpsc::Sender<()>,
}
enum LiveRole {
    Receive(Arc<LiveReceive>),
    Send(Option<FullWalletExchangeFrozen>),
}
pub(super) type ExchangeState = Arc<Mutex<Option<LivePairing>>>;

impl LivePairing {
    fn start(state: &ExchangeState, id: Id, deadline: Instant, role: LiveRole) -> Result<Self> {
        let (expiry, cancelled) = std::sync::mpsc::channel::<()>();
        let state = Arc::downgrade(state);
        std::thread::Builder::new()
            .name("wallet-pairing-expiry".into())
            .spawn(move || {
                if cancelled.recv_timeout(deadline.saturating_duration_since(Instant::now()))
                    == Err(std::sync::mpsc::RecvTimeoutError::Timeout)
                {
                    if let Some(state) = state.upgrade() {
                        if let Ok(mut live) = state.lock() {
                            if live.as_ref().is_some_and(|pair| {
                                pair.id == id && pair.deadline <= Instant::now()
                            }) {
                                live.take();
                            }
                        }
                    }
                }
            })
            .map_err(|_| WalletError::Io)?;
        Ok(Self {
            id,
            deadline,
            role,
            _expiry: expiry,
        })
    }
}

fn require(condition: bool) -> Result<()> {
    condition.then_some(()).ok_or(WalletError::RecoveryGuarded)
}
fn unix_now() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(refused)?
        .as_secs())
}
fn selected_expectation(kind: ExchangeKind, raw: &[u8]) -> Result<SelectedExchangeExpectation> {
    match kind {
        ExchangeKind::SelectedSpending => SelectedExchangeExpectation::decode_spending(raw),
        ExchangeKind::SelectedViewing => SelectedExchangeExpectation::decode_viewing(raw),
        ExchangeKind::FullWallet => Err(WalletError::RecoveryGuarded),
    }
}
fn preview(kind: ExchangeKind, raw: &[u8]) -> Result<ExchangePreview> {
    match kind {
        ExchangeKind::FullWallet => Ok(ExchangePreview::FullWallet(Box::new(
            FullWalletExchangeExpectation::decode(raw)?
                .preview()
                .clone(),
        ))),
        _ => Ok(ExchangePreview::Selected(
            selected_expectation(kind, raw)?.preview(),
        )),
    }
}
fn capture_selected(
    wallet: &NativeWallet,
    session: &Session,
    custody: &ProtectedSetup,
    pairing: &PairingRequest,
    source: &ExchangeSource<'_>,
) -> Result<SelectedExchangeExpectation> {
    match (pairing.kind, source) {
        (
            ExchangeKind::SelectedSpending,
            ExchangeSource::Spending {
                request,
                minimum_required_until,
                checker,
            },
        ) => wallet.capture_exchange_spending(
            session,
            custody,
            request,
            pairing.request_id,
            pairing.destination_token,
            &pairing.recipient,
            *minimum_required_until,
            checker,
        ),
        (
            ExchangeKind::SelectedViewing,
            ExchangeSource::Viewing {
                request,
                env,
                settings,
                history,
                helpers,
            },
        ) => wallet.capture_exchange_viewing(
            session,
            request,
            env,
            settings,
            history,
            pairing.request_id,
            pairing.destination_token,
            &pairing.recipient,
            helpers,
        ),
        _ => Err(WalletError::RecoveryGuarded),
    }
}
fn export_binding(record: &ExportRecord, candidate: Option<Id>) -> Id {
    let binding = record.binding();
    if let Some(candidate) = candidate {
        let mut hash = Sha256::new();
        hash.update(b"CEC-S07-RESEND-v1");
        hash.update(binding);
        hash.update(candidate);
        return hash.finalize().into();
    }
    binding
}
fn import_binding(
    record: &ReceiveRecord,
    confirmation: &PairingConfirmation,
    path: Option<&BoundPath>,
) -> Id {
    let mut hash = Sha256::new();
    hash.update(b"CEC-S07-IMPORT-v1");
    hash.update(record.request.commitment());
    hash.update(confirmation.to_qr().as_bytes());
    hash.update(record.destination);
    hash.update(record.scope.wallet_id);
    hash.update(record.scope.root_ref);
    if let Some(path) = path {
        path.binding(&mut hash);
    }
    hash.finalize().into()
}
fn receiving(record: &ReceiveRecord) -> ExchangeReceiver<'_> {
    ExchangeReceiver {
        request_id: record.request.request_id,
        token: record.request.destination_token,
        destination: record.destination,
        scope: record.scope,
        identity: &record.identity,
    }
}
fn check_offer(
    record: &ReceiveRecord,
    confirmation: &PairingConfirmation,
    saved: &[u8],
) -> Result<OpenedCarrier> {
    let opened =
        open_carrier(&record.request, confirmation, &record.identity, saved).map_err(refused)?;
    if record.request.kind != ExchangeKind::FullWallet {
        let expected = selected_expectation(record.request.kind, &opened.expectations)?;
        expected.check_request(
            record.request.request_id,
            record.request.destination_token,
            &record.request.recipient,
        )?;
        require(expected.source() == (opened.source_capture, opened.source_generation))?;
    }
    Ok(opened)
}

impl NativeWallet {
    fn exchange_custody(
        &self,
        session: &Session,
        current: &Credential<'_>,
    ) -> Result<ProtectedSetup> {
        self.authority.check_session(session).map_err(refused)?;
        require(!self.recovery_only && self.protected)?;
        let custody =
            ProtectedSetup::open(&self.directory, self.vault_id, borrow_credential(current))?;
        require(custody.generation() == self.configuration_generation)?;
        Ok(custody)
    }
    fn exchange_records(&self, custody: &ProtectedSetup) -> Result<ExchangeRecords<'_>> {
        Ok(ExchangeRecords {
            directory: &self.directory,
            read_budget: Default::default(),
            key: custody.exchange_record_key()?,
        })
    }
    fn available_exchange(&self) -> Result<()> {
        let mut live = self.exchange.lock().map_err(refused)?;
        if live
            .as_ref()
            .is_some_and(|pairing| pairing.deadline <= Instant::now())
        {
            *live = None;
        }
        require(live.is_none())
    }
    fn require_live_exchange(&self, id: Id, receiving: bool) -> Result<()> {
        let mut live = self.exchange.lock().map_err(refused)?;
        if live
            .as_ref()
            .is_some_and(|pairing| pairing.deadline <= Instant::now())
        {
            *live = None;
        }
        require(live.as_ref().is_some_and(|pairing| {
            pairing.id == id && matches!(pairing.role, LiveRole::Receive(_)) == receiving
        }))
    }
    fn take_live_exchange(&self, id: Id, receiving: bool) -> Result<LiveRole> {
        let mut live = self.exchange.lock().map_err(refused)?;
        require(live.as_ref().is_some_and(|pairing| {
            pairing.id == id
                && pairing.deadline > Instant::now()
                && matches!(pairing.role, LiveRole::Receive(_)) == receiving
        }))?;
        Ok(live.take().ok_or(WalletError::RecoveryGuarded)?.role)
    }
    pub fn cancel_exchange(&self, session: &Session) -> Result<()> {
        self.authority
            .publish_session(session, || {
                self.exchange.lock().map_err(refused)?.take();
                Ok(())
            })
            .map_err(refused)?
    }
    /// Setup-only correlation remains under the existing receiving owner.
    /// Restart returns that same encrypted peer identity within its original
    /// expiry; a missing retained initialized record never generates another.
    pub(crate) fn create_exchange_request_for_setup(
        &self,
        session: &Session,
        kind: ExchangeKind,
        current: Credential<'_>,
        setup: Id,
        expected: Option<Id>,
    ) -> Result<PairingRequest> {
        require(setup != [0; 32])?;
        let custody = self.exchange_custody(session, &current)?;
        let records = self.exchange_records(&custody)?;
        let record = if let Some(record) = records.setup_receive(setup)? {
            record
        } else {
            require(expected.is_none())?;
            self.available_exchange()?;
            let identity = x25519::Identity::generate();
            let request = PairingRequest::new(kind, &identity, unix_now()?).map_err(refused)?;
            let record = ReceiveRecord {
                request,
                identity,
                destination: custody.import_destination()?,
                scope: custody.exchange_import_scope()?,
            };
            records.retain_setup_receive(setup, &record)?;
            record
        };
        require(
            record.request.kind == kind
                && record.destination == custody.import_destination()?
                && record.scope == custody.exchange_import_scope()?
                && expected.is_none_or(|id| id == record.request.request_id),
        )?;
        let remaining = record.request.remaining(unix_now()?).map_err(refused)?;
        let request = record.request.clone();
        let already_live = {
            let live = self.exchange.lock().map_err(refused)?;
            if let Some(live) = live.as_ref() {
                require(
                    live.id == request.request_id
                        && live.deadline > Instant::now()
                        && matches!(live.role, LiveRole::Receive(_)),
                )?;
                true
            } else {
                false
            }
        };
        if already_live {
            return self
                .authority
                .publish_session(session, || {
                    self.require_live_exchange(request.request_id, true)?;
                    Ok(request)
                })
                .map_err(refused)?;
        }
        let live_receive = records.retain_live_receive(record)?;
        let deadline = Instant::now() + remaining;
        self.authority
            .publish_session(session, || {
                let mut live = self.exchange.lock().map_err(refused)?;
                require(live.is_none() && deadline > Instant::now())?;
                *live = Some(LivePairing::start(
                    &self.exchange,
                    request.request_id,
                    deadline,
                    LiveRole::Receive(Arc::new(live_receive)),
                )?);
                Ok(request)
            })
            .map_err(refused)?
    }
    pub fn create_exchange_request(
        &self,
        session: &Session,
        kind: ExchangeKind,
        current: Credential<'_>,
    ) -> Result<PairingRequest> {
        let custody = self.exchange_custody(session, &current)?;
        self.available_exchange()?;
        let deadline = Instant::now() + Duration::from_secs(600);
        let identity = x25519::Identity::generate();
        let request = PairingRequest::new(kind, &identity, unix_now()?).map_err(refused)?;
        let record = ReceiveRecord {
            request,
            identity,
            destination: custody.import_destination()?,
            scope: custody.exchange_import_scope()?,
        };
        let request = record.request.clone();
        let live_receive = self
            .exchange_records(&custody)?
            .retain_live_receive(record)?;
        self.authority
            .publish_session(session, || {
                let mut live = self.exchange.lock().map_err(refused)?;
                require(live.is_none() && deadline > Instant::now())?;
                *live = Some(LivePairing::start(
                    &self.exchange,
                    request.request_id,
                    deadline,
                    LiveRole::Receive(Arc::new(live_receive)),
                )?);
                Ok(request)
            })
            .map_err(refused)?
    }
    /// Called by the trusted native scanner adapter with bytes from the
    /// intended receiver's display. The session itself attests no peer.
    pub fn preview_exchange_export(
        &self,
        session: &Session,
        qr1: &str,
        output: &Path,
        source: ExchangeSource<'_>,
        current: Credential<'_>,
    ) -> Result<ExchangeExportAction> {
        let custody = self.exchange_custody(session, &current)?;
        self.available_exchange()?;
        let request = PairingRequest::from_qr(qr1).map_err(refused)?;
        let now = unix_now()?;
        let deadline = Instant::now() + request.remaining(now).map_err(refused)?;
        let destination = BoundPath::capture(output)?;
        require(!output.starts_with(&self.directory) && !files::exists(output)?)?;
        let records = self.exchange_records(&custody)?;
        require(!records.seen(request.request_id)?)?;
        records.limit_seen_window(now)?;
        let (capture, expectations, frozen) = match (request.kind, &source) {
            (
                ExchangeKind::FullWallet,
                ExchangeSource::FullWallet {
                    own_original,
                    checker,
                    helpers,
                },
            ) => {
                let frozen = FullWalletExchangeCapture::capture(
                    &custody,
                    borrow_credential(&current),
                    *own_original,
                    checker,
                    *helpers,
                )?
                .freeze();
                (
                    frozen.source_binding(),
                    Zeroizing::new(frozen.expectations().to_vec()),
                    Some(frozen),
                )
            }
            _ => {
                let expected = capture_selected(self, session, &custody, &request, &source)?;
                (
                    expected.source().0,
                    Zeroizing::new(expected.encode()?),
                    None,
                )
            }
        };
        require(expectations.len() <= MAX_EXPECTATIONS && deadline > Instant::now())?;
        let record = ExportRecord {
            request,
            destination,
            capture,
            generation: custody.generation(),
            expectations,
        };
        records.mark_seen(&record.request)?;
        self.source_action(session, record, None, Some((deadline, frozen)))
    }
    fn source_action(
        &self,
        session: &Session,
        record: ExportRecord,
        candidate_digest: Option<Id>,
        live_pair: Option<(Instant, Option<FullWalletExchangeFrozen>)>,
    ) -> Result<ExchangeExportAction> {
        let local = if candidate_digest.is_some() {
            LocalAction::ExchangeResend
        } else {
            LocalAction::ExchangeExport
        };
        let approval = self
            .authority
            .preview_local(session, local, &export_binding(&record, candidate_digest))
            .map_err(refused)?;
        self.authority
            .publish_session(session, || {
                if let Some((deadline, frozen)) = live_pair {
                    let mut live = self.exchange.lock().map_err(refused)?;
                    require(live.is_none() && deadline > Instant::now())?;
                    *live = Some(LivePairing::start(
                        &self.exchange,
                        record.request.request_id,
                        deadline,
                        LiveRole::Send(frozen),
                    )?);
                }
                Ok(ExchangeExportAction {
                    session: session.clone(),
                    approval,
                    record,
                    candidate_digest,
                })
            })
            .map_err(refused)?
    }
    pub fn exchange_export_scope(&self, action: &ExchangeExportAction) -> Result<ExchangePreview> {
        self.authority
            .check_session(&action.session)
            .map_err(refused)?;
        let display = preview(action.record.request.kind, &action.record.expectations)?;
        self.authority
            .publish_session(&action.session, || {
                if !action.is_resend() {
                    self.require_live_exchange(action.record.request.request_id, false)?;
                }
                Ok(display)
            })
            .map_err(refused)?
    }
    pub fn exchange_export_destination(&self, action: &ExchangeExportAction) -> Result<PathBuf> {
        self.authority
            .publish_session(&action.session, || {
                if !action.is_resend() {
                    self.require_live_exchange(action.record.request.request_id, false)?;
                }
                Ok(action.record.destination.path.clone())
            })
            .map_err(refused)?
    }
    pub fn preview_exchange_resend(
        &self,
        session: &Session,
        request_id: Id,
        current: Credential<'_>,
    ) -> Result<ExchangeExportAction> {
        let custody = self.exchange_custody(session, &current)?;
        let records = self.exchange_records(&custody)?;
        let record = records.export(request_id)?;
        // Missing retained candidate never permits a replacement seal.
        let digest = Sha256::digest(&*records.candidate(request_id)?).into();
        self.source_action(session, record, Some(digest), None)
    }
    pub fn confirm_exchange_export(
        &self,
        action: &ExchangeExportAction,
        source: ExchangeSource<'_>,
        current: Credential<'_>,
    ) -> Result<PairingConfirmation> {
        require(matches!(current, Credential::Password { .. }))?;
        self.finish_export(action, None, source, current)
    }
    pub fn export_exchange(
        &self,
        action: &ExchangeExportAction,
        grant: &WireAuthorization,
        source: ExchangeSource<'_>,
        current: Credential<'_>,
    ) -> Result<PairingConfirmation> {
        require(!action.is_resend())?;
        self.finish_export(action, Some(grant), source, current)
    }
    pub fn resend_exchange(
        &self,
        action: &ExchangeExportAction,
        grant: &WireAuthorization,
        source: ExchangeSource<'_>,
        current: Credential<'_>,
    ) -> Result<PairingConfirmation> {
        require(action.is_resend())?;
        self.finish_export(action, Some(grant), source, current)
    }
    fn finish_export(
        &self,
        action: &ExchangeExportAction,
        grant: Option<&WireAuthorization>,
        source: ExchangeSource<'_>,
        current: Credential<'_>,
    ) -> Result<PairingConfirmation> {
        let custody = self.exchange_custody(&action.session, &current)?;
        let record = &action.record;
        let request = &record.request;
        require(record.generation == custody.generation())?;
        let records = self.exchange_records(&custody)?;
        let original = action
            .candidate_digest
            .map(|digest| -> Result<_> {
                let original = records.candidate(request.request_id)?;
                require(<Id>::from(Sha256::digest(&*original)) == digest)?;
                Ok(original)
            })
            .transpose()?;
        let original_bytes = || {
            original
                .as_ref()
                .map(|bytes| bytes.as_slice())
                .ok_or(WalletError::RecoveryGuarded)
        };
        let admit = || {
            record.destination.recheck()?;
            if !action.is_resend() {
                require(!files::exists(&record.destination.path)?)?;
            }
            let mut role = None;
            let local = if action.is_resend() {
                LocalAction::ExchangeResend
            } else {
                LocalAction::ExchangeExport
            };
            let authenticated;
            let grant = match grant {
                Some(grant) => grant,
                None => {
                    authenticated = self
                        .authority
                        .approve_sensitive_authenticated(&action.session, &action.approval)
                        .map_err(refused)?;
                    &authenticated
                }
            };
            self.authority
                .consume_local_if(
                    grant,
                    local,
                    &export_binding(record, action.candidate_digest),
                    || {
                        if !action.is_resend() {
                            role =
                                Some(self.take_live_exchange(request.request_id, false).map_err(
                                    |_| crate::interactive_authority::AuthorityError::Refused,
                                )?);
                        }
                        Ok(())
                    },
                )
                .map_err(refused)?;
            if !action.is_resend() {
                records.admit_export(record)?;
            }
            Ok(role)
        };
        let publish = |saved: &[u8]| {
            let confirmation = PairingConfirmation::for_saved(
                request,
                record.capture,
                record.generation,
                &record.expectations,
                saved,
            )
            .map_err(refused)?;
            records.check_publication(request.request_id, &confirmation)?;
            record.destination.publish(saved)?;
            records.complete_publication(request.request_id, &confirmation)?;
            Ok(confirmation)
        };
        let retain = |inner: &[u8], opening| {
            let saved = seal_carrier(
                request,
                record.capture,
                record.generation,
                &record.expectations,
                inner,
                opening,
            )
            .map_err(refused)?;
            records.retain_candidate(request.request_id, &saved)?;
            publish(&saved)
        };
        match (request.kind, &source) {
            (
                ExchangeKind::FullWallet,
                ExchangeSource::FullWallet {
                    own_original,
                    checker,
                    helpers,
                },
            ) => {
                let check = FullWalletExchangeCapture::recapture(
                    &custody,
                    borrow_credential(&current),
                    *own_original,
                    checker,
                    *helpers,
                    record.capture,
                    &record.expectations,
                )?;
                check.recheck()?;
                let role = admit()?;
                let confirmation = if action.is_resend() {
                    publish(original_bytes()?)?
                } else {
                    let Some(LiveRole::Send(Some(frozen))) = role else {
                        return Err(WalletError::PersistenceUncertain);
                    };
                    require(frozen.expectations() == &*record.expectations)?;
                    let (inner, opening) = frozen.seal()?;
                    retain(&inner, Some(&opening))?
                };
                check.recheck()?;
                Ok(confirmation)
            }
            (
                ExchangeKind::SelectedSpending,
                ExchangeSource::Spending {
                    request: native_request,
                    checker,
                    minimum_required_until,
                },
            ) => {
                let expected = selected_expectation(request.kind, &record.expectations)?;
                let SelectedExchangeExpectation::Spending(transfer) = &expected else {
                    return Err(WalletError::RecoveryGuarded);
                };
                require(transfer.expected.minimum_required_until == *minimum_required_until)?;
                if action.is_resend() {
                    self.reconcile_exchange_spending(
                        &action.session,
                        &custody,
                        native_request,
                        &request.recipient,
                        &expected,
                        checker,
                        || {
                            admit()?;
                            publish(original_bytes()?)
                        },
                    )
                } else {
                    self.seal_exchange_spending(
                        &action.session,
                        &custody,
                        native_request,
                        &request.recipient,
                        &expected,
                        checker,
                        || admit().map(drop),
                        |inner| retain(&inner, None),
                    )
                }
            }
            (
                ExchangeKind::SelectedViewing,
                ExchangeSource::Viewing {
                    request: native_request,
                    env,
                    settings,
                    history,
                    helpers,
                },
            ) => {
                let expected = selected_expectation(request.kind, &record.expectations)?;
                if action.is_resend() {
                    self.reconcile_exchange_viewing(
                        &action.session,
                        native_request,
                        env,
                        settings,
                        history,
                        &request.recipient,
                        &expected,
                        helpers,
                        || {
                            admit()?;
                            publish(original_bytes()?)
                        },
                    )
                } else {
                    self.seal_exchange_viewing(
                        &action.session,
                        native_request,
                        env,
                        settings,
                        history,
                        &request.recipient,
                        &expected,
                        helpers,
                        || admit().map(drop),
                        |inner| retain(&inner, None),
                    )
                }
            }
            _ => Err(WalletError::RecoveryGuarded),
        }
    }

    /// QR2 must arrive from the intended sender display through the trusted
    /// scanner adapter. The selected file contributes no peer authentication.
    pub fn preview_exchange_import(
        &self,
        session: &Session,
        qr2: &str,
        saved: &Path,
    ) -> Result<ExchangeImportAction> {
        self.authority.check_session(session).map_err(refused)?;
        let live = self.live_receive()?;
        let receiving = &live.record;
        let confirmation = PairingConfirmation::from_qr(qr2).map_err(refused)?;
        let saved = BoundPath::capture(saved)?;
        let opened = check_offer(receiving, &confirmation, &saved.read()?)?;
        self.require_live_exchange(receiving.request.request_id, true)?;
        self.import_action(session, receiving, confirmation, Some(saved), false, opened)
    }
    fn live_receive(&self) -> Result<Arc<LiveReceive>> {
        let mut live = self.exchange.lock().map_err(refused)?;
        if live
            .as_ref()
            .is_some_and(|pairing| pairing.deadline <= Instant::now())
        {
            *live = None;
        }
        match live.as_ref().map(|pairing| &pairing.role) {
            Some(LiveRole::Receive(receiving)) => Ok(receiving.clone()),
            _ => Err(WalletError::RecoveryGuarded),
        }
    }
    /// Authenticate CURRENT and select only an existing S06 vault candidate
    /// bound to this already admitted selected exchange and exact saved file.
    /// Returns a fresh method-only session for exact reconciliation.
    pub fn resume_exchange_import_vault(
        directory: &Path,
        vault_id: Id,
        request_id: Id,
        saved: &Path,
        current: Credential<'_>,
    ) -> Result<(Self, Session)> {
        require(!matches!(current, Credential::Unprotected))?;
        let mut custody =
            ProtectedSetup::open_import_payload_resume(directory, vault_id, &current)?;
        let records = ExchangeRecords {
            directory,
            read_budget: Default::default(),
            key: custody.exchange_record_key()?,
        };
        let (record, confirmation, original) = records.admission(request_id)?;
        require(BoundPath::capture(saved)?.read()?.as_slice() == original.as_slice())?;
        let opened = check_offer(&record, &confirmation, &original)?;
        let expected = selected_expectation(record.request.kind, &opened.expectations)?;
        custody.resume_exchange_import_vault(&current, receiving(&record), &expected)?;
        let generation = custody.generation();
        let protected = custody.is_protected()?;
        require(protected)?;
        let configuration_check = custody.configuration_check()?;
        drop(custody);
        Self::from_authenticated(
            directory,
            vault_id,
            generation,
            protected,
            None,
            false,
            configuration_check,
        )
    }

    pub fn preview_exchange_reconcile(
        &self,
        session: &Session,
        request_id: Id,
        saved: &Path,
        current: Credential<'_>,
    ) -> Result<ExchangeImportAction> {
        self.preview_exchange_retained(session, request_id, Some(saved), current)
    }
    /// Reopen a retained FullWallet through the same exact authorization and
    /// inactive validator, without needing a second copy of the carrier.
    pub fn preview_exchange_reopen(
        &self,
        session: &Session,
        request_id: Id,
        current: Credential<'_>,
    ) -> Result<ExchangeImportAction> {
        self.preview_exchange_retained(session, request_id, None, current)
    }
    fn preview_exchange_retained(
        &self,
        session: &Session,
        request_id: Id,
        path: Option<&Path>,
        current: Credential<'_>,
    ) -> Result<ExchangeImportAction> {
        let custody = self.exchange_custody(session, &current)?;
        let records = self.exchange_records(&custody)?;
        let (record, confirmation, original) = records.admission(request_id)?;
        require(
            custody.import_destination()? == record.destination
                && custody.exchange_import_scope()? == record.scope,
        )?;
        let saved = path.map(BoundPath::capture).transpose()?;
        if let Some(path) = &saved {
            require(path.read()?.as_slice() == original.as_slice())?;
        } else {
            require(
                record.request.kind == ExchangeKind::FullWallet
                    && records.result(request_id)?.is_some(),
            )?;
        }
        let opened = check_offer(&record, &confirmation, &original)?;
        self.import_action(session, &record, confirmation, saved, true, opened)
    }
    fn import_action(
        &self,
        session: &Session,
        record: &ReceiveRecord,
        confirmation: PairingConfirmation,
        saved: Option<BoundPath>,
        reconcile: bool,
        opened: OpenedCarrier,
    ) -> Result<ExchangeImportAction> {
        let offered = preview(record.request.kind, &opened.expectations)?;
        let binding = import_binding(record, &confirmation, saved.as_ref());
        let local = if reconcile {
            LocalAction::ExchangeReconcile
        } else {
            LocalAction::ExchangeImport
        };
        let approval = self
            .authority
            .preview_local(session, local, &binding)
            .map_err(refused)?;
        Ok(ExchangeImportAction {
            session: session.clone(),
            approval,
            request_id: record.request.request_id,
            confirmation,
            saved,
            reconcile,
            binding,
            offered,
        })
    }
    pub fn exchange_import_scope<'a>(
        &self,
        action: &'a ExchangeImportAction,
    ) -> Result<&'a ExchangePreview> {
        self.authority
            .publish_session(&action.session, || {
                if !action.reconcile {
                    self.require_live_exchange(action.request_id, true)?;
                }
                Ok(&action.offered)
            })
            .map_err(refused)?
    }
    /// Private details follow the current interaction. The local receipt
    /// remains available after Lock or an import-induced CURRENT change.
    pub fn exchange_result_payload<'a>(
        &self,
        result: &'a ExchangeResult,
    ) -> Result<&'a ExchangePayload> {
        self.authority
            .publish_session(&result.session, || &result.payload)
            .map_err(refused)
    }

    pub fn confirm_exchange_import(
        &self,
        action: &ExchangeImportAction,
        current: Credential<'_>,
        checks: ExchangeCheckers<'_>,
    ) -> Result<ExchangeResult> {
        // Hardware and passkey approvals use their dedicated fresh
        // action-context ceremonies, then the split-grant entry point.
        require(matches!(current, Credential::Password { .. }))?;
        self.finish_import(action, None, current, checks)
    }
    pub fn import_exchange(
        &self,
        action: &ExchangeImportAction,
        grant: &WireAuthorization,
        current: Credential<'_>,
        checks: ExchangeCheckers<'_>,
    ) -> Result<ExchangeResult> {
        self.finish_import(action, Some(grant), current, checks)
    }
    fn finish_import(
        &self,
        action: &ExchangeImportAction,
        grant: Option<&WireAuthorization>,
        current: Credential<'_>,
        checks: ExchangeCheckers<'_>,
    ) -> Result<ExchangeResult> {
        let mut custody = self.exchange_custody(&action.session, &current)?;
        let records = self.exchange_records(&custody)?;
        let live;
        let retained;
        let (record, bytes) = if action.reconcile {
            let (record, confirmation, original) = records.admission(action.request_id)?;
            require(confirmation == action.confirmation)?;
            if let Some(path) = &action.saved {
                require(path.read()?.as_slice() == original.as_slice())?;
            }
            retained = record;
            (&retained, original)
        } else {
            live = self.live_receive()?;
            require(live.record.request.request_id == action.request_id)?;
            let saved = action.saved.as_ref().ok_or(WalletError::RecoveryGuarded)?;
            (&live.record, saved.read()?)
        };
        require(
            custody.import_destination()? == record.destination
                && custody.exchange_import_scope()? == record.scope,
        )?;
        let opened = check_offer(&record, &action.confirmation, &bytes)?;
        require(
            import_binding(&record, &action.confirmation, action.saved.as_ref()) == action.binding,
        )?;
        let local = if action.reconcile {
            LocalAction::ExchangeReconcile
        } else {
            LocalAction::ExchangeImport
        };
        if !action.reconcile {
            self.require_live_exchange(action.request_id, true)?;
        }
        let authenticated;
        let grant = match grant {
            Some(grant) => grant,
            None => {
                authenticated = self
                    .authority
                    .approve_sensitive_authenticated(&action.session, &action.approval)
                    .map_err(refused)?;
                &authenticated
            }
        };
        self.authority
            .consume_local_if(grant, local, &action.binding, || {
                if !action.reconcile {
                    self.take_live_exchange(action.request_id, true)
                        .map_err(|_| crate::interactive_authority::AuthorityError::Refused)?;
                }
                Ok(())
            })
            .map_err(refused)?;
        if !action.reconcile {
            records.admit_import(record, &action.confirmation, &bytes)?;
        }
        let completed = if action.reconcile {
            records.result(action.request_id)?
        } else {
            None
        };
        let (payload, result_id) = match record.request.kind {
            ExchangeKind::FullWallet => {
                let expected = FullWalletExchangeExpectation::decode(&opened.expectations)?;
                let opening = opened
                    .opening_secret
                    .as_ref()
                    .ok_or(WalletError::RecoveryGuarded)?;
                let result = expected.open(
                    &opened.inner,
                    opening.as_slice(),
                    checks.checker,
                    checks.helpers,
                )?;
                let result_id = result.package_id();
                (ExchangePayload::FullWallet(result), result_id)
            }
            kind => {
                let expected = selected_expectation(kind, &opened.expectations)?;
                use crate::protected_setup::imports::SelectedExchangeImport;
                let result = if completed.is_some() {
                    match &expected {
                        SelectedExchangeExpectation::Spending(transfer) => {
                            SelectedExchangeImport::Spending(custody.reopen_imported_spending(
                                current,
                                &transfer.expected,
                                checks.checker,
                            )?)
                        }
                        SelectedExchangeExpectation::Viewing { preview, .. } => {
                            SelectedExchangeImport::Viewing(custody.reopen_imported_viewing(
                                current,
                                &view_expectations(preview),
                                checks.helpers.ok_or(WalletError::RecoveryGuarded)?,
                            )?)
                        }
                    }
                } else {
                    custody.import_exchange_selected(
                        current,
                        receiving(record),
                        &expected,
                        &opened.inner,
                        checks.checker,
                        checks.helpers.ok_or(WalletError::RecoveryGuarded)?,
                    )?
                };
                match result {
                    SelectedExchangeImport::Spending(spending) => {
                        let result_id = imported_result_id(spending.receipt())?;
                        (ExchangePayload::Spending(spending), result_id)
                    }
                    SelectedExchangeImport::Viewing(viewing) => {
                        let result_id = imported_result_id(viewing.receipt())?;
                        (ExchangePayload::Viewing(viewing), result_id)
                    }
                }
            }
        };
        #[cfg(test)]
        if FAIL_AFTER_IMPORT.with(|flag| flag.replace(false)) {
            return Err(WalletError::PersistenceUncertain);
        }
        #[cfg(test)]
        if LOCK_AFTER_IMPORT.with(|flag| flag.replace(false)) {
            self.lifecycle_handle().notify(LifecycleEvent::ManualLock)?;
        }
        let receipt_id = inactive_receipt_id(&action.confirmation, record.destination, result_id);
        records.complete(action.request_id, receipt_id)?;
        Ok(ExchangeResult {
            session: action.session.clone(),
            receipt: ExchangeReceipt {
                request_id: action.request_id,
                kind: record.request.kind,
                carrier_digest: action.confirmation.saved_digest,
                result_id,
                receipt_id,
            },
            payload,
        })
    }
}

fn inactive_receipt_id(confirmation: &PairingConfirmation, destination: Id, result_id: Id) -> Id {
    let mut hash = Sha256::new();
    hash.update(b"CEC-S07-LOCAL-INACTIVE-RESULT-v1");
    hash.update(confirmation.to_qr().as_bytes());
    hash.update(destination);
    hash.update(result_id);
    hash.finalize().into()
}

fn imported_result_id(receipt: &cec_wallet_catalog::ImportReceipt) -> Result<Id> {
    let encoded = serde_json::to_vec(receipt).map_err(refused)?;
    Ok(Sha256::digest(encoded).into())
}

#[cfg(test)]
thread_local! {
    static FAIL_AFTER_IMPORT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static LOCK_AFTER_IMPORT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}
#[cfg(test)]
impl NativeWallet {
    pub(crate) fn expire_exchange_pairing(&self) {
        self.exchange.lock().unwrap().as_mut().unwrap().deadline = Instant::now();
    }
    pub(crate) fn lock_next_exchange_after_import(&self) {
        LOCK_AFTER_IMPORT.with(|flag| flag.set(true));
    }
    pub(crate) fn fail_next_exchange_after_import() {
        FAIL_AFTER_IMPORT.with(|flag| flag.set(true));
    }
}
