//! Native half of the shared engine backed by the current bounded wallet actor.
//! The owner-local authenticated IPC endpoint owns protected replay and private
//! note authority; frontend DTOs cannot mint proofs, money, or finality.
use crate::runtime_ipc::{
    self, NativeSwapContext, ResponseStatus, SwapNativeCommand, SwapNativeResponse,
    TypedRuntimeCommand,
};
use cec_swap_core::{
    Error, Hash, Result, Secret,
    adapter::*,
    terms::{Agreement, Role, SignedAgreement},
};
use sha2::{Digest, Sha256};
use std::{
    cell::RefCell,
    path::{Path, PathBuf},
};

fn public_evidence_binding_checks(
    evidence: &cec_swap_core::public_policy::CecVerifiedEvidence,
    verified_ref: Hash,
    expected_branches: [Hash; 2],
    role: Role,
    common_now_latest: u64,
) -> [bool; 5] {
    let owns_selected = matches!(
        (&evidence.state, role),
        (LegState::Claimed { .. }, Role::ExternalContributor)
            | (LegState::Refunded { .. }, Role::CecContributor)
    );
    [
        evidence.evidence_ref == verified_ref,
        evidence.branches == expected_branches,
        evidence.time.seconds <= common_now_latest,
        evidence.observed_at <= common_now_latest,
        !evidence.recipient_spendable || owns_selected,
    ]
}

/// Injected timeline for an owned loopback qualification only. It has no wire,
/// serialization, CLI or configuration representation. Advancement never renews
/// a permit: every permit and worker still measures elapsed real `Instant` time.
#[cfg(any(test, feature = "local-fault-tests"))]
#[derive(Clone)]
pub struct QualificationNativeClock(std::sync::Arc<QualificationNativeClockInner>);
#[cfg(any(test, feature = "local-fault-tests"))]
struct QualificationNativeClockInner {
    progress: std::sync::Mutex<(u64, u64)>,
    initial: u64,
    endpoint: std::net::SocketAddr,
}
#[cfg(any(test, feature = "local-fault-tests"))]
impl QualificationNativeClock {
    pub fn new(raw_seconds: u64, endpoint: std::net::SocketAddr) -> Result<Self> {
        if raw_seconds == 0 || !endpoint.ip().is_loopback() || endpoint.port() == 0 {
            return Err(Error::ProductionDisabled);
        }
        raw_seconds.checked_add(172800).ok_or(Error::Deadline)?;
        Ok(Self(std::sync::Arc::new(QualificationNativeClockInner {
            progress: std::sync::Mutex::new((raw_seconds, 0)),
            initial: raw_seconds,
            endpoint,
        })))
    }
    pub fn advance_to(&self, raw_seconds: u64) -> Result<()> {
        if raw_seconds
            .checked_sub(self.0.initial)
            .ok_or(Error::Rollback)?
            > 172800
        {
            return Err(Error::Deadline);
        }
        let mut progress = self.0.progress.lock().map_err(|_| Error::Persistence)?;
        if raw_seconds < progress.0 {
            return Err(Error::Rollback);
        }
        if raw_seconds != progress.0 && progress.1 != 0 {
            return Err(Error::Busy);
        }
        progress.0 = raw_seconds;
        Ok(())
    }
    pub fn common_upper(&self, uncertainty: u64) -> Result<u64> {
        if uncertainty == 0 || uncertainty > 86400 {
            return Err(Error::Deadline);
        }
        self.0
            .progress
            .lock()
            .map_err(|_| Error::Persistence)?
            .0
            .checked_add(uncertainty)
            .ok_or(Error::Deadline)
    }
    /// Engine permits apply the unchanged public policy's additional five
    /// seconds after the adapter/common observation upper bound.
    pub fn engine_safety_now(&self, uncertainty: u64) -> Result<u64> {
        self.common_upper(uncertainty)?
            .checked_add(5)
            .ok_or(Error::Deadline)
    }
    fn hold(&self) -> Result<QualificationClockLease> {
        let mut progress = self.0.progress.lock().map_err(|_| Error::Persistence)?;
        progress.1 = progress.1.checked_add(1).ok_or(Error::Limit)?;
        Ok(QualificationClockLease(self.clone()))
    }
    fn matches_endpoints(&self, endpoints: &[std::net::SocketAddr]) -> bool {
        endpoints == [self.0.endpoint]
    }
}

#[cfg(any(test, feature = "local-fault-tests"))]
pub(crate) struct QualificationClockLease(QualificationNativeClock);
#[cfg(any(test, feature = "local-fault-tests"))]
impl Drop for QualificationClockLease {
    fn drop(&mut self) {
        if let Ok(mut progress) = self.0.0.progress.lock() {
            progress.1 = progress.1.saturating_sub(1);
        }
    }
}
#[cfg(not(any(test, feature = "local-fault-tests")))]
pub(crate) struct QualificationClockLease;

/// Local actor and its caller hold the same account owner and budget object.
/// This capability is process-local and has no wire or serialization format.
#[derive(Clone)]
pub struct ActorPublicAuthority(std::sync::Arc<ActorPublicAuthorityInner>);
#[cfg(any(test, feature = "local-fault-tests"))]
struct FirstPublicRefusals {
    origin: std::time::Instant,
    events: std::sync::Mutex<Vec<(&'static str, String, u64)>>,
}
#[cfg(any(test, feature = "local-fault-tests"))]
impl FirstPublicRefusals {
    fn new() -> Self {
        Self {
            origin: std::time::Instant::now(),
            events: std::sync::Mutex::new(Vec::new()),
        }
    }
    fn record(&self, stage: &'static str, error: &Error) {
        if let Ok(mut events) = self.events.lock() {
            if events.len() < 32 && !events.iter().any(|(old, _, _)| *old == stage) {
                events.push((
                    stage,
                    error.to_string(),
                    u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX),
                ));
            }
        }
    }
    fn snapshot(&self) -> Vec<(String, String, u64)> {
        self.events
            .lock()
            .map(|events| {
                events
                    .iter()
                    .map(|(stage, class, elapsed)| ((*stage).into(), class.clone(), *elapsed))
                    .collect()
            })
            .unwrap_or_default()
    }
}
struct ActorPublicAuthorityInner {
    #[cfg(any(test, feature = "local-fault-tests"))]
    qualification_clock: std::sync::Mutex<Option<QualificationNativeClock>>,
    #[cfg(any(test, feature = "local-fault-tests"))]
    diagnostics: std::sync::Mutex<std::collections::VecDeque<(String, String)>>,
    #[cfg(any(test, feature = "local-fault-tests"))]
    recipient_capture:
        std::sync::Mutex<Option<crate::swap_native::VerifiedNativeRecipientSpendabilitySnapshot>>,
    #[cfg(any(test, feature = "local-fault-tests"))]
    recipient_counterpart:
        std::sync::Mutex<Option<crate::swap_native::VerifiedNativeRecipientSpendabilitySnapshot>>,
    #[cfg(any(test, feature = "local-fault-tests"))]
    recipient_validated:
        std::sync::Mutex<Option<crate::swap_native::VerifiedNativeRecipientSpendabilitySnapshot>>,
    #[cfg(any(test, feature = "local-fault-tests"))]
    first_refusals: FirstPublicRefusals,
    paths: crate::swap_native::NativePublicStoragePaths,
    agreement: Agreement,
    role: Role,
    budget: cec_swap_core::public_store::SharedRoleBudget,
    storage: std::sync::Arc<ActorStorageGate>,
    census: std::sync::Mutex<ActorScopeCensus>,
    census_recovery: std::sync::atomic::AtomicBool,
    publication: std::sync::Mutex<Option<NativePublicationState>>,
    operations: std::sync::Mutex<
        std::collections::BTreeMap<
            (u8, Hash),
            cec_swap_core::public_policy::NativePublicStoragePermit,
        >,
    >,
}
#[derive(Clone, Copy)]
struct NativePublicationState {
    current: cec_swap_core::public_store::Usage,
    observed_peak: cec_swap_core::public_store::Usage,
    complete: bool,
}
struct NativePublicationTicket {
    authority: std::sync::Weak<ActorPublicAuthorityInner>,
    growth: cec_ledger::page_store::PublicationGrowth,
    domain: cec_swap_core::public_store::NativeCensusDomain,
    progress: std::sync::Mutex<(i64, i64, bool)>,
    #[cfg(feature = "local-fault-tests")]
    observer: Option<cec_swap_core::store::retention_measurement::PublicationOrder>,
    #[cfg(feature = "local-fault-tests")]
    path: std::path::PathBuf,
}
fn apply_signed(value: u64, delta: i64) -> std::result::Result<u64, ()> {
    if delta >= 0 {
        value.checked_add(delta as u64).ok_or(())
    } else {
        value.checked_sub(delta.unsigned_abs()).ok_or(())
    }
}
impl cec_ledger::page_store::PublicationPermit for NativePublicationTicket {
    fn materialized(&self, bytes: i64, files: i64) -> std::result::Result<(), ()> {
        if bytes > self.growth.bytes as i64 || files > self.growth.files as i64 {
            return Err(());
        }
        let authority = self.authority.upgrade().ok_or(())?;
        let mut progress = self.progress.lock().map_err(|_| ())?;
        if progress.2 {
            return Err(());
        }
        let byte_delta = bytes.checked_sub(progress.0).ok_or(())?;
        let file_delta = files.checked_sub(progress.1).ok_or(())?;
        let mut tracked = authority.publication.lock().map_err(|_| ())?;
        let tracked = tracked.as_mut().ok_or(())?;
        let current_bytes = match self.domain {
            cec_swap_core::public_store::NativeCensusDomain::Native => {
                &mut tracked.current.native_bytes
            }
            cec_swap_core::public_store::NativeCensusDomain::Metadata => {
                &mut tracked.current.metadata_bytes
            }
        };
        *current_bytes = apply_signed(*current_bytes, byte_delta)?;
        tracked.current.files = apply_signed(tracked.current.files, file_delta)?;
        tracked.observed_peak = tracked.observed_peak.projected(tracked.current);
        #[cfg(feature = "local-fault-tests")]
        if let Some(observer) = &self.observer {
            observer.delta(&self.path, i128::from(file_delta), i128::from(byte_delta));
        }
        *progress = (bytes, files, false);
        Ok(())
    }
    fn published(self: Box<Self>) -> std::result::Result<(), ()> {
        self.materialized(self.growth.retained_bytes, self.growth.retained_files)?;
        let authority = self.authority.upgrade().ok_or(())?;
        if let Some(height) = self.growth.height {
            let mut tracked = authority.publication.lock().map_err(|_| ())?;
            let tracked = tracked.as_mut().ok_or(())?;
            tracked.current.native_heights = tracked.current.native_heights.max(height);
        }
        self.progress.lock().map_err(|_| ())?.2 = true;
        Ok(())
    }
}
impl Drop for NativePublicationTicket {
    fn drop(&mut self) {
        if self.progress.lock().map_or(true, |p| !p.2) {
            if let Some(authority) = self.authority.upgrade() {
                if let Ok(mut tracked) = authority.publication.lock() {
                    if let Some(tracked) = tracked.as_mut() {
                        tracked.complete = false;
                    }
                }
            }
            #[cfg(feature = "local-fault-tests")]
            if let Some(observer) = &self.observer {
                observer.incomplete(&self.path);
            }
        }
    }
}
#[cfg(feature = "local-fault-tests")]
struct LocalPublicationObservation {
    observer: Option<cec_swap_core::store::retention_measurement::PublicationOrder>,
    path: std::path::PathBuf,
    growth: cec_ledger::page_store::PublicationGrowth,
    progress: std::cell::RefCell<(i64, i64, bool)>,
}
#[cfg(feature = "local-fault-tests")]
impl cec_ledger::page_store::PublicationPermit for LocalPublicationObservation {
    fn materialized(&self, bytes: i64, files: i64) -> std::result::Result<(), ()> {
        let mut prior = self.progress.borrow_mut();
        if prior.2 {
            return Err(());
        }
        if let Some(observer) = &self.observer {
            observer.delta(
                &self.path,
                i128::from(files - prior.1),
                i128::from(bytes - prior.0),
            );
        }
        *prior = (bytes, files, false);
        Ok(())
    }
    fn published(self: Box<Self>) -> std::result::Result<(), ()> {
        self.materialized(self.growth.retained_bytes, self.growth.retained_files)?;
        self.progress.borrow_mut().2 = true;
        Ok(())
    }
}
#[cfg(feature = "local-fault-tests")]
impl Drop for LocalPublicationObservation {
    fn drop(&mut self) {
        if !self.progress.borrow().2 {
            if let Some(observer) = &self.observer {
                observer.incomplete(&self.path);
            }
        }
    }
}
/// Local numeric instrumentation only. Register before bootstrap/import; it
/// cannot mint quota, keys, native/public authority or a completed replay.
#[cfg(feature = "local-fault-tests")]
pub fn register_local_publication_observer(
    root: &Path,
) -> Result<cec_crypto::tree_pages::PublicationObserverLease> {
    cec_crypto::tree_pages::register_publication_observer(
        root,
        std::sync::Arc::new(|path, growth| {
            Ok(Box::new(LocalPublicationObservation {
                observer: cec_swap_core::store::retention_measurement::PublicationOrder::begin(
                    path,
                ),
                path: path.into(),
                growth,
                progress: std::cell::RefCell::new((0, 0, false)),
            })
                as Box<dyn cec_ledger::page_store::PublicationPermit>)
        }),
    )
    .map_err(|_| Error::Busy)
}
struct ActorStorageGate {
    held: std::sync::Mutex<bool>,
    changed: std::sync::Condvar,
}
pub(crate) struct ActorStorageGuard(std::sync::Arc<ActorStorageGate>);
impl Drop for ActorStorageGuard {
    fn drop(&mut self) {
        if let Ok(mut held) = self.0.held.lock() {
            *held = false;
            self.0.changed.notify_all();
        }
    }
}
#[derive(Default)]
struct ActorScopeCensus {
    next: u64,
    request: Option<u64>,
    snapshot: Option<std::sync::Arc<ActorCensusSnapshot>>,
}
pub(crate) struct ActorCensusSnapshot {
    pub lease: std::sync::Arc<cec_abci::joint_head::ProtectedReadLease>,
    pub roots: Vec<cec_swap_core::public_store::NativeCensusRoot>,
    pub height: u64,
}
struct ActorEthScopeState {
    authority: ActorPublicAuthority,
    census: std::sync::Arc<ActorCensusSnapshot>,
    class: cec_swap_core::public_store::WriteClass,
}
impl ActorEthScopeState {
    fn check(&self) -> Result<()> {
        self.census
            .lease
            .check_current()
            .map_err(|_| Error::Rollback)?;
        let budget = self.authority.budget();
        let (root, _, _) = budget.paths()?;
        let census = cec_swap_core::public_store::measure_live_native_census(
            &root,
            &self.census.roots,
            self.census.height,
        )?;
        self.census
            .lease
            .check_current()
            .map_err(|_| Error::Rollback)?;
        let binding = budget.native_census_binding(&self.authority.0.agreement, &census.roots)?;
        budget.observe_live_native_census(census.usage, binding, &census.roots, self.class)?;
        self.authority
            .reconcile_native_publication_census(census.usage)?;
        if self.class == cec_swap_core::public_store::WriteClass::Routine
            && !budget.exposure_capacity()?
        {
            return Err(Error::Limit);
        }
        Ok(())
    }
}
struct ActorEthOperationGuard {
    state: std::sync::Arc<ActorEthScopeState>,
    active: std::sync::Arc<std::sync::Mutex<Option<std::sync::Arc<ActorEthScopeState>>>>,
    _cache: crate::runtime_history::CacheOwner,
    _storage: ActorStorageGuard,
    _clock: Option<QualificationClockLease>,
}
impl PublicNativeOperationScope for ActorEthOperationGuard {
    fn check(&self) -> Result<()> {
        self.state.check()
    }
}
impl Drop for ActorEthOperationGuard {
    fn drop(&mut self) {
        if let Ok(mut active) = self.active.lock() {
            *active = None;
        }
    }
}
fn actor_authorities() -> &'static std::sync::Mutex<
    std::collections::BTreeMap<PathBuf, std::sync::Weak<ActorPublicAuthorityInner>>,
> {
    static AUTHORITIES: std::sync::OnceLock<
        std::sync::Mutex<
            std::collections::BTreeMap<PathBuf, std::sync::Weak<ActorPublicAuthorityInner>>,
        >,
    > = std::sync::OnceLock::new();
    AUTHORITIES.get_or_init(Default::default)
}
pub(crate) fn is_public_actor_network(
    schema: u16,
    external: &cec_swap_core::terms::ExternalNetwork,
) -> bool {
    schema == 2
        && matches!(external, cec_swap_core::terms::ExternalNetwork::EthereumEth { chain_id, .. } if *chain_id != 31337)
}
pub(crate) fn actor_public_authority_for_pages(pages: &Path) -> Option<ActorPublicAuthority> {
    let pages = pages.canonicalize().ok()?;
    actor_authorities()
        .lock()
        .ok()?
        .get(&pages)?
        .upgrade()
        .map(ActorPublicAuthority)
}
impl ActorPublicAuthority {
    /// Registration is available only in an explicitly selected local test build.
    /// Backend configuration must independently match all original held roots.
    #[cfg(any(test, feature = "local-fault-tests"))]
    pub fn register(
        paths: crate::swap_native::NativePublicStoragePaths,
        agreement: Agreement,
        role: Role,
        budget: cec_swap_core::public_store::SharedRoleBudget,
    ) -> Result<Self> {
        cec_swap_core::public_policy::PublicPolicy {
            cec_genesis: agreement.cec_genesis,
            cec_network: agreement.cec_network,
            cec_configuration: agreement.cec_configuration,
            native_profile: agreement.native_profile,
            external: agreement.external.clone(),
        }
        .accepts(&agreement)?;
        let account: [u8; 20] = match role {
            Role::CecContributor => agreement.external_claim_destination.as_slice(),
            Role::ExternalContributor => agreement.external_refund_destination.as_slice(),
        }
        .try_into()
        .map_err(|_| Error::Terms)?;
        let version = cec_swap_core::public_policy::PolicyVersion::from_agreement(&agreement)?;
        if budget.identity()?
            != (
                cec_swap_core::public_policy::CHAIN_ID,
                account,
                agreement.digest()?,
                version.digest(),
            )
        {
            return Err(Error::Intent);
        }
        let pages = paths
            .public_pages
            .as_ref()
            .ok_or(Error::Terms)?
            .canonicalize()
            .map_err(|_| Error::Permissions)?;
        let mut registered = actor_authorities().lock().map_err(|_| Error::Persistence)?;
        if registered
            .get(&pages)
            .and_then(std::sync::Weak::upgrade)
            .is_some()
        {
            return Err(Error::Busy);
        }
        let authority = Self(std::sync::Arc::new(ActorPublicAuthorityInner {
            diagnostics: std::sync::Mutex::new(Default::default()),
            qualification_clock: std::sync::Mutex::new(None),
            recipient_capture: std::sync::Mutex::new(None),
            recipient_counterpart: std::sync::Mutex::new(None),
            recipient_validated: std::sync::Mutex::new(None),
            first_refusals: FirstPublicRefusals::new(),
            paths,
            agreement,
            role,
            budget,
            storage: std::sync::Arc::new(ActorStorageGate {
                held: std::sync::Mutex::new(false),
                changed: std::sync::Condvar::new(),
            }),
            census: std::sync::Mutex::new(ActorScopeCensus::default()),
            census_recovery: std::sync::atomic::AtomicBool::new(false),
            publication: std::sync::Mutex::new(None),
            operations: std::sync::Mutex::new(Default::default()),
        }));
        registered.insert(pages, std::sync::Arc::downgrade(&authority.0));
        Ok(authority)
    }
    /// Same registration checks as `register`, with an immutable locally bound
    /// clock. The backend checks its actual endpoint again before every sample.
    #[cfg(any(test, feature = "local-fault-tests"))]
    pub fn register_with_qualification_clock(
        paths: crate::swap_native::NativePublicStoragePaths,
        agreement: Agreement,
        role: Role,
        budget: cec_swap_core::public_store::SharedRoleBudget,
        clock: QualificationNativeClock,
    ) -> Result<Self> {
        let authority = Self::register(paths, agreement, role, budget)?;
        *authority
            .0
            .qualification_clock
            .lock()
            .map_err(|_| Error::Persistence)? = Some(clock);
        Ok(authority)
    }
    pub(crate) fn qualification_latest(
        &self,
        endpoints: &[std::net::SocketAddr],
        uncertainty: u64,
    ) -> Result<Option<u64>> {
        #[cfg(any(test, feature = "local-fault-tests"))]
        if let Some(clock) = self
            .0
            .qualification_clock
            .lock()
            .map_err(|_| Error::Persistence)?
            .as_ref()
        {
            if !clock.matches_endpoints(endpoints) {
                return Err(Error::ProductionDisabled);
            }
            return Ok(Some(clock.common_upper(uncertainty)?));
        }
        let _ = (endpoints, uncertainty);
        Ok(None)
    }
    pub(crate) fn hold_qualification_clock(&self) -> Result<Option<QualificationClockLease>> {
        #[cfg(any(test, feature = "local-fault-tests"))]
        if let Some(clock) = self
            .0
            .qualification_clock
            .lock()
            .map_err(|_| Error::Persistence)?
            .as_ref()
        {
            return Ok(Some(clock.hold()?));
        }
        Ok(None)
    }
    pub(crate) fn storage_lock(&self) -> Result<ActorStorageGuard> {
        let mut held = self.0.storage.held.lock().map_err(|_| Error::Persistence)?;
        while *held {
            held = self
                .0
                .storage
                .changed
                .wait(held)
                .map_err(|_| Error::Persistence)?;
        }
        *held = true;
        Ok(ActorStorageGuard(self.0.storage.clone()))
    }
    fn storage_lock_until(&self, deadline: std::time::Instant) -> Result<ActorStorageGuard> {
        let mut held = self.0.storage.held.lock().map_err(|_| Error::Persistence)?;
        while *held {
            let remaining = deadline
                .checked_duration_since(std::time::Instant::now())
                .ok_or(Error::Busy)?;
            let (next, wait) = self
                .0
                .storage
                .changed
                .wait_timeout(held, remaining)
                .map_err(|_| Error::Persistence)?;
            held = next;
            if wait.timed_out() && *held {
                return Err(Error::Busy);
            }
        }
        if std::time::Instant::now() >= deadline {
            return Err(Error::Busy);
        }
        *held = true;
        Ok(ActorStorageGuard(self.0.storage.clone()))
    }
    pub(crate) fn scope_census_request(&self) -> Result<Option<u64>> {
        Ok(self
            .0
            .census
            .lock()
            .map_err(|_| Error::Persistence)?
            .request)
    }
    pub(crate) fn retain_census(&self, request: u64, census: ActorCensusSnapshot) -> Result<()> {
        census.lease.check_current().map_err(|_| Error::Rollback)?;
        let mut pending = self.0.census.lock().map_err(|_| Error::Persistence)?;
        // A timed-out or superseded IPC caller cannot leave a retained lease.
        if pending.request == Some(request) {
            pending.snapshot = Some(std::sync::Arc::new(census));
        }
        Ok(())
    }
    pub(crate) fn paths(&self) -> &crate::swap_native::NativePublicStoragePaths {
        &self.0.paths
    }
    /// Fixed error/response classes only; never request or private response data.
    #[cfg(any(test, feature = "local-fault-tests"))]
    pub fn qualification_diagnostics(&self) -> Vec<(String, String)> {
        self.0
            .diagnostics
            .lock()
            .map(|d| d.iter().cloned().collect())
            .unwrap_or_default()
    }
    /// Inspect only an already installed original native loan. The check is the
    /// same current-clock/real-elapsed/budget guard used by native selection;
    /// it cannot install, renew or replace any operation authority.
    #[cfg(any(test, feature = "local-fault-tests"))]
    pub fn qualification_check_retained_native_loan(
        &self,
        kind: u8,
        key: Hash,
    ) -> Result<(
        Hash,
        cec_swap_core::public_store::WriteClass,
        usize,
        Result<()>,
    )> {
        let (loan, retained_entries) = {
            let operations = self.0.operations.lock().map_err(|_| Error::Persistence)?;
            (
                operations.get(&(kind, key)).cloned().ok_or(Error::Intent)?,
                operations.len(),
            )
        };
        let agreement = loan.agreement_terms().digest()?;
        let class = loan.write_class();
        let check = self.check_native_loan(&loan);
        Ok((agreement, class, retained_entries, check))
    }
    #[cfg(any(test, feature = "local-fault-tests"))]
    pub(crate) fn publish_recipient_capture(
        &self,
        snapshot: Option<crate::swap_native::VerifiedNativeRecipientSpendabilitySnapshot>,
    ) -> Result<()> {
        *self
            .0
            .recipient_capture
            .lock()
            .map_err(|_| Error::Persistence)? = snapshot;
        Ok(())
    }
    #[cfg(any(test, feature = "local-fault-tests"))]
    pub(crate) fn take_recipient_capture(
        &self,
    ) -> Result<Option<crate::swap_native::VerifiedNativeRecipientSpendabilitySnapshot>> {
        Ok(self
            .0
            .recipient_capture
            .lock()
            .map_err(|_| Error::Persistence)?
            .take())
    }
    #[cfg(any(test, feature = "local-fault-tests"))]
    pub(crate) fn counterpart_recipient_snapshot(
        &self,
    ) -> Result<Option<crate::swap_native::VerifiedNativeRecipientSpendabilitySnapshot>> {
        Ok(self
            .0
            .recipient_counterpart
            .lock()
            .map_err(|_| Error::Persistence)?
            .clone())
    }
    #[cfg(any(test, feature = "local-fault-tests"))]
    fn replace_counterpart_recipient_snapshot(
        &self,
        snapshot: Option<crate::swap_native::VerifiedNativeRecipientSpendabilitySnapshot>,
    ) -> Result<Option<crate::swap_native::VerifiedNativeRecipientSpendabilitySnapshot>> {
        Ok(std::mem::replace(
            &mut *self
                .0
                .recipient_counterpart
                .lock()
                .map_err(|_| Error::Persistence)?,
            snapshot,
        ))
    }
    #[cfg(any(test, feature = "local-fault-tests"))]
    pub(crate) fn publish_validated_recipient_snapshot(
        &self,
        snapshot: Option<crate::swap_native::VerifiedNativeRecipientSpendabilitySnapshot>,
    ) -> Result<()> {
        *self
            .0
            .recipient_validated
            .lock()
            .map_err(|_| Error::Persistence)? = snapshot;
        Ok(())
    }
    #[cfg(any(test, feature = "local-fault-tests"))]
    fn validated_recipient_snapshot(
        &self,
    ) -> Result<Option<crate::swap_native::VerifiedNativeRecipientSpendabilitySnapshot>> {
        Ok(self
            .0
            .recipient_validated
            .lock()
            .map_err(|_| Error::Persistence)?
            .clone())
    }
    /// Earliest actual core refusal per fixed source stage for this original
    /// authority. Registration-relative monotonic milliseconds are telemetry;
    /// they never influence permit time, projection or any execution decision.
    #[cfg(any(test, feature = "local-fault-tests"))]
    pub fn qualification_first_refusals(&self) -> Vec<(String, String, u64)> {
        self.0.first_refusals.snapshot()
    }
    /// New diagnostic probes use only the first-refusal map. They must never
    /// append to or evict entries from the existing last-16 diagnostic ring.
    pub(crate) fn record_first_public_error(&self, stage: &'static str, error: &Error) {
        #[cfg(any(test, feature = "local-fault-tests"))]
        self.0.first_refusals.record(stage, error);
        #[cfg(not(any(test, feature = "local-fault-tests")))]
        let _ = (stage, error);
    }
    pub(crate) fn record_public_error(&self, stage: &'static str, error: &Error) {
        self.record_first_public_error(stage, error);
        self.record_public_class(stage, error.to_string());
    }
    pub(crate) fn record_public_class(&self, stage: &'static str, class: String) {
        #[cfg(any(test, feature = "local-fault-tests"))]
        if let Ok(mut diagnostics) = self.0.diagnostics.lock() {
            if diagnostics.len() == 16 {
                diagnostics.pop_front();
            }
            diagnostics.push_back((stage.into(), class));
        }
        #[cfg(not(any(test, feature = "local-fault-tests")))]
        let _ = (stage, class);
    }
    fn publication_roots(&self) -> Result<Vec<cec_swap_core::public_store::NativeCensusRoot>> {
        use cec_swap_core::public_store::{NativeCensusDomain, NativeCensusRoot};
        let (root, _, _) = self.budget().paths()?;
        let paths = &self.0.paths;
        let mut roots = Vec::new();
        for (path, domain) in [
            (&paths.wallet_dir, NativeCensusDomain::Native),
            (&paths.keyring_dir, NativeCensusDomain::Metadata),
            (&paths.history_cache, NativeCensusDomain::Native),
            (
                paths.public_pages.as_ref().ok_or(Error::Terms)?,
                NativeCensusDomain::Native,
            ),
        ] {
            // Complete census validates ancestors/modes; keep exact original root names.
            let relative = path.strip_prefix(&root).map_err(|_| Error::Permissions)?;
            roots.push(NativeCensusRoot {
                member: relative.to_str().ok_or(Error::Permissions)?.into(),
                domain,
            });
        }
        roots.sort_by(|a, b| a.member.cmp(&b.member));
        roots.dedup();
        Ok(roots)
    }
    pub(crate) fn reconcile_native_publication_census(
        &self,
        usage: cec_swap_core::public_store::Usage,
    ) -> Result<()> {
        let mut state = self.0.publication.lock().map_err(|_| Error::Persistence)?;
        if let Some(state) = state.as_mut() {
            state.current = usage;
            state.observed_peak = state.observed_peak.projected(usage);
        }
        Ok(())
    }
    /// Hooks preserve only the original association; dropping its owner makes
    /// them refuse. Essential reserve requires a checked exact operation loan.
    pub(crate) fn native_publication_budget(
        &self,
        head: &cec_abci::joint_head::OpenedJointHead,
        loan: Option<cec_swap_core::public_policy::NativePublicStoragePermit>,
    ) -> Result<cec_ledger::page_store::PublicationBudget> {
        if let Some(loan) = &loan {
            if !self.budget().same_budget(&loan.budget())
                || loan.agreement_terms().digest()? != self.0.agreement.digest()?
            {
                return Err(Error::Intent);
            }
            self.check_native_loan(loan)?;
        }
        for (actual, expected) in [
            (
                head.objects_directory(),
                self.0.paths.wallet_dir.join("indexed-objects-v2/objects"),
            ),
            (head.keyring_directory(), self.0.paths.keyring_dir.clone()),
        ] {
            if actual.canonicalize().map_err(|_| Error::Permissions)?
                != expected.canonicalize().map_err(|_| Error::Permissions)?
            {
                return Err(Error::Terms);
            }
        }
        head.selected_head_bytes().map_err(|_| Error::Rollback)?;
        let roots = self.publication_roots()?;
        let budget = self.budget();
        let binding = budget.native_census_binding(&self.0.agreement, &roots)?;
        if self
            .0
            .publication
            .lock()
            .map_err(|_| Error::Persistence)?
            .is_none()
        {
            let (root, _, _) = budget.paths()?;
            let actual = cec_swap_core::public_store::measure_live_native_census(
                &root,
                &roots,
                head.replay_height().map_err(|_| Error::Rollback)?,
            )?;
            head.selected_head_bytes().map_err(|_| Error::Rollback)?;
            let class = loan
                .as_ref()
                .map_or(cec_swap_core::public_store::WriteClass::Routine, |l| {
                    l.write_class()
                });
            budget.observe_live_native_census(actual.usage, binding, &roots, class)?;
            *self.0.publication.lock().map_err(|_| Error::Persistence)? =
                Some(NativePublicationState {
                    current: actual.usage,
                    observed_peak: actual.usage,
                    complete: true,
                });
        }
        let weak = std::sync::Arc::downgrade(&self.0);
        Ok(std::sync::Arc::new(move |path, growth| {
            use cec_swap_core::public_store::{NativeCensusDomain, Usage, WriteClass};
            let inner = weak.upgrade().ok_or(())?;
            let authority = ActorPublicAuthority(inner);
            let class = if let Some(loan) = &loan {
                authority.check_native_loan(loan).map_err(|_| ())?;
                loan.write_class()
            } else {
                WriteClass::Routine
            };
            let (root, _, _) = authority.budget().paths().map_err(|_| ())?;
            let canonical = path.canonicalize().map_err(|_| ())?;
            let relative = canonical
                .strip_prefix(&root)
                .map_err(|_| ())?
                .to_str()
                .ok_or(())?;
            let domain = roots
                .iter()
                .filter(|r| {
                    relative == r.member
                        || relative
                            .strip_prefix(&r.member)
                            .is_some_and(|p| p.starts_with('/'))
                })
                .max_by_key(|r| r.member.len())
                .ok_or(())?
                .domain;
            let current = authority
                .0
                .publication
                .lock()
                .map_err(|_| ())?
                .as_ref()
                .ok_or(())?
                .current;
            let peak = Usage {
                native_bytes: if domain == NativeCensusDomain::Native {
                    growth.bytes
                } else {
                    0
                },
                metadata_bytes: if domain == NativeCensusDomain::Metadata {
                    growth.bytes
                } else {
                    0
                },
                files: growth.files,
                native_heights: growth
                    .height
                    .unwrap_or(0)
                    .saturating_sub(current.native_heights),
                ..Usage::default()
            };
            authority
                .budget()
                .reserve_native_growth(current, peak, binding, &roots, class)
                .inspect_err(|error| {
                    authority.record_public_error("actor.publication.precharge", error)
                })
                .map_err(|_| ())?;
            Ok(Box::new(NativePublicationTicket {
                authority: weak.clone(),
                growth,
                domain,
                progress: std::sync::Mutex::new((0, 0, false)),
                #[cfg(feature = "local-fault-tests")]
                observer: cec_swap_core::store::retention_measurement::PublicationOrder::begin(
                    path,
                ),
                #[cfg(feature = "local-fault-tests")]
                path: path.into(),
            })
                as Box<dyn cec_ledger::page_store::PublicationPermit>)
        }))
    }
    #[cfg(any(test, feature = "local-fault-tests"))]
    pub fn native_publication_metrics(&self) -> Result<serde_json::Value> {
        let state = *self.0.publication.lock().map_err(|_| Error::Persistence)?;
        Ok(match state {
            Some(state) => serde_json::json!({ "current_tracked_native":state.current,
                "native_observed_peak_only":state.observed_peak, "complete":state.complete,
                "reserved_floor":self.budget().native_reservation_floor()?,
                "scope":"native roots only; not a combined role peak; common same-event observer required" }),
            None => serde_json::json!({"status":"NOT_ATTACHED"}),
        })
    }
    pub(crate) fn budget(&self) -> cec_swap_core::public_store::SharedRoleBudget {
        self.0.budget.clone()
    }
    pub(crate) fn matches(&self, agreement: &Agreement, role: Role) -> Result<()> {
        if agreement.digest()? != self.0.agreement.digest()? || role != self.0.role {
            return Err(Error::Intent);
        }
        Ok(())
    }
    pub(crate) fn check_native_loan(
        &self,
        loan: &cec_swap_core::public_policy::NativePublicStoragePermit,
    ) -> Result<()> {
        #[cfg(any(test, feature = "local-fault-tests"))]
        if let Some(clock) = self
            .0
            .qualification_clock
            .lock()
            .map_err(|_| Error::Persistence)?
            .as_ref()
        {
            return loan.check_at(
                clock.engine_safety_now(loan.agreement_terms().deadlines.clock_uncertainty)?,
            );
        }
        loan.check()
    }
    fn install_loan(
        &self,
        kind: u8,
        key: Hash,
        loan: cec_swap_core::public_policy::NativePublicStoragePermit,
    ) -> Result<()> {
        if loan.agreement_terms().digest()? != self.0.agreement.digest()?
            || !loan.budget().same_budget(&self.0.budget)
        {
            return Err(Error::Intent);
        }
        self.check_native_loan(&loan)?;
        self.0
            .operations
            .lock()
            .map_err(|_| Error::Persistence)?
            .insert((kind, key), loan);
        Ok(())
    }
    pub(crate) fn operation(
        &self,
        kind: u8,
        key: Hash,
    ) -> Result<cec_swap_core::public_policy::NativePublicStoragePermit> {
        let loan = self
            .0
            .operations
            .lock()
            .map_err(|_| Error::Persistence)?
            .get(&(kind, key))
            .cloned()
            .ok_or(Error::ProductionDisabled)?;
        self.check_native_loan(&loan)?;
        Ok(loan)
    }
    pub(crate) fn census_class(&self) -> cec_swap_core::public_store::WriteClass {
        if self
            .0
            .census_recovery
            .swap(false, std::sync::atomic::Ordering::AcqRel)
        {
            cec_swap_core::public_store::WriteClass::EssentialRecovery
        } else {
            cec_swap_core::public_store::WriteClass::Routine
        }
    }
}

/// Map an immutable engine intent to the actor's canonical 16-byte local
/// command domain. Use the same result for the request and all status polls;
/// the original 32-byte engine intent remains unchanged in the swap journal.
pub fn actor_command_id(intent: Hash) -> String {
    let mut digest = Sha256::new();
    digest.update(b"CEC_SWAP_ACTOR_COMMAND_V1\0");
    digest.update(intent);
    hex::encode(&digest.finalize()[..16])
}

/// Frozen encrypted branches returned by the owner-local actor. Data until the
/// native adapter independently validates proof/payout/history during acceptance.
pub struct PreparedActorEscrow {
    pub lock_id: Hash,
    pub lock: Vec<u8>,
}
/// Protected provenance response. It contains no private note or witness bytes.
pub struct ReleasedNoteProvenance {
    pub lock_id: Hash,
    pub branch: runtime_ipc::NativeBranch,
    pub ordinary_txid: Hash,
    pub owned_outputs: u8,
    pub spendable_outputs: u8,
    /// Zero or one: only the uniquely validated agreed payout action counts.
    /// Spending another owned change output cannot satisfy this field.
    pub consumed_by_ordinary_tx: u8,
    pub ordinary_included: bool,
    pub release_height: u64,
    pub release_index: u32,
    pub release_first_position: u64,
    pub checkpoint: Cursor,
}

pub struct ActorCecWallet {
    socket: PathBuf,
    quote: SignedAgreement,
    lock: Vec<u8>,
    salt: Secret,
    role: Role,
    public_authority: Option<ActorPublicAuthority>,
    active_public_scope:
        std::sync::Arc<std::sync::Mutex<Option<std::sync::Arc<ActorEthScopeState>>>>,
}
impl ActorCecWallet {
    /// Queue genuine two-input preparation. The caller polls `prepared_escrow`
    /// under its existing absolute deadline; this call never waits for proving.
    pub fn request_escrow(
        socket: &Path,
        intent: Hash,
        quote: &SignedAgreement,
        salt: &Secret,
    ) -> Result<runtime_ipc::RuntimeResponse> {
        quote.verify()?;
        let a = &quote.terms;
        let terms = cec_crypto::swap::SwapPublicTerms {
            context: cec_crypto::PaymentContext {
                network_id: a.cec_network,
                config_hash: a.cec_configuration,
                profile_id: a.native_profile,
                fee: a.fees.cec_native_fee,
            },
            genesis_hash: a.cec_genesis,
            capability_version: cec_crypto::swap::SWAP_CAPABILITY_VERSION,
            nonce: a.nonce,
            secret_hash: a.hashlock,
            expiry_unix_seconds: a.cec_expiry,
            activation_cutoff_unix_seconds: a.cec_activation_cutoff,
            minimum_remaining_seconds: a.cec_minimum_remaining,
            fee_policy_id: a.cec_fee_policy,
            private_terms_commitment: a.private_commitment(salt)?,
        };
        let address = |raw: &[u8]| -> Result<String> {
            let raw: [u8; 43] = raw.try_into().map_err(|_| Error::Terms)?;
            let address = Option::<cec_crypto::Address>::from(
                cec_crypto::Address::from_raw_address_bytes(&raw),
            )
            .ok_or(Error::Terms)?;
            crate::address::encode_address(&a.cec_network, &address).map_err(|_| Error::Terms)
        };
        runtime_ipc::call(
            socket,
            TypedRuntimeCommand::SwapPrepare {
                command_id: actor_command_id(intent),
                terms_hex: hex::encode(terms.encode().map_err(|_| Error::Terms)?),
                claim_address: address(&a.cec_claim_destination)?,
                refund_address: address(&a.cec_refund_destination)?,
                amount: a.cec_min_receive,
            },
        )
        .map_err(|_| Error::Adapter)
    }
    pub fn prepared_escrow(socket: &Path, intent: Hash) -> Result<Option<PreparedActorEscrow>> {
        let command_id = actor_command_id(intent);
        let reply = runtime_ipc::call(
            socket,
            TypedRuntimeCommand::SwapPrepared {
                command_id: command_id.clone(),
            },
        )
        .map_err(|_| Error::Adapter)?;
        if reply.schema == runtime_ipc::SCHEMA
            && reply.status == ResponseStatus::Deferred
            && reply.error_code.is_none()
        {
            return Ok(None);
        }
        if reply.schema != runtime_ipc::SCHEMA
            || reply.status != ResponseStatus::Observed
            || reply.error_code.is_some()
            || reply.command_id.as_deref() != Some(command_id.as_str())
        {
            return Err(Error::Observation);
        }
        if matches!(
            reply.command_progress,
            Some(
                runtime_ipc::CommandProgress::SwapReserved | runtime_ipc::CommandProgress::Unknown
            )
        ) {
            return Ok(None);
        }
        Self::prepared_bytes(&reply).map(Some)
    }
    fn prepared_bytes(reply: &runtime_ipc::RuntimeResponse) -> Result<PreparedActorEscrow> {
        if reply.schema != runtime_ipc::SCHEMA
            || reply.status != ResponseStatus::Observed
            || reply.error_code.is_some()
            || reply.command_progress != Some(runtime_ipc::CommandProgress::SwapFrozen)
        {
            return Err(Error::Observation);
        }
        let encoded_id = reply.swap_lock_id_hex.as_ref().ok_or(Error::Observation)?;
        let raw_id = hex::decode(encoded_id).map_err(|_| Error::Observation)?;
        if hex::encode(&raw_id) != *encoded_id {
            return Err(Error::Observation);
        }
        let lock_id = raw_id.try_into().map_err(|_| Error::Observation)?;
        let encoded = reply.swap_lock_b64.as_ref().ok_or(Error::Observation)?;
        let lock = cec_api::decode(encoded, cec_crypto::swap::SWAP_LOCK_BYTES)
            .map_err(|_| Error::Terms)?;
        if lock.len() != cec_crypto::swap::SWAP_LOCK_BYTES {
            return Err(Error::Terms);
        }
        Ok(PreparedActorEscrow { lock_id, lock })
    }
    /// Build the native adapter from an explicit authenticated SwapPrepared
    /// query. Returned bytes are data; the actor revalidates native authority
    /// during adapter observation/acceptance before the shared engine can act.
    pub fn from_prepared_response(
        socket: PathBuf,
        quote: SignedAgreement,
        reply: &runtime_ipc::RuntimeResponse,
        salt: Secret,
        role: Role,
    ) -> Result<Self> {
        Self::new(socket, quote, Self::prepared_bytes(reply)?.lock, salt, role)
    }
    /// Capture genuine recipient-owned readiness through the original actor's
    /// protected replay. The opaque capability travels only in this process;
    /// the authenticated IPC response contains public evidence, never notes.
    #[cfg(any(test, feature = "local-fault-tests"))]
    pub fn recipient_spendability(
        &mut self,
        a: &Agreement,
    ) -> Result<crate::swap_native::VerifiedNativeRecipientSpendabilitySnapshot> {
        let authority = self
            .public_authority
            .clone()
            .ok_or(Error::ProductionDisabled)?;
        authority.matches(a, self.role)?;
        authority.take_recipient_capture()?;
        let (evidence, latest) = self.observe_native_public(a)?;
        let snapshot = authority.take_recipient_capture()?.ok_or(Error::State)?;
        let recipient_role = match evidence.state {
            LegState::Claimed {
                assurance: Assurance::CanonicalFinalized,
                ..
            } => Role::ExternalContributor,
            LegState::Refunded {
                assurance: Assurance::CanonicalFinalized,
                ..
            } => Role::CecContributor,
            _ => return Err(Error::State),
        };
        if !evidence.recipient_spendable
            || self.role != recipient_role
            || snapshot.recipient_role != self.role
            || snapshot.agreement != a.digest()?
            || snapshot.context
                != [
                    a.cec_network,
                    a.cec_configuration,
                    a.cec_genesis,
                    a.native_profile,
                ]
            || snapshot.cursor != evidence.cursor
            || snapshot.branches != evidence.branches
            || snapshot.lock_digest != Hash::from(Sha256::digest(&self.lock))
            || snapshot.captured_at != evidence.observed_at
            || snapshot.captured_at > latest
        {
            return Err(Error::Observation);
        }
        Ok(snapshot)
    }
    /// Hand the recipient's opaque historical readiness to the counterpart.
    /// Its own actor verifies the exact signed release/cursor and commitments.
    #[cfg(any(test, feature = "local-fault-tests"))]
    pub fn accept_recipient_spendability(
        &mut self,
        a: &Agreement,
        snapshot: &crate::swap_native::VerifiedNativeRecipientSpendabilitySnapshot,
    ) -> Result<()> {
        let authority = self
            .public_authority
            .clone()
            .ok_or(Error::ProductionDisabled)?;
        authority.matches(a, self.role)?;
        if snapshot.agreement != a.digest()? || snapshot.recipient_role == self.role {
            return Err(Error::Observation);
        }
        let previous = authority.replace_counterpart_recipient_snapshot(Some(snapshot.clone()))?;
        let result = self.observe_native_public(a).and_then(|(evidence, _)| {
            if evidence.recipient_spendable
                && evidence.cursor == snapshot.cursor
                && evidence.observed_at == snapshot.captured_at
            {
                Ok(())
            } else {
                Err(Error::Observation)
            }
        });
        if result.is_err() {
            authority.replace_counterpart_recipient_snapshot(previous)?;
        }
        result
    }
    pub fn released_note_provenance(
        &self,
        expected_lock_id: Hash,
        branch: runtime_ipc::NativeBranch,
        ordinary_txid: Hash,
    ) -> Result<ReleasedNoteProvenance> {
        let role_branch = match self.role {
            Role::CecContributor => runtime_ipc::NativeBranch::Refund,
            Role::ExternalContributor => runtime_ipc::NativeBranch::Claim,
        };
        if branch != role_branch {
            return Err(Error::Terms);
        }
        let reply = self.call(
            SwapNativeCommand::ReceivedSpent {
                context: self.context(&self.quote.terms)?,
                branch,
                ordinary_txid,
            },
            || Ok(()),
        )?;
        let SwapNativeResponse::ReceivedSpent {
            lock_id,
            branch: actual_branch,
            ordinary_txid: actual_tx,
            owned_outputs,
            spendable_outputs,
            consumed_by_ordinary_tx,
            ordinary_included,
            release_height,
            release_index,
            release_first_position,
            checkpoint,
        } = reply
        else {
            return Err(Error::Observation);
        };
        if lock_id != expected_lock_id
            || actual_branch != branch
            || actual_tx != ordinary_txid
            || owned_outputs > cec_crypto::ACTIONS as u8
            || spendable_outputs > owned_outputs
            || consumed_by_ordinary_tx > owned_outputs
            || consumed_by_ordinary_tx > 1
            || spendable_outputs.saturating_add(consumed_by_ordinary_tx) > owned_outputs
            || (consumed_by_ordinary_tx > 0 && !ordinary_included)
            || release_height == 0
            || release_height > checkpoint.height
            || release_first_position > cec_crypto::TREE_CAPACITY - cec_crypto::ACTIONS as u64
        {
            return Err(Error::Observation);
        }
        Ok(ReleasedNoteProvenance {
            lock_id,
            branch,
            ordinary_txid,
            owned_outputs,
            spendable_outputs,
            consumed_by_ordinary_tx,
            ordinary_included,
            release_height,
            release_index,
            release_first_position,
            checkpoint,
        })
    }
    pub fn new(
        socket: PathBuf,
        quote: SignedAgreement,
        lock: Vec<u8>,
        salt: Secret,
        role: Role,
    ) -> Result<Self> {
        if !socket.is_absolute() || lock.len() != cec_crypto::swap::SWAP_LOCK_BYTES {
            return Err(Error::Terms);
        }
        quote.verify()?;
        Ok(Self {
            socket,
            quote,
            lock,
            salt,
            role,
            public_authority: None,
            active_public_scope: std::sync::Arc::new(std::sync::Mutex::new(None)),
        })
    }
    #[cfg(any(test, feature = "local-fault-tests"))]
    pub fn with_public_authority(mut self, authority: ActorPublicAuthority) -> Result<Self> {
        authority.matches(&self.quote.terms, self.role)?;
        self.public_authority = Some(authority);
        Ok(self)
    }
    fn context(&self, a: &Agreement) -> Result<NativeSwapContext> {
        if a.digest()? != self.quote.verify()? {
            return Err(Error::Terms);
        }
        Ok(NativeSwapContext {
            agreement: a.clone(),
            quote: self.quote.clone(),
            role: self.role,
            lock_b64: cec_api::encode(&self.lock),
            salt_b64: cec_api::encode(self.salt.as_bytes()),
        })
    }
    fn call(
        &self,
        operation: SwapNativeCommand,
        mut guard: impl FnMut() -> Result<()>,
    ) -> Result<SwapNativeResponse> {
        guard()?;
        let refusal = RefCell::new(None);
        let reply = runtime_ipc::call_guarded(
            &self.socket,
            TypedRuntimeCommand::SwapNative { operation },
            || {
                guard().map_err(|error| {
                    refusal.replace(Some(error));
                    runtime_ipc::IpcError::InvalidFrame
                })
            },
        );
        if let Some(error) = refusal.into_inner() {
            return Err(error);
        }
        let reply = reply.map_err(|error| {
            if let Some(authority) = &self.public_authority {
                authority.record_public_class("actor.ipc.transport", error.to_string());
            }
            Error::Adapter
        })?;
        if let Some(authority) = &self.public_authority {
            authority.record_public_class(
                "actor.ipc.response",
                serde_json::json!({
                    "status":reply.status, "code":reply.error_code,
                    "native_response_present":reply.swap_native.is_some()
                })
                .to_string(),
            );
        }
        if !matches!(
            reply.status,
            ResponseStatus::Accepted | ResponseStatus::Observed
        ) {
            return Err(Error::Adapter);
        }
        reply.swap_native.ok_or(Error::Observation)
    }
    fn validate_effect_binding(&self, e: &PreparedEffect) -> Result<()> {
        if e.agreement_digest != self.quote.verify()?
            || e.adapter_version != 1
            || e.signer.scheme != SignerScheme::CecNative
            || e.payload_digest != Hash::from(Sha256::digest(&e.payload))
            || e.replacement_of.is_some()
        {
            return Err(Error::Terms);
        }
        Ok(())
    }
    fn prepared(
        &self,
        a: &Agreement,
        action: Action,
        intent: Hash,
        signer: &SignerRef,
        secret_b64: Option<String>,
        funding_valid_until: Option<u64>,
        disclosure_valid_until: Option<u64>,
        guard: impl FnMut() -> Result<()>,
    ) -> Result<PreparedEffect> {
        if signer.scheme != SignerScheme::CecNative {
            return Err(Error::Signer);
        }
        let reply = self.call(
            SwapNativeCommand::Prepare {
                context: self.context(a)?,
                action,
                intent,
                signer: signer.clone(),
                secret_b64,
                funding_valid_until,
                disclosure_valid_until,
            },
            guard,
        )?;
        let SwapNativeResponse::Prepared { effect } = reply else {
            return Err(Error::Observation);
        };
        self.validate_effect_binding(&effect)?;
        if effect.action != action || effect.signer != *signer {
            return Err(Error::Terms);
        }
        Ok(effect)
    }
    fn queued(
        &self,
        e: &PreparedEffect,
        funding_valid_until: Option<u64>,
        disclosure_valid_until: Option<u64>,
        guard: impl FnMut() -> Result<()>,
    ) -> Result<Receipt> {
        self.validate_effect_binding(e)?;
        let reply = self.call(
            SwapNativeCommand::Submit {
                context: self.context(&self.quote.terms)?,
                effect: e.clone(),
                funding_valid_until,
                disclosure_valid_until,
            },
            guard,
        )?;
        Self::receipt(reply, e)
    }
    fn receipt(reply: SwapNativeResponse, e: &PreparedEffect) -> Result<Receipt> {
        let SwapNativeResponse::Queued { receipt } = reply else {
            return Err(Error::Observation);
        };
        if receipt.payload_digest != e.payload_digest
            || receipt.locator.is_empty()
            || receipt.locator.len() > 512
        {
            return Err(Error::Terms);
        }
        Ok(receipt)
    }
}
impl NativeCecLeg for ActorCecWallet {
    fn begin_public_operation(
        &mut self,
        agreement: &Agreement,
        budget: &cec_swap_core::public_store::SharedRoleBudget,
        class: cec_swap_core::public_store::WriteClass,
    ) -> Result<Option<Box<dyn PublicNativeOperationScope>>> {
        let acquisition_deadline =
            std::time::Instant::now() + std::time::Duration::from_millis(800);
        if self
            .active_public_scope
            .lock()
            .map_err(|_| Error::Persistence)?
            .is_some()
        {
            return Err(Error::Busy);
        }
        let authority = self
            .public_authority
            .clone()
            .ok_or(Error::ProductionDisabled)?;
        let clock = authority.hold_qualification_clock()?;
        let request = {
            let mut pending = authority.0.census.lock().map_err(|_| Error::Persistence)?;
            pending.next = pending.next.checked_add(1).ok_or(Error::Limit)?;
            pending.request = Some(pending.next);
            pending.snapshot = None;
            pending.next
        };
        let refreshed = self.refresh_native_public_census(agreement, budget, class);
        // Cancellation and snapshot transfer are one transaction. Late actor
        // responses cannot pin the original Joint writer after a failed caller.
        let census = {
            let mut pending = authority.0.census.lock().map_err(|_| Error::Persistence)?;
            if pending.request != Some(request) {
                return Err(Error::Intent);
            }
            pending.request = None;
            pending.snapshot.take()
        };
        refreshed?;
        let census = census.ok_or(Error::ProductionDisabled)?;
        // The actor can start a housekeeping turn immediately after replying.
        // Wait within the original acquisition window, then recheck the pinned
        // head under the gate. This does not retry a sign or network body.
        let storage = authority.storage_lock_until(acquisition_deadline)?;
        let cache =
            crate::runtime_history::acquire_public_body_guard(&authority.paths().history_cache)
                .map_err(|_| Error::Busy)?;
        let state = std::sync::Arc::new(ActorEthScopeState {
            authority,
            census,
            class,
        });
        state.check()?;
        let mut active = self
            .active_public_scope
            .lock()
            .map_err(|_| Error::Persistence)?;
        if active.is_some() {
            return Err(Error::Busy);
        }
        *active = Some(state.clone());
        drop(active);
        Ok(Some(Box::new(ActorEthOperationGuard {
            state,
            active: self.active_public_scope.clone(),
            _storage: storage,
            _cache: cache,
            _clock: clock,
        })))
    }
    fn refresh_native_public_census(
        &mut self,
        agreement: &Agreement,
        budget: &cec_swap_core::public_store::SharedRoleBudget,
        class: cec_swap_core::public_store::WriteClass,
    ) -> Result<()> {
        let authority = self
            .public_authority
            .as_ref()
            .ok_or(Error::ProductionDisabled)?;
        authority.matches(agreement, self.role)?;
        if let Some(scope) = self
            .active_public_scope
            .lock()
            .map_err(|_| Error::Persistence)?
            .clone()
        {
            if !scope.authority.budget().same_budget(budget) || scope.class != class {
                return Err(Error::Intent);
            }
            return scope.check();
        }
        if !authority.budget().same_budget(budget) {
            return Err(Error::Intent);
        }
        authority.0.census_recovery.store(
            class == cec_swap_core::public_store::WriteClass::EssentialRecovery,
            std::sync::atomic::Ordering::Release,
        );
        self.observe_native_public(agreement)?;
        if class == cec_swap_core::public_store::WriteClass::Routine
            && !budget.exposure_capacity()?
        {
            return Err(Error::Limit);
        }
        Ok(())
    }
    fn prepare_native_with_public_permit(
        &mut self,
        agreement: &Agreement,
        action: Action,
        intent: Hash,
        signer: &SignerRef,
        permit: &cec_swap_core::public_policy::PublicPermit<'_>,
    ) -> Result<PreparedEffect> {
        if permit.agreement_digest() != agreement.digest()?
            || permit.action() != action
            || permit.intent() != intent
        {
            return Err(Error::Intent);
        }
        let authority = self
            .public_authority
            .clone()
            .ok_or(Error::ProductionDisabled)?;
        authority.matches(agreement, self.role)?;
        let loan = permit.native_storage_permit()?;
        authority.install_loan(0, intent, loan.clone())?;
        self.refresh_native_public_census(agreement, &permit.budget(), permit.write_class())?;
        let effect = self.prepared(
            agreement,
            action,
            intent,
            signer,
            permit.secret().map(|secret| cec_api::encode(secret)),
            if action == Action::FundCec {
                Some(permit.authorization().absolute_expiry)
            } else {
                None
            },
            if action == Action::ClaimCec {
                Some(permit.authorization().absolute_expiry)
            } else {
                None
            },
            || permit.check(),
        )?;
        authority.install_loan(1, effect.payload_digest, loan)?;
        Ok(effect)
    }
    fn submit_native_with_public_permit(
        &mut self,
        effect: &PreparedEffect,
        permit: &cec_swap_core::public_policy::PublicPermit<'_>,
    ) -> Result<Receipt> {
        if permit.action() != effect.action || permit.agreement_digest() != effect.agreement_digest
        {
            return Err(Error::Intent);
        }
        let authority = self
            .public_authority
            .clone()
            .ok_or(Error::ProductionDisabled)?;
        authority.install_loan(1, effect.payload_digest, permit.native_storage_permit()?)?;
        self.refresh_native_public_census(
            permit.agreement_terms(),
            &permit.budget(),
            permit.write_class(),
        )?;
        if effect.action == Action::FundCec {
            let reply = self.call(
                SwapNativeCommand::AuthorizeFunding {
                    context: self.context(permit.agreement_terms())?,
                    effect: effect.clone(),
                    intent: permit.intent(),
                    funding_valid_until: permit.authorization().absolute_expiry,
                },
                || permit.check(),
            )?;
            Self::receipt(reply, effect)
        } else {
            self.queued(
                effect,
                None,
                if effect.action == Action::ClaimCec {
                    Some(permit.authorization().absolute_expiry)
                } else {
                    None
                },
                || permit.check(),
            )
        }
    }
    fn confirmed_native_effect(
        &mut self,
        a: &Agreement,
        e: &PreparedEffect,
        observed: &LegState,
    ) -> Result<Option<Receipt>> {
        // Authenticate current native finality before considering any retained
        // claim preimage. A copied UI/caller status cannot mint this receipt.
        let Some(expected_id) =
            crate::swap_native::completed_native_locator(a, e, &self.lock, observed)?
        else {
            return Ok(None);
        };
        let (actual, _, _, _) = self.observe_native(a)?;
        let Some(id) = crate::swap_native::completed_native_locator(a, e, &self.lock, &actual)?
        else {
            return Ok(None);
        };
        if id != expected_id {
            return Err(Error::Observation);
        }
        crate::swap_native::completed_control_binding(a, e, &self.lock, id)?;
        // Keep the retained control local. Observe already authenticated exact
        // quote/lock proofs, payout and committed locator; local canonical/H
        // checks bind this old effect without exporting its claim preimage.
        Ok(Some(Receipt {
            locator: id.to_vec(),
            payload_digest: e.payload_digest,
        }))
    }
    fn observe_native(&mut self, a: &Agreement) -> Result<(LegState, Cursor, u64, u64)> {
        let reply = self.call(
            SwapNativeCommand::Observe {
                context: self.context(a)?,
            },
            || Ok(()),
        )?;
        let SwapNativeResponse::Observation {
            state,
            cursor,
            common_now_latest,
            common_now_earliest,
        } = reply
        else {
            return Err(Error::Observation);
        };
        if common_now_earliest > common_now_latest
            || cursor.native_time > common_now_latest.saturating_add(a.deadlines.clock_uncertainty)
        {
            return Err(Error::Observation);
        }
        let observed = cursor.native_time;
        Ok((state, cursor, common_now_latest, observed))
    }
    fn observe_native_public(
        &mut self,
        a: &Agreement,
    ) -> Result<(cec_swap_core::public_policy::CecVerifiedEvidence, u64)> {
        let reply = self.call(
            SwapNativeCommand::ObservePublic {
                context: self.context(a)?,
            },
            || Ok(()),
        )?;
        let SwapNativeResponse::ObservationPublic {
            version: 2,
            evidence,
            common_now_latest,
        } = reply
        else {
            return Err(Error::Observation);
        };
        evidence.time.validate().inspect_err(|error| {
            if let Some(authority) = &self.public_authority {
                authority.record_public_error("actor.ipc.evidence_time", error);
            }
        })?;
        let verified = crate::swap_native::native_public_evidence(
            evidence.state.clone(),
            evidence.cursor.clone(),
            cec_core::block_context::ConsensusTime {
                seconds: i64::try_from(evidence.time.seconds).map_err(|_| Error::Observation)?,
                nanos: evidence.time.nanoseconds,
            },
            evidence.branches,
            evidence.recipient_spendable,
            evidence.observed_at,
        )
        .inspect_err(|error| {
            if let Some(authority) = &self.public_authority {
                authority.record_public_error("actor.ipc.evidence_reconstruction", error);
            }
        })?;
        let start = self
            .lock
            .len()
            .checked_sub(2 * cec_crypto::GENESIS_BYTES)
            .ok_or(Error::Terms)?;
        let expected_branches = [
            <[u8; 32]>::from(Sha256::digest(
                &self.lock[start..start + cec_crypto::GENESIS_BYTES],
            )),
            <[u8; 32]>::from(Sha256::digest(
                &self.lock[start + cec_crypto::GENESIS_BYTES..],
            )),
        ];
        #[allow(unused_mut)]
        let mut binding = public_evidence_binding_checks(
            &evidence,
            verified.evidence_ref,
            expected_branches,
            self.role,
            common_now_latest,
        );
        #[cfg(any(test, feature = "local-fault-tests"))]
        if !binding[4] && evidence.recipient_spendable {
            if let Some(snapshot) = self
                .public_authority
                .as_ref()
                .map(|authority| authority.validated_recipient_snapshot())
                .transpose()?
                .flatten()
            {
                let native_ceiling = evidence
                    .time
                    .seconds
                    .checked_add(u64::from(evidence.time.nanoseconds > 0))
                    .ok_or(Error::Observation)?;
                binding[4] = snapshot
                    .check_actor_binding(
                        a,
                        self.role,
                        &self.lock,
                        &evidence.state,
                        &evidence.cursor,
                        native_ceiling,
                        common_now_latest,
                        expected_branches,
                    )
                    .is_ok()
                    && evidence.observed_at == snapshot.captured_at;
            }
        }
        if !binding.into_iter().all(|valid| valid) {
            if let Some(authority) = &self.public_authority {
                authority.record_public_class(
                    "actor.ipc.evidence_binding_predicates",
                    format!(
                        "reference_matches={} branches_match={} time_not_future={} capture_not_future={} selected_role_valid={}",
                        binding[0], binding[1], binding[2], binding[3], binding[4]
                    ),
                );
                authority.record_public_error("actor.ipc.evidence_binding", &Error::Observation);
            }
            return Err(Error::Observation);
        }
        Ok((evidence, common_now_latest))
    }
    fn validate_native_artifacts(
        &mut self,
        a: &Agreement,
        claim: &[u8],
        refund: &[u8],
    ) -> Result<()> {
        // Exact saved byte slices, then the actor verifies both native proofs,
        // joint authorization, protected historical roots and this role's payout.
        let start = self
            .lock
            .len()
            .checked_sub(2 * cec_crypto::GENESIS_BYTES)
            .ok_or(Error::Terms)?;
        if &self.lock[start..start + cec_crypto::GENESIS_BYTES] != claim
            || &self.lock[start + cec_crypto::GENESIS_BYTES..] != refund
        {
            return Err(Error::Terms);
        }
        self.observe_native(a)?;
        Ok(())
    }
    fn validate_native_lock(&mut self, a: &Agreement, lock: &[u8]) -> Result<()> {
        if lock != self.lock {
            return Err(Error::Terms);
        }
        self.observe_native(a)?;
        Ok(())
    }
    fn prepare_native(
        &mut self,
        a: &Agreement,
        action: Action,
        intent: Hash,
        signer: &SignerRef,
        permit: Option<&ExposurePermit<'_>>,
    ) -> Result<PreparedEffect> {
        match action {
            Action::FundCec | Action::FundExternal => Err(Error::State),
            Action::ClaimCec => {
                let p = permit.ok_or(Error::State)?;
                if p.agreement_digest() != a.digest()? || p.intent() != intent {
                    return Err(Error::Terms);
                }
                p.check_disclosure_time()?;
                self.prepared(
                    a,
                    action,
                    intent,
                    signer,
                    Some(cec_api::encode(p.secret())),
                    None,
                    p.valid_until(),
                    || p.check_disclosure_time(),
                )
            }
            Action::RefundCec => {
                self.prepared(a, action, intent, signer, None, None, None, || Ok(()))
            }
            _ => Err(Error::Network),
        }
    }
    fn prepare_native_with_funding_guard(
        &mut self,
        a: &Agreement,
        action: Action,
        intent: Hash,
        signer: &SignerRef,
        permit: &FundingPermit,
    ) -> Result<PreparedEffect> {
        if action != Action::FundCec
            || permit.action() != action
            || permit.intent() != intent
            || permit.agreement_digest() != a.digest()?
        {
            return Err(Error::Terms);
        }
        self.prepared(
            a,
            action,
            intent,
            signer,
            None,
            Some(permit.valid_until()),
            None,
            || permit.check_funding_time(),
        )
    }
    fn validate_native_effect(&mut self, a: &Agreement, e: &PreparedEffect) -> Result<()> {
        self.validate_effect_binding(e)?;
        let tail = match (e.action, self.role) {
            (Action::FundCec, Role::CecContributor) => 0,
            (Action::ClaimCec, Role::ExternalContributor) => 64,
            (Action::RefundCec, Role::CecContributor) => 32,
            _ => return Err(Error::Terms),
        };
        let id = if tail == 0 {
            [0; 32]
        } else {
            let start = e.payload.len().checked_sub(tail).ok_or(Error::Terms)?;
            e.payload
                .get(start..start + 32)
                .ok_or(Error::Terms)?
                .try_into()
                .map_err(|_| Error::Terms)?
        };
        // Reconstruct exact canonical control locally, including H and fee.
        // A retained Claim preimage must never enter an unguarded Validate IPC.
        crate::swap_native::completed_control_binding(a, e, &self.lock, id)?;
        let (state, cursor, _, _) = self.observe_native(a)?;
        if tail != 0 {
            let locator = match state {
                LegState::Funded(f) if f.assurance == Assurance::CanonicalFinalized => f.locator,
                LegState::Claimed {
                    locator,
                    assurance: Assurance::CanonicalFinalized,
                }
                | LegState::Refunded {
                    locator,
                    assurance: Assurance::CanonicalFinalized,
                } => locator,
                _ => return Err(Error::Observation),
            };
            if locator.as_slice() != id {
                return Err(Error::Observation);
            }
            if (e.action == Action::ClaimCec && cursor.native_time >= a.cec_expiry)
                || (e.action == Action::RefundCec && cursor.native_time < a.cec_expiry)
            {
                return Err(Error::Deadline);
            }
        }
        Ok(())
    }
    fn submit_native_with_funding_guard(
        &mut self,
        e: &PreparedEffect,
        permit: &FundingPermit,
    ) -> Result<Receipt> {
        if e.action != Action::FundCec
            || permit.action() != e.action
            || permit.agreement_digest() != e.agreement_digest
        {
            return Err(Error::Terms);
        }
        self.validate_effect_binding(e)?;
        let reply = self.call(
            SwapNativeCommand::AuthorizeFunding {
                context: self.context(&self.quote.terms)?,
                effect: e.clone(),
                intent: permit.intent(),
                funding_valid_until: permit.valid_until(),
            },
            || permit.check_funding_time(),
        )?;
        Self::receipt(reply, e)
    }
    fn submit_native(
        &mut self,
        e: &PreparedEffect,
        permit: Option<&ExposurePermit<'_>>,
    ) -> Result<Receipt> {
        match e.action {
            Action::FundCec | Action::FundExternal => Err(Error::State),
            Action::ClaimCec => {
                let p = permit.ok_or(Error::State)?;
                if p.agreement_digest() != e.agreement_digest {
                    return Err(Error::Terms);
                }
                self.queued(e, None, p.valid_until(), || p.check_disclosure_time())
            }
            Action::RefundCec => self.queued(e, None, None, || Ok(())),
            _ => Err(Error::Network),
        }
    }
}

#[cfg(test)]
mod command_identity_tests {
    use super::*;

    #[test]
    fn first_public_refusals_keep_early_limit_separate_from_later_expiry_and_roles() {
        let original = FirstPublicRefusals::new();
        original.record("actor.loan.fund_selection_refused", &Error::Limit);
        for _ in 0..64 {
            original.record("actor.loan.fund_selection_refused", &Error::Deadline);
        }
        let first = original.snapshot();
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].0, "actor.loan.fund_selection_refused");
        assert_eq!(first[0].1, Error::Limit.to_string());
        let other_role = FirstPublicRefusals::new();
        other_role.record("actor.loan.fund_selection_refused", &Error::Deadline);
        assert_eq!(other_role.snapshot()[0].1, Error::Deadline.to_string());
        const STAGES: [&str; 33] = [
            "s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10", "s11", "s12", "s13",
            "s14", "s15", "s16", "s17", "s18", "s19", "s20", "s21", "s22", "s23", "s24", "s25",
            "s26", "s27", "s28", "s29", "s30", "s31", "s32",
        ];
        for stage in STAGES {
            original.record(stage, &Error::Observation);
        }
        let retained = original.snapshot();
        assert_eq!(retained.len(), 32);
        assert_eq!(retained[0], first[0]);
        assert!(!retained.iter().any(|(stage, _, _)| stage == "s32"));
        assert_eq!(other_role.snapshot().len(), 1);
    }
    #[test]
    fn qualified_native_clock_refuses_rewind_endpoint_change_and_horizon_extension() {
        let endpoint: std::net::SocketAddr = "127.0.0.1:23117".parse().unwrap();
        assert!(matches!(
            QualificationNativeClock::new(1000, "192.0.2.1:23117".parse().unwrap()),
            Err(Error::ProductionDisabled)
        ));
        let clock = QualificationNativeClock::new(1000, endpoint).unwrap();
        assert_eq!(clock.common_upper(5).unwrap(), 1005);
        assert!(clock.matches_endpoints(&[endpoint]));
        assert!(!clock.matches_endpoints(&["127.0.0.1:23118".parse().unwrap()]));
        assert!(!clock.matches_endpoints(&[endpoint, endpoint]));
        let original_actor_handle = clock.clone();
        let held = clock.hold().unwrap();
        assert!(matches!(clock.advance_to(1031), Err(Error::Busy)));
        assert_eq!(clock.common_upper(5).unwrap(), 1005);
        drop(held);
        clock.advance_to(1030).unwrap();
        assert_eq!(original_actor_handle.common_upper(5).unwrap(), 1035);
        assert_eq!(original_actor_handle.engine_safety_now(5).unwrap(), 1040);
        clock.advance_to(1031).unwrap();
        assert_eq!(original_actor_handle.engine_safety_now(5).unwrap(), 1041);
        assert!(matches!(clock.advance_to(1029), Err(Error::Rollback)));
        assert_eq!(clock.common_upper(5).unwrap(), 1036);
        clock.advance_to(1000 + 172800).unwrap();
        assert!(matches!(
            clock.advance_to(1000 + 172801),
            Err(Error::Deadline)
        ));
        assert_eq!(original_actor_handle.common_upper(5).unwrap(), 173805);
    }

    #[test]
    fn same_encoded_native_evidence_matures_without_relaxing_actor_bindings() {
        let branches = [[3; 32], [4; 32]];
        let evidence = crate::swap_native::native_public_evidence(
            LegState::Unfunded,
            Cursor {
                height: 6,
                block_hash: [6; 32],
                parent_hash: [5; 32],
                native_time: 130,
                undo_digest: [7; 32],
            },
            cec_core::block_context::ConsensusTime {
                seconds: 130,
                nanos: 0,
            },
            branches,
            false,
            105,
        )
        .unwrap();
        let encoded = serde_json::to_vec(&evidence).unwrap();
        let checks = |value: &cec_swap_core::public_policy::CecVerifiedEvidence, now| {
            public_evidence_binding_checks(
                value,
                evidence.evidence_ref,
                branches,
                Role::ExternalContributor,
                now,
            )
        };
        assert_eq!(checks(&evidence, 105), [true, true, false, true, true]);
        assert_eq!(checks(&evidence, 130), [true; 5]);
        assert_eq!(serde_json::to_vec(&evidence).unwrap(), encoded);
        let mut altered = evidence.clone();
        altered.evidence_ref[0] ^= 1;
        assert!(!checks(&altered, 130)[0]);
        altered = evidence.clone();
        altered.branches[0][0] ^= 1;
        assert!(!checks(&altered, 130)[1]);
        altered = evidence.clone();
        altered.observed_at = 131;
        assert!(!checks(&altered, 130)[3]);
        altered = evidence.clone();
        altered.recipient_spendable = true;
        assert!(!checks(&altered, 130)[4]);
    }

    #[test]
    fn public_actor_gate_classifies_chain_independently_of_supplied_policy_digest() {
        let network = |chain_id| cec_swap_core::terms::ExternalNetwork::EthereumEth {
            chain_id,
            genesis: [1; 32],
            contract: [1; 20],
            bytecode: [1; 32],
            template: [1; 32],
        };
        assert!(!is_public_actor_network(2, &network(31337)));
        assert!(is_public_actor_network(2, &network(11155111)));
        assert!(is_public_actor_network(2, &network(1)));
    }

    #[test]
    fn full_intent_is_bound_to_stable_canonical_actor_identity() {
        let intent = [7; 32];
        let id = actor_command_id(intent);
        assert_eq!(id, "cee47c28d0458397350d6a34b1dcf29e");
        assert_eq!(id, actor_command_id(intent));
        let mut changed_high_half = intent;
        changed_high_half[31] ^= 1;
        assert_ne!(id, actor_command_id(changed_high_half));
        assert_ne!(id, hex::encode(&intent[..16]));
    }

    #[test]
    fn mapped_identity_passes_request_poll_status_and_send_validation() {
        let intent = [7; 32];
        let command_id = actor_command_id(intent);
        for command in [
            TypedRuntimeCommand::SwapPrepare {
                command_id: command_id.clone(),
                terms_hex: "00".repeat(cec_crypto::swap::SWAP_TERMS_BYTES),
                claim_address: "destination".into(),
                refund_address: "destination".into(),
                amount: 99,
            },
            TypedRuntimeCommand::SwapPrepared {
                command_id: command_id.clone(),
            },
            TypedRuntimeCommand::CommandStatus {
                command_id: command_id.clone(),
            },
            TypedRuntimeCommand::Send {
                command_id,
                address: "destination".into(),
                amount: 40,
            },
        ] {
            let bytes = serde_json::to_vec(&runtime_ipc::RuntimeRequest {
                schema: runtime_ipc::SCHEMA.into(),
                command,
            })
            .unwrap();
            assert!(runtime_ipc::decode_request(&bytes).is_ok());
        }
        // This was the actual pre-socket refusal in ROOTED-BTC-pilot01.
        let rejected = serde_json::to_vec(&runtime_ipc::RuntimeRequest {
            schema: runtime_ipc::SCHEMA.into(),
            command: TypedRuntimeCommand::SwapPrepared {
                command_id: hex::encode(intent),
            },
        })
        .unwrap();
        assert!(runtime_ipc::decode_request(&rejected).is_err());
    }
}
