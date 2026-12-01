//! Ephemeral native authority. None of these capabilities is a financial key or
//! retained request. Only the native coordinator may issue sessions after CURRENT
//! authentication, and sensitive approvals after their own CURRENT ceremony.
use crate::{Id, runtime_ipc::TypedRuntimeCommand};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, Instant},
};

const ACTION_LIFETIME: Duration = Duration::from_secs(120);
const MAX_PENDING: usize = 32;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthorityError {
    Refused,
    Exhausted,
    Unavailable,
}
pub(crate) type Result<T> = std::result::Result<T, AuthorityError>;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ActionClass {
    Cleanup,
    Read,
    Ordinary,
    Sensitive,
    Denied,
}
/// Native opaque capability; deliberately has no Debug or serde implementation.
#[derive(Clone)]
pub struct Session {
    instance: [u8; 32],
    secret: [u8; 32],
    generation: u64,
}
#[derive(Clone)]
pub struct ActionPreview {
    session: Session,
    id: [u8; 32],
    #[cfg(feature = "pndr-send-candidate")]
    contribution_terms: Option<crate::pndr_api::ContributionTerms>,
}
#[cfg(feature = "pndr-send-candidate")]
impl ActionPreview {
    /// Display this exact target and additional CEC fee before approving.
    pub fn contribution_terms(&self) -> Option<&crate::pndr_api::ContributionTerms> {
        self.contribution_terms.as_ref()
    }
}
/// This is only the ephemeral transport envelope, never canonical request DATA.
#[derive(Clone)]
pub struct WireAuthorization {
    instance: [u8; 32],
    session: [u8; 32],
    generation: u64,
    grant: Option<[u8; 32]>,
}
/// Crate-only encoding. Public native handles deliberately implement no serde.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WireAuthorizationData {
    instance: [u8; 32],
    session: [u8; 32],
    generation: u64,
    grant: Option<[u8; 32]>,
}
impl WireAuthorization {
    pub(crate) fn to_transport(&self) -> WireAuthorizationData {
        WireAuthorizationData {
            instance: self.instance,
            session: self.session,
            generation: self.generation,
            grant: self.grant,
        }
    }
    pub(crate) fn from_transport(data: WireAuthorizationData) -> Self {
        Self {
            instance: data.instance,
            session: data.session,
            generation: data.generation,
            grant: data.grant,
        }
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum PrivateKind {
    Control,
    Snapshot,
}
struct PrivateToken {
    owner_grant: [u8; 32],
    kind: PrivateKind,
    generation: u64,
    deadline: Instant,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum LocalAction {
    MethodChange,
    AccountViewExport,
    RecoveryExport,
    AuditReveal,
    AuditCopy,
    RecoveryStart,
    Restore,
    AnnotationWrite,
    ObserverOpen,
    SelectedSpendingExport,
    ExchangeExport,
    ExchangeImport,
    ExchangeResend,
    ExchangeReconcile,
    SharedWriterEnrollment,
    CatalogEnrollment,
    CatalogRecovery,
    BackupPolicy,
    ActivityExport,
    ExternalSwapEnrollment,
    ExternalSwapOriginals,
    ExternalSwapRecovery,
    #[cfg(all(target_os = "linux", feature = "s10-local-node-test"))]
    LocalNodeLifecycle,
    #[cfg(all(target_os = "linux", feature = "s10-local-node-test"))]
    LocalSignerSetup,
    #[cfg(all(target_os = "linux", feature = "s10-local-node-test"))]
    LocalSignerLifecycle,
    #[cfg(all(target_os = "linux", feature = "s10-local-node-test"))]
    LocalOperatorStop,
    #[cfg(all(target_os = "linux", feature = "s10-local-node-test"))]
    LocalOperatorMetadata,
    LocalAppEnrollment,
    LocalAppRevocation,
    ActivityExportReadback,
}
#[derive(Clone)]
pub(crate) struct AuthenticationStamp {
    instance: [u8; 32],
    generation: u64,
}
/// One native-owned payload transition. Consumed once, never serialized or used
/// to create a session. The old checker identifies the exact admitted custody.
pub(crate) struct ConfigurationTransition {
    session: Session,
    configuration: [u8; 32],
    protected: bool,
    check: Arc<dyn Fn() -> bool + Send + Sync>,
}
struct Pending {
    generation: u64,
    configuration: [u8; 32],
    digest: [u8; 32],
    class: ActionClass,
    deadline: Instant,
    approved: bool,
    native_swap: bool,
    review: Option<Id>,
}
struct State {
    configuration_valid: bool,
    generation: u64,
    session: Option<[u8; 32]>,
    configuration: [u8; 32],
    protected: bool,
    pending: BTreeMap<[u8; 32], Pending>,
    private_tokens: BTreeMap<[u8; 32], PrivateToken>,
    #[cfg(feature = "pndr-send-candidate")]
    protection_selection: Option<ProtectionSelection>,
    #[cfg(feature = "pndr-send-candidate")]
    native_swap: NativeSwapMode,
}
impl State {
    fn clear_ephemeral(&mut self) {
        self.pending.clear();
        self.private_tokens.clear();
        #[cfg(feature = "pndr-send-candidate")]
        {
            self.protection_selection = None;
            if let NativeSwapMode::Managed { lease, retirement } = &mut self.native_swap {
                *lease = None;
                *retirement = None;
            }
        }
    }
}

/// Both locks are acquired without waiting, in vault then network order. The
/// network check authenticates the exact selected revision under these locks.
pub(crate) struct NativeSwapSelectionLease {
    _current: std::fs::File,
    _network: std::fs::File,
}

#[cfg(feature = "pndr-send-candidate")]
impl NativeSwapSelectionLease {
    pub(crate) fn new(current: std::fs::File, network: std::fs::File) -> Self {
        Self {
            _current: current,
            _network: network,
        }
    }
}

#[cfg(feature = "pndr-send-candidate")]
pub(crate) type NativeSwapLeaseCheck =
    Arc<dyn Fn() -> crate::Result<NativeSwapSelectionLease> + Send + Sync>;

#[cfg(feature = "pndr-local-network-candidate")]
pub(crate) struct RetiredNativeSwap {
    session: Session,
    stamp: Arc<()>,
}

#[cfg(feature = "pndr-send-candidate")]
enum NativeSwapMode {
    Legacy,
    // Withdrawing a session or custody configuration retires the lease and
    // grants. The same authority instance must never fall back to legacy.
    Managed {
        lease: Option<NativeSwapLeaseCheck>,
        retirement: Option<Arc<()>>,
    },
}

#[cfg(feature = "pndr-send-candidate")]
impl NativeSwapMode {
    fn installed(&self) -> bool {
        matches!(self, Self::Managed { .. })
    }

    fn lease(&self) -> Result<NativeSwapSelectionLease> {
        match self {
            Self::Managed {
                lease: Some(check), ..
            } => check().map_err(|_| AuthorityError::Refused),
            _ => Err(AuthorityError::Refused),
        }
    }
}

#[cfg(feature = "pndr-send-candidate")]
struct ProtectionSelection {
    original: crate::native_protection::ProtectionRequest,
    lease: Arc<dyn Fn() -> crate::Result<std::fs::File> + Send + Sync>,
}
#[cfg(feature = "pndr-send-candidate")]
impl ProtectionSelection {
    fn matches(&self, request: &crate::native_protection::ProtectionRequest) -> bool {
        self.original.ticket == request.ticket
            && self.original.original_command_id == request.original_command_id
            && self.original.original_request_sha256_hex == request.original_request_sha256_hex
    }
}
pub(crate) struct InteractiveAuthority {
    instance: [u8; 32],
    scope: [u8; 32],
    state: Mutex<State>,
    revocations: Mutex<Vec<Arc<dyn Fn() + Send + Sync>>>,
    configuration_check: Mutex<Option<Arc<dyn Fn() -> bool + Send + Sync>>>,
    chain: Mutex<(
        u64,
        Option<Arc<crate::native_chain_trust::NativeChainTrust>>,
    )>,
}
fn random() -> Result<[u8; 32]> {
    let mut n = [0; 32];
    OsRng
        .try_fill_bytes(&mut n)
        .map_err(|_| AuthorityError::Unavailable)?;
    Ok(n)
}
impl InteractiveAuthority {
    pub(crate) fn chain_trust(
        &self,
    ) -> Result<Option<Arc<crate::native_chain_trust::NativeChainTrust>>> {
        Ok(self
            .chain
            .lock()
            .map_err(|_| AuthorityError::Unavailable)?
            .1
            .clone())
    }
    pub(crate) fn retire_chain_grants(&self) -> Result<()> {
        // Keep custody unlocked and retain all monetary state. Only ephemeral
        // preview/approval and queued dispatch generations are retired.
        let mut state = self.checked_state()?;
        state.pending.clear();
        state.private_tokens.clear();
        let mut chain = self.chain.lock().map_err(|_| AuthorityError::Unavailable)?;
        chain.0 = chain.0.checked_add(1).ok_or(AuthorityError::Exhausted)?;
        Ok(())
    }
    pub(crate) fn install_chain(
        &self,
        session: &Session,
        trust: Arc<crate::native_chain_trust::NativeChainTrust>,
    ) -> Result<()> {
        let mut state = self.checked_state()?;
        if !self.session_valid(&state, session) {
            return Err(AuthorityError::Refused);
        }
        let mut chain = self.chain.lock().map_err(|_| AuthorityError::Unavailable)?;
        if chain.1.is_some() {
            return Err(AuthorityError::Refused);
        }
        chain.0 = chain.0.checked_add(1).ok_or(AuthorityError::Exhausted)?;
        chain.1 = Some(trust);
        state.pending.clear();
        state.private_tokens.clear();
        Ok(())
    }
    pub(crate) fn chain_epoch(&self) -> Result<u64> {
        let chain = self.chain.lock().map_err(|_| AuthorityError::Unavailable)?;
        if chain.1.is_none() {
            return Err(AuthorityError::Refused);
        }
        Ok(chain.0)
    }
    pub(crate) fn check_chain_epoch(&self, epoch: u64) -> Result<()> {
        if self.chain_epoch()? != epoch || !self.active() {
            return Err(AuthorityError::Refused);
        }
        self.chain_trust()?
            .ok_or(AuthorityError::Refused)?
            .observe()
            .map_err(|_| AuthorityError::Refused)?;
        Ok(())
    }
    pub(crate) fn check_chain(&self, command: &TypedRuntimeCommand) -> Result<()> {
        if !crate::native_chain_trust::requires_current(command) {
            return Ok(());
        }
        if let Some(chain) = self.chain_trust()? {
            if chain.observe().is_err() {
                self.retire_chain_grants()?;
                return Err(AuthorityError::Refused);
            }
        }
        Ok(())
    }
    pub(crate) fn check_chain_snapshot(
        &self,
        genesis: &cec_abci::genesis::ApplicationGenesis,
        height: u64,
        state: cec_core::Id,
        root: cec_core::Id,
    ) -> Result<()> {
        if !self.active() {
            return Err(AuthorityError::Refused);
        }
        let result = self
            .chain_trust()?
            .ok_or(AuthorityError::Refused)?
            .check_snapshot(genesis, height, state, root);
        if result.is_err() {
            self.retire_chain_grants()?;
        }
        result.map_err(|_| AuthorityError::Refused)
    }
    /// One bounded local CURRENT matcher captured from authenticated native
    /// custody. It must never reenter this gate, prompt, perform KDF or network IO.
    pub(crate) fn bind_configuration_check(
        &self,
        check: Arc<dyn Fn() -> bool + Send + Sync>,
    ) -> Result<()> {
        let _state = self.state.lock().map_err(|_| AuthorityError::Unavailable)?;
        let mut selected = self
            .configuration_check
            .lock()
            .map_err(|_| AuthorityError::Unavailable)?;
        if selected.is_some() {
            return Err(AuthorityError::Refused);
        }
        *selected = Some(check);
        Ok(())
    }
    pub(crate) fn has_configuration_check(&self) -> bool {
        self.configuration_check
            .lock()
            .is_ok_and(|check| check.is_some())
    }
    /// Mint immediately before an authenticated native payload mutation. No gate
    /// lock is retained during that mutation, factor verification or Vault I/O.
    pub(crate) fn begin_configuration_transition(
        &self,
        session: &Session,
    ) -> Result<ConfigurationTransition> {
        let s = self.checked_state()?;
        if !self.session_valid(&s, session) {
            return Err(AuthorityError::Refused);
        }
        let check = self
            .configuration_check
            .lock()
            .map_err(|_| AuthorityError::Unavailable)?
            .clone()
            .ok_or(AuthorityError::Refused)?;
        Ok(ConfigurationTransition {
            session: session.clone(),
            configuration: s.configuration,
            protected: s.protected,
            check,
        })
    }
    /// Select only the caller's freshly authenticated committed CURRENT after
    /// its exact payload mutation. A lock/event, session change, failed checker
    /// or another transition wins permanently; this never opens a new session.
    pub(crate) fn commit_configuration_transition(
        &self,
        transition: ConfigurationTransition,
        configuration: [u8; 32],
        protected: bool,
        check: Arc<dyn Fn() -> bool + Send + Sync>,
    ) -> Result<()> {
        // checked_state deliberately cannot be used: the owned mutation has
        // replaced CURRENT, so its old hash is expected to no longer match.
        let mut s = self.state.lock().map_err(|_| AuthorityError::Unavailable)?;
        let mut selected = self
            .configuration_check
            .lock()
            .map_err(|_| AuthorityError::Unavailable)?;
        if !s.configuration_valid
            || !self.session_valid(&s, &transition.session)
            || s.configuration != transition.configuration
            || s.protected != transition.protected
            || protected != transition.protected
            || !selected
                .as_ref()
                .is_some_and(|old| Arc::ptr_eq(old, &transition.check))
            || Arc::ptr_eq(&check, &transition.check)
        {
            return Err(AuthorityError::Refused);
        }
        if !check() {
            s.configuration_valid = false;
            drop(selected);
            self.invalidate_locked(&mut s);
            return Err(AuthorityError::Refused);
        }
        *selected = Some(check);
        s.configuration = configuration;
        // Grants/projections belong to the previous custody selection, even
        // though the already authenticated native session remains the same.
        s.clear_ephemeral();
        Ok(())
    }
    fn invalidate_locked(&self, s: &mut State) {
        s.session = None;
        s.clear_ephemeral();
        s.generation = s.generation.saturating_add(1);
        if let Ok(mut chain) = self.chain.lock() {
            chain.1 = None;
            chain.0 = chain.0.saturating_add(1);
        }
        if let Ok(hooks) = self.revocations.lock() {
            for hook in hooks.iter() {
                hook();
            }
        }
    }
    fn checked_state(&self) -> Result<MutexGuard<'_, State>> {
        let mut s = self.state.lock().map_err(|_| AuthorityError::Unavailable)?;
        if !s.configuration_valid {
            return Err(AuthorityError::Refused);
        }
        let current = self
            .configuration_check
            .lock()
            .map_err(|_| AuthorityError::Unavailable)?
            .as_ref()
            .is_none_or(|check| check());
        if !current {
            s.configuration_valid = false;
            self.invalidate_locked(&mut s);
            return Err(AuthorityError::Refused);
        }
        Ok(s)
    }
    /// Only native readback of newly authenticated committed CURRENT may replace
    /// this pin. Its old interactive generation is retired even on revalidation.
    pub(crate) fn revalidated_configuration(
        &self,
        configuration: [u8; 32],
        protected: bool,
        check: Arc<dyn Fn() -> bool + Send + Sync>,
    ) -> Result<()> {
        let mut s = self.state.lock().map_err(|_| AuthorityError::Unavailable)?;
        if !check() {
            self.invalidate_locked(&mut s);
            return Err(AuthorityError::Refused);
        }
        *self
            .configuration_check
            .lock()
            .map_err(|_| AuthorityError::Unavailable)? = Some(check);
        s.configuration = configuration;
        s.protected = protected;
        s.configuration_valid = true;
        self.invalidate_locked(&mut s);
        Ok(())
    }
    pub(crate) fn new(
        scope: [u8; 32],
        protected: bool,
        configuration: [u8; 32],
    ) -> Result<Arc<Self>> {
        Ok(Arc::new(Self {
            instance: random()?,
            scope,
            state: Mutex::new(State {
                configuration_valid: true,
                generation: 0,
                session: None,
                configuration,
                protected,
                pending: BTreeMap::new(),
                private_tokens: BTreeMap::new(),
                #[cfg(feature = "pndr-send-candidate")]
                protection_selection: None,
                #[cfg(feature = "pndr-send-candidate")]
                native_swap: NativeSwapMode::Legacy,
            }),
            revocations: Mutex::new(Vec::new()),
            configuration_check: Mutex::new(None),
            chain: Mutex::new((0, None)),
        }))
    }
    /// Caller must have just authenticated CURRENT, or established explicit
    /// unprotected mode. Authentication failure never calls this method.
    pub(crate) fn authentication_stamp(&self) -> Result<AuthenticationStamp> {
        let s = self.checked_state()?;
        Ok(AuthenticationStamp {
            instance: self.instance,
            generation: s.generation,
        })
    }
    pub(crate) fn open_session_if(&self, stamp: &AuthenticationStamp) -> Result<Session> {
        let mut s = self.checked_state()?;
        if stamp.instance != self.instance || stamp.generation != s.generation {
            return Err(AuthorityError::Refused);
        }
        let secret = random()?;
        s.generation = s
            .generation
            .checked_add(1)
            .ok_or(AuthorityError::Exhausted)?;
        if s.session.is_some() {
            if let Ok(hooks) = self.revocations.lock() {
                for hook in hooks.iter() {
                    hook();
                }
            }
        }
        s.session = Some(secret);
        s.clear_ephemeral();
        Ok(Session {
            instance: self.instance,
            secret,
            generation: s.generation,
        })
    }
    fn session_valid(&self, s: &State, session: &Session) -> bool {
        session.instance == self.instance
            && s.generation == session.generation
            && s.session == Some(session.secret)
    }
    pub(crate) fn check_session(&self, session: &Session) -> Result<()> {
        let s = self.checked_state()?;
        if self.session_valid(&s, session) {
            Ok(())
        } else {
            Err(AuthorityError::Refused)
        }
    }
    pub(crate) fn session_wire(&self, session: &Session) -> Result<WireAuthorization> {
        self.check_session(session)?;
        Ok(WireAuthorization {
            instance: session.instance,
            session: session.secret,
            generation: session.generation,
            grant: None,
        })
    }
    pub(crate) fn on_revoke(&self, hook: Arc<dyn Fn() + Send + Sync>) -> Result<()> {
        let mut h = self
            .revocations
            .lock()
            .map_err(|_| AuthorityError::Unavailable)?;
        if h.len() >= MAX_PENDING {
            return Err(AuthorityError::Exhausted);
        }
        h.push(hook);
        Ok(())
    }
    #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
    pub(crate) fn remove_revoke(&self, hook: &Arc<dyn Fn() + Send + Sync>) {
        if let Ok(mut hooks) = self.revocations.lock() {
            hooks.retain(|registered| !Arc::ptr_eq(registered, hook));
        }
    }
    /// Private measurement seam: preserve the real CURRENT callback while
    /// counting invocations. This never supplies an alternate trust decision.
    #[cfg(test)]
    pub(crate) fn count_configuration_checks(
        &self,
        counter: Arc<std::sync::atomic::AtomicU64>,
    ) -> Result<()> {
        let mut selected = self
            .configuration_check
            .lock()
            .map_err(|_| AuthorityError::Unavailable)?;
        let current = selected.take().ok_or(AuthorityError::Refused)?;
        *selected = Some(Arc::new(move || {
            counter.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            current()
        }));
        Ok(())
    }
    pub(crate) fn publish_session<T>(
        &self,
        session: &Session,
        publish: impl FnOnce() -> T,
    ) -> Result<T> {
        let s = self.checked_state()?;
        if !self.session_valid(&s, session) {
            return Err(AuthorityError::Refused);
        }
        Ok(publish())
    }
    /// Pure publication of already acquired facts. The caller must explicitly
    /// sample CURRENT with `check_session` before handing these facts to a host.
    /// Lifecycle notifications still invalidate publication under this lock.
    /// This deliberately does not poll external custody or refresh authority.
    pub(crate) fn publish_session_cached<T>(
        &self,
        session: &Session,
        publish: impl FnOnce() -> T,
    ) -> Result<T> {
        let s = self.state.lock().map_err(|_| AuthorityError::Unavailable)?;
        if !s.configuration_valid || !self.session_valid(&s, session) {
            return Err(AuthorityError::Refused);
        }
        Ok(publish())
    }
    pub(crate) fn publish_wire<T>(
        &self,
        wire: &WireAuthorization,
        publish: impl FnOnce() -> T,
    ) -> Result<T> {
        let s = self.checked_state()?;
        if !self.wire_valid(&s, wire) {
            return Err(AuthorityError::Refused);
        }
        Ok(publish())
    }
    pub(crate) fn revoke(&self) {
        if let Ok(mut s) = self.state.lock() {
            self.invalidate_locked(&mut s);
        }
    }
    pub(crate) fn configuration_changed(&self, configuration: [u8; 32], protected: bool) {
        if let Ok(mut s) = self.state.lock() {
            s.configuration = configuration;
            s.protected = protected;
            self.invalidate_locked(&mut s);
        }
    }
    pub(crate) fn epoch(&self) -> Option<u64> {
        self.checked_state().ok().map(|s| s.generation)
    }
    pub(crate) fn active(&self) -> bool {
        self.checked_state().is_ok_and(|s| s.session.is_some())
    }
    fn digest(&self, command: &TypedRuntimeCommand) -> Result<[u8; 32]> {
        let bytes = zeroize::Zeroizing::new(
            serde_json::to_vec(command).map_err(|_| AuthorityError::Refused)?,
        );
        let mut h = Sha256::new();
        h.update(b"CEC-S02-EXACT-RUNTIME-v1");
        h.update(self.scope);
        h.update(bytes.as_slice());
        Ok(h.finalize().into())
    }
    pub(crate) fn preview_runtime(
        &self,
        session: &Session,
        command: &TypedRuntimeCommand,
    ) -> Result<ActionPreview> {
        #[cfg(feature = "pndr-send-candidate")]
        if matches!(
            command,
            TypedRuntimeCommand::ContactPayment {
                operation: crate::pndr_api::Command::Contribute { .. }
                    | crate::pndr_api::Command::Protection { .. }
            }
        ) {
            return Err(AuthorityError::Refused);
        }
        let digest = self.digest(command)?;
        let mut state = self.checked_state()?;
        if !self.session_valid(&state, session) {
            return Err(AuthorityError::Refused);
        }
        #[cfg(feature = "pndr-send-candidate")]
        if matches!(command, TypedRuntimeCommand::Swap { .. }) && state.native_swap.installed() {
            return Err(AuthorityError::Refused);
        }
        Self::preview_locked(
            &mut state,
            session,
            classify(command),
            digest,
            Instant::now() + ACTION_LIFETIME,
            false,
            None,
        )
    }

    /// Install a native-only Swap scope. The callback opens nonblocking read
    /// leases from authenticated custody and must never reenter authority.
    #[cfg(feature = "pndr-send-candidate")]
    pub(crate) fn bind_native_swap_selection(
        &self,
        session: &Session,
        lease: NativeSwapLeaseCheck,
    ) -> Result<()> {
        let mut state = self.checked_state()?;
        if !state.protected || !self.session_valid(&state, session) {
            return Err(AuthorityError::Refused);
        }
        let _selection = lease().map_err(|_| AuthorityError::Refused)?;
        state.pending.retain(|_, pending| !pending.native_swap);
        state.native_swap = NativeSwapMode::Managed {
            lease: Some(lease),
            retirement: None,
        };
        Ok(())
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    pub(crate) fn check_native_swap_selection(
        &self,
        session: &Session,
        selected: &NativeSwapLeaseCheck,
    ) -> Result<()> {
        let state = self.checked_state()?;
        if !self.session_valid(&state, session)
            || !matches!(&state.native_swap, NativeSwapMode::Managed { lease: Some(lease), .. }
                if Arc::ptr_eq(lease, selected))
        {
            return Err(AuthorityError::Refused);
        }
        Ok(())
    }

    /// Remove only the exact runtime's pending consent and lease. The
    /// stricter swap grammar remains selected for the unlocked session.
    #[cfg(feature = "pndr-local-network-candidate")]
    pub(crate) fn retire_native_swap_selection(
        &self,
        session: &Session,
        selected: &NativeSwapLeaseCheck,
    ) -> Result<RetiredNativeSwap> {
        let mut state = self.checked_state()?;
        if !self.session_valid(&state, session)
            || !matches!(&state.native_swap, NativeSwapMode::Managed { lease: Some(lease), .. }
                if Arc::ptr_eq(lease, selected))
        {
            return Err(AuthorityError::Refused);
        }
        state.pending.retain(|_, pending| !pending.native_swap);
        let stamp = Arc::new(());
        state.native_swap = NativeSwapMode::Managed {
            lease: None,
            retirement: Some(stamp.clone()),
        };
        Ok(RetiredNativeSwap {
            session: session.clone(),
            stamp,
        })
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    pub(crate) fn admit_retired_native_swap_shutdown(&self, retired: RetiredNativeSwap) -> Result<()> {
        let mut state = self.checked_state()?;
        if !self.session_valid(&state, &retired.session) {
            return Err(AuthorityError::Refused);
        }
        let NativeSwapMode::Managed {
            lease: None,
            retirement,
        } = &mut state.native_swap
        else {
            return Err(AuthorityError::Refused);
        };
        if !retirement
            .as_ref()
            .is_some_and(|stamp| Arc::ptr_eq(stamp, &retired.stamp))
        {
            return Err(AuthorityError::Refused);
        }
        *retirement = None;
        Ok(())
    }

    /// Whether this authority has opted into the stricter native Swap grammar,
    /// including when its selected lease has been retired.
    #[cfg(feature = "pndr-send-candidate")]
    pub(crate) fn has_native_swap_selection(&self) -> bool {
        self.state
            .lock()
            .map_or(true, |state| state.native_swap.installed())
    }

    /// Return the current file locks for a guarded owner job. The authority
    /// mutex is released on return, and the job owns its captured epoch check.
    #[cfg(feature = "pndr-send-candidate")]
    pub(crate) fn lease_selected_native_swap(&self) -> Result<NativeSwapSelectionLease> {
        let state = self.checked_state()?;
        if !state.protected || state.session.is_none() {
            return Err(AuthorityError::Refused);
        }
        state.native_swap.lease()
    }

    /// Mint exact native consent bounded by the caller's already selected
    /// allowance and the ordinary preview lifetime. No opaque wire changes.
    #[cfg(feature = "pndr-send-candidate")]
    pub(crate) fn preview_native_swap(
        &self,
        session: &Session,
        command: &TypedRuntimeCommand,
        requested_deadline: Instant,
        review: Option<Id>,
    ) -> Result<ActionPreview> {
        use crate::swap_owner::Command as C;
        let TypedRuntimeCommand::Swap { operation } = command else {
            return Err(AuthorityError::Refused);
        };
        let deadline = requested_deadline.min(Instant::now() + ACTION_LIFETIME);
        let class = native_swap_class(operation);
        let reviewed = matches!(
            operation,
            C::Fund { .. } | C::ProtectiveClaim { .. } | C::Refund { .. }
        );
        if !matches!(class, ActionClass::Ordinary | ActionClass::Sensitive)
            || reviewed != review.is_some()
            || !operation.valid()
        {
            return Err(AuthorityError::Refused);
        }
        let digest = self.digest(command)?;
        self.check_chain(command)?;
        let mut state = self.checked_state()?;
        if !self.session_valid(&state, session) {
            return Err(AuthorityError::Refused);
        }
        let _lease = state.native_swap.lease()?;
        Self::preview_locked(&mut state, session, class, digest, deadline, true, review)
    }

    #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
    pub(crate) fn bind_protection_selection(
        &self,
        session: &Session,
        original: crate::native_protection::ProtectionRequest,
        lease: Arc<dyn Fn() -> crate::Result<std::fs::File> + Send + Sync>,
    ) -> Result<()> {
        use crate::native_protection::ProtectionAction;
        let mut state = self.checked_state()?;
        if !state.protected
            || !self.session_valid(&state, session)
            || original.action != ProtectionAction::StartObserve
            || !original.valid()
        {
            return Err(AuthorityError::Refused);
        }
        let _current_selection = lease().map_err(|_| AuthorityError::Refused)?;
        state.protection_selection = Some(ProtectionSelection { original, lease });
        Ok(())
    }

    #[cfg(feature = "pndr-send-candidate")]
    pub(crate) fn lease_protection_selection(
        &self,
        request: &crate::native_protection::ProtectionRequest,
    ) -> Result<std::fs::File> {
        let state = self.checked_state()?;
        Self::checked_protection_lease(&state, request)
    }

    /// Orders the repair handoff against Lock, selection replacement, and
    /// chain-grant retirement. The callback performs one bounded nonblocking
    /// IPC handoff and must not reenter native authority.
    #[cfg(feature = "pndr-send-candidate")]
    pub(crate) fn dispatch_protection_selection<T>(
        &self,
        request: &crate::native_protection::ProtectionRequest,
        expected_epoch: u64,
        expected_chain: Option<u64>,
        dispatch: impl FnOnce() -> T,
    ) -> Result<T> {
        use crate::native_protection::ProtectionAction;
        if request.action != ProtectionAction::StartRepair || !request.valid() {
            return Err(AuthorityError::Refused);
        }
        self.with_current_protection(request, expected_epoch, expected_chain, dispatch)
    }

    /// Order the actor's small protected metadata commit with selection and
    /// lifecycle changes. Remote work and wallet/proof checks happen outside
    /// this admission point.
    #[cfg(feature = "pndr-send-candidate")]
    pub(crate) fn with_current_protection<T>(
        &self,
        request: &crate::native_protection::ProtectionRequest,
        expected_epoch: u64,
        expected_chain: Option<u64>,
        commit: impl FnOnce() -> T,
    ) -> Result<T> {
        let state = self.checked_state()?;
        let _lease = Self::checked_protection_lease(&state, request)?;
        if state.generation != expected_epoch
            || expected_chain.is_some_and(|epoch| self.chain_epoch().ok() != Some(epoch))
        {
            return Err(AuthorityError::Refused);
        }
        Ok(commit())
    }

    #[cfg(feature = "pndr-send-candidate")]
    fn checked_protection_lease(
        state: &State,
        request: &crate::native_protection::ProtectionRequest,
    ) -> Result<std::fs::File> {
        let selected = state
            .protection_selection
            .as_ref()
            .filter(|selected| state.session.is_some() && selected.matches(request))
            .ok_or(AuthorityError::Refused)?;
        (selected.lease)().map_err(|_| AuthorityError::Refused)
    }

    #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
    pub(crate) fn publish_protection_selection<T>(
        &self,
        session: &Session,
        request: &crate::native_protection::ProtectionRequest,
        publish: impl FnOnce() -> T,
    ) -> Result<T> {
        let state = self.checked_state()?;
        if !self.session_valid(&state, session) {
            return Err(AuthorityError::Refused);
        }
        let _lease = Self::checked_protection_lease(&state, request)?;
        Ok(publish())
    }

    /// Home holds its own selected revision lease in the publication callback.
    /// This gate keeps the exact current protection ticket selected until then.
    #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
    pub(crate) fn publish_session_with_protection_ticket<T>(
        &self,
        session: &Session,
        request: &crate::native_protection::ProtectionRequest,
        publish: impl FnOnce() -> T,
    ) -> Result<T> {
        let state = self.checked_state()?;
        if !self.session_valid(&state, session)
            || !state
                .protection_selection
                .as_ref()
                .is_some_and(|selected| selected.matches(request))
        {
            return Err(AuthorityError::Refused);
        }
        Ok(publish())
    }

    #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
    pub(crate) fn protection_repair_grant(
        &self,
        session: &Session,
        command: &TypedRuntimeCommand,
    ) -> Result<WireAuthorization> {
        use crate::native_protection::ProtectionAction;
        let TypedRuntimeCommand::ContactPayment {
            operation: crate::pndr_api::Command::Protection { request },
        } = command
        else {
            return Err(AuthorityError::Refused);
        };
        if request.action != ProtectionAction::StartRepair || !request.valid() {
            return Err(AuthorityError::Refused);
        }
        let preview = self.preview_exact(session, ActionClass::Ordinary, self.digest(command)?)?;
        self.approve_ordinary(session, &preview)
    }

    #[cfg(feature = "pndr-send-candidate")]
    pub(crate) fn preview_contribution(
        &self,
        session: &Session,
        command: &TypedRuntimeCommand,
        terms: crate::pndr_api::ContributionTerms,
    ) -> Result<ActionPreview> {
        let TypedRuntimeCommand::ContactPayment {
            operation: operation @ crate::pndr_api::Command::Contribute { request, .. },
        } = command
        else {
            return Err(AuthorityError::Refused);
        };
        if !operation.valid() || request.review.is_some() || !terms.matches_request(request) {
            return Err(AuthorityError::Refused);
        }
        let mut preview = self.preview_exact(session, classify(command), self.digest(command)?)?;
        preview.contribution_terms = Some(terms);
        Ok(preview)
    }

    #[cfg(feature = "pndr-send-candidate")]
    pub(crate) fn preview_reviewed_contribution(
        &self,
        session: &Session,
        command: &TypedRuntimeCommand,
        authenticated: &crate::pndr_api::ContributionReviewBinding,
    ) -> Result<ActionPreview> {
        let TypedRuntimeCommand::ContactPayment {
            operation: operation @ crate::pndr_api::Command::Contribute { request, .. },
        } = command
        else {
            return Err(AuthorityError::Refused);
        };
        if !operation.valid() || request.review.as_ref() != Some(authenticated) {
            return Err(AuthorityError::Refused);
        }
        self.preview_exact(session, ActionClass::Ordinary, self.digest(command)?)
    }
    /// Binds native method/export source and destination bytes supplied by the
    /// coordinator. Prospective passwords must not be supplied here.
    pub(crate) fn preview_local(
        &self,
        session: &Session,
        action: LocalAction,
        binding: &[u8],
    ) -> Result<ActionPreview> {
        let mut h = Sha256::new();
        h.update(b"CEC-S02-NATIVE-SENSITIVE-v1");
        h.update(self.scope);
        h.update([action as u8]);
        h.update(binding);
        self.preview_exact(session, ActionClass::Sensitive, h.finalize().into())
    }
    /// Deliberate metadata-only application. The binding is produced by the
    /// native same-wallet adapter, never a runtime command or financial grant.
    pub(crate) fn preview_personal_import(
        &self,
        session: &Session,
        binding: &[u8; 32],
    ) -> Result<ActionPreview> {
        self.preview_exact(
            session,
            ActionClass::Ordinary,
            self.personal_import_digest(binding),
        )
    }
    fn personal_import_digest(&self, binding: &[u8; 32]) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"CEC-W06-W10-PERSONAL-APPLICATION-v1\0");
        h.update(self.scope);
        h.update(binding);
        h.finalize().into()
    }
    pub(crate) fn consume_personal_import(
        &self,
        wire: &WireAuthorization,
        binding: &[u8; 32],
    ) -> Result<()> {
        self.consume(
            Some(wire),
            ActionClass::Ordinary,
            self.personal_import_digest(binding),
        )
    }
    fn recipient_acceptance_digest(&self, binding: &[u8; 32]) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"CEC-W11-W15-EXACT-RECIPIENT-v1\0");
        h.update(self.scope);
        h.update(binding);
        h.finalize().into()
    }
    pub(crate) fn preview_recipient_acceptance(
        &self,
        session: &Session,
        binding: &[u8; 32],
    ) -> Result<ActionPreview> {
        self.preview_exact(
            session,
            ActionClass::Ordinary,
            self.recipient_acceptance_digest(binding),
        )
    }
    pub(crate) fn consume_recipient_acceptance(
        &self,
        wire: &WireAuthorization,
        binding: &[u8; 32],
    ) -> Result<()> {
        self.consume(
            Some(wire),
            ActionClass::Ordinary,
            self.recipient_acceptance_digest(binding),
        )
    }
    pub(crate) fn pending_recipient_acceptance_deadline(
        &self,
        session: &Session,
        preview: &ActionPreview,
        binding: &[u8; 32],
    ) -> Result<Instant> {
        let state = self.checked_state()?;
        if !self.session_valid(&state, session) || !self.session_valid(&state, &preview.session) {
            return Err(AuthorityError::Refused);
        }
        let pending = state
            .pending
            .get(&preview.id)
            .ok_or(AuthorityError::Refused)?;
        if pending.approved
            || pending.class != ActionClass::Ordinary
            || pending.digest != self.recipient_acceptance_digest(binding)
            || pending.generation != state.generation
            || pending.configuration != state.configuration
            || pending.deadline <= Instant::now()
        {
            return Err(AuthorityError::Refused);
        }
        Ok(pending.deadline)
    }
    // S11 approves only the checked local preparation. This domain is neither
    // a payment grant nor a serializable routing capability.
    fn network_preparation_digest(&self, binding: &[u8; 32]) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"CEC-W06-W10-NETWORK-PREPARATION-v1\0");
        h.update(self.scope);
        h.update(binding);
        h.finalize().into()
    }
    pub(crate) fn preview_network_preparation(
        &self,
        session: &Session,
        binding: &[u8; 32],
    ) -> Result<ActionPreview> {
        self.preview_exact(
            session,
            ActionClass::Ordinary,
            self.network_preparation_digest(binding),
        )
    }
    pub(crate) fn consume_network_preparation(
        &self,
        wire: &WireAuthorization,
        binding: &[u8; 32],
    ) -> Result<()> {
        self.consume(
            Some(wire),
            ActionClass::Ordinary,
            self.network_preparation_digest(binding),
        )
    }
    #[cfg(all(
        target_os = "linux",
        feature = "wallet-accounts-candidate",
        feature = "pndr-local-network-candidate"
    ))]
    fn staking_action_digest(&self, review: &[u8; 32]) -> [u8; 32] {
        let mut digest = Sha256::new();
        digest.update(b"CEC-W21-S06-STAKE-ACTION-v1\0");
        digest.update(self.scope);
        digest.update(review);
        digest.finalize().into()
    }

    #[cfg(all(
        target_os = "linux",
        feature = "wallet-accounts-candidate",
        feature = "pndr-local-network-candidate"
    ))]
    pub(crate) fn preview_staking_action(
        &self,
        session: &Session,
        review: &[u8; 32],
    ) -> Result<ActionPreview> {
        self.preview_exact(
            session,
            ActionClass::Ordinary,
            self.staking_action_digest(review),
        )
    }

    #[cfg(all(
        target_os = "linux",
        feature = "wallet-accounts-candidate",
        feature = "pndr-local-network-candidate"
    ))]
    pub(crate) fn consume_staking_action(
        &self,
        wire: &WireAuthorization,
        review: &[u8; 32],
    ) -> Result<()> {
        self.consume(
            Some(wire),
            ActionClass::Ordinary,
            self.staking_action_digest(review),
        )
    }

    fn preview_exact(
        &self,
        session: &Session,
        class: ActionClass,
        digest: [u8; 32],
    ) -> Result<ActionPreview> {
        let mut state = self.checked_state()?;
        if !self.session_valid(&state, session) {
            return Err(AuthorityError::Refused);
        }
        Self::preview_locked(
            &mut state,
            session,
            class,
            digest,
            Instant::now() + ACTION_LIFETIME,
            false,
            None,
        )
    }
    fn preview_locked(
        s: &mut State,
        session: &Session,
        class: ActionClass,
        digest: [u8; 32],
        deadline: Instant,
        native_swap: bool,
        review: Option<Id>,
    ) -> Result<ActionPreview> {
        let now = Instant::now();
        if matches!(
            class,
            ActionClass::Denied | ActionClass::Cleanup | ActionClass::Read
        ) || deadline <= now
        {
            return Err(AuthorityError::Refused);
        }
        s.pending.retain(|_, p| p.deadline > now);
        if s.pending.len() >= MAX_PENDING {
            return Err(AuthorityError::Exhausted);
        }
        let id = random()?;
        let configuration = s.configuration;
        let generation = s.generation;
        s.pending.insert(
            id,
            Pending {
                generation,
                configuration,
                digest,
                class,
                deadline,
                approved: false,
                native_swap,
                review,
            },
        );
        Ok(ActionPreview {
            session: session.clone(),
            id,
            #[cfg(feature = "pndr-send-candidate")]
            contribution_terms: None,
        })
    }
    pub(crate) fn approve_ordinary(
        &self,
        session: &Session,
        preview: &ActionPreview,
    ) -> Result<WireAuthorization> {
        #[cfg(feature = "pndr-send-candidate")]
        if preview.contribution_terms().is_some() {
            return Err(AuthorityError::Refused);
        }
        self.approve(session, preview, false, false)
    }
    #[cfg(feature = "pndr-send-candidate")]
    pub(crate) fn approve_contribution(
        &self,
        session: &Session,
        preview: &ActionPreview,
        displayed: &crate::pndr_api::ContributionTerms,
    ) -> Result<WireAuthorization> {
        if preview.contribution_terms() != Some(displayed) {
            return Err(AuthorityError::Refused);
        }
        self.approve(session, preview, false, false)
    }
    pub(crate) fn approve_sensitive_authenticated(
        &self,
        session: &Session,
        preview: &ActionPreview,
    ) -> Result<WireAuthorization> {
        self.approve(session, preview, true, false)
    }
    /// Inspect the original action allowance before a native factor effect.
    /// This neither approves the action nor creates or renews a deadline.
    pub(crate) fn pending_sensitive_deadline(
        &self,
        session: &Session,
        preview: &ActionPreview,
    ) -> Result<Instant> {
        let s = self.checked_state()?;
        if !self.session_valid(&s, session) || !self.session_valid(&s, &preview.session) {
            return Err(AuthorityError::Refused);
        }
        let p = s.pending.get(&preview.id).ok_or(AuthorityError::Refused)?;
        #[cfg(feature = "pndr-send-candidate")]
        let _lease = p.native_swap.then(|| s.native_swap.lease()).transpose()?;
        if p.approved
            || p.class != ActionClass::Sensitive
            || p.generation != s.generation
            || p.configuration != s.configuration
            || p.deadline <= Instant::now()
        {
            return Err(AuthorityError::Refused);
        }
        Ok(p.deadline)
    }
    pub(crate) fn approve_sensitive_confirmed(
        &self,
        session: &Session,
        preview: &ActionPreview,
    ) -> Result<WireAuthorization> {
        self.approve(session, preview, true, true)
    }
    fn approve(
        &self,
        session: &Session,
        preview: &ActionPreview,
        sensitive: bool,
        unprotected_only: bool,
    ) -> Result<WireAuthorization> {
        let mut s = self.checked_state()?;
        if !self.session_valid(&s, session)
            || !self.session_valid(&s, &preview.session)
            || unprotected_only && s.protected
        {
            return Err(AuthorityError::Refused);
        }
        #[cfg(feature = "pndr-send-candidate")]
        let _lease = s
            .pending
            .get(&preview.id)
            .ok_or(AuthorityError::Refused)?
            .native_swap
            .then(|| s.native_swap.lease())
            .transpose()?;
        let p = s
            .pending
            .get_mut(&preview.id)
            .ok_or(AuthorityError::Refused)?;
        if p.deadline <= Instant::now()
            || p.approved
            || (p.class == ActionClass::Sensitive) != sensitive
        {
            return Err(AuthorityError::Refused);
        }
        p.approved = true;
        Ok(WireAuthorization {
            instance: self.instance,
            session: session.secret,
            generation: session.generation,
            grant: Some(preview.id),
        })
    }
    pub(crate) fn check_preview_authorization(
        &self,
        session: &Session,
        preview: &ActionPreview,
        wire: &WireAuthorization,
    ) -> Result<()> {
        self.approved_preview_deadline(session, preview, wire)
            .map(|_| ())
    }
    /// Inspect the original approved allowance without renewing or consuming it.
    pub(crate) fn approved_preview_deadline(
        &self,
        session: &Session,
        preview: &ActionPreview,
        wire: &WireAuthorization,
    ) -> Result<Instant> {
        let s = self.checked_state()?;
        if !self.session_valid(&s, session)
            || !self.session_valid(&s, &preview.session)
            || !self.wire_valid(&s, wire)
            || wire.grant != Some(preview.id)
        {
            return Err(AuthorityError::Refused);
        }
        let p = s.pending.get(&preview.id).ok_or(AuthorityError::Refused)?;
        #[cfg(feature = "pndr-send-candidate")]
        let _lease = p.native_swap.then(|| s.native_swap.lease()).transpose()?;
        if !p.approved
            || p.configuration != s.configuration
            || p.generation != s.generation
            || p.deadline <= Instant::now()
        {
            return Err(AuthorityError::Refused);
        }
        Ok(p.deadline)
    }
    fn wire_valid(&self, s: &State, wire: &WireAuthorization) -> bool {
        wire.instance == self.instance
            && wire.generation == s.generation
            && s.session == Some(wire.session)
    }
    /// Validate before cache/read dispatch and again before private publication.
    pub(crate) fn check_wire(&self, wire: Option<&WireAuthorization>) -> Result<()> {
        let s = self.checked_state()?;
        if wire.is_some_and(|w| self.wire_valid(&s, w)) {
            Ok(())
        } else {
            Err(AuthorityError::Refused)
        }
    }
    pub(crate) fn check_runtime_grant(
        &self,
        wire: &WireAuthorization,
        command: &TypedRuntimeCommand,
    ) -> Result<()> {
        self.check_chain(command)?;
        let digest = self.digest(command)?;
        let s = self.checked_state()?;
        let (class, selection) = Self::runtime_scope(&s, command)?;
        if !self.wire_valid(&s, wire) || class == ActionClass::Denied {
            return Err(AuthorityError::Refused);
        }
        self.check_private_token(&s, command)?;
        if matches!(class, ActionClass::Cleanup | ActionClass::Read) {
            return Ok(());
        }
        let p = s
            .pending
            .get(&wire.grant.ok_or(AuthorityError::Refused)?)
            .ok_or(AuthorityError::Refused)?;
        if p.approved
            && p.generation == s.generation
            && p.configuration == s.configuration
            && p.deadline > Instant::now()
            && p.class == class
            && p.digest == digest
            && p.native_swap == selection.is_some()
        {
            Ok(())
        } else {
            Err(AuthorityError::Refused)
        }
    }
    fn runtime_scope(
        state: &State,
        command: &TypedRuntimeCommand,
    ) -> Result<(ActionClass, Option<NativeSwapSelectionLease>)> {
        #[cfg(feature = "pndr-send-candidate")]
        if let TypedRuntimeCommand::Swap { operation } = command {
            if state.native_swap.installed() {
                let class = native_swap_class(operation);
                if class == ActionClass::Denied {
                    return Err(AuthorityError::Refused);
                }
                return Ok((class, Some(state.native_swap.lease()?)));
            }
            if matches!(
                operation,
                crate::swap_owner::Command::Timeline { .. }
                    | crate::swap_owner::Command::Roster
                    | crate::swap_owner::Command::NativeOriginal { .. }
                    | crate::swap_owner::Command::ReviewNativeAction { .. }
            ) {
                return Err(AuthorityError::Refused);
            }
        }
        let _ = state;
        Ok((classify(command), None))
    }
    fn check_private_token(&self, s: &State, command: &TypedRuntimeCommand) -> Result<()> {
        #[cfg(feature = "pndr-send-candidate")]
        {
            use TypedRuntimeCommand as T;
            if let T::ContactPayment {
                operation: crate::pndr_api::Command::Protection { request },
            } = command
            {
                if !s
                    .protection_selection
                    .as_ref()
                    .is_some_and(|selected| selected.matches(request))
                {
                    return Err(AuthorityError::Refused);
                }
            }
            let token = match command {
                T::ControlCollect { token } | T::ControlCancel { token } => {
                    Some((token, PrivateKind::Control))
                }
                T::SnapshotCollect { token } | T::SnapshotCancel { token } => {
                    Some((token, PrivateKind::Snapshot))
                }
                _ => None,
            };
            if let Some((token, kind)) = token {
                if !s.private_tokens.get(token).is_some_and(|private| {
                    private.kind == kind
                        && private.generation == s.generation
                        && private.deadline > Instant::now()
                }) {
                    return Err(AuthorityError::Refused);
                }
            }
        }
        let _ = (s, command);
        Ok(())
    }
    pub(crate) fn admit_runtime(
        &self,
        wire: Option<&WireAuthorization>,
        command: &TypedRuntimeCommand,
    ) -> Result<()> {
        self.admit_runtime_with_native_swap_review(wire, command)
            .map(|_| ())
    }

    /// Consume exact consent and hand the selected review to its sole owner
    /// for comparison with the actual inputs at the effect boundary.
    pub(crate) fn admit_runtime_with_native_swap_review(
        &self,
        wire: Option<&WireAuthorization>,
        command: &TypedRuntimeCommand,
    ) -> Result<Option<Id>> {
        self.admit_runtime_at_epoch(wire, command, None)
    }

    /// Spend the exact grant only under the captured actor admission epoch.
    /// Grant retirement takes the same state lock before advancing that epoch.
    pub(crate) fn admit_runtime_at_epoch(
        &self,
        wire: Option<&WireAuthorization>,
        command: &TypedRuntimeCommand,
        epoch: Option<u64>,
    ) -> Result<Option<Id>> {
        self.check_chain(command)?;
        if classify(command) == ActionClass::Cleanup {
            return Ok(None);
        }
        let digest = self.digest(command)?;
        let mut s = self.checked_state()?;
        if let Some(expected) = epoch
            && self.chain_epoch()? != expected
        {
            return Err(AuthorityError::Refused);
        }
        let (class, selection) = Self::runtime_scope(&s, command)?;
        self.check_private_token(&s, command)?;
        let review =
            self.consume_locked(&mut s, wire, class, digest, selection.is_some(), |_| {
                AuthorityError::Refused
            })?;
        #[cfg(feature = "pndr-send-candidate")]
        match command {
            TypedRuntimeCommand::ControlStart { token, .. }
            | TypedRuntimeCommand::SnapshotStart { token, .. } => {
                let w = wire.ok_or(AuthorityError::Refused)?;
                s.private_tokens
                    .retain(|_, private| private.deadline > Instant::now());
                if !self.wire_valid(&s, w)
                    || s.private_tokens.len() >= MAX_PENDING
                    || s.private_tokens.contains_key(token)
                {
                    return Err(AuthorityError::Refused);
                }
                let generation = s.generation;
                let kind = if matches!(command, TypedRuntimeCommand::ControlStart { .. }) {
                    PrivateKind::Control
                } else {
                    PrivateKind::Snapshot
                };
                s.private_tokens.insert(
                    *token,
                    PrivateToken {
                        owner_grant: w.grant.ok_or(AuthorityError::Refused)?,
                        kind,
                        generation,
                        deadline: Instant::now() + ACTION_LIFETIME,
                    },
                );
            }
            _ => {}
        }
        Ok(review)
    }
    /// A pending private result retains its original finite job deadline. A
    /// terminal collect/cancel or refusal retires its interactive token forever.
    pub(crate) fn complete_runtime(
        &self,
        wire: Option<&WireAuthorization>,
        command: &TypedRuntimeCommand,
        response: &crate::runtime_ipc::RuntimeResponse,
    ) {
        #[cfg(feature = "pndr-send-candidate")]
        {
            use crate::pndr_control::ControlJobState;
            use crate::runtime_ipc::{ResponseStatus, TypedRuntimeCommand as T};
            let token = match command {
                T::ControlStart { token, .. }
                | T::ControlCollect { token }
                | T::ControlCancel { token } => Some((*token, PrivateKind::Control)),
                T::SnapshotStart { token, .. }
                | T::SnapshotCollect { token }
                | T::SnapshotCancel { token } => Some((*token, PrivateKind::Snapshot)),
                _ => None,
            };
            let terminal = matches!(command, T::ControlCancel { .. } | T::SnapshotCancel { .. })
                || response.status == ResponseStatus::Refused
                || response.control_job.as_ref().is_some_and(|job| {
                    matches!(
                        job.state,
                        ControlJobState::Ready | ControlJobState::Cancelled
                    )
                })
                || response.snapshot_job.as_ref().is_some_and(|job| {
                    matches!(
                        job.state,
                        ControlJobState::Ready | ControlJobState::Cancelled
                    )
                });
            if let Ok(mut s) = self.state.lock() {
                s.private_tokens
                    .retain(|_, private| private.deadline > Instant::now());
                if terminal {
                    if let Some((token, kind)) = token {
                        if wire.is_some_and(|wire| {
                            wire.instance == self.instance
                                && s.private_tokens.get(&token).is_some_and(|private| {
                                    private.kind == kind
                                        && private.generation == wire.generation
                                        && (!matches!(
                                            command,
                                            T::ControlStart { .. } | T::SnapshotStart { .. }
                                        ) || wire.grant == Some(private.owner_grant))
                                })
                        }) {
                            s.private_tokens.remove(&token);
                        }
                    }
                }
            }
        }
        let _ = (wire, command, response);
    }
    fn consume(
        &self,
        wire: Option<&WireAuthorization>,
        class: ActionClass,
        digest: [u8; 32],
    ) -> Result<()> {
        self.consume_checked(wire, class, digest, false, || Ok(()))
    }
    fn consume_checked(
        &self,
        wire: Option<&WireAuthorization>,
        class: ActionClass,
        digest: [u8; 32],
        diagnose_recovery_start: bool,
        check: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        // Only static refusal classes leave this boundary; capabilities and
        // their bindings remain private. Diagnostics never change consumption.
        let refused = |reason: &'static str| {
            if diagnose_recovery_start {
                eprintln!("PNDR_RECOVERED_START stage=CONSUME_START reason={reason}");
            }
            AuthorityError::Refused
        };
        let mut s = self.checked_state().inspect_err(|error| {
            if diagnose_recovery_start {
                let reason = match error {
                    AuthorityError::Refused => "current_configuration",
                    AuthorityError::Unavailable => "authority_unavailable",
                    AuthorityError::Exhausted => "authority_exhausted",
                };
                eprintln!("PNDR_RECOVERED_START stage=CONSUME_START reason={reason}");
            }
        })?;
        self.consume_locked(&mut s, wire, class, digest, false, refused)?;
        if class == ActionClass::Read {
            return Ok(());
        }
        check()
    }
    fn consume_locked(
        &self,
        s: &mut State,
        wire: Option<&WireAuthorization>,
        class: ActionClass,
        digest: [u8; 32],
        native_swap: bool,
        refused: impl Fn(&'static str) -> AuthorityError,
    ) -> Result<Option<Id>> {
        let w = wire.ok_or_else(|| refused("wire_missing"))?;
        if !self.wire_valid(s, w) {
            return Err(refused("wire_session"));
        }
        if class == ActionClass::Denied {
            return Err(refused("action_denied"));
        }
        if class == ActionClass::Read {
            return Ok(None);
        }
        let id = w.grant.ok_or_else(|| refused("grant_missing"))?;
        let p = s
            .pending
            .remove(&id)
            .ok_or_else(|| refused("pending_missing"))?;
        let reason = if !p.approved {
            Some("not_approved")
        } else if p.generation != s.generation {
            Some("generation_changed")
        } else if p.configuration != s.configuration {
            Some("configuration_changed")
        } else if p.deadline <= Instant::now() {
            Some("expired")
        } else if p.class != class {
            Some("action_class")
        } else if p.native_swap != native_swap {
            Some("action_scope")
        } else if p.digest != digest {
            Some("binding_digest")
        } else {
            None
        };
        if let Some(reason) = reason {
            return Err(refused(reason));
        }
        Ok(p.review)
    }
    pub(crate) fn consume_local(
        &self,
        wire: &WireAuthorization,
        action: LocalAction,
        binding: &[u8],
    ) -> Result<()> {
        self.consume_local_if(wire, action, binding, || Ok(()))
    }
    pub(crate) fn consume_local_if(
        &self,
        wire: &WireAuthorization,
        action: LocalAction,
        binding: &[u8],
        check: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let mut h = Sha256::new();
        h.update(b"CEC-S02-NATIVE-SENSITIVE-v1");
        h.update(self.scope);
        h.update([action as u8]);
        h.update(binding);
        self.consume_checked(
            Some(wire),
            ActionClass::Sensitive,
            h.finalize().into(),
            action == LocalAction::RecoveryStart,
            check,
        )
    }
}

#[cfg(feature = "pndr-send-candidate")]
fn classify_supply(request: &crate::pndr_api::SupplyRequest) -> ActionClass {
    use crate::pndr_api::{SupplyPolicy as P, SupplyRequest as S};
    match request {
        S::Register { policy, .. } => match policy {
            P::LifetimeCap { .. } | P::IssuerManaged => ActionClass::Ordinary,
        },
        S::Mint { .. } | S::Burn { .. } | S::Rotate { .. } => ActionClass::Ordinary,
    }
}
#[cfg(feature = "pndr-send-candidate")]
fn closed_selector(selector: &crate::pndr_disclosure::DisclosureSelector) {
    use crate::pndr_disclosure::DisclosureSelector as S;
    match selector {
        S::Outgoing { .. } | S::Incoming { .. } => {}
    }
}
#[cfg(feature = "pndr-send-candidate")]
fn closed_snapshot(request: &crate::pndr_snapshot::SnapshotRequest) {
    use crate::pndr_snapshot::SnapshotMode as M;
    match request.mode {
        M::ReceiptOnly | M::ControlOnly | M::Nullifier => {}
    }
    for selector in &request.selectors {
        closed_selector(selector);
    }
}
#[cfg(feature = "pndr-send-candidate")]
fn closed_control(request: &crate::pndr_control::ControlRequest) {
    use crate::pndr_control::ControlMode as M;
    match request.mode {
        M::ControlOnly | M::Nullifier => {}
    }
    closed_selector(&request.selector);
}

#[cfg(feature = "pndr-send-candidate")]
pub(crate) fn native_swap_class(operation: &crate::swap_owner::Command) -> ActionClass {
    use crate::swap_owner::{Command as C, ExternalCommand as E};
    use ActionClass::*;
    match operation {
        C::Status { .. }
        | C::Timeline { .. }
        | C::Roster
        | C::NativeOriginal { .. }
        | C::ReviewNativeAction { .. } => Read,
        C::Offer { operation } => {
            if operation.read_only() {
                Read
            } else {
                Sensitive
            }
        }
        C::Continue { .. } => Ordinary,
        C::Approve { .. }
        | C::Fund { .. }
        | C::ImportEscrow { .. }
        | C::ProtectiveClaim { .. }
        | C::Refund { .. } => Sensitive,
        C::Claim { .. }
        | C::MonitorEnroll { .. }
        | C::MonitorSucceed { .. }
        | C::MonitorPublicKnowledge { .. }
        | C::MonitorComplete { .. }
        | C::MonitorRecoveryCheck { .. }
        | C::MonitorSet { .. }
        | C::MonitorTick { .. }
        | C::MonitorStatus { .. } => Denied,
        C::External { operation, .. } => match operation {
            E::Status
            | E::Query { .. }
            | E::Observe
            | E::Abort
            | E::TrackFunding { .. }
            | E::ContinueOriginal { .. } => Ordinary,
            E::VerifyDelivery { action, .. } => match action {
                cec_swap_base::nam::ExternalAction::Fund
                | cec_swap_base::nam::ExternalAction::Claim
                | cec_swap_base::nam::ExternalAction::Refund => Ordinary,
                _ => Denied,
            },
            E::PrepareBitcoin { .. }
            | E::SignBitcoin { .. }
            | E::ReplaceBitcoin { .. }
            | E::Submit { .. } => Sensitive,
            E::Prepare { .. } | E::Sign { .. } => Denied,
        },
    }
}

pub(crate) fn classify(command: &TypedRuntimeCommand) -> ActionClass {
    use ActionClass::*;
    use TypedRuntimeCommand as T;
    match command {
        T::Stop => Cleanup,
        T::Status | T::ReceivedSpendability { .. } | T::CommandStatus { .. } => Read,
        T::Sync | T::Pause | T::Resume => Ordinary,
        #[cfg(feature = "pndr-send-candidate")]
        T::OrdinaryBalances | T::Assets { .. } | T::RecoveredOperationReview { .. } => Read,
        #[cfg(feature = "pndr-send-candidate")]
        T::RecoveredOperationContinue { .. } => Ordinary,
        #[cfg(feature = "pndr-send-candidate")]
        T::ContactPayment { operation } => {
            use crate::pndr_api::Command as C;
            match operation {
                C::Protection { request } => match request.action {
                    crate::native_protection::ProtectionAction::StartRepair => Ordinary,
                    crate::native_protection::ProtectionAction::StartObserve
                    | crate::native_protection::ProtectionAction::Collect => Read,
                },
                C::Supply { request, .. } => classify_supply(request),
                C::EstimateSupply { request, .. } => match classify_supply(request) {
                    Ordinary => Read,
                    Cleanup | Read | Sensitive | Denied => Denied,
                },
                C::PreviewContact { .. }
                | C::LookupContactAcceptance { .. }
                | C::Contact { .. }
                | C::RepeatRecipient { .. }
                | C::PlanSend { .. }
                | C::PlanBatchSend { .. }
                | C::Estimate { .. }
                | C::EstimateContribution { .. }
                | C::PreviewContribution { .. }
                | C::PreviewBudgetedContribution { .. }
                | C::ContributionLimits
                | C::Quote { .. }
                | C::Query { .. }
                | C::ObserveOriginal { .. }
                | C::FeeEvidence { .. }
                | C::FeeFacts { .. }
                | C::Activity { .. }
                | C::PassiveActivity { .. }
                | C::IncomingActivity { .. }
                | C::InspectRequest { .. }
                | C::InspectFixedRequest { .. }
                | C::FixedRequestHistory { .. }
                | C::RequestOriginal { .. }
                | C::IssuerRequestOriginal { .. }
                | C::ExportFixedRequest { .. } => Read,
                C::AcceptContact { .. }
                | C::VerifyContact { .. }
                | C::Confirm { .. }
                | C::Reserve { .. }
                | C::Contribute { .. }
                | C::SetContributionLimits { .. }
                | C::Continue { .. }
                | C::CreateRequest { .. }
                | C::CreateFixedRequest { .. }
                | C::ImportFixedRequest { .. }
                | C::DismissRequest { .. }
                | C::Discover { .. } => Ordinary,
            }
        }
        #[cfg(feature = "pndr-send-candidate")]
        T::SnapshotPreview { request } => {
            closed_snapshot(request);
            Read
        }
        T::ControlPreview { request } => {
            closed_control(request);
            Read
        }
        T::DisclosurePreview { selector } => {
            closed_selector(selector);
            Read
        }
        #[cfg(feature = "pndr-send-candidate")]
        T::SnapshotStart { request, .. } => {
            closed_snapshot(request);
            Sensitive
        }
        T::ControlStart { request, .. } => {
            closed_control(request);
            Sensitive
        }
        T::DisclosureExport { selector, .. } => {
            closed_selector(selector);
            Sensitive
        }
        #[cfg(feature = "pndr-send-candidate")]
        T::SnapshotCollect { .. }
        | T::ControlCollect { .. }
        | T::SnapshotCancel { .. }
        | T::ControlCancel { .. } => Read,
        #[cfg(feature = "pndr-local-network-candidate")]
        T::Staking { operation } => {
            use crate::dpos_owner::Command as C;
            match operation {
                C::Status
                | C::History { .. }
                | C::LookupDeposit { .. }
                | C::LookupAdopt { .. }
                | C::LookupConfirmation { .. }
                | C::LookupPlan { .. } => Read,
                C::LookupPreparation { original } => match classify(&T::Staking {
                    operation: *original.clone(),
                }) {
                    Ordinary => Read,
                    Cleanup | Read | Sensitive | Denied => Denied,
                },
                C::Deposit { .. }
                | C::RealizeEntry { .. }
                | C::RefundEntry { .. }
                | C::Move { .. }
                | C::RealizeMove { .. }
                | C::Adopt { .. }
                | C::Commission { .. }
                | C::CaptureReserve { .. }
                | C::RealizeReserve { .. }
                | C::Split { .. }
                | C::Request { .. }
                | C::WithdrawReserve { .. }
                | C::WithdrawAboveTarget { .. }
                | C::RealizeTarget { .. }
                | C::Realize { .. }
                | C::Close { .. }
                | C::Redeem { .. }
                | C::Merge { .. }
                | C::Prove { .. }
                | C::Check { .. }
                | C::Reserve { .. }
                | C::RecoverReservation { .. }
                | C::Submit { .. }
                | C::ContinueSubmission { .. }
                | C::Confirm { .. }
                | C::Sync { .. } => Ordinary,
            }
        }
        #[cfg(feature = "pndr-send-candidate")]
        T::Swap { operation } => {
            use crate::swap_owner::{Command as C, ExternalCommand as E};
            match operation {
                C::Status { .. }
                | C::MonitorStatus { .. }
                | C::Timeline { .. }
                | C::Roster
                | C::NativeOriginal { .. }
                | C::ReviewNativeAction { .. } => Read,
                C::Offer { operation } => if operation.read_only() { Read } else { Ordinary },
                C::Approve { .. }
                | C::Fund { .. }
                | C::ImportEscrow { .. }
                | C::Claim { .. }
                | C::ProtectiveClaim { .. }
                | C::Refund { .. }
                | C::Continue { .. }
                | C::MonitorEnroll { .. }
                | C::MonitorSucceed { .. }
                | C::MonitorPublicKnowledge { .. }
                | C::MonitorComplete { .. }
                // Recovery preflight refreshes/reconciles current wallet and
                // service state; like Sync it requires an exact action grant.
                | C::MonitorRecoveryCheck { .. }
                | C::MonitorSet { .. }
                | C::MonitorTick { .. } => Ordinary,
                C::External { operation, .. } => match operation {
                    E::Status | E::Query { .. } => Read,
                    E::Prepare { .. }
                    | E::PrepareBitcoin { .. }
                    | E::Sign { .. }
                    | E::SignBitcoin { .. }
                    | E::ReplaceBitcoin { .. }
                    | E::Submit { .. }
                    | E::ContinueOriginal { .. }
                    | E::VerifyDelivery { .. }
                    | E::TrackFunding { .. }
                    | E::Observe
                    | E::Abort => Ordinary,
                },
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "pndr-local-network-candidate")]
    #[test]
    fn staking_history_command_uses_read_authority_without_financial_approval() {
        let command = crate::runtime_ipc::TypedRuntimeCommand::Staking {
            operation: crate::dpos_owner::Command::History {
                cursor: None,
                limit: 1,
            },
        };
        assert!(matches!(
            super::classify(&command),
            super::ActionClass::Read
        ));
    }

    use super::*;
    fn opened(protected: bool) -> (Arc<InteractiveAuthority>, Session) {
        let gate = InteractiveAuthority::new([1; 32], protected, [2; 32]).unwrap();
        let stamp = gate.authentication_stamp().unwrap();
        let session = gate.open_session_if(&stamp).unwrap();
        (gate, session)
    }
    #[cfg(feature = "pndr-send-candidate")]
    #[test]
    fn disclosure_cli_requires_sensitive_exact_one_use_approval_and_original_deadline() {
        let (gate, session) = opened(true);
        let command = TypedRuntimeCommand::DisclosureExport {
            selector: crate::pndr_disclosure::DisclosureSelector::Incoming {
                transaction_id: [5; 32],
                output_index: 0,
                include_change: false,
            },
            preview_digest: [9; 32],
        };
        let preview = gate.preview_runtime(&session, &command).unwrap();
        let original = gate.pending_sensitive_deadline(&session, &preview).unwrap();
        let read = gate.session_wire(&session).unwrap();
        assert!(
            gate.approved_preview_deadline(&session, &preview, &read)
                .is_err()
        );
        assert!(gate.approve_ordinary(&session, &preview).is_err());
        assert!(gate.admit_runtime(Some(&read), &command).is_err());
        let grant = gate
            .approve_sensitive_authenticated(&session, &preview)
            .unwrap();
        assert_eq!(
            gate.approved_preview_deadline(&session, &preview, &grant)
                .unwrap(),
            original
        );
        gate.admit_runtime(Some(&grant), &command).unwrap();
        assert!(
            gate.approved_preview_deadline(&session, &preview, &grant)
                .is_err()
        );
        assert!(gate.admit_runtime(Some(&grant), &command).is_err());
    }
    #[test]
    fn exact_recipient_approval_is_scoped_one_use_and_revoked_before_commit() {
        let (gate, session) = opened(true);
        let approval = || {
            let preview = gate
                .preview_recipient_acceptance(&session, &[3; 32])
                .unwrap();
            gate.approve_ordinary(&session, &preview).unwrap()
        };
        let grant = approval();
        assert!(gate.consume_recipient_acceptance(&grant, &[4; 32]).is_err());
        assert!(gate.consume_recipient_acceptance(&grant, &[3; 32]).is_err());
        let grant = approval();
        assert!(gate.consume_personal_import(&grant, &[3; 32]).is_err());
        let grant = approval();
        assert!(
            gate.admit_runtime(Some(&grant), &TypedRuntimeCommand::Resume)
                .is_err()
        );
        let grant = approval();
        gate.consume_recipient_acceptance(&grant, &[3; 32]).unwrap();
        assert!(gate.consume_recipient_acceptance(&grant, &[3; 32]).is_err());
        let preview = gate
            .preview_recipient_acceptance(&session, &[5; 32])
            .unwrap();
        let grant = gate.approve_ordinary(&session, &preview).unwrap();
        gate.revoke();
        assert!(gate.consume_recipient_acceptance(&grant, &[5; 32]).is_err());
        assert!(
            gate.publish_session(&session, || panic!("revoked acceptance committed"))
                .is_err()
        );
    }
    #[test]
    fn native_factor_reads_original_sensitive_deadline_without_renewal() {
        let (gate, session) = opened(true);
        let preview = gate
            .preview_local(&session, LocalAction::MethodChange, b"hardware intent")
            .unwrap();
        let original = gate.pending_sensitive_deadline(&session, &preview).unwrap();
        assert_eq!(
            gate.pending_sensitive_deadline(&session, &preview).unwrap(),
            original
        );
        let (foreign, other) = opened(true);
        assert!(
            foreign
                .pending_sensitive_deadline(&other, &preview)
                .is_err()
        );
        let _grant = gate
            .approve_sensitive_authenticated(&session, &preview)
            .unwrap();
        assert!(gate.pending_sensitive_deadline(&session, &preview).is_err());
        let expired = gate
            .preview_local(&session, LocalAction::MethodChange, b"expired")
            .unwrap();
        gate.state
            .lock()
            .unwrap()
            .pending
            .get_mut(&expired.id)
            .unwrap()
            .deadline = Instant::now();
        assert!(gate.pending_sensitive_deadline(&session, &expired).is_err());
        assert!(
            gate.approve_sensitive_authenticated(&session, &expired)
                .is_err()
        );
        assert!(
            gate.check_session(&session).is_ok(),
            "factor refusal is not a session timer"
        );
    }
    #[cfg(all(
        target_os = "linux",
        feature = "wallet-accounts-candidate",
        feature = "pndr-local-network-candidate"
    ))]
    #[test]
    fn staking_action_grant_binds_one_review_and_revokes() {
        let (gate, session) = opened(true);
        let exact = [1; 32];
        let preview = gate.preview_staking_action(&session, &exact).unwrap();
        let grant = gate.approve_ordinary(&session, &preview).unwrap();
        assert!(gate.consume_staking_action(&grant, &[2; 32]).is_err());
        assert!(gate.consume_staking_action(&grant, &exact).is_err());
        let preview = gate.preview_staking_action(&session, &exact).unwrap();
        let grant = gate.approve_ordinary(&session, &preview).unwrap();
        gate.consume_staking_action(&grant, &exact).unwrap();
        assert!(gate.consume_staking_action(&grant, &exact).is_err());
        let preview = gate.preview_staking_action(&session, &exact).unwrap();
        let grant = gate.approve_ordinary(&session, &preview).unwrap();
        gate.revoke();
        assert!(gate.consume_staking_action(&grant, &exact).is_err());
    }

    #[test]
    fn current_session_exact_one_use_and_finite_pending() {
        let (gate, session) = opened(true);
        let read = gate.session_wire(&session).unwrap();
        assert!(
            gate.admit_runtime(None, &TypedRuntimeCommand::Status)
                .is_err()
        );
        assert!(
            gate.admit_runtime(Some(&read), &TypedRuntimeCommand::Status)
                .is_ok()
        );
        assert!(
            gate.admit_runtime(Some(&read), &TypedRuntimeCommand::Pause)
                .is_err()
        );
        let preview = gate
            .preview_runtime(&session, &TypedRuntimeCommand::Pause)
            .unwrap();
        let grant = gate.approve_ordinary(&session, &preview).unwrap();
        assert!(
            gate.check_runtime_grant(&grant, &TypedRuntimeCommand::Resume)
                .is_err()
        );
        assert!(
            gate.admit_runtime(Some(&grant), &TypedRuntimeCommand::Pause)
                .is_ok()
        );
        assert!(
            gate.admit_runtime(Some(&grant), &TypedRuntimeCommand::Pause)
                .is_err()
        );
        let expired = gate
            .preview_runtime(&session, &TypedRuntimeCommand::Pause)
            .unwrap();
        gate.state
            .lock()
            .unwrap()
            .pending
            .get_mut(&expired.id)
            .unwrap()
            .deadline = Instant::now();
        assert!(gate.approve_ordinary(&session, &expired).is_err());
        for _ in 0..MAX_PENDING {
            gate.preview_runtime(&session, &TypedRuntimeCommand::Pause)
                .unwrap();
        }
        assert!(matches!(
            gate.preview_runtime(&session, &TypedRuntimeCommand::Pause),
            Err(AuthorityError::Exhausted)
        ));
    }
    #[cfg(feature = "pndr-send-candidate")]
    #[test]
    fn offer_queries_are_read_only_and_signing_resume_needs_exact_one_use_grant() {
        use crate::swap_offer::Command as O;
        use crate::swap_owner::Command as C;
        let wrap = |operation| TypedRuntimeCommand::Swap {
            operation: C::Offer { operation },
        };
        let (gate, session) = opened(true);
        let read = gate.session_wire(&session).unwrap();
        for operation in [
            O::Status { offer_id_hex: None },
            O::Preview {
                advertisement_b64: cec_api::encode(b"strict-owner-decodes-ad"),
            },
            O::Query {
                command_id: "aa".repeat(16),
                request_digest_hex: "bb".repeat(32),
            },
        ] {
            let command = wrap(operation);
            assert!(gate.admit_runtime(None, &command).is_err());
            assert!(gate.admit_runtime(Some(&read), &command).is_ok());
            assert!(gate.admit_runtime(Some(&read), &command).is_ok());
        }
        for operation in [
            O::Identity {
                command_id: "aa".repeat(16),
            },
            O::Propose {
                command_id: "aa".repeat(16),
                advertisement_b64: cec_api::encode(b"ad"),
                request_id_hex: "bb".repeat(32),
                terms_b64: cec_api::encode(b"terms"),
                role: cec_swap_core::nam_terms::Role::NativeContributor,
            },
            O::Accept {
                command_id: "aa".repeat(16),
                proposal_b64: cec_api::encode(b"proposal"),
                terms_b64: cec_api::encode(b"terms"),
                role: cec_swap_core::nam_terms::Role::ExternalContributor,
            },
            O::Finalize {
                command_id: "aa".repeat(16),
                acceptance_b64: cec_api::encode(b"acceptance"),
            },
            O::Cancel {
                command_id: "aa".repeat(16),
                offer_id_hex: "cc".repeat(32),
            },
            O::Resume {
                command_id: "aa".repeat(16),
                request_digest_hex: "bb".repeat(32),
            },
        ] {
            let command = wrap(operation);
            assert!(gate.admit_runtime(Some(&read), &command).is_err());
            let preview = gate.preview_runtime(&session, &command).unwrap();
            let grant = gate.approve_ordinary(&session, &preview).unwrap();
            assert!(
                gate.check_runtime_grant(&grant, &TypedRuntimeCommand::Resume)
                    .is_err()
            );
            assert!(gate.admit_runtime(Some(&grant), &command).is_ok());
            assert!(gate.admit_runtime(Some(&grant), &command).is_err());
        }
        gate.revoke();
        assert!(
            gate.admit_runtime(
                Some(&read),
                &wrap(O::Query {
                    command_id: "aa".repeat(16),
                    request_digest_hex: "bb".repeat(32),
                })
            )
            .is_err()
        );
    }

    #[cfg(feature = "pndr-send-candidate")]
    #[test]
    fn swap_monitor_and_bitcoin_effects_require_exact_one_use_authority() {
        use crate::swap_owner::{Command as C, ExternalCommand as E};
        let (gate, session) = opened(true);
        let read = gate.session_wire(&session).unwrap();
        let trade = hex::encode([7; 32]);
        let status = TypedRuntimeCommand::Swap {
            operation: C::MonitorStatus {
                trade_id_hex: trade.clone(),
            },
        };
        assert!(gate.admit_runtime(None, &status).is_err());
        assert!(gate.admit_runtime(Some(&read), &status).is_ok());
        for operation in [
            C::MonitorTick {
                trade_id_hex: trade.clone(),
            },
            C::MonitorSet {
                trade_id_hex: trade.clone(),
                mode: crate::swap_monitor::Mode::Paused,
            },
            C::MonitorPublicKnowledge {
                trade_id_hex: trade.clone(),
            },
            C::External {
                trade_id_hex: trade.clone(),
                operation: E::SignBitcoin {
                    attempt_id_hex: hex::encode([8; 32]),
                    preimage_hex: None,
                },
            },
            C::External {
                trade_id_hex: trade.clone(),
                operation: E::ReplaceBitcoin {
                    attempt_id_hex: hex::encode([8; 32]),
                    fee_sats: 1,
                },
            },
        ] {
            let command = TypedRuntimeCommand::Swap { operation };
            assert!(gate.admit_runtime(Some(&read), &command).is_err());
            let preview = gate.preview_runtime(&session, &command).unwrap();
            let grant = gate.approve_ordinary(&session, &preview).unwrap();
            assert!(
                gate.check_runtime_grant(&grant, &TypedRuntimeCommand::Resume)
                    .is_err()
            );
            assert!(gate.admit_runtime(Some(&grant), &command).is_ok());
            assert!(gate.admit_runtime(Some(&grant), &command).is_err());
        }
    }

    #[cfg(all(feature = "pndr-send-candidate", target_os = "linux"))]
    #[test]
    fn managed_native_swap_grants_require_current_scope_and_exact_approval() {
        use crate::swap_owner::{Command as C, ExternalCommand as E};
        use std::{
            fs::File,
            sync::atomic::{AtomicBool, Ordering},
        };

        let (gate, session) = opened(true);
        let wrap = |operation| TypedRuntimeCommand::Swap { operation };
        let continuation = wrap(C::Continue {
            command_id: hex::encode([3; 16]),
        });
        let legacy = gate.preview_runtime(&session, &continuation).unwrap();
        let legacy = gate.approve_ordinary(&session, &legacy).unwrap();
        let trade = hex::encode([4; 32]);
        let timeline = wrap(C::Timeline {
            trade_id_hex: trade.clone(),
        });
        let roster = wrap(C::Roster);
        let external_status = wrap(C::External {
            trade_id_hex: trade.clone(),
            operation: E::Status,
        });
        let read = gate.session_wire(&session).unwrap();
        assert!(gate.admit_runtime(Some(&read), &timeline).is_err());
        assert!(gate.admit_runtime(Some(&read), &roster).is_err());
        assert!(gate.admit_runtime(Some(&read), &external_status).is_ok());

        let current = Arc::new(AtomicBool::new(true));
        let selected = current.clone();
        let check: NativeSwapLeaseCheck = Arc::new(move || {
            if !selected.load(Ordering::Acquire) {
                return Err(crate::WalletError::RecoveryGuarded);
            }
            let open = || File::open("/dev/null").map_err(|_| crate::WalletError::Io);
            Ok(NativeSwapSelectionLease::new(open()?, open()?))
        });
        gate.bind_native_swap_selection(&session, check.clone())
            .unwrap();
        assert!(gate.lease_selected_native_swap().is_ok());
        let deadline = Instant::now() + Duration::from_secs(30);
        assert!(gate.check_runtime_grant(&legacy, &continuation).is_err());
        assert!(gate.preview_runtime(&session, &continuation).is_err());
        assert!(gate.admit_runtime(Some(&read), &timeline).is_ok());
        assert!(gate.admit_runtime(Some(&read), &roster).is_ok());
        assert!(gate.check_runtime_grant(&read, &external_status).is_err());
        assert!(gate.admit_runtime(Some(&read), &external_status).is_err());
        let preview = gate
            .preview_native_swap(&session, &external_status, deadline, None)
            .unwrap();
        let grant = gate.approve_ordinary(&session, &preview).unwrap();
        assert!(gate.admit_runtime(Some(&grant), &external_status).is_ok());
        assert!(gate.admit_runtime(Some(&grant), &external_status).is_err());

        let refund = wrap(C::Refund {
            admission: None,
            command_id: hex::encode([5; 16]),
            trade_id_hex: trade,
            fee: 1,
        });
        let review = Some([6; 32]);
        assert!(gate.preview_runtime(&session, &refund).is_err());
        assert!(
            gate.preview_native_swap(&session, &refund, Instant::now(), review)
                .is_err()
        );
        assert!(
            gate.preview_native_swap(&session, &refund, deadline, None)
                .is_err()
        );
        assert!(
            gate.preview_native_swap(&session, &continuation, deadline, review)
                .is_err()
        );
        let preview = gate
            .preview_native_swap(&session, &refund, deadline, review)
            .unwrap();
        assert_eq!(
            gate.pending_sensitive_deadline(&session, &preview).unwrap(),
            deadline
        );
        assert!(gate.approve_ordinary(&session, &preview).is_err());
        let grant = gate
            .approve_sensitive_authenticated(&session, &preview)
            .unwrap();
        assert!(gate.check_runtime_grant(&grant, &continuation).is_err());
        assert!(gate.check_runtime_grant(&grant, &refund).is_ok());

        current.store(false, Ordering::Release);
        assert!(gate.lease_selected_native_swap().is_err());
        assert!(gate.check_runtime_grant(&grant, &refund).is_err());
        assert!(gate.admit_runtime(Some(&grant), &refund).is_err());
        assert!(gate.admit_runtime(Some(&read), &timeline).is_err());
        assert!(gate.admit_runtime(Some(&read), &roster).is_err());
        current.store(true, Ordering::Release);
        gate.bind_native_swap_selection(&session, check.clone()).unwrap();
        assert!(gate.admit_runtime(Some(&grant), &refund).is_err());

        let preview = gate
            .preview_native_swap(&session, &refund, deadline, review)
            .unwrap();
        let grant = gate
            .approve_sensitive_authenticated(&session, &preview)
            .unwrap();
        assert_eq!(
            gate.admit_runtime_with_native_swap_review(Some(&grant), &refund)
                .unwrap(),
            review
        );
        assert!(gate.admit_runtime(Some(&grant), &refund).is_err());

        let preview = gate
            .preview_native_swap(&session, &continuation, deadline, None)
            .unwrap();
        let grant = gate.approve_ordinary(&session, &preview).unwrap();
        assert_eq!(
            gate.admit_runtime_with_native_swap_review(Some(&grant), &continuation)
                .unwrap(),
            None
        );
        assert!(gate.admit_runtime(Some(&grant), &continuation).is_err());

        #[cfg(feature = "pndr-local-network-candidate")]
        {
            let preview = gate
                .preview_native_swap(&session, &continuation, deadline, None)
                .unwrap();
            let pending = gate.approve_ordinary(&session, &preview).unwrap();
            gate.retire_native_swap_selection(&session, &check).unwrap();
            assert!(gate.check_session(&session).is_ok());
            assert!(gate.admit_runtime(Some(&read), &roster).is_err());
            let first = check.clone();
            let replacement: NativeSwapLeaseCheck = Arc::new(move || first());
            gate.bind_native_swap_selection(&session, replacement.clone()).unwrap();
            assert!(gate.retire_native_swap_selection(&session, &check).is_err());
            assert!(gate.check_native_swap_selection(&session, &replacement).is_ok());
            assert!(gate.admit_runtime(Some(&pending), &continuation).is_err());
        }

        gate.revoke();
        let session = gate
            .open_session_if(&gate.authentication_stamp().unwrap())
            .unwrap();
        assert!(gate.has_native_swap_selection());
        assert!(gate.lease_selected_native_swap().is_err());
        assert!(gate.preview_runtime(&session, &refund).is_err());
        assert!(
            gate.preview_native_swap(&session, &refund, deadline, review)
                .is_err()
        );
        let read = gate.session_wire(&session).unwrap();
        assert!(gate.admit_runtime(Some(&read), &timeline).is_err());
    }

    #[test]
    fn sensitive_scope_config_foreign_process_and_late_authentication_refuse() {
        let (gate, session) = opened(true);
        let preview = gate
            .preview_local(
                &session,
                LocalAction::MethodChange,
                b"native staged replacement 1",
            )
            .unwrap();
        assert!(gate.approve_ordinary(&session, &preview).is_err());
        assert!(
            gate.approve_sensitive_confirmed(&session, &preview)
                .is_err()
        );
        let grant = gate
            .approve_sensitive_authenticated(&session, &preview)
            .unwrap();
        assert!(
            gate.consume_local(
                &grant,
                LocalAction::AuditCopy,
                b"native staged replacement 1"
            )
            .is_err()
        );
        assert!(
            gate.consume_local(
                &grant,
                LocalAction::MethodChange,
                b"native staged replacement 1"
            )
            .is_err(),
            "mismatched attempt spends authority"
        );
        let stamp = gate.authentication_stamp().unwrap();
        gate.revoke();
        assert!(
            gate.open_session_if(&stamp).is_err(),
            "late auth never revives a locked instance"
        );
        assert!(gate.check_session(&session).is_err());
        let stamp = gate.authentication_stamp().unwrap();
        let current = gate.open_session_if(&stamp).unwrap();
        let other = InteractiveAuthority::new([1; 32], true, [2; 32]).unwrap();
        assert!(other.check_session(&current).is_err());
        let preview = gate
            .preview_local(&current, LocalAction::MethodChange, b"staged")
            .unwrap();
        let grant = gate
            .approve_sensitive_authenticated(&current, &preview)
            .unwrap();
        gate.configuration_changed([3; 32], true);
        assert!(
            gate.consume_local(&grant, LocalAction::MethodChange, b"staged")
                .is_err()
        );
    }
    #[test]
    fn cached_fact_publication_is_pure_and_lifecycle_bound() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        let (gate, session) = opened(true);
        let reads = Arc::new(AtomicUsize::new(0));
        let current = Arc::new(AtomicBool::new(true));
        let counter = reads.clone();
        let selected = current.clone();
        gate.bind_configuration_check(Arc::new(move || {
            counter.fetch_add(1, Ordering::SeqCst);
            selected.load(Ordering::SeqCst)
        }))
        .unwrap();
        gate.check_session(&session).unwrap();
        let cut = reads.load(Ordering::SeqCst);
        for _ in 0..3 {
            assert_eq!(gate.publish_session_cached(&session, || 42).unwrap(), 42);
        }
        assert_eq!(reads.load(Ordering::SeqCst), cut);
        current.store(false, Ordering::SeqCst);
        assert!(gate.check_session(&session).is_err());
        assert!(gate.publish_session_cached(&session, || 42).is_err());
        let (other, _) = opened(true);
        assert!(other.publish_session_cached(&session, || 42).is_err());
        let (gate, session) = opened(true);
        gate.revoke();
        assert!(gate.publish_session_cached(&session, || 42).is_err());
    }
    #[test]
    fn unprotected_requires_explicit_exact_sensitive_confirmation_and_revoke_conceals() {
        let (gate, session) = opened(false);
        let concealed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let closed = concealed.clone();
        gate.on_revoke(Arc::new(move || {
            closed.store(true, std::sync::atomic::Ordering::Release)
        }))
        .unwrap();
        let preview = gate
            .preview_local(
                &session,
                LocalAction::AuditReveal,
                b"fixed snapshot key handle",
            )
            .unwrap();
        let grant = gate
            .approve_sensitive_confirmed(&session, &preview)
            .unwrap();
        gate.consume_local(
            &grant,
            LocalAction::AuditReveal,
            b"fixed snapshot key handle",
        )
        .unwrap();
        let delivered = gate.publish_session(&session, || 42).unwrap();
        assert_eq!(delivered, 42);
        gate.revoke();
        assert!(concealed.load(std::sync::atomic::Ordering::Acquire));
        assert!(
            gate.publish_session(&session, || panic!("stale sink publication"))
                .is_err()
        );
        assert!(gate.admit_runtime(None, &TypedRuntimeCommand::Stop).is_ok());
    }
    #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
    #[test]
    fn authenticated_vault_payload_transition_publishes_under_original_session() {
        use crate::local_vault::{Change, Protection, Unlock, Vault};
        struct Directory(std::path::PathBuf);
        impl Drop for Directory {
            fn drop(&mut self) {
                std::fs::remove_dir_all(&self.0).unwrap();
            }
        }
        let directory = Directory(std::env::temp_dir().join(format!(
            "cec-authority-vault-transition-{}-{}",
            std::process::id(),
            hex::encode(random().unwrap())
        )));
        let id = [0x71; 32];
        let slot = [0x72; 16];
        let password = b"synthetic authority transition fixture";
        let unlock = || Unlock::Password { slot, password };
        let created = Vault::create(
            &directory.0,
            id,
            b"original recovered master payload",
            Protection::Password { slot, password },
        )
        .unwrap();
        drop(created);
        let mut vault = Vault::open(&directory.0, id, unlock()).unwrap();
        let gate = InteractiveAuthority::new(
            id,
            vault.is_protected().unwrap(),
            Sha256::digest(vault.generation().to_le_bytes()).into(),
        )
        .unwrap();
        let old_check = vault.configuration_check().unwrap();
        gate.bind_configuration_check(old_check.clone()).unwrap();
        let stamp = gate.authentication_stamp().unwrap();
        let session = gate.open_session_if(&stamp).unwrap();
        let preview = gate
            .preview_local(&session, LocalAction::Restore, b"exact first owner custody")
            .unwrap();
        let grant = gate
            .approve_sensitive_authenticated(&session, &preview)
            .unwrap();
        gate.consume_local(&grant, LocalAction::Restore, b"exact first owner custody")
            .unwrap();
        let transition = gate.begin_configuration_transition(&session).unwrap();
        vault
            .apply(
                [0x73; 32],
                vault.generation(),
                unlock(),
                Change::Payload(b"master with original owner custody retained"),
            )
            .unwrap();
        assert!(!old_check(), "the real selected CURRENT hash changed");
        // Reauthenticate the actual committed envelope, not only a requested
        // generation or a caller-supplied success boolean.
        vault.authenticate_current(unlock()).unwrap();
        let new_check = vault.configuration_check().unwrap();
        assert!(new_check());
        gate.commit_configuration_transition(
            transition,
            Sha256::digest(vault.generation().to_le_bytes()).into(),
            vault.is_protected().unwrap(),
            new_check,
        )
        .unwrap();
        assert!(gate.check_session(&session).is_ok());
        let published = gate
            .publish_session(&session, || vault.payload().to_vec())
            .unwrap();
        assert_eq!(published, b"master with original owner custody retained");
        drop(gate);
        drop(vault);
    }
    #[test]
    fn admitted_payload_transition_preserves_session_and_retires_old_grants() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let (gate, session) = opened(true);
        let old = Arc::new(AtomicBool::new(true));
        let observed = old.clone();
        gate.bind_configuration_check(Arc::new(move || observed.load(Ordering::Acquire)))
            .unwrap();
        let preview = gate
            .preview_local(&session, LocalAction::Restore, b"original")
            .unwrap();
        let grant = gate
            .approve_sensitive_authenticated(&session, &preview)
            .unwrap();
        let transition = gate.begin_configuration_transition(&session).unwrap();
        old.store(false, Ordering::Release); // authenticated owned CURRENT replacement
        gate.commit_configuration_transition(transition, [9; 32], true, Arc::new(|| true))
            .unwrap();
        assert!(gate.check_session(&session).is_ok());
        assert_eq!(gate.publish_session(&session, || 42).unwrap(), 42);
        assert!(
            gate.consume_local(&grant, LocalAction::Restore, b"original")
                .is_err()
        );
    }
    #[test]
    fn configuration_transition_cannot_revive_revoke_during_unlocked_work() {
        use std::sync::{
            atomic::{AtomicBool, Ordering},
            mpsc,
        };
        let (gate, session) = opened(true);
        let old = Arc::new(AtomicBool::new(true));
        let observed = old.clone();
        gate.bind_configuration_check(Arc::new(move || observed.load(Ordering::Acquire)))
            .unwrap();
        let transition = gate.begin_configuration_transition(&session).unwrap();
        let (entered, ready) = mpsc::sync_channel(1);
        let (done, completed) = mpsc::sync_channel(1);
        let revoker = gate.clone();
        let worker = std::thread::spawn(move || {
            ready.recv_timeout(Duration::from_secs(5)).unwrap();
            revoker.revoke();
            done.send(()).unwrap();
        });
        // Simulate the bounded authenticated write without an authority mutex.
        entered.send(()).unwrap();
        completed.recv_timeout(Duration::from_secs(5)).unwrap();
        old.store(false, Ordering::Release);
        assert!(
            gate.commit_configuration_transition(transition, [9; 32], true, Arc::new(|| true))
                .is_err()
        );
        assert!(
            gate.publish_session(&session, || panic!("revoked late result"))
                .is_err()
        );
        worker.join().unwrap();
    }
    #[test]
    fn configuration_transition_refuses_foreign_stale_and_unverified_successors() {
        let (gate, session) = opened(true);
        gate.bind_configuration_check(Arc::new(|| true)).unwrap();
        let (other, other_session) = opened(true);
        other.bind_configuration_check(Arc::new(|| true)).unwrap();
        let foreign = gate.begin_configuration_transition(&session).unwrap();
        assert!(
            other
                .commit_configuration_transition(foreign, [9; 32], true, Arc::new(|| true))
                .is_err()
        );
        assert!(other.check_session(&other_session).is_ok());
        let first = gate.begin_configuration_transition(&session).unwrap();
        let stale = gate.begin_configuration_transition(&session).unwrap();
        gate.commit_configuration_transition(first, [9; 32], true, Arc::new(|| true))
            .unwrap();
        assert!(
            gate.commit_configuration_transition(stale, [10; 32], true, Arc::new(|| true))
                .is_err()
        );
        assert!(gate.check_session(&session).is_ok());
        let invalid = gate.begin_configuration_transition(&session).unwrap();
        assert!(
            gate.commit_configuration_transition(invalid, [10; 32], true, Arc::new(|| false))
                .is_err()
        );
        assert!(gate.authentication_stamp().is_err());
    }
    #[test]
    fn external_current_change_revokes_without_repeating_authentication() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        let (gate, session) = opened(true);
        let current = Arc::new(AtomicBool::new(true));
        let selected = current.clone();
        gate.bind_configuration_check(Arc::new(move || selected.load(Ordering::Acquire)))
            .unwrap();
        let concealed = Arc::new(AtomicUsize::new(0));
        let hooks = concealed.clone();
        gate.on_revoke(Arc::new(move || {
            hooks.fetch_add(1, Ordering::AcqRel);
        }))
        .unwrap();
        let preview = gate
            .preview_runtime(&session, &TypedRuntimeCommand::Pause)
            .unwrap();
        let grant = gate.approve_ordinary(&session, &preview).unwrap();
        current.store(false, Ordering::Release);
        assert!(gate.check_session(&session).is_err());
        assert!(
            gate.admit_runtime(Some(&grant), &TypedRuntimeCommand::Pause)
                .is_err()
        );
        assert!(
            gate.publish_wire(&grant, || panic!("external stale output"))
                .is_err()
        );
        assert_eq!(
            concealed.load(Ordering::Acquire),
            1,
            "conceal runs once when stale configuration is discovered"
        );
        current.store(true, Ordering::Release);
        assert!(
            gate.authentication_stamp().is_err(),
            "restoring matching file alone cannot resurrect authority"
        );
        gate.revalidated_configuration([3; 32], true, Arc::new(|| true))
            .unwrap();
        let stamp = gate.authentication_stamp().unwrap();
        let current = gate.open_session_if(&stamp).unwrap();
        assert!(gate.check_session(&current).is_ok());
        assert!(gate.check_session(&session).is_err());
    }
    #[test]
    fn short_publication_and_revoke_have_one_order() {
        use std::sync::mpsc;
        let (gate, session) = opened(true);
        let wire = gate.session_wire(&session).unwrap();
        let (entered, entry) = mpsc::sync_channel(1);
        let (release, released) = mpsc::sync_channel(1);
        let writer = gate.clone();
        let output = std::thread::spawn(move || {
            writer
                .publish_wire(&wire, || {
                    entered.send(()).unwrap();
                    released.recv_timeout(Duration::from_secs(5)).unwrap();
                    42
                })
                .unwrap()
        });
        entry.recv_timeout(Duration::from_secs(5)).unwrap();
        let (done, completion) = mpsc::sync_channel(1);
        let locked = gate.clone();
        let locker = std::thread::spawn(move || {
            locked.revoke();
            done.send(()).unwrap();
        });
        assert!(
            matches!(
                completion.recv_timeout(Duration::from_millis(25)),
                Err(mpsc::RecvTimeoutError::Timeout)
            ),
            "Lock cannot return before an admitted publication quantum ends"
        );
        release.send(()).unwrap();
        assert_eq!(output.join().unwrap(), 42);
        completion.recv_timeout(Duration::from_secs(5)).unwrap();
        locker.join().unwrap();
        assert!(
            gate.publish_session(&session, || panic!("post-lock publication"))
                .is_err()
        );
    }
    #[cfg(feature = "pndr-send-candidate")]
    #[test]
    fn completed_private_jobs_release_slots_and_expired_tokens_refuse() {
        use crate::{
            pndr_control::{ControlJobResponse, ControlJobState, ControlMode, ControlRequest},
            pndr_disclosure::DisclosureSelector,
            runtime_ipc::{ResponseStatus, RuntimeResponse},
        };
        let (gate, session) = opened(true);
        let wire = gate.session_wire(&session).unwrap();
        let request = ControlRequest {
            selector: DisclosureSelector::Outgoing {
                workflow_id: [1; 16],
                output_index: 0,
                include_change: false,
            },
            mode: ControlMode::ControlOnly,
            challenge: [2; 32],
        };
        for index in 0..MAX_PENDING + 8 {
            let token = [index as u8 + 1; 32];
            let command = TypedRuntimeCommand::ControlStart {
                request: request.clone(),
                preview_digest: [3; 32],
                token,
            };
            let preview = gate.preview_runtime(&session, &command).unwrap();
            let grant = gate
                .approve_sensitive_authenticated(&session, &preview)
                .unwrap();
            gate.admit_runtime(Some(&grant), &command).unwrap();
            let collect = TypedRuntimeCommand::ControlCollect { token };
            assert!(
                gate.check_runtime_grant(&wire, &TypedRuntimeCommand::SnapshotCollect { token })
                    .is_err(),
                "private job kinds never alias"
            );
            let mut response = RuntimeResponse::new(ResponseStatus::Observed);
            response.control_job = Some(ControlJobResponse {
                token,
                preview_digest: [3; 32],
                state: ControlJobState::Ready,
                attachment: vec![],
            });
            gate.complete_runtime(Some(&wire), &collect, &response);
            assert!(gate.admit_runtime(Some(&wire), &collect).is_err());
            assert!(gate.state.lock().unwrap().private_tokens.is_empty());
        }
        let token = [99; 32];
        gate.state.lock().unwrap().private_tokens.insert(
            token,
            PrivateToken {
                owner_grant: [1; 32],
                kind: PrivateKind::Control,
                generation: session.generation,
                deadline: Instant::now(),
            },
        );
        assert!(
            gate.check_runtime_grant(&wire, &TypedRuntimeCommand::ControlCollect { token })
                .is_err()
        );
        gate.complete_runtime(
            Some(&wire),
            &TypedRuntimeCommand::ControlCollect { token },
            &RuntimeResponse::new(ResponseStatus::Deferred),
        );
        assert!(gate.state.lock().unwrap().private_tokens.is_empty());
    }
    #[cfg(feature = "pndr-send-candidate")]
    #[test]
    fn private_collect_never_inherits_a_prior_generation() {
        let (gate, session) = opened(true);
        let token = [9; 32];
        let wire = gate.session_wire(&session).unwrap();
        gate.state.lock().unwrap().private_tokens.insert(
            token,
            PrivateToken {
                owner_grant: [4; 32],
                kind: PrivateKind::Control,
                generation: session.generation,
                deadline: Instant::now() + ACTION_LIFETIME,
            },
        );
        assert!(
            gate.admit_runtime(Some(&wire), &TypedRuntimeCommand::ControlCollect { token })
                .is_ok()
        );
        gate.revoke();
        let stamp = gate.authentication_stamp().unwrap();
        let new = gate.open_session_if(&stamp).unwrap();
        let wire = gate.session_wire(&new).unwrap();
        assert!(
            gate.admit_runtime(Some(&wire), &TypedRuntimeCommand::ControlCollect { token })
                .is_err()
        );
    }
}

#[cfg(test)]
mod managed_actor_tests {
    use super::*;
    use crate::runtime_actor::{
        ActorError, Apply, Backend, DeferReason, JobTicket, Pool, RuntimeActor, WorkJob,
        WorkerError, WorkerResult,
    };
    use crate::runtime_ipc::{self, ResponseCode, ResponseStatus, RuntimeRequest, RuntimeResponse};
    use std::{
        sync::{
            atomic::{AtomicUsize, Ordering},
            mpsc,
        },
        time::{SystemTime, UNIX_EPOCH},
    };
    struct Managed {
        gate: Arc<InteractiveAuthority>,
        wire: Option<WireAuthorization>,
        calls: Arc<AtomicUsize>,
        cancellations: Arc<AtomicUsize>,
        released: Arc<std::sync::atomic::AtomicBool>,
        entered: mpsc::SyncSender<()>,
        release: mpsc::Receiver<()>,
    }
    impl Drop for Managed {
        fn drop(&mut self) {
            self.released.store(true, Ordering::Release);
        }
    }
    impl Backend for Managed {
        type ProofJob = ();
        type NetworkJob = ();
        type ProofResult = ();
        type NetworkResult = ();
        fn authorization_gate(&self) -> Option<Arc<InteractiveAuthority>> {
            Some(self.gate.clone())
        }
        fn set_authorization(&mut self, wire: Option<WireAuthorization>) {
            self.wire = wire;
        }
        fn execute(
            &mut self,
            request: RuntimeRequest,
        ) -> std::result::Result<RuntimeResponse, ActorError> {
            self.calls.fetch_add(1, Ordering::AcqRel);
            if matches!(request.command, TypedRuntimeCommand::Sync) {
                self.entered.send(()).unwrap();
                self.release.recv_timeout(Duration::from_secs(5)).unwrap();
            }
            if self
                .gate
                .admit_runtime(self.wire.as_ref(), &request.command)
                .is_err()
            {
                return Ok(RuntimeResponse::refused(ResponseCode::AuthorityGuarded));
            }
            let mut response = RuntimeResponse::new(ResponseStatus::Observed);
            response.command_id = request.command.command_id().map(str::to_owned);
            Ok(response)
        }
        fn retain_late_observations(&self) -> bool {
            true
        }
        fn select_work(
            &mut self,
            _: Pool,
        ) -> std::result::Result<Option<WorkJob<(), ()>>, ActorError> {
            Ok(None)
        }
        fn prove(_: ()) -> std::result::Result<(), WorkerError> {
            Ok(())
        }
        fn network(_: ()) -> std::result::Result<(), WorkerError> {
            Ok(())
        }
        fn apply_result(
            &mut self,
            _: JobTicket,
            _: WorkerResult<(), ()>,
        ) -> std::result::Result<Apply, ActorError> {
            Ok(Apply::Applied)
        }
        fn defer(&mut self, _: JobTicket, _: DeferReason) -> std::result::Result<(), ActorError> {
            Ok(())
        }
        fn cancel_all_durable(&mut self, _: DeferReason) -> std::result::Result<(), ActorError> {
            self.cancellations.fetch_add(1, Ordering::AcqRel);
            Ok(())
        }
    }
    #[test]
    fn managed_emergency_stop_remains_available_without_a_token() {
        use std::os::unix::fs::DirBuilderExt;
        let dir = std::env::temp_dir().join(format!(
            "cec-s02-stop-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let socket = dir.join("a.sock");
        let gate = InteractiveAuthority::new([1; 32], true, [2; 32]).unwrap();
        let stamp = gate.authentication_stamp().unwrap();
        let session = gate.open_session_if(&stamp).unwrap();
        let cancellations = Arc::new(AtomicUsize::new(0));
        let released = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (entered, _) = mpsc::sync_channel(1);
        let (_, release) = mpsc::sync_channel(1);
        let actor = RuntimeActor::start(
            &socket,
            Managed {
                gate: gate.clone(),
                wire: None,
                calls: Arc::new(AtomicUsize::new(0)),
                cancellations: cancellations.clone(),
                released: released.clone(),
                entered,
                release,
            },
        )
        .unwrap();
        assert!(
            runtime_ipc::call(&socket, TypedRuntimeCommand::Stop)
                .unwrap()
                .status
                == ResponseStatus::Stopped
        );
        assert!(actor.join().unwrap().result.is_ok());
        assert!(gate.check_session(&session).is_err());
        assert!(released.load(Ordering::Acquire));
        assert_eq!(cancellations.load(Ordering::Acquire), 1);
        std::fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn managed_ipc_denies_bare_and_foreign_requests_then_rechecks_and_stops_on_lock() {
        use std::os::unix::fs::DirBuilderExt;
        let dir = std::env::temp_dir().join(format!(
            "cec-s02-managed-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let socket = dir.join("a.sock");
        let gate = InteractiveAuthority::new([1; 32], true, [2; 32]).unwrap();
        let stamp = gate.authentication_stamp().unwrap();
        let session = gate.open_session_if(&stamp).unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let cancellations = Arc::new(AtomicUsize::new(0));
        let custody_released = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (entered, entry) = mpsc::sync_channel(1);
        let (release, released) = mpsc::sync_channel(1);
        let actor = RuntimeActor::start(
            &socket,
            Managed {
                gate: gate.clone(),
                wire: None,
                calls: calls.clone(),
                cancellations: cancellations.clone(),
                released: custody_released.clone(),
                entered,
                release: released,
            },
        )
        .unwrap();
        let missing = runtime_ipc::call(&socket, TypedRuntimeCommand::Status).unwrap();
        assert!(missing.status == ResponseStatus::Refused && missing.payload.is_none());
        assert_eq!(calls.load(Ordering::Acquire), 0);
        let other = InteractiveAuthority::new([1; 32], true, [2; 32]).unwrap();
        let stamp = other.authentication_stamp().unwrap();
        let foreign = other.open_session_if(&stamp).unwrap();
        let foreign = other.session_wire(&foreign).unwrap();
        assert!(
            runtime_ipc::call_authorized_guarded(
                &socket,
                TypedRuntimeCommand::Status,
                &foreign,
                || Ok(())
            )
            .unwrap()
            .status
                == ResponseStatus::Refused
        );
        let wire = gate.session_wire(&session).unwrap();
        assert!(
            runtime_ipc::call_authorized_guarded(
                &socket,
                TypedRuntimeCommand::Status,
                &wire,
                || Ok(())
            )
            .unwrap()
            .status
                == ResponseStatus::Observed
        );
        let preview = gate
            .preview_runtime(&session, &TypedRuntimeCommand::Sync)
            .unwrap();
        let grant = gate.approve_ordinary(&session, &preview).unwrap();
        let path = socket.clone();
        let request = std::thread::spawn(move || {
            runtime_ipc::call_authorized_guarded(
                &path,
                TypedRuntimeCommand::Sync,
                &grant,
                || Ok(()),
            )
            .unwrap()
        });
        entry.recv_timeout(Duration::from_secs(5)).unwrap();
        gate.revoke();
        release.send(()).unwrap();
        let refused = request.join().unwrap();
        assert!(refused.status == ResponseStatus::Refused && refused.payload.is_none());
        let deadline = Instant::now() + Duration::from_secs(5);
        while !actor.is_finished() {
            assert!(
                Instant::now() < deadline,
                "managed actor must retire automatically after Lock"
            );
            std::thread::yield_now();
        }
        assert!(
            custody_released.load(Ordering::Acquire),
            "backend keys drop after worker/server joins without another host action"
        );
        assert_eq!(
            cancellations.load(Ordering::Acquire),
            1,
            "revocation durably defers exact originals once"
        );
        assert!(actor.join().unwrap().result.is_ok());
        assert!(!socket.exists());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
