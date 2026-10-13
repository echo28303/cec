use crate::public_policy::{self, PublicObservation, PublicPermit, PublicPolicy};
use crate::public_store::{PublicJournal, PublicRecord, SharedRoleBudget, Usage, WriteClass};
use crate::{Error, Hash, Result, Secret, adapter::*, hash, store::EncryptedJournal, terms::*};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, path::Path};
use zeroize::Zeroizing;

const MAX_SWAPS: usize = 128;
const MAX_ARTIFACT: usize = 1024 * 1024;
const MAX_EFFECT: usize = 1024 * 1024;
const MAX_INTENTS: usize = 4096;

/// Explicitly local, unqualified activation. No production activation variant.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalPolicy {
    pub cec_genesis: Hash,
    pub cec_network: Hash,
    pub cec_configuration: Hash,
    pub native_profile: Hash,
    pub external: ExternalNetwork,
}
impl LocalPolicy {
    fn validate(&self) -> Result<()> {
        // Bitcoin genesis uses raw SHA256d byte order, as rust-bitcoin does.
        if let ExternalNetwork::Bitcoin { genesis, .. } = self.external {
            let regtest: Hash =
                hex::decode("06226e46111a0b59caaf126043eb5bbf28c34f3a5e332a1fc7b2b73cf188910f")
                    .map_err(|_| Error::Network)?
                    .try_into()
                    .map_err(|_| Error::Network)?;
            if genesis != regtest {
                return Err(Error::ProductionDisabled);
            }
        }
        // Base mainnet/sepolia are forbidden; only isolated local chain IDs.
        if matches!(
            self.external,
            ExternalNetwork::BaseUsdc {
                chain_id: 8453 | 84532,
                ..
            }
        ) {
            return Err(Error::ProductionDisabled);
        }
        if let ExternalNetwork::EthereumEth {
            chain_id,
            genesis,
            contract,
            bytecode,
            template,
        } = self.external
            && (chain_id != 31337
                || genesis == [0; 32]
                || contract == [0; 20]
                || bytecode == [0; 32]
                || template == [0; 32])
        {
            return Err(Error::ProductionDisabled);
        }
        Ok(())
    }
    fn accepts(&self, a: &Agreement) -> Result<()> {
        self.validate()?;
        if (
            self.cec_genesis,
            self.cec_network,
            self.cec_configuration,
            self.native_profile,
        ) != (
            a.cec_genesis,
            a.cec_network,
            a.cec_configuration,
            a.native_profile,
        ) {
            return Err(Error::Network);
        }
        let external_matches = match (&self.external, &a.external) {
            (
                ExternalNetwork::Bitcoin { genesis: g, .. },
                ExternalNetwork::Bitcoin { genesis, .. },
            ) => g == genesis,
            (
                ExternalNetwork::BaseUsdc {
                    chain_id: c,
                    token: t,
                    contract: d,
                    bytecode: b,
                    template: v,
                },
                ExternalNetwork::BaseUsdc {
                    chain_id,
                    token,
                    contract,
                    bytecode,
                    template,
                },
            ) => (c, t, d, b, v) == (chain_id, token, contract, bytecode, template),
            (ExternalNetwork::EthereumEth { .. }, ExternalNetwork::EthereumEth { .. }) => {
                self.external == a.external
            }
            _ => false,
        };
        if !external_matches {
            return Err(Error::Network);
        }
        Ok(())
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BranchArtifacts {
    pub claim: Vec<u8>,
    pub refund: Vec<u8>,
    pub lock: Vec<u8>,
}
impl BranchArtifacts {
    fn validate(&self) -> Result<()> {
        if self.claim.is_empty()
            || self.refund.is_empty()
            || self.lock.is_empty()
            || self.lock.len() > MAX_ARTIFACT
            || self.claim.len() > MAX_ARTIFACT
            || self.refund.len() > MAX_ARTIFACT
        {
            return Err(Error::Limit);
        }
        Ok(())
    }
    pub fn hashes(&self) -> [Hash; 2] {
        [hash(&self.claim), hash(&self.refund)]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DisclosureState {
    Private,
    PossibleExposure,
    RestoreUncertain,
    ObservedPublic,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Workflow {
    AwaitingFunding,
    Confirming,
    ActionNeeded,
    MonitoringRecovery,
    /// Advisory last observation; external monitoring remains available.
    /// Does not mean both legs refunded or certify permanent funding absence.
    CecRefundedExternalUnfunded,
    /// The ETH escrow resolved, but the beneficiary has not received payment.
    WithdrawalRequired,
    Completed,
    Refunded,
    MixedOutcome,
    Attention,
    Cancelled,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Status {
    pub schema: u16,
    pub swap_id: Hash,
    pub version: u64,
    pub role: Role,
    pub cec: LegState,
    pub external: LegState,
    pub disclosure: DisclosureState,
    pub secret_exposed: bool,
    pub workflow: Workflow,
    pub cec_cursor: Option<Cursor>,
    pub external_cursor: Option<Cursor>,
    pub latest_new_exposure: u64,
    pub last_freshness_check: Option<u64>,
    pub pending_effects: usize,
    pub next_action: Option<Action>,
    pub reason: String,
    #[serde(default)]
    pub assumption_failures: Vec<AssumptionFailureEvidence>,
    pub cec_gross: u64,
    pub cec_min_receive: u64,
    #[serde(deserialize_with = "crate::amount::deserialize")]
    pub external_gross: u128,
    #[serde(deserialize_with = "crate::amount::deserialize")]
    pub external_min_receive: u128,
}

impl Serialize for Status {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        struct Amount {
            value: u128,
            schema: u16,
        }
        impl Serialize for Amount {
            fn serialize<S: serde::Serializer>(
                &self,
                serializer: S,
            ) -> std::result::Result<S::Ok, S::Error> {
                if self.schema == 1 {
                    serializer.serialize_u128(self.value)
                } else {
                    crate::amount::serialize(&self.value, serializer)
                }
            }
        }
        // Retain the exact v1 field order and numeric representation. Native
        // ETH status can additionally pass through serde_json::Value losslessly.
        let mut status = serializer.serialize_struct("Status", 21)?;
        macro_rules! fields {
            ($($field:ident),* $(,)?) => { $(status.serialize_field(stringify!($field), &self.$field)?;)* };
        }
        fields!(
            schema,
            swap_id,
            version,
            role,
            cec,
            external,
            disclosure,
            secret_exposed,
            workflow,
            cec_cursor,
            external_cursor,
            latest_new_exposure,
            last_freshness_check,
            pending_effects,
            next_action,
            reason,
            assumption_failures,
            cec_gross,
            cec_min_receive
        );
        status.serialize_field(
            "external_gross",
            &Amount {
                value: self.external_gross,
                schema: self.schema,
            },
        )?;
        status.serialize_field(
            "external_min_receive",
            &Amount {
                value: self.external_min_receive,
                schema: self.schema,
            },
        )?;
        status.end()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EngineCapabilities {
    pub schema: u16,
    pub protocol: u16,
    pub production_enabled: bool,
    pub max_records: usize,
    pub max_artifact_bytes: usize,
    pub max_effect_bytes: usize,
    pub supported_adapter_versions: Vec<u32>,
}

/// Excludes preimages, private salts, signing outboxes and signer references.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WatchOnlyRecord {
    pub quote: SignedAgreement,
    pub branches: BranchArtifacts,
    pub status: Status,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WatchOnlySnapshot {
    pub schema: u16,
    pub kind: String,
    pub records: Vec<WatchOnlyRecord>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Outbox {
    intent: Hash,
    effect: PreparedEffect,
    receipt: Option<Receipt>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    quote: SignedAgreement,
    role: Role,
    secret: Option<Secret>,
    salt: Secret,
    private_commitment: Hash,
    branches: BranchArtifacts,
    signers: Vec<SignerRef>,
    disclosure: DisclosureState,
    public_evidence: Option<Hash>,
    #[serde(default)]
    assumption_failures: Vec<AssumptionFailureEvidence>,
    observation: Option<Observation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    public_observation: Option<PublicObservation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    public_terminal_proof: Option<PublicTerminalProof>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    public_projection: Option<PublicProjection>,
    outbox: Vec<Outbox>,
    events: Vec<String>,
    #[serde(default)]
    cancelled: bool,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PublicProjection {
    baseline: Usage,
    started: u64,
    horizon_end: u64,
}

#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PublicTerminalProof {
    eth_paid: bool,
    cec_spendable: bool,
    scan_complete: bool,
    account_closed: bool,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Intent {
    digest: Hash,
    swap: Hash,
    action: Option<Action>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    schema: u16,
    records: BTreeMap<Hash, Record>,
    intents: BTreeMap<Hash, Intent>,
}

#[derive(Clone, Debug)]
pub struct PublicOperation {
    pub intent: Hash,
    pub action: Action,
    pub payload_digest: Hash,
    pub fee: u128,
    pub signer: SignerRef,
    pub acknowledged: bool,
}

/// Holds the complete restored linked stream and its exclusive writer lease for
/// portable capture; only read/validation methods are exposed.
pub struct PublicRecoverySnapshot {
    engine: SwapEngine,
}
impl PublicRecoverySnapshot {
    pub fn check_current(&self) -> Result<()> {
        self.engine.journal.check_current()
    }
    pub fn swaps(&self) -> Vec<Hash> {
        self.engine.state.records.keys().copied().collect()
    }
    pub fn status(&self, swap: Hash) -> Result<Status> {
        self.engine.status(swap)
    }
    pub fn retained_head(&self) -> Result<Hash> {
        self.engine.public_retained_head()
    }
    pub fn state_digest(&self) -> Result<Hash> {
        self.check_current()?;
        match &self.engine.journal {
            EngineJournal::Public(j) => Ok(j.state_digest()),
            _ => Err(Error::State),
        }
    }
    pub fn retained_object_members(&self) -> Result<Vec<(String, Hash, Usage)>> {
        self.check_current()?;
        match &self.engine.journal {
            EngineJournal::Public(j) => Ok(j.retained_object_members()),
            _ => Err(Error::State),
        }
    }
    pub fn budget(&self) -> Result<SharedRoleBudget> {
        self.check_current()?;
        match &self.engine.journal {
            EngineJournal::Public(j) => Ok(j.budget()),
            _ => Err(Error::State),
        }
    }
}

enum EngineJournal {
    Local(EncryptedJournal),
    Public(PublicJournal),
}
impl EngineJournal {
    #[cfg(test)]
    fn append(&mut self, expected: u64, raw: &[u8]) -> Result<()> {
        match self {
            Self::Local(j) => j.append(expected, raw),
            Self::Public(_) => Err(Error::ProductionDisabled),
        }
    }
    fn sequence(&self) -> u64 {
        match self {
            Self::Local(j) => j.sequence(),
            Self::Public(j) => j.sequence(),
        }
    }
    fn check_current(&self) -> Result<()> {
        match self {
            Self::Local(j) => j.check_current(),
            Self::Public(j) => j.check_current(),
        }
    }
    fn export(&self, path: &Path, payload: &[u8]) -> Result<()> {
        match self {
            Self::Local(j) => j.export(path, payload),
            Self::Public(_) => Err(Error::ProductionDisabled),
        }
    }
    fn export_to(
        &self,
        path: &Path,
        payload: &[u8],
        recipient: &age::x25519::Recipient,
    ) -> Result<()> {
        match self {
            Self::Local(j) => j.export_to(path, payload, recipient),
            Self::Public(_) => Err(Error::ProductionDisabled),
        }
    }
}
// Preserve the existing local-only fault fixture access without a public
// production dereference or a public journal escape hatch.
#[cfg(test)]
impl std::ops::Deref for EngineJournal {
    type Target = EncryptedJournal;
    fn deref(&self) -> &Self::Target {
        match self {
            Self::Local(j) => j,
            Self::Public(_) => panic!("public journal has no local bypass"),
        }
    }
}
#[cfg(test)]
impl std::ops::DerefMut for EngineJournal {
    fn deref_mut(&mut self) -> &mut Self::Target {
        match self {
            Self::Local(j) => j,
            Self::Public(_) => panic!("public journal has no local bypass"),
        }
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PublicObservationDelta {
    swap: Hash,
    observation: PublicObservation,
}

/// One process/writer owns the durable lease. Public status is secret-free;
/// status itself does not scan. `reconcile` is the explicit persistent scan.
#[derive(Default)]
struct PublicFinancialHistory {
    seen: [Vec<LegState>; 2],
    latest: [Option<LegState>; 2],
}
type PublicFinancialFacts = BTreeMap<Hash, PublicFinancialHistory>;
fn authenticated_financial_fact(state: &LegState) -> bool {
    matches!(state, LegState::Funded(f) if f.assurance.accepted())
        || state.terminal()
        || matches!(state, LegState::WithdrawalCredit { assurance, .. } if assurance.accepted())
}
/// Exact monetary identity, distinct from health and the current native
/// endorsement cursor. The complete observations remain in the journal.
fn same_financial_identity(left: &LegState, right: &LegState) -> bool {
    match (left, right) {
        (LegState::Funded(a), LegState::Funded(b)) if a.cec_branches.is_some() => {
            a.agreement_digest == b.agreement_digest
                && a.locator == b.locator
                && a.cec_branches == b.cec_branches
                && a.assurance == b.assurance
        }
        (
            LegState::WithdrawalCredit {
                locator: a,
                assurance: aa,
                beneficiary: ab,
                amount: am,
                resolution: ar,
                ..
            },
            LegState::WithdrawalCredit {
                locator: b,
                assurance: ba,
                beneficiary: bb,
                amount: bm,
                resolution: br,
                ..
            },
        ) => a == b && aa == ba && ab == bb && am == bm && ar == br,
        _ => left == right,
    }
}
fn new_financial_fact(leg: &LegState, retained: &[LegState]) -> bool {
    if !retained
        .iter()
        .any(|previous| same_financial_identity(previous, leg))
    {
        return true;
    }
    if let LegState::WithdrawalCredit {
        withdrawal: WithdrawalState::Failed { locator },
        ..
    } = leg
    {
        return !retained.iter().any(|previous| same_financial_identity(previous, leg)
            && matches!(previous, LegState::WithdrawalCredit { withdrawal: WithdrawalState::Failed { locator: previous }, .. } if previous == locator));
    }
    false
}
fn retain_public_financial_facts(facts: &mut PublicFinancialFacts, state: &State) {
    for (swap, record) in &state.records {
        if let Some(observation) = &record.observation {
            for (index, leg) in [&observation.cec, &observation.external]
                .into_iter()
                .enumerate()
            {
                if authenticated_financial_fact(leg) {
                    let history = facts.entry(*swap).or_default();
                    let retained = &mut history.seen[index];
                    if new_financial_fact(leg, retained) {
                        retained.push(leg.clone());
                    }
                    history.latest[index] = Some(leg.clone());
                }
            }
        }
    }
}
pub struct SwapEngine {
    journal: EngineJournal,
    state: State,
    policy: LocalPolicy,
    public_policy: Option<PublicPolicy>,
    // Runtime authority is never reconstructed from a raw backup. A coherent
    // older stream cannot prove the absence of hidden signing history.
    public_eth_resume_ready: bool,
    // Accounting classification only: authenticated durable history, including
    // facts preceding a routine Unknown interval. Never serialized or used as
    // current financial/signing authority; old replay state remains unchanged.
    public_financial_facts: PublicFinancialFacts,
}
// Stable frontend boundary carries separate CAS, intent, authority and adapter
// arguments; keep those explicit rather than folding authority into a boolean.
#[allow(clippy::too_many_arguments)]
impl SwapEngine {
    /// Shipped entry points deliberately cannot activate public execution.
    pub fn create_public(
        _directory: &Path,
        _keyring: &Path,
        _policy: PublicPolicy,
        _budget: SharedRoleBudget,
    ) -> Result<Self> {
        Err(Error::ProductionDisabled)
    }
    pub fn open_public(
        _directory: &Path,
        _keyring: &Path,
        _policy: PublicPolicy,
        _budget: SharedRoleBudget,
    ) -> Result<Self> {
        Err(Error::ProductionDisabled)
    }
    #[cfg(any(test, feature = "local-fault-tests"))]
    pub fn create_public_fixture(
        directory: &Path,
        keyring: &Path,
        policy: PublicPolicy,
        budget: SharedRoleBudget,
    ) -> Result<Self> {
        policy.validate()?;
        let state = State {
            schema: 2,
            records: BTreeMap::new(),
            intents: BTreeMap::new(),
        };
        let raw = encode(&state)?;
        let journal = PublicJournal::create(
            directory,
            keyring,
            budget.policy_version()?.digest(),
            &raw,
            "PUBLIC_ENGINE_CREATED",
            budget.forecast()?,
            budget,
        )?;
        let local = LocalPolicy {
            cec_genesis: policy.cec_genesis,
            cec_network: policy.cec_network,
            cec_configuration: policy.cec_configuration,
            native_profile: policy.native_profile,
            external: policy.external.clone(),
        };
        Ok(Self {
            journal: EngineJournal::Public(journal),
            state,
            policy: local,
            public_policy: Some(policy),
            public_eth_resume_ready: true,
            public_financial_facts: BTreeMap::new(),
        })
    }
    fn restore_public_reader(
        directory: &Path,
        keyring: &Path,
        policy: PublicPolicy,
        budget: SharedRoleBudget,
    ) -> Result<Self> {
        policy.validate()?;
        let mut state: Option<State> = None;
        let mut financial_facts = PublicFinancialFacts::new();
        let journal = PublicJournal::open(
            directory,
            keyring,
            budget.policy_version()?.digest(),
            |record: &PublicRecord| {
                match &record.update {
                    crate::public_store::Update::FullSnapshot { state: raw } => {
                        let next = decode(raw)?;
                        validate_public_replayed_state(&next, &policy)?;
                        if let Some(previous) = &state {
                            validate_public_retained_history(previous, &next)?;
                        }
                        state = Some(next);
                    }
                    crate::public_store::Update::ObservationUpdate { observation } => {
                        let delta: PublicObservationDelta =
                            serde_json::from_slice(observation).map_err(|_| Error::Rollback)?;
                        let s = state.as_mut().ok_or(Error::Rollback)?;
                        let r = s.records.get_mut(&delta.swap).ok_or(Error::Rollback)?;
                        install_public_observation(r, delta.observation)?;
                        r.events.clear();
                    }
                    crate::public_store::Update::RetainedObject { .. } => {}
                }
                let s = state.as_ref().ok_or(Error::Rollback)?;
                for r in s.records.values() {
                    policy.accepts(&r.quote.terms)?;
                }
                retain_public_financial_facts(&mut financial_facts, s);
                Ok(hash(&encode(s)?))
            },
            budget,
        )?;
        let local = LocalPolicy {
            cec_genesis: policy.cec_genesis,
            cec_network: policy.cec_network,
            cec_configuration: policy.cec_configuration,
            native_profile: policy.native_profile,
            external: policy.external.clone(),
        };
        let s = Self {
            journal: EngineJournal::Public(journal),
            state: state.ok_or(Error::Rollback)?,
            policy: local,
            public_policy: Some(policy),
            public_eth_resume_ready: false,
            public_financial_facts: financial_facts,
        };
        s.validate_state()?;
        for (swap, r) in &s.state.records {
            s.check_public_budget_identity(*swap, r.role)?;
        }
        Ok(s)
    }
    pub fn capture_public_recovery(
        directory: &Path,
        keyring: &Path,
        policy: PublicPolicy,
        budget: SharedRoleBudget,
    ) -> Result<PublicRecoverySnapshot> {
        Ok(PublicRecoverySnapshot {
            engine: Self::restore_public_reader(directory, keyring, policy, budget)?,
        })
    }
    /// Validate an untrusted standalone snapshot and return the maintained
    /// canonical codec bytes. This grants no execution authority and does not
    /// authenticate a journal history. Recovery of existing archives must use
    /// the full immutable stream reader rather than rewrite retained bytes.
    pub fn canonicalize_public_recovery_state(
        raw: &[u8],
        policy: &PublicPolicy,
    ) -> Result<Zeroizing<Vec<u8>>> {
        if raw.len() > crate::store::MAX_PLAINTEXT / 2 {
            return Err(Error::Limit);
        }
        policy.validate()?;
        let state = decode(raw)?;
        validate_public_replayed_state(&state, policy)?;
        encode(&state)
    }
    /// Authenticate/replay a raw v3-restored engine without activating signing.
    pub fn validate_public_recovery(
        directory: &Path,
        keyring: &Path,
        policy: PublicPolicy,
        budget: SharedRoleBudget,
    ) -> Result<Hash> {
        let reader = Self::restore_public_reader(directory, keyring, policy, budget)?;
        let EngineJournal::Public(j) = &reader.journal else {
            return Err(Error::State);
        };
        Ok(j.state_digest())
    }
    #[cfg(any(test, feature = "local-fault-tests"))]
    pub fn open_public_fixture(
        directory: &Path,
        keyring: &Path,
        policy: PublicPolicy,
        budget: SharedRoleBudget,
    ) -> Result<Self> {
        Self::restore_public_reader(directory, keyring, policy, budget)
    }
    /// A raw replay is diagnostic only. This capability requires an independently
    /// retained latest complete head, checked against the fully replayed stream.
    /// No shipped public execution constructor uses this test-only authority.
    #[cfg(any(test, feature = "local-fault-tests"))]
    pub fn open_public_fixture_trusted_head(
        directory: &Path,
        keyring: &Path,
        policy: PublicPolicy,
        budget: SharedRoleBudget,
        independently_retained_head: Hash,
    ) -> Result<Self> {
        let mut reader = Self::restore_public_reader(directory, keyring, policy, budget)?;
        if reader.public_retained_head()? != independently_retained_head {
            return Err(Error::Rollback);
        }
        reader.public_eth_resume_ready = true;
        Ok(reader)
    }
    pub fn public_role_budget(&self) -> Result<SharedRoleBudget> {
        self.journal.check_current()?;
        match &self.journal {
            EngineJournal::Public(j) => Ok(j.budget()),
            _ => Err(Error::ProductionDisabled),
        }
    }
    /// Identity of the authenticated durable journal held by this engine.
    /// A coalesced observation can change live state without committing it;
    /// recovery bindings must use this identity rather than encoding live state.
    /// This does not acquire another writer or grant recovery signing authority.
    pub fn public_durable_recovery_identity(&self) -> Result<(Hash, Hash)> {
        let EngineJournal::Public(j) = &self.journal else {
            return Err(Error::ProductionDisabled);
        };
        j.check_current()?;
        Ok((j.head(), j.state_digest()))
    }
    pub fn public_eth_signing_ready(&self) -> bool {
        self.public_policy.is_some() && self.public_eth_resume_ready
    }
    #[cfg(test)]
    pub(crate) fn fixture_public_retained_head(&self) -> Result<Hash> {
        self.public_retained_head()
    }
    fn public_retained_head(&self) -> Result<Hash> {
        let EngineJournal::Public(j) = &self.journal else {
            return Err(Error::State);
        };
        j.check_current()?;
        Ok(j.head())
    }
    fn require_public_signing_history(
        &self,
        action: Action,
        independent_public: bool,
    ) -> Result<()> {
        // Independent protective CEC recovery does not require ETH history.
        if action == Action::RefundCec || action == Action::ClaimCec && independent_public {
            return Ok(());
        }
        if !self.public_eth_signing_ready() {
            return Err(Error::SigningHistory);
        }
        Ok(())
    }
    #[cfg(test)]
    pub(crate) fn fixture_state_digest(&self) -> Result<Hash> {
        Ok(hash(&encode(&self.state)?))
    }
    fn append_state(&mut self, next: &mut State) -> Result<()> {
        self.append_state_with_class(next, None)
    }
    fn append_state_with_class(
        &mut self,
        next: &mut State,
        public_class: Option<WriteClass>,
    ) -> Result<()> {
        match &mut self.journal {
            EngineJournal::Local(j) => j.append(j.sequence(), &encode(next)?),
            EngineJournal::Public(j) => {
                let mut audit = Vec::new();
                for (id, r) in &mut next.records {
                    let old = self
                        .state
                        .records
                        .get(id)
                        .map(|r| r.events.len())
                        .unwrap_or(0);
                    audit.extend(r.events.iter().skip(old).cloned());
                    r.events.clear();
                }
                let audit = if audit.is_empty() {
                    "PUBLIC_STATE_TRANSITION".to_owned()
                } else {
                    audit.join(";")
                };
                let raw = encode(next)?;
                let new_exposure_effect = next.records.iter().any(|(id, r)| {
                    r.outbox.iter().any(|out| {
                        !self
                            .state
                            .records
                            .get(id)
                            .is_some_and(|old| old.outbox.iter().any(|x| x.intent == out.intent))
                            && (matches!(out.effect.action, Action::FundCec | Action::FundExternal)
                                || out.effect.action.carries_secret()
                                    && r.public_evidence.is_none())
                    })
                });
                let exposure = new_exposure_effect
                    || audit.contains("PUBLIC_AGREEMENT_ACCEPTED")
                    || next.intents.iter().any(|(id, i)| {
                        !self.state.intents.contains_key(id)
                            && matches!(i.action, Some(Action::FundCec | Action::FundExternal))
                    })
                    || audit.contains("PUBLIC_EXPOSURE_INTENT")
                        && next.records.values().any(|r| r.public_evidence.is_none());
                j.append_full_snapshot(
                    j.sequence(),
                    j.state_digest(),
                    &raw,
                    hash(&raw),
                    &audit,
                    public_class.unwrap_or(if exposure {
                        WriteClass::Routine
                    } else {
                        WriteClass::EssentialRecovery
                    }),
                )
            }
        }
    }
    pub fn create(directory: &Path, keyring: &Path, policy: LocalPolicy) -> Result<Self> {
        policy.validate()?;
        let state = State {
            schema: if matches!(policy.external, ExternalNetwork::EthereumEth { .. }) {
                2
            } else {
                1
            },
            records: BTreeMap::new(),
            intents: BTreeMap::new(),
        };
        let raw = encode(&state)?;
        Ok(Self {
            journal: EngineJournal::Local(EncryptedJournal::create(directory, keyring, &raw)?),
            state,
            policy,
            public_policy: None,
            public_eth_resume_ready: false,
            public_financial_facts: BTreeMap::new(),
        })
    }
    pub fn open(directory: &Path, keyring: &Path, policy: LocalPolicy) -> Result<Self> {
        policy.validate()?;
        let (journal, raw) = EncryptedJournal::open(directory, keyring)?;
        let state = decode(&raw)?;
        let s = Self {
            journal: EngineJournal::Local(journal),
            state,
            policy,
            public_policy: None,
            public_eth_resume_ready: false,
            public_financial_facts: BTreeMap::new(),
        };
        s.validate_state()?;
        Ok(s)
    }
    pub fn public_observation(&self, swap: Hash) -> Result<PublicObservation> {
        self.journal.check_current()?;
        self.state
            .records
            .get(&swap)
            .and_then(|r| r.public_observation.clone())
            .ok_or(Error::Unknown)
    }
    fn public_retained_preparation(
        &self,
        r: &Record,
        intent: Hash,
        action: Action,
        signer: &SignerRef,
        adapter: &mut impl ChainAdapter,
    ) -> Result<bool> {
        if r.outbox.iter().any(|out| out.intent == intent) {
            return Ok(false);
        }
        let Some(retained) = self.state.intents.get(&intent) else {
            return Ok(false);
        };
        if retained.swap != r.quote.terms.digest()? || retained.action != Some(action) {
            return Err(Error::Intent);
        }
        if !r.signers.contains(signer) {
            return Err(Error::Signer);
        }
        adapter.retained_public_preparation_matches(&r.quote.terms, intent, action, signer)
    }
    /// Planner-only observation loan for a saved operation. It issues no permit
    /// and preserves the raw authenticated observation and signing history.
    pub(crate) fn public_retry_observation(
        &self,
        swap: Hash,
        intent: Hash,
        action: Action,
        signer: &SignerRef,
        adapter: &mut impl ChainAdapter,
    ) -> Result<PublicObservation> {
        self.journal.check_current()?;
        let r = self.state.records.get(&swap).ok_or(Error::Unknown)?;
        let retained = self.state.intents.get(&intent).ok_or(Error::Intent)?;
        if retained.swap != swap || retained.action != Some(action) {
            return Err(Error::Intent);
        }
        self.require_public_signing_history(action, r.public_evidence.is_some())?;
        self.adapter_matches(&r.quote.terms, adapter)?;
        if let Some(out) = public_execution_outbox(r, intent, action, None)? {
            validate_effect(&r.quote.terms, action, signer, &out.effect)?;
            adapter.validate_effect(&r.quote.terms, &out.effect)?;
        }
        let owned = self.public_retained_preparation(r, intent, action, signer, adapter)?;
        public_execution_observation_owned(r, intent, action, None, owned)
    }
    pub(crate) fn public_retained_action_matches(
        &self,
        swap: Hash,
        intent: Hash,
        action: Action,
    ) -> Result<bool> {
        self.journal.check_current()?;
        Ok(self
            .state
            .intents
            .get(&intent)
            .is_some_and(|saved| saved.swap == swap && saved.action == Some(action)))
    }
    pub fn agreement(&self, swap: Hash) -> Result<Agreement> {
        self.journal.check_current()?;
        self.state
            .records
            .get(&swap)
            .map(|r| r.quote.terms.clone())
            .ok_or(Error::Unknown)
    }
    pub fn role(&self, swap: Hash) -> Result<Role> {
        self.state
            .records
            .get(&swap)
            .map(|r| r.role)
            .ok_or(Error::Unknown)
    }
    pub fn public_projection_basis(&self, swap: Hash) -> Result<(Usage, u64, u64)> {
        self.journal.check_current()?;
        let basis = self
            .state
            .records
            .get(&swap)
            .and_then(|r| r.public_projection.as_ref())
            .ok_or(Error::Unknown)?;
        Ok((basis.baseline, basis.started, basis.horizon_end))
    }
    pub fn public_operations(&self, swap: Hash) -> Result<Vec<PublicOperation>> {
        self.journal.check_current()?;
        Ok(self
            .state
            .records
            .get(&swap)
            .ok_or(Error::Unknown)?
            .outbox
            .iter()
            .map(|x| PublicOperation {
                intent: x.intent,
                action: x.effect.action,
                payload_digest: x.effect.payload_digest,
                fee: x.effect.fee,
                signer: x.effect.signer.clone(),
                acknowledged: x.receipt.is_some(),
            })
            .collect())
    }
    pub fn version(&self) -> u64 {
        self.journal.sequence()
    }
    /// The accepted immutable beneficiary for this local participant. Unlike a
    /// current credit observation, this remains available for exact-intent
    /// retries after a successful withdrawal whose acknowledgement was lost.
    pub fn external_withdrawal_destination(&self, swap: Hash) -> Result<[u8; 20]> {
        let record = self.state.records.get(&swap).ok_or(Error::Unknown)?;
        let terms = &record.quote.terms;
        if !matches!(terms.external, ExternalNetwork::EthereumEth { .. }) {
            return Err(Error::State);
        }
        let destination = match record.role {
            Role::CecContributor => &terms.external_claim_destination,
            Role::ExternalContributor => &terms.external_refund_destination,
        };
        destination.as_slice().try_into().map_err(|_| Error::Terms)
    }
    pub fn production_enabled(&self) -> bool {
        false
    }
    pub fn capabilities(&self) -> EngineCapabilities {
        EngineCapabilities {
            schema: 1,
            protocol: 1,
            production_enabled: false,
            max_records: MAX_SWAPS,
            max_artifact_bytes: MAX_ARTIFACT,
            max_effect_bytes: MAX_EFFECT,
            supported_adapter_versions: vec![1],
        }
    }
    pub fn accept(
        &mut self,
        expected: u64,
        intent: Hash,
        quote: SignedAgreement,
        role: Role,
        secret: Option<Secret>,
        salt: Secret,
        branches: BranchArtifacts,
        signers: Vec<SignerRef>,
        adapter: &mut impl ChainAdapter,
    ) -> Result<Hash> {
        if self.public_policy.is_some() {
            return self.accept_public(
                expected, intent, quote, role, secret, salt, branches, signers, adapter,
            );
        }
        let swap = quote.verify()?;
        if let Some(policy) = &self.public_policy {
            policy.accepts(&quote.terms)?;
        } else {
            self.policy.accepts(&quote.terms)?;
        }
        branches.validate()?;
        validate_signer_refs(&signers)?;
        self.adapter_matches(&quote.terms, adapter)?;
        if (role == Role::CecContributor
            && secret.as_ref().map(Secret::hashlock) != Some(quote.terms.hashlock))
            || (role == Role::ExternalContributor && secret.is_some())
        {
            return Err(Error::Terms);
        }
        let private_commitment = quote.terms.private_commitment(&salt)?;
        let mut request = b"CEC-SWAP-ACCEPT-INTENT-v1\0".to_vec();
        request.extend(swap);
        request.push(role as u8);
        request.extend(private_commitment);
        for h in branches.hashes() {
            request.extend(h);
        }
        request.extend(hash(&branches.lock));
        for s in &signers {
            signer_bytes(&mut request, s);
        }
        let digest = hash(&request);
        if self.check_intent(intent, digest)?.is_some() {
            return Ok(swap);
        }
        self.check_version(expected)?;
        if self.state.records.contains_key(&swap) {
            return Err(Error::Intent);
        }
        if self.state.records.len() >= MAX_SWAPS || self.state.intents.len() >= MAX_INTENTS {
            return Err(Error::Limit);
        }
        if self.state.records.values().any(|r| {
            r.quote.terms.hashlock == quote.terms.hashlock
                || r.quote.terms.nonce == quote.terms.nonce
                || r.salt.as_bytes() == salt.as_bytes()
        }) {
            return Err(Error::Terms);
        }
        adapter.validate_artifacts(&quote.terms, &branches.claim, &branches.refund)?;
        adapter.validate_lock(&quote.terms, &branches.lock)?;
        let observation = adapter.observe(&quote.terms)?;
        validate_observation(&quote.terms, &branches, &observation)?;
        freshness_gate(&quote.terms, &observation)?;
        if observation.public_disclosure.is_some()
            || !observation.assumption_failures.is_empty()
            || observation
                .common_now_latest
                .max(safety_upper(&quote.terms)?)
                >= quote.terms.quote_expiry
            || observation.cec != LegState::Unfunded
            || observation.external != LegState::Unfunded
        {
            return Err(Error::State);
        }
        let mut next = self.state.clone();
        next.records.insert(
            swap,
            Record {
                quote,
                role,
                secret,
                salt,
                private_commitment,
                branches,
                signers,
                disclosure: DisclosureState::Private,
                public_evidence: None,
                assumption_failures: Vec::new(),
                observation: Some(observation),
                public_observation: None,
                public_terminal_proof: None,
                public_projection: None,
                outbox: Vec::new(),
                events: vec!["AGREEMENT_ACCEPTED".into()],
                cancelled: false,
            },
        );
        next.intents.insert(
            intent,
            Intent {
                digest,
                swap,
                action: None,
            },
        );
        self.commit(next)?;
        Ok(swap)
    }
    pub fn status(&self, swap: Hash) -> Result<Status> {
        self.journal.check_current()?;
        let r = self.state.records.get(&swap).ok_or(Error::Unknown)?;
        let (cec, external) = r
            .observation
            .as_ref()
            .map(|o| (o.cec.clone(), o.external.clone()))
            .unwrap_or((LegState::Unknown, LegState::Unknown));
        let mut workflow = if r.cancelled {
            Workflow::Cancelled
        } else if native_refund_without_external_funding(&self.state, swap, r)
            && (self.public_policy.is_none() || public_external_absence_proven(r))
        {
            Workflow::CecRefundedExternalUnfunded
        } else {
            workflow(&cec, &external, r.disclosure)
        };
        if self.public_policy.is_some()
            && matches!(
                workflow,
                Workflow::Completed | Workflow::Refunded | Workflow::MixedOutcome
            )
        {
            let full = r.public_terminal_proof.as_ref().is_some_and(|p| {
                p.eth_paid && p.cec_spendable && p.scan_complete && p.account_closed
            }) && r.public_observation.as_ref().is_some_and(|o| {
                !o.health.endpoint_quarantined
                    && o.eth.as_ref().is_none_or(|e| e.unresolved_obligations == 0)
            }) && r.outbox.iter().all(|out| out.receipt.is_some());
            if !full {
                workflow = Workflow::Confirming;
            }
        }
        if self.public_policy.is_some()
            && r.public_observation
                .as_ref()
                .is_some_and(|o| o.health.endpoint_quarantined)
        {
            workflow = Workflow::Attention;
        }
        let next_action = if r.cancelled {
            None
        } else if let Some(action) = withdrawal_suggestion(r) {
            Some(action)
        } else if let Some(action) = refund_suggestion(r) {
            Some(action)
        } else {
            match (&cec, &external, r.role) {
                (LegState::Unfunded, LegState::Unfunded, Role::CecContributor) => {
                    Some(Action::FundCec)
                }
                (LegState::Funded(_), LegState::Unfunded, Role::ExternalContributor) => {
                    Some(Action::FundExternal)
                }
                (LegState::Funded(_), LegState::Funded(_), Role::CecContributor) => {
                    Some(Action::ClaimExternal)
                }
                (LegState::Funded(_), _, Role::ExternalContributor) if r.secret.is_some() => {
                    Some(Action::ClaimCec)
                }
                _ => None,
            }
        };
        Ok(Status {
            schema: r.quote.terms.schema,
            swap_id: swap,
            version: self.version(),
            role: r.role,
            cec,
            external: external.clone(),
            disclosure: r.disclosure,
            secret_exposed: r.disclosure != DisclosureState::Private,
            workflow,
            cec_cursor: r.observation.as_ref().map(|o| o.cec_cursor.clone()),
            external_cursor: r.observation.as_ref().map(|o| o.external_cursor.clone()),
            latest_new_exposure: r.quote.terms.deadlines.latest_new_exposure,
            last_freshness_check: r.observation.as_ref().map(|o| o.observed_at),
            pending_effects: r.outbox.iter().filter(|o| o.receipt.is_none()).count(),
            next_action,
            assumption_failures: r.assumption_failures.clone(),
            reason: if let LegState::WithdrawalCredit { withdrawal, .. } = &external {
                match withdrawal {
                    WithdrawalState::Unpaid => "ETH_CREDIT_UNPAID_WITHDRAWAL_REQUIRED",
                    WithdrawalState::Pending { .. } => "ETH_WITHDRAWAL_PENDING_PAYMENT_UNCONFIRMED",
                    WithdrawalState::Failed { .. } => "ETH_WITHDRAWAL_FAILED_CREDIT_PRESERVED",
                }
            } else if !r.assumption_failures.is_empty() {
                "EXTERNAL_ISSUER_RESTRICTION_ASSUMPTION_FAILURE"
            } else {
                match workflow {
                    Workflow::WithdrawalRequired => "ETH_CREDIT_UNPAID_WITHDRAWAL_REQUIRED",
                    Workflow::Completed => "BOTH_CLAIMS_AT_ASSURANCE",
                    Workflow::Refunded => "BOTH_REFUNDS_AT_ASSURANCE",
                    Workflow::MixedOutcome => "ASSUMPTION_FAILURE_MIXED_OUTCOME",
                    Workflow::Cancelled => "CANCELLED_UNFUNDED_TOMBSTONE",
                    Workflow::Attention => "INDEPENDENT_RECONCILIATION_REQUIRED",
                    Workflow::MonitoringRecovery => "EXPOSURE_MONITORING_REQUIRED",
                    Workflow::CecRefundedExternalUnfunded => {
                        "CEC_REFUND_AT_ASSURANCE_EXTERNAL_UNFUNDED_OBSERVATION"
                    }
                    Workflow::AwaitingFunding => "AWAITING_CEC_FIRST_FUNDING",
                    Workflow::ActionNeeded => "RECOMPUTE_GATES_BEFORE_ACTION",
                    Workflow::Confirming => "AWAITING_COUNTERPARTY_OR_ASSURANCE",
                }
            }
            .into(),
            cec_gross: r.quote.terms.cec_gross,
            cec_min_receive: r.quote.terms.cec_min_receive,
            external_gross: r.quote.terms.external_gross,
            external_min_receive: r.quote.terms.external_min_receive,
        })
    }
    pub fn list(&self) -> Result<Vec<Status>> {
        self.state.records.keys().map(|h| self.status(*h)).collect()
    }
    /// Retains the complete record/tombstone. No funding intent (even before
    /// its outbox exists) may have escaped. Does not alter wallet reservations.
    pub fn cancel_unfunded(
        &mut self,
        expected: u64,
        swap: Hash,
        adapter: &mut impl ChainAdapter,
    ) -> Result<Status> {
        if self.public_policy.is_some() {
            return Err(Error::ProductionDisabled);
        }
        self.journal.check_current()?;
        let r = self.state.records.get(&swap).ok_or(Error::Unknown)?;
        if r.cancelled {
            return self.status(swap);
        }
        self.check_version(expected)?;
        self.adapter_matches(&r.quote.terms, adapter)?;
        if r.disclosure != DisclosureState::Private
            || !r.outbox.is_empty()
            || self
                .state
                .intents
                .values()
                .any(|i| i.swap == swap && i.action.is_some())
        {
            return Err(Error::State);
        }
        let o = adapter.observe(&r.quote.terms)?;
        validate_observation(&r.quote.terms, &r.branches, &o)?;
        freshness_gate(&r.quote.terms, &o)?;
        if o.cec != LegState::Unfunded
            || o.external != LegState::Unfunded
            || o.public_disclosure.is_some()
            || !o.assumption_failures.is_empty()
        {
            return Err(Error::State);
        }
        let mut next = self.state.clone();
        let r = next.records.get_mut(&swap).ok_or(Error::Unknown)?;
        install_observation(r, o)?;
        r.cancelled = true;
        r.events.push("CANCELLED_UNFUNDED_TOMBSTONE".into());
        self.commit(next)?;
        self.status(swap)
    }
    pub fn reconcile(
        &mut self,
        expected: u64,
        swap: Hash,
        adapter: &mut impl ChainAdapter,
    ) -> Result<Status> {
        if self.public_policy.is_some() {
            return self.reconcile_public(expected, swap, adapter);
        }
        self.check_version(expected)?;
        let r = self.state.records.get(&swap).ok_or(Error::Unknown)?;
        self.adapter_matches(&r.quote.terms, adapter)?;
        let o = adapter.observe(&r.quote.terms)?;
        validate_observation(&r.quote.terms, &r.branches, &o)?;
        let mut next = self.state.clone();
        install_observation(next.records.get_mut(&swap).ok_or(Error::Unknown)?, o)?;
        self.commit(next)?;
        self.status(swap)
    }
    pub fn execute(
        &mut self,
        expected: u64,
        intent: Hash,
        swap: Hash,
        action: Action,
        signer: &SignerRef,
        adapter: &mut impl ChainAdapter,
        signers: &mut impl SignerProvider,
    ) -> Result<Receipt> {
        self.execute_inner(
            expected, intent, swap, action, signer, adapter, signers, None,
        )
    }
    /// Fee replacement is a new idempotent intent linked to an exact preceding
    /// payload; it never silently changes the bytes of an existing retry.
    pub fn replace(
        &mut self,
        expected: u64,
        intent: Hash,
        swap: Hash,
        previous: Hash,
        new_fee: u128,
        signer: &SignerRef,
        adapter: &mut impl ChainAdapter,
        signers: &mut impl SignerProvider,
    ) -> Result<Receipt> {
        let r = self.state.records.get(&swap).ok_or(Error::Unknown)?;
        let old = r
            .outbox
            .iter()
            .find(|o| o.effect.payload_digest == previous)
            .ok_or(Error::Unknown)?;
        if new_fee <= old.effect.fee || new_fee > fee_for(&r.quote.terms, old.effect.action) {
            return Err(Error::Fee);
        }
        self.execute_inner(
            expected,
            intent,
            swap,
            old.effect.action,
            signer,
            adapter,
            signers,
            Some((previous, new_fee)),
        )
    }
    fn execute_inner(
        &mut self,
        expected: u64,
        intent: Hash,
        swap: Hash,
        action: Action,
        signer: &SignerRef,
        adapter: &mut impl ChainAdapter,
        signers: &mut impl SignerProvider,
        replacement: Option<(Hash, u128)>,
    ) -> Result<Receipt> {
        if self.public_policy.is_some() {
            return self.execute_public_inner(
                expected,
                intent,
                swap,
                action,
                signer,
                adapter,
                signers,
                replacement,
            );
        }
        let mut request = b"CEC-SWAP-EFFECT-INTENT-v1\0".to_vec();
        request.extend(swap);
        request.push(action.tag());
        if let Action::WithdrawExternal { destination } = action {
            request.extend(destination);
        }
        signer_bytes(&mut request, signer);
        if let Some((previous, fee)) = replacement {
            request.extend(previous);
            request.extend(fee.to_be_bytes());
        }
        let digest = hash(&request);
        let retry = self.check_intent(intent, digest)?.is_some();
        let recovering = replacement.is_some() || retry;
        let r = self.state.records.get(&swap).ok_or(Error::Unknown)?;
        if replacement.is_none()
            && !action.is_withdrawal()
            && r.outbox
                .iter()
                .any(|o| o.effect.action == action && o.intent != intent)
        {
            return Err(Error::Intent);
        }
        if let Some((previous, _)) = replacement
            && !retry
            && r.outbox
                .iter()
                .rev()
                .find(|o| o.effect.action == action)
                .map(|o| o.effect.payload_digest)
                != Some(previous)
        {
            return Err(Error::Intent);
        }
        if !matches!(r.quote.terms.external, ExternalNetwork::EthereumEth { .. })
            && let Some(out) = r.outbox.iter().find(|o| o.intent == intent)
            && let Some(receipt) = &out.receipt
        {
            return Ok(receipt.clone());
        }
        // Intent retry with already-durable outbox may use an older caller CAS.
        // Its actual writer head and all safety gates still must be current.
        if !retry {
            self.check_version(expected)?;
        } else {
            self.journal.check_current()?;
        }
        self.adapter_matches(&r.quote.terms, adapter)?;
        if !r.signers.contains(signer) {
            return Err(Error::Signer);
        }
        let scheme = match action {
            Action::FundCec | Action::ClaimCec | Action::RefundCec => SignerScheme::CecNative,
            _ => match r.quote.terms.external {
                ExternalNetwork::Bitcoin { .. } => SignerScheme::BitcoinP2wshV1,
                ExternalNetwork::BaseUsdc { .. } | ExternalNetwork::EthereumEth { .. } => {
                    SignerScheme::EvmTransaction
                }
            },
        };
        if signer.scheme != scheme {
            return Err(Error::Signer);
        }
        let observation = adapter.observe(&r.quote.terms)?;
        validate_observation(&r.quote.terms, &r.branches, &observation)?;
        let mut next = self.state.clone();
        let r = next.records.get_mut(&swap).ok_or(Error::Unknown)?;
        install_observation(r, observation)?;
        if action.is_withdrawal()
            && replacement.is_none()
            && !retry
            && r.outbox.iter().any(|out| out.effect.action.is_withdrawal())
            && !withdrawal_retryable(r, action)
        {
            return Err(Error::Intent);
        }
        if retry && let Some(receipt) = confirm_retained_effect(r, intent, action, signer, adapter)?
        {
            self.commit(next)?;
            return Ok(receipt);
        }
        // Historical confirmation never requires an available signer or fresh
        // funding authority. Every operation which could still create an effect
        // continues through the original capability, reserve and safety gates.
        let cap = signers.capabilities(signer)?;
        if cap.reference != *signer || !cap.supports(action) {
            return Err(Error::Signer);
        }
        let required_fee = fee_for(&r.quote.terms, action);
        let delivery_reserve =
            if matches!(r.quote.terms.external, ExternalNetwork::EthereumEth { .. })
                && matches!(action, Action::ClaimExternal | Action::RefundExternal)
            {
                r.quote.terms.fees.external_withdrawal_max
            } else {
                0
            };
        let required_reserve = required_fee
            .checked_add(delivery_reserve)
            .ok_or(Error::Fee)?;
        if cap.max_fee < required_fee || cap.available_fee_reserve < required_reserve {
            return Err(Error::Fee);
        }
        if matches!(action, Action::FundCec | Action::FundExternal) {
            validate_recovery_signers(r, signers)?;
        }
        effect_gates(r, action, recovering)?;
        if !retry {
            if next.intents.len() >= MAX_INTENTS {
                return Err(Error::Limit);
            }
            next.intents.insert(
                intent,
                Intent {
                    digest,
                    swap,
                    action: Some(action),
                },
            );
        }
        let r = next.records.get_mut(&swap).ok_or(Error::Unknown)?;
        if action.carries_secret() && r.disclosure == DisclosureState::Private {
            r.disclosure = DisclosureState::PossibleExposure;
        }
        r.events.push(
            if action.carries_secret() {
                "SECRET_EXPOSURE_INTENT"
            } else {
                "EFFECT_INTENT"
            }
            .into(),
        );
        // The secret may cross a remote signer boundary in prepare. This commit
        // therefore precedes prepare, not merely the final RPC submission.
        #[cfg(feature = "local-fault-tests")]
        {
            crate::local_fault::checkpoint("intent-before", Some(action))?;
            if action == Action::ClaimExternal {
                crate::local_fault::checkpoint("exposure-before", Some(action))?;
            }
        }
        self.commit(next)?;
        #[cfg(feature = "local-fault-tests")]
        {
            crate::local_fault::checkpoint("intent-after", Some(action))?;
            if action == Action::ClaimExternal {
                crate::local_fault::checkpoint("exposure-after", Some(action))?;
            }
        }
        if !self.state.records[&swap]
            .outbox
            .iter()
            .any(|o| o.intent == intent)
        {
            let r = &self.state.records[&swap];
            // The durable exposure write itself may take long enough to cross
            // the cutoff. Check again before a potentially remote prepare.
            let fresh = adapter.observe(&r.quote.terms)?;
            validate_observation(&r.quote.terms, &r.branches, &fresh)?;
            let mut current = r.clone();
            install_observation(&mut current, fresh)?;
            effect_gates(&current, action, recovering)?;
            let permit = if action.carries_secret() {
                Some(self.permit(&current, swap, intent, action)?)
            } else {
                None
            };
            let funding_permit = if matches!(action, Action::FundCec | Action::FundExternal) {
                Some(self.funding_permit(&current, swap, intent, action)?)
            } else {
                None
            };
            let effect = if let Some((previous, fee)) = replacement {
                let old = r
                    .outbox
                    .iter()
                    .find(|o| o.effect.payload_digest == previous)
                    .ok_or(Error::Unknown)?;
                let effect = if let Some(p) = &funding_permit {
                    p.check_funding_time()?;
                    adapter.prepare_replacement_with_funding_guard(
                        &r.quote.terms,
                        &old.effect,
                        fee,
                        intent,
                        signer,
                        p,
                    )?
                } else {
                    adapter.prepare_replacement(
                        &r.quote.terms,
                        &old.effect,
                        fee,
                        intent,
                        signer,
                        permit.as_ref(),
                    )?
                };
                if effect.replacement_of != Some(previous) || effect.fee != fee {
                    return Err(Error::Adapter);
                }
                if effect.payload_digest == previous {
                    return Err(Error::Adapter);
                }
                effect
            } else if let Some(p) = &funding_permit {
                p.check_funding_time()?;
                adapter.prepare_with_funding_guard(&r.quote.terms, action, intent, signer, p)?
            } else {
                adapter.prepare(&r.quote.terms, action, intent, signer, permit.as_ref())?
            };
            validate_effect(&r.quote.terms, action, signer, &effect)?;
            adapter.validate_effect(&r.quote.terms, &effect)?;
            let mut next = self.state.clone();
            let r = next.records.get_mut(&swap).ok_or(Error::Unknown)?;
            if r.outbox.len() >= 128 {
                return Err(Error::Limit);
            }
            r.outbox.push(Outbox {
                intent,
                effect,
                receipt: None,
            });
            r.events.push("EXACT_OUTBOX_DURABLE".into());
            self.commit(next)?;
        }
        // Reobserve immediately before submitting: proving/signing/fsync may
        // have consumed the remaining first-disclosure budget.
        let r = &self.state.records[&swap];
        let o = adapter.observe(&r.quote.terms)?;
        validate_observation(&r.quote.terms, &r.branches, &o)?;
        let mut next = self.state.clone();
        let r = next.records.get_mut(&swap).ok_or(Error::Unknown)?;
        install_observation(r, o)?;
        if let Some(receipt) = confirm_retained_effect(r, intent, action, signer, adapter)? {
            self.commit(next)?;
            return Ok(receipt);
        }
        effect_gates(r, action, recovering)?;
        self.commit(next)?;
        let r = &self.state.records[&swap];
        // Final durable observation update may also consume time. This last
        // secret-free observation is checked without another fsync cycle.
        let fresh = adapter.observe(&r.quote.terms)?;
        validate_observation(&r.quote.terms, &r.branches, &fresh)?;
        let mut current = r.clone();
        install_observation(&mut current, fresh)?;
        if let Some(receipt) =
            confirm_retained_effect(&mut current, intent, action, signer, adapter)?
        {
            let mut next = self.state.clone();
            next.records.insert(swap, current);
            self.commit(next)?;
            return Ok(receipt);
        }
        effect_gates(&current, action, recovering)?;
        let out = r
            .outbox
            .iter()
            .find(|o| o.intent == intent)
            .ok_or(Error::State)?;
        adapter.validate_effect(&r.quote.terms, &out.effect)?;
        let permit = if action.carries_secret() {
            Some(self.permit(&current, swap, intent, action)?)
        } else {
            None
        };
        if let Some(p) = &permit {
            p.check_disclosure_time()?;
        }
        let receipt = if matches!(action, Action::FundCec | Action::FundExternal) {
            let p = self.funding_permit(&current, swap, intent, action)?;
            p.check_funding_time()?;
            adapter.submit_with_funding_guard(&out.effect, &p)?
        } else {
            adapter.submit(&out.effect, permit.as_ref())?
        };
        if receipt.payload_digest != out.effect.payload_digest
            || receipt.locator.is_empty()
            || receipt.locator.len() > 512
        {
            return Err(Error::Adapter);
        }
        let mut next = self.state.clone();
        let r = next.records.get_mut(&swap).ok_or(Error::Unknown)?;
        r.outbox
            .iter_mut()
            .find(|o| o.intent == intent)
            .ok_or(Error::State)?
            .receipt = Some(receipt.clone());
        r.events.push("EFFECT_SUBMITTED_MONITORING".into());
        self.commit(next)?;
        Ok(receipt)
    }
    pub fn export_recovery(&self, path: &Path) -> Result<()> {
        self.journal.export(path, &encode(&self.state)?)
    }
    pub fn export_watch_only(&self, path: &Path, recipient: &age::x25519::Recipient) -> Result<()> {
        let records = self
            .state
            .records
            .iter()
            .map(|(id, r)| {
                Ok(WatchOnlyRecord {
                    quote: r.quote.clone(),
                    branches: r.branches.clone(),
                    status: self.status(*id)?,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let snapshot = WatchOnlySnapshot {
            schema: self.state.schema,
            kind: if self.state.schema == 1 {
                "CEC-SWAP-WATCH-ONLY-v1"
            } else {
                "CEC-SWAP-WATCH-ONLY-v2"
            }
            .into(),
            records,
        };
        let raw = Zeroizing::new(serde_json::to_vec(&snapshot).map_err(|_| Error::Limit)?);
        self.journal.export_to(path, &raw, recipient)
    }
    pub fn import_recovery(
        directory: &Path,
        keyring: &Path,
        source_keyring: &Path,
        archive: &Path,
        policy: LocalPolicy,
    ) -> Result<Self> {
        policy.validate()?;
        let raw = EncryptedJournal::read_archive(source_keyring, archive)?;
        let mut state = decode(&raw)?;
        // Decryption cannot authenticate freshness versus later history. Keep
        // exact outboxes/secrets/signer refs; disable all new funding; retries
        // with a secret still require first-disclosure gates after fresh scan.
        for r in state.records.values_mut() {
            r.disclosure = DisclosureState::RestoreUncertain;
            r.public_evidence = None;
            r.observation = None;
            r.events.push("RESTORE_DISCLOSURE_UNCERTAIN".into());
        }
        let candidate = encode(&state)?;
        let journal = EncryptedJournal::create(directory, keyring, &candidate)?;
        let engine = Self {
            journal: EngineJournal::Local(journal),
            state,
            policy,
            public_policy: None,
            public_eth_resume_ready: false,
            public_financial_facts: BTreeMap::new(),
        };
        engine.validate_state()?;
        Ok(engine)
    }
    fn validate_state(&self) -> Result<()> {
        if !matches!(self.state.schema, 1 | 2)
            || self.state.records.len() > MAX_SWAPS
            || self.state.intents.len() > MAX_INTENTS
        {
            return Err(Error::Limit);
        }
        for (id, r) in &self.state.records {
            if r.quote.verify()? != *id
                || r.private_commitment != r.quote.terms.private_commitment(&r.salt)?
            {
                return Err(Error::Rollback);
            }
            if r.quote.terms.schema != self.state.schema {
                return Err(Error::Rollback);
            }
            if let Some(policy) = &self.public_policy {
                policy.accepts(&r.quote.terms)?;
            } else {
                self.policy.accepts(&r.quote.terms)?;
            }
            r.branches.validate()?;
            validate_assumption_failures(&r.quote.terms, &r.assumption_failures)?;
            validate_signer_refs(&r.signers)?;
            if let Some(s) = &r.secret
                && s.hashlock() != r.quote.terms.hashlock
            {
                return Err(Error::Rollback);
            }
            if r.role == Role::CecContributor && r.secret.is_none() {
                return Err(Error::Rollback);
            }
            if r.events.len() > MAX_INTENTS * 8 || r.outbox.len() > 128 {
                return Err(Error::Limit);
            }
            for o in &r.outbox {
                validate_effect(&r.quote.terms, o.effect.action, &o.effect.signer, &o.effect)?;
            }
        }
        Ok(())
    }
    fn accept_public(
        &mut self,
        expected: u64,
        intent: Hash,
        quote: SignedAgreement,
        role: Role,
        secret: Option<Secret>,
        salt: Secret,
        branches: BranchArtifacts,
        signers: Vec<SignerRef>,
        adapter: &mut impl ChainAdapter,
    ) -> Result<Hash> {
        let swap = quote.verify()?;
        self.require_public_signing_history(Action::FundCec, false)?;
        self.public_policy
            .as_ref()
            .ok_or(Error::ProductionDisabled)?
            .accepts(&quote.terms)?;
        branches.validate()?;
        validate_signer_refs(&signers)?;
        self.adapter_matches(&quote.terms, adapter)?;
        let EngineJournal::Public(j) = &self.journal else {
            return Err(Error::State);
        };
        let address: [u8; 20] = match role {
            Role::CecContributor => quote.terms.external_claim_destination.as_slice(),
            Role::ExternalContributor => quote.terms.external_refund_destination.as_slice(),
        }
        .try_into()
        .map_err(|_| Error::Terms)?;
        let budget = j.budget();
        budget.check_identity(public_policy::CHAIN_ID, address, swap)?;
        if budget.policy_version()? != public_policy::PolicyVersion::from_agreement(&quote.terms)? {
            return Err(Error::Terms);
        }
        adapter.refresh_public_exposure_census(&quote.terms, &budget)?;
        self.require_public_exposure_capacity()?;
        if (role == Role::CecContributor
            && secret.as_ref().map(Secret::hashlock) != Some(quote.terms.hashlock))
            || (role == Role::ExternalContributor && secret.is_some())
        {
            return Err(Error::Terms);
        }
        let commitment = quote.terms.private_commitment(&salt)?;
        let mut request = b"CEC-ETH-PUBLIC-ACCEPT-INTENT-v1\0".to_vec();
        request.extend(swap);
        request.push(role as u8);
        request.extend(commitment);
        request.extend(hash(&branches.lock));
        for h in branches.hashes() {
            request.extend(h);
        }
        for signer in &signers {
            signer_bytes(&mut request, signer);
        }
        let digest = hash(&request);
        if self.check_intent(intent, digest)?.is_some() {
            return Ok(swap);
        }
        self.check_version(expected)?;
        if !self.state.records.is_empty() || self.state.intents.len() >= MAX_INTENTS {
            return Err(Error::Limit);
        }
        adapter.validate_artifacts(&quote.terms, &branches.claim, &branches.refund)?;
        adapter.validate_lock(&quote.terms, &branches.lock)?;
        let o = adapter.observe_public(&quote.terms)?;
        o.validate(&quote.terms)?;
        // Admission is bilateral regardless of the role opening its journal.
        public_policy::authorize(
            self.public_policy
                .as_ref()
                .ok_or(Error::ProductionDisabled)?,
            &quote.terms,
            Role::CecContributor,
            Action::FundCec,
            &o,
            false,
        )?;
        if o.public_disclosure.is_some() {
            return Err(Error::State);
        }
        let mut r = Record {
            quote,
            role,
            secret,
            salt,
            private_commitment: commitment,
            branches,
            signers,
            disclosure: DisclosureState::Private,
            public_evidence: None,
            assumption_failures: vec![],
            observation: None,
            public_observation: None,
            public_terminal_proof: None,
            public_projection: None,
            outbox: vec![],
            events: vec!["PUBLIC_AGREEMENT_ACCEPTED".into()],
            cancelled: false,
        };
        let EngineJournal::Public(j) = &self.journal else {
            return Err(Error::State);
        };
        r.public_projection = Some(PublicProjection {
            baseline: j.budget().usage()?,
            started: o.safety_now()?,
            horizon_end: r
                .quote
                .terms
                .cec_expiry
                .checked_add(86400)
                .ok_or(Error::Deadline)?,
        });
        install_public_observation(&mut r, o)?;
        let mut next = self.state.clone();
        next.records.insert(swap, r);
        next.intents.insert(
            intent,
            Intent {
                digest,
                swap,
                action: None,
            },
        );
        self.commit(next)?;
        Ok(swap)
    }
    /// Commit independently fetched bytes before asking another chain observer.
    fn persist_public_disclosure(
        &mut self,
        swap: Hash,
        adapter: &mut impl ChainAdapter,
    ) -> Result<()> {
        let r = self.state.records.get(&swap).ok_or(Error::Unknown)?;
        if let Some(p) = adapter.collect_public_disclosure(&r.quote.terms)? {
            public_policy::validate_public_disclosure(&r.quote.terms, &p)?;
            if r.public_evidence == Some(p.evidence_digest) {
                return Ok(());
            }
            let mut next = self.state.clone();
            let r = next.records.get_mut(&swap).ok_or(Error::Unknown)?;
            r.secret = Some(p.secret.clone());
            r.disclosure = DisclosureState::ObservedPublic;
            r.public_evidence = Some(p.evidence_digest);
            if let Some(o) = &mut r.public_observation {
                o.public_disclosure = Some(p);
            }
            r.events
                .push("INDEPENDENT_PUBLIC_DISCLOSURE_DURABLE".into());
            self.commit(next)?;
        }
        Ok(())
    }
    /// An exact protective command can retain its required headers after the
    /// routine partition is full. Historical events or a completed payment
    /// never turn ordinary observations into recovery writes.
    fn observe_public_operation(
        &self,
        swap: Hash,
        action: Action,
        intent: Hash,
        adapter: &mut impl ChainAdapter,
    ) -> Result<PublicObservation> {
        let r = self.state.records.get(&swap).ok_or(Error::Unknown)?;
        let now = r
            .public_observation
            .as_ref()
            .ok_or(Error::Stale)?
            .safety_now()?;
        let mut protective = self.public_recovery_storage_eligible(swap, action, intent, now)?;
        let mut routine = None;
        if !protective {
            let observed = adapter.observe_public(&r.quote.terms)?;
            protective = self.public_recovery_storage_eligible(
                swap,
                action,
                intent,
                observed.safety_now()?,
            )?;
            routine = Some(observed);
        }
        if protective {
            let budget = match &self.journal {
                EngineJournal::Public(j) => j.budget(),
                _ => return Err(Error::ProductionDisabled),
            };
            let permit = RecoveryObservationPermit::new(&r.quote.terms, action, intent, budget)?;
            adapter.observe_public_for_recovery(&r.quote.terms, &permit)
        } else {
            routine.ok_or(Error::Stale)
        }
    }
    pub(crate) fn public_recovery_storage_eligible(
        &self,
        swap: Hash,
        action: Action,
        _intent: Hash,
        now: u64,
    ) -> Result<bool> {
        self.journal.check_current()?;
        let r = self.state.records.get(&swap).ok_or(Error::Unknown)?;
        if r.public_terminal_proof
            .as_ref()
            .is_some_and(|proof| proof.eth_paid || proof.account_closed)
        {
            return Ok(false);
        }
        let retained_external = self.public_recovery_storage_external(swap)?;
        let external = retained_external.as_ref();
        let resolved_funding = self.public_financial_facts.get(&swap).is_some_and(|facts| {
            facts.seen[1].iter().any(|fact| {
                matches!(
                    fact,
                    LegState::WithdrawalCredit { .. }
                        | LegState::Claimed { .. }
                        | LegState::Refunded { .. }
                )
            })
        });
        let paid_history = self.public_financial_facts.get(&swap).is_some_and(|facts| {
            facts.seen[1]
                .iter()
                .any(|fact| matches!(fact, LegState::Claimed { .. } | LegState::Refunded { .. }))
        });
        let unresolved_funding = !resolved_funding
            && matches!(external, Some(LegState::Funded(f)) if f.assurance.accepted());
        Ok(match action {
            Action::RefundExternal => {
                r.role == Role::ExternalContributor
                    && unresolved_funding
                    && now >= r.quote.terms.external_expiry
            }
            Action::ClaimExternal => {
                r.role == Role::CecContributor
                    && unresolved_funding
                    && r.public_evidence.is_some()
                    && now < r.quote.terms.external_expiry
            }
            Action::WithdrawExternal { destination } => {
                destination != [0; 20]
                    && !paid_history
                    && !r.public_terminal_proof.as_ref().is_some_and(|p| p.eth_paid)
                    && matches!(external, Some(LegState::WithdrawalCredit { assurance, beneficiary, amount, .. })
                    if assurance.accepted() && *amount == r.quote.terms.external_gross
                    && beneficiary.as_slice() == if r.role == Role::CecContributor {
                        r.quote.terms.external_claim_destination.as_slice()
                    } else { r.quote.terms.external_refund_destination.as_slice() })
            }
            _ => false,
        })
    }
    pub(crate) fn public_recovery_storage_external(&self, swap: Hash) -> Result<Option<LegState>> {
        let r = self.state.records.get(&swap).ok_or(Error::Unknown)?;
        let external = r.observation.as_ref().map(|o| &o.external);
        let external = if matches!(
            external,
            Some(
                LegState::Unknown
                    | LegState::Preparing
                    | LegState::FundingPending { .. }
                    | LegState::ClaimPending { .. }
                    | LegState::RefundPending { .. }
                    | LegState::Attention
            )
        ) {
            self.public_financial_facts
                .get(&swap)
                .and_then(|facts| facts.latest[1].as_ref())
                .or(external)
        } else {
            external
        };
        Ok(external.cloned())
    }
    pub(crate) fn reconcile_public_recovery(
        &mut self,
        swap: Hash,
        action: Action,
        intent: Hash,
        now: u64,
        adapter: &mut impl ChainAdapter,
    ) -> Result<()> {
        if !self.public_recovery_storage_eligible(swap, action, intent, now)? {
            return Err(Error::State);
        }
        let r = self.state.records.get(&swap).ok_or(Error::Unknown)?;
        self.adapter_matches(&r.quote.terms, adapter)?;
        self.require_public_signing_history(action, r.public_evidence.is_some())?;
        self.persist_public_disclosure(swap, adapter)?;
        let o = self.observe_public_operation(swap, action, intent, adapter)?;
        let class = if o
            .eth
            .as_ref()
            .is_some_and(|e| e.coherent && e.exact_identity && e.extends_retained_finalized)
        {
            WriteClass::EssentialRecovery
        } else {
            WriteClass::Routine
        };
        self.refresh_public_projection(swap, o.safety_now()?)?;
        let mut next = self.state.clone();
        install_public_observation(next.records.get_mut(&swap).ok_or(Error::Unknown)?, o)?;
        self.commit_public_refresh(next, swap, class, "EXACT_RECOVERY_OBSERVATION_ACQUISITION")
    }
    fn observe_public_retirement(
        &self,
        swap: Hash,
        action: Action,
        original_intent: Hash,
        adapter: &mut impl ChainAdapter,
    ) -> Result<PublicObservation> {
        self.observe_public_retained_nonce(swap, action, original_intent, false, adapter)
            .map(|(observation, _)| observation)
    }
    fn observe_public_retained_nonce(
        &self,
        swap: Hash,
        action: Action,
        original_intent: Hash,
        replacement: bool,
        adapter: &mut impl ChainAdapter,
    ) -> Result<(PublicObservation, bool)> {
        // The caller has independently recovered this exact intent's retained
        // nonce from the adapter before reaching this storage boundary.
        let original = self
            .state
            .intents
            .get(&original_intent)
            .ok_or(Error::Intent)?;
        if original.swap != swap || original.action != Some(action) {
            return Err(Error::Intent);
        }
        let r = self.state.records.get(&swap).ok_or(Error::Unknown)?;
        let unresolved = adapter
            .retained_recovery_observation_intent(&r.quote.terms, original_intent)?
            == Some(action);
        let mut ordinary = None;
        let mut now = r
            .public_observation
            .as_ref()
            .ok_or(Error::Stale)?
            .safety_now()?;
        let eligible = |now| {
            unresolved
                && match action {
                    Action::FundExternal => !replacement && now >= r.quote.terms.external_expiry,
                    Action::ClaimExternal => {
                        r.public_evidence.is_some()
                            && (!replacement || now < r.quote.terms.external_expiry)
                    }
                    Action::RefundExternal => !replacement || now >= r.quote.terms.external_expiry,
                    Action::WithdrawExternal { .. } => true,
                    _ => false,
                }
        };
        if !eligible(now) {
            let observed = adapter.observe_public(&r.quote.terms)?;
            now = observed.safety_now()?;
            ordinary = Some(observed);
        }
        if !eligible(now) {
            return ordinary
                .map(|observation| (observation, false))
                .ok_or(Error::Stale);
        }
        let EngineJournal::Public(j) = &self.journal else {
            return Err(Error::ProductionDisabled);
        };
        let permit =
            RecoveryObservationPermit::new(&r.quote.terms, action, original_intent, j.budget())?;
        adapter
            .observe_public_for_recovery(&r.quote.terms, &permit)
            .map(|observation| (observation, true))
    }
    pub(crate) fn reconcile_public_retirement_recovery(
        &mut self,
        swap: Hash,
        original_intent: Hash,
        adapter: &mut impl ChainAdapter,
    ) -> Result<()> {
        self.reconcile_public_retained_nonce_recovery(swap, original_intent, false, adapter)
    }
    pub(crate) fn reconcile_public_replacement_recovery(
        &mut self,
        swap: Hash,
        original_intent: Hash,
        adapter: &mut impl ChainAdapter,
    ) -> Result<()> {
        self.reconcile_public_retained_nonce_recovery(swap, original_intent, true, adapter)
    }
    fn reconcile_public_retained_nonce_recovery(
        &mut self,
        swap: Hash,
        original_intent: Hash,
        replacement: bool,
        adapter: &mut impl ChainAdapter,
    ) -> Result<()> {
        self.journal.check_current()?;
        let original = self
            .state
            .intents
            .get(&original_intent)
            .ok_or(Error::Intent)?;
        if original.swap != swap {
            return Err(Error::Intent);
        }
        let action = original.action.ok_or(Error::Intent)?;
        let r = self.state.records.get(&swap).ok_or(Error::Unknown)?;
        self.adapter_matches(&r.quote.terms, adapter)?;
        self.require_public_signing_history(action, r.public_evidence.is_some())?;
        let out = r
            .outbox
            .iter()
            .find(|o| o.intent == original_intent)
            .ok_or(Error::Intent)?;
        validate_effect(&r.quote.terms, action, &out.effect.signer, &out.effect)?;
        adapter.validate_effect(&r.quote.terms, &out.effect)?;
        adapter.retained_public_nonce(&out.effect)?;
        self.persist_public_disclosure(swap, adapter)?;
        let (observed, acquired) = self.observe_public_retained_nonce(
            swap,
            action,
            original_intent,
            replacement,
            adapter,
        )?;
        let class = if acquired
            && observed
                .eth
                .as_ref()
                .is_some_and(|e| e.coherent && e.exact_identity && e.extends_retained_finalized)
        {
            WriteClass::EssentialRecovery
        } else {
            WriteClass::Routine
        };
        self.refresh_public_projection(swap, observed.safety_now()?)?;
        let mut next = self.state.clone();
        install_public_observation(next.records.get_mut(&swap).ok_or(Error::Unknown)?, observed)?;
        self.commit_public_refresh(
            next,
            swap,
            class,
            "EXACT_RETAINED_NONCE_OBSERVATION_ACQUISITION",
        )
    }
    fn reconcile_public(
        &mut self,
        expected: u64,
        swap: Hash,
        adapter: &mut impl ChainAdapter,
    ) -> Result<Status> {
        self.check_version(expected)?;
        let r = self.state.records.get(&swap).ok_or(Error::Unknown)?;
        self.adapter_matches(&r.quote.terms, adapter)?;
        self.persist_public_disclosure(swap, adapter)?;
        let o = adapter.observe_public(&self.state.records[&swap].quote.terms)?;
        self.refresh_public_projection(swap, o.safety_now()?)?;
        let mut next = self.state.clone();
        install_public_observation(
            next.records.get_mut(&swap).ok_or(Error::Unknown)?,
            o.clone(),
        )?;
        let r = next.records.get_mut(&swap).ok_or(Error::Unknown)?;
        let mut reconciled_effect = false;
        for out in &mut r.outbox {
            if out.receipt.is_none() {
                if let Some(receipt) = adapter.confirmed_public_effect(
                    &r.quote.terms,
                    &out.effect,
                    r.public_observation.as_ref().ok_or(Error::Stale)?,
                )? {
                    if receipt.payload_digest != out.effect.payload_digest
                        || receipt.locator.is_empty()
                        || receipt.locator.len() > 512
                    {
                        return Err(Error::Adapter);
                    }
                    out.receipt = Some(receipt);
                    reconciled_effect = true;
                }
            }
        }
        if reconciled_effect {
            self.commit(next)?;
        } else {
            self.commit_public_refresh(
                next,
                swap,
                WriteClass::Routine,
                "PUBLIC_OBSERVATION_UPDATE",
            )?;
        }
        self.status(swap)
    }
    /// A changing observation or identical ACK does not create a new financial
    /// snapshot. Only actual monetary/disclosure/terminal-proof transitions do.
    fn commit_public_refresh(
        &mut self,
        mut next: State,
        swap: Hash,
        class: WriteClass,
        audit: &str,
    ) -> Result<()> {
        let monetary =
            next.records
                .get(&swap)
                .and_then(|r| r.observation.as_ref())
                .is_some_and(|observation| {
                    [&observation.cec, &observation.external]
                        .into_iter()
                        .enumerate()
                        .any(|(index, leg)| {
                            authenticated_financial_fact(leg)
                                && !self.public_financial_facts.get(&swap).is_some_and(|facts| {
                                    !new_financial_fact(leg, &facts.seen[index])
                                })
                        })
                });
        let previous_record = self.state.records.get(&swap).ok_or(Error::Unknown)?;
        let next_record = next.records.get(&swap).ok_or(Error::Unknown)?;
        let old_proof = previous_record
            .public_terminal_proof
            .clone()
            .unwrap_or_default();
        let new_proof = next_record
            .public_terminal_proof
            .clone()
            .unwrap_or_default();
        let proof_promotion = new_proof.eth_paid && !old_proof.eth_paid
            || new_proof.account_closed && !old_proof.account_closed
            || new_proof.cec_spendable && !old_proof.cec_spendable
            || new_proof.scan_complete && !old_proof.scan_complete;
        let essential_change = previous_record.public_evidence != next_record.public_evidence
            || previous_record.disclosure != next_record.disclosure
            || proof_promotion;
        if monetary || essential_change {
            self.commit(next)?;
            return Ok(());
        }
        let delta = PublicObservationDelta {
            swap,
            observation: next
                .records
                .get(&swap)
                .and_then(|r| r.public_observation.clone())
                .ok_or(Error::Stale)?,
        };
        let bytes = Zeroizing::new(serde_json::to_vec(&delta).map_err(|_| Error::Limit)?);
        for r in next.records.values_mut() {
            r.events.clear();
        }
        let digest = hash(&encode(&next)?);
        let EngineJournal::Public(j) = &mut self.journal else {
            return Err(Error::State);
        };
        let append =
            j.append_observation(j.sequence(), j.state_digest(), &bytes, digest, audit, class);
        let durable = match append {
            Ok(()) => true,
            Err(Error::Limit) if class == WriteClass::Routine => {
                // Coalesce this uncommitted health poll. It consumes no audit
                // or reserved observation slots and cannot admit new exposure.
                // A recovery execution reobserves and commits its exact required
                // evidence with the essential intent before any signing/action.
                let r = next.records.get_mut(&swap).ok_or(Error::Unknown)?;
                if let Some(o) = &mut r.public_observation {
                    o.health.exposure_capacity = false;
                }
                false
            }
            Err(error) => return Err(error),
        };
        if durable {
            retain_public_financial_facts(&mut self.public_financial_facts, &next);
        }
        self.state = next;
        Ok(())
    }
    fn public_permit<'a>(
        &self,
        r: &'a Record,
        intent: Hash,
        action: Action,
        replacement: Option<Hash>,
        retained_preparation: bool,
    ) -> Result<PublicPermit<'a>> {
        let swap = r.quote.terms.digest()?;
        self.require_public_signing_history(action, r.public_evidence.is_some())?;
        self.refresh_public_projection(
            swap,
            r.public_observation
                .as_ref()
                .ok_or(Error::Stale)?
                .safety_now()?,
        )?;
        let retained = self.state.intents.get(&intent).ok_or(Error::Intent)?;
        if retained.swap != swap || retained.action != Some(action) {
            return Err(Error::Intent);
        }
        if matches!(action, Action::FundCec | Action::FundExternal)
            && r.disclosure != DisclosureState::Private
        {
            return Err(Error::State);
        }
        if matches!(action, Action::FundCec | Action::FundExternal)
            || action.carries_secret() && r.public_evidence.is_none()
        {
            self.require_public_exposure_capacity()?;
        }
        let authorization = public_policy::authorize(
            self.public_policy
                .as_ref()
                .ok_or(Error::ProductionDisabled)?,
            &r.quote.terms,
            r.role,
            action,
            &public_execution_observation_owned(
                r,
                intent,
                action,
                replacement,
                retained_preparation,
            )?,
            r.public_evidence.is_some(),
        )?;
        #[cfg(any(test, feature = "local-fault-tests"))]
        let test_now = authorization.safety_now;
        Ok(PublicPermit {
            authorization,
            policy: public_policy::PolicyVersion::from_agreement(&r.quote.terms)?.digest(),
            agreement: swap,
            action,
            destination: public_contract(&r.quote.terms)?,
            intent,
            journal_sequence: self.version(),
            agreement_terms: &r.quote.terms,
            budget: match &self.journal {
                EngineJournal::Public(j) => j.budget(),
                _ => return Err(Error::State),
            },
            projection: {
                let p = r.public_projection.as_ref().ok_or(Error::Rollback)?;
                (p.baseline, p.started, p.horizon_end)
            },
            secret: if action.carries_secret() {
                Some(r.secret.as_ref().ok_or(Error::State)?)
            } else {
                None
            },
            value: if action == Action::FundExternal {
                r.quote.terms.external_gross
            } else {
                0
            },
            issued: std::time::Instant::now(),
            #[cfg(any(test, feature = "local-fault-tests"))]
            test_clock: Some(test_now),
        })
    }
    fn execute_public_inner(
        &mut self,
        expected: u64,
        intent: Hash,
        swap: Hash,
        action: Action,
        signer: &SignerRef,
        adapter: &mut impl ChainAdapter,
        signers: &mut impl SignerProvider,
        replacement: Option<(Hash, u128)>,
    ) -> Result<Receipt> {
        let mut request = b"CEC-ETH-PUBLIC-EFFECT-INTENT-v1\0".to_vec();
        request.extend(swap);
        request.push(action.tag());
        if let Action::WithdrawExternal { destination } = action {
            request.extend(destination);
        }
        signer_bytes(&mut request, signer);
        if let Some((previous, fee)) = replacement {
            request.extend(previous);
            request.extend(fee.to_be_bytes());
        }
        let digest = hash(&request);
        let retry = self.check_intent(intent, digest)?.is_some();
        if !retry {
            self.check_version(expected)?;
        } else {
            self.journal.check_current()?;
        }
        let r = self.state.records.get(&swap).ok_or(Error::Unknown)?;
        self.require_public_signing_history(action, r.public_evidence.is_some())?;
        self.adapter_matches(&r.quote.terms, adapter)?;
        if !r.signers.contains(signer) || r.cancelled {
            return Err(Error::Signer);
        }
        let scheme = match action {
            Action::FundCec | Action::ClaimCec | Action::RefundCec => SignerScheme::CecNative,
            _ => SignerScheme::EvmTransaction,
        };
        if signer.scheme != scheme {
            return Err(Error::Signer);
        }

        if let Some((previous, _)) = replacement {
            if !retry
                && r.outbox
                    .iter()
                    .rev()
                    .find(|x| x.effect.action == action)
                    .map(|x| x.effect.payload_digest)
                    != Some(previous)
            {
                return Err(Error::Intent);
            }
        }
        self.persist_public_disclosure(swap, adapter)?;
        let o = self.observe_public_operation(swap, action, intent, adapter)?;
        self.refresh_public_projection(swap, o.safety_now()?)?;
        let mut next = self.state.clone();
        let r = next.records.get_mut(&swap).ok_or(Error::Unknown)?;
        install_public_observation(r, o)?;
        if !retry && replacement.is_none() {
            let attempts = r
                .outbox
                .iter()
                .filter(|x| x.effect.action == action && x.effect.replacement_of.is_none())
                .count();
            if attempts > 0 {
                if attempts >= 2 {
                    return Err(Error::Limit);
                }
                let current = r
                    .outbox
                    .iter()
                    .rev()
                    .find(|x| x.effect.action == action)
                    .ok_or(Error::Intent)?;
                if !adapter.canonically_failed_public_effect(
                    &r.quote.terms,
                    &current.effect,
                    r.public_observation.as_ref().ok_or(Error::Stale)?,
                )? {
                    return Err(Error::Intent);
                }
            }
        }
        // An ACK is never confirmation. Only the adapter's exact finalized/native
        // result proof can close a retained operation without another body write.
        if let Some(out) = r.outbox.iter_mut().find(|x| x.intent == intent) {
            if let Some(receipt) = adapter.confirmed_public_effect(
                &r.quote.terms,
                &out.effect,
                r.public_observation.as_ref().ok_or(Error::Stale)?,
            )? {
                if receipt.payload_digest != out.effect.payload_digest
                    || receipt.locator.is_empty()
                    || receipt.locator.len() > 512
                {
                    return Err(Error::Adapter);
                }
                out.receipt = Some(receipt.clone());
                self.commit(next)?;
                return Ok(receipt);
            }
        }
        if matches!(action, Action::FundCec | Action::FundExternal)
            && r.disclosure != DisclosureState::Private
        {
            return Err(Error::State);
        }
        if matches!(action, Action::FundCec | Action::FundExternal)
            || action.carries_secret() && r.public_evidence.is_none()
        {
            self.require_public_exposure_capacity()?;
        }
        let cap = signers.capabilities(signer)?;
        let fee = fee_for(&r.quote.terms, action);
        let successor = if matches!(action, Action::ClaimExternal | Action::RefundExternal) {
            r.quote.terms.fees.external_withdrawal_max
        } else {
            0
        };
        let required = fee
            .checked_add(successor)
            .and_then(|x| {
                x.checked_add(if scheme == SignerScheme::EvmTransaction {
                    public_policy::EXTRA_RESERVE
                } else {
                    0
                })
            })
            .ok_or(Error::Fee)?;
        if cap.reference != *signer || !cap.supports(action) {
            return Err(Error::Signer);
        }
        if cap.max_fee < fee || cap.available_fee_reserve < required {
            return Err(Error::Fee);
        }
        if let Some(out) = public_execution_outbox(r, intent, action, replacement.map(|x| x.0))? {
            validate_effect(&r.quote.terms, action, signer, &out.effect)?;
            adapter.validate_effect(&r.quote.terms, &out.effect)?;
        }
        let retained_preparation =
            self.public_retained_preparation(r, intent, action, signer, adapter)?;
        public_policy::authorize(
            self.public_policy
                .as_ref()
                .ok_or(Error::ProductionDisabled)?,
            &r.quote.terms,
            r.role,
            action,
            &public_execution_observation_owned(
                r,
                intent,
                action,
                replacement.map(|x| x.0),
                retained_preparation,
            )?,
            r.public_evidence.is_some(),
        )?;
        if !retry {
            if next.intents.len() >= MAX_INTENTS {
                return Err(Error::Limit);
            }
            next.intents.insert(
                intent,
                Intent {
                    digest,
                    swap,
                    action: Some(action),
                },
            );
        }
        let r = next.records.get_mut(&swap).ok_or(Error::Unknown)?;
        if action.carries_secret() && r.disclosure == DisclosureState::Private {
            r.disclosure = DisclosureState::PossibleExposure;
        }
        r.events.push(
            if action.carries_secret() {
                "PUBLIC_EXPOSURE_INTENT"
            } else {
                "PUBLIC_EFFECT_INTENT"
            }
            .into(),
        );
        if retry {
            let private_exposure = matches!(action, Action::FundCec | Action::FundExternal)
                || action.carries_secret() && r.public_evidence.is_none();
            let requires_financial_stage = private_exposure
                || !r
                    .outbox
                    .iter()
                    .any(|out| out.intent == intent && out.receipt.is_some());
            let protected_known_ack = r
                .outbox
                .iter()
                .any(|out| out.intent == intent && out.receipt.is_some())
                && adapter.public_submission_audit(action)
                    == PublicSubmissionAudit::ProtectedAdapterJournal;
            let class = if protected_known_ack
                || matches!(action, Action::FundCec | Action::FundExternal)
                || action.carries_secret() && r.public_evidence.is_none()
            {
                WriteClass::Routine
            } else {
                WriteClass::EssentialRecovery
            };
            let audit = format!(
                "PUBLIC_RETAINED_EFFECT_RETRY:{}:{}",
                action.tag(),
                hex::encode(intent)
            );
            if requires_financial_stage {
                // A finite command-stage attempt is not a periodic health sample.
                // Its immutable full snapshot counts against the fixed financial
                // partition; private exposure never spends the recovery reserve.
                self.commit_public_financial(next, class)?;
            } else {
                self.commit_public_refresh(next, swap, class, &audit)?;
            }
        } else {
            self.commit(next)?;
        }
        if !self.state.records[&swap]
            .outbox
            .iter()
            .any(|x| x.intent == intent)
        {
            self.persist_public_disclosure(swap, adapter)?;
            let fresh = self.observe_public_operation(swap, action, intent, adapter)?;
            let mut current = self.state.records[&swap].clone();
            install_public_observation(&mut current, fresh)?;
            let retained_preparation =
                self.public_retained_preparation(&current, intent, action, signer, adapter)?;
            let permit = self.public_permit(
                &current,
                intent,
                action,
                replacement.map(|x| x.0),
                retained_preparation,
            )?;
            permit.check()?;
            let effect = if let Some((previous, fee)) = replacement {
                let old = current
                    .outbox
                    .iter()
                    .find(|x| x.effect.payload_digest == previous)
                    .ok_or(Error::Unknown)?;
                let effect = adapter.prepare_replacement_with_public_permit(
                    &current.quote.terms,
                    &old.effect,
                    fee,
                    intent,
                    signer,
                    &permit,
                )?;
                if effect.replacement_of != Some(previous)
                    || effect.fee != fee
                    || effect.payload_digest == previous
                {
                    return Err(Error::Adapter);
                }
                effect
            } else {
                adapter.prepare_with_public_permit(
                    &current.quote.terms,
                    action,
                    intent,
                    signer,
                    &permit,
                )?
            };
            validate_effect(&current.quote.terms, action, signer, &effect)?;
            adapter.validate_effect(&current.quote.terms, &effect)?;
            let mut next = self.state.clone();
            let r = next.records.get_mut(&swap).ok_or(Error::Unknown)?;
            if r.outbox.len() >= 128 {
                return Err(Error::Limit);
            }
            r.outbox.push(Outbox {
                intent,
                effect,
                receipt: None,
            });
            r.events.push("PUBLIC_EXACT_OUTBOX_DURABLE".into());
            self.commit(next)?;
        }
        self.persist_public_disclosure(swap, adapter)?;
        let fresh = self.observe_public_operation(swap, action, intent, adapter)?;
        let mut current = self.state.records[&swap].clone();
        install_public_observation(&mut current, fresh)?;
        let out = public_execution_outbox(&current, intent, action, None)?.ok_or(Error::Intent)?;
        validate_effect(&current.quote.terms, action, signer, &out.effect)?;
        adapter.validate_effect(&current.quote.terms, &out.effect)?;
        let permit = self.public_permit(&current, intent, action, None, false)?;
        permit.check()?;
        let receipt = adapter.submit_with_public_permit(&out.effect, &permit)?;
        if receipt.payload_digest != out.effect.payload_digest
            || receipt.locator.is_empty()
            || receipt.locator.len() > 512
        {
            return Err(Error::Adapter);
        }
        let identical_ack = out.receipt.as_ref().is_some_and(|old| {
            old.payload_digest == receipt.payload_digest && old.locator == receipt.locator
        });
        let protected_known_ack = identical_ack
            && adapter.public_submission_audit(action)
                == PublicSubmissionAudit::ProtectedAdapterJournal;
        let class = if protected_known_ack
            || matches!(action, Action::FundCec | Action::FundExternal)
            || action.carries_secret() && current.public_evidence.is_none()
        {
            WriteClass::Routine
        } else {
            WriteClass::EssentialRecovery
        };
        let mut next = self.state.clone();
        let r = next.records.get_mut(&swap).ok_or(Error::Unknown)?;
        r.public_observation = current.public_observation;
        r.observation = current.observation;
        r.public_terminal_proof = current.public_terminal_proof;
        r.outbox
            .iter_mut()
            .find(|x| x.intent == intent)
            .ok_or(Error::Intent)?
            .receipt = Some(receipt.clone());
        r.events.push("PUBLIC_SUBMISSION_ACK_UNCONFIRMED".into());
        if identical_ack
            && !(matches!(action, Action::FundCec | Action::FundExternal)
                || action.carries_secret() && self.state.records[&swap].public_evidence.is_none())
        {
            let audit = format!(
                "PUBLIC_IDENTICAL_ACK_RETAINED:{}:{}",
                action.tag(),
                hex::encode(intent)
            );
            self.commit_public_refresh(next, swap, class, &audit)?;
        } else {
            self.commit_public_financial(next, class)?;
        }
        Ok(receipt)
    }
    /// Exact retained-nonce remedy. Never allocates a new asset intent or nonce.
    pub fn retire_public_nonce(
        &mut self,
        expected: u64,
        retirement_intent: Hash,
        swap: Hash,
        original_intent: Hash,
        adapter: &mut impl ChainAdapter,
    ) -> Result<Receipt> {
        self.retire_public_nonce_inner(
            expected,
            retirement_intent,
            swap,
            original_intent,
            None,
            adapter,
        )
    }
    /// Fee-only retirement keeps the exact original signed-plan lineage.
    pub fn replace_retired_public_nonce(
        &mut self,
        expected: u64,
        retirement_intent: Hash,
        swap: Hash,
        original_intent: Hash,
        new_fee: u128,
        adapter: &mut impl ChainAdapter,
    ) -> Result<Receipt> {
        self.retire_public_nonce_inner(
            expected,
            retirement_intent,
            swap,
            original_intent,
            Some(new_fee),
            adapter,
        )
    }
    fn retire_public_nonce_inner(
        &mut self,
        expected: u64,
        retirement_intent: Hash,
        swap: Hash,
        original_intent: Hash,
        new_fee: Option<u128>,
        adapter: &mut impl ChainAdapter,
    ) -> Result<Receipt> {
        if self.public_policy.is_none() {
            return Err(Error::ProductionDisabled);
        }
        if !self.public_eth_signing_ready() {
            return Err(Error::SigningHistory);
        }
        let original = self
            .state
            .intents
            .get(&original_intent)
            .ok_or(Error::Unknown)?;
        if original.swap != swap {
            return Err(Error::Intent);
        }
        let action = original.action.ok_or(Error::Intent)?;
        let r = self.state.records.get(&swap).ok_or(Error::Unknown)?;
        let existing = r.outbox.iter().find(|x| x.intent == original_intent);
        let nonce = if let Some(out) = existing {
            adapter.retained_public_nonce(&out.effect)?
        } else {
            adapter.retained_public_intent_nonce(&r.quote.terms, original_intent)?
        };
        let mut request = b"CEC-ETH-PUBLIC-NONCE-RETIREMENT-v1\0".to_vec();
        request.extend(swap);
        request.extend(original_intent);
        request.extend(nonce.to_be_bytes());
        if let Some(fee) = new_fee {
            request.extend(fee.to_be_bytes());
        }
        let digest = hash(&request);
        let retry = self.check_intent(retirement_intent, digest)?.is_some();
        if !retry {
            self.check_version(expected)?;
        }
        self.persist_public_disclosure(swap, adapter)?;
        let fresh = self.observe_public_retirement(swap, action, original_intent, adapter)?;
        let mut next = self.state.clone();
        let r = next.records.get_mut(&swap).ok_or(Error::Unknown)?;
        install_public_observation(r, fresh)?;
        public_policy::authorize_nonce_retirement(
            self.public_policy
                .as_ref()
                .ok_or(Error::ProductionDisabled)?,
            &r.quote.terms,
            r.role,
            action,
            r.public_observation.as_ref().ok_or(Error::Stale)?,
            r.public_evidence.is_some(),
            nonce,
        )?;
        if !retry {
            if next.intents.len() >= MAX_INTENTS {
                return Err(Error::Limit);
            }
            next.intents.insert(
                retirement_intent,
                Intent {
                    digest,
                    swap,
                    action: Some(action),
                },
            );
        }
        next.records
            .get_mut(&swap)
            .ok_or(Error::Unknown)?
            .events
            .push("EXACT_NONCE_RETIREMENT_INTENT_DURABLE".into());
        self.commit(next)?;
        let use_intent = if new_fee.is_some() {
            retirement_intent
        } else {
            original_intent
        };
        let needs_effect = !self.state.records[&swap]
            .outbox
            .iter()
            .any(|x| x.intent == use_intent);
        if needs_effect {
            let r = &self.state.records[&swap];
            let fresh = self.observe_public_retirement(swap, action, original_intent, adapter)?;
            let mut current = r.clone();
            install_public_observation(&mut current, fresh)?;
            let permit = self.nonce_retirement_permit(&current, use_intent, action, nonce)?;
            permit.check()?;
            let effect = if let Some(fee) = new_fee {
                let old = current
                    .outbox
                    .iter()
                    .filter(|x| x.effect.action == action)
                    .last()
                    .ok_or(Error::Unknown)?;
                if fee <= old.effect.fee || fee > fee_for(&current.quote.terms, action) {
                    return Err(Error::Fee);
                }
                let effect = adapter.prepare_replacement_with_public_permit(
                    &current.quote.terms,
                    &old.effect,
                    fee,
                    retirement_intent,
                    &old.effect.signer,
                    &permit,
                )?;
                if effect.replacement_of != Some(old.effect.payload_digest) || effect.fee != fee {
                    return Err(Error::Adapter);
                }
                effect
            } else {
                let signer = current
                    .signers
                    .iter()
                    .find(|s| s.scheme == SignerScheme::EvmTransaction)
                    .ok_or(Error::Signer)?;
                adapter.prepare_retained_public_intent(
                    &current.quote.terms,
                    original_intent,
                    signer,
                    &permit,
                )?
            };
            validate_effect(&current.quote.terms, action, &effect.signer, &effect)?;
            adapter.validate_effect(&current.quote.terms, &effect)?;
            if adapter.retained_public_nonce(&effect)? != nonce {
                return Err(Error::NonceConflict);
            }
            let mut next = self.state.clone();
            let r = next.records.get_mut(&swap).ok_or(Error::Unknown)?;
            if r.outbox.len() >= 128 {
                return Err(Error::Limit);
            }
            r.outbox.push(Outbox {
                intent: use_intent,
                effect,
                receipt: None,
            });
            r.events
                .push("NONCE_RETIREMENT_EXACT_OUTBOX_DURABLE".into());
            self.commit(next)?;
        }
        let r = &self.state.records[&swap];
        let fresh = self.observe_public_retirement(swap, action, original_intent, adapter)?;
        let mut current = r.clone();
        install_public_observation(&mut current, fresh)?;
        let permit = self.nonce_retirement_permit(&current, use_intent, action, nonce)?;
        let out = current
            .outbox
            .iter()
            .find(|x| x.intent == use_intent)
            .ok_or(Error::Unknown)?;
        if adapter.retained_public_nonce(&out.effect)? != nonce {
            return Err(Error::NonceConflict);
        }
        adapter.validate_effect(&current.quote.terms, &out.effect)?;
        permit.check()?;
        let receipt = adapter.submit_with_public_permit(&out.effect, &permit)?;
        if receipt.payload_digest != out.effect.payload_digest
            || receipt.locator.is_empty()
            || receipt.locator.len() > 512
        {
            return Err(Error::Adapter);
        }
        let mut next = self.state.clone();
        let r = next.records.get_mut(&swap).ok_or(Error::Unknown)?;
        r.events
            .push("NONCE_RETIREMENT_ACK_NOT_CONSUMPTION_PROOF".into());
        self.commit(next)?;
        Ok(receipt)
    }
    fn nonce_retirement_permit<'a>(
        &self,
        r: &'a Record,
        intent: Hash,
        action: Action,
        nonce: u64,
    ) -> Result<PublicPermit<'a>> {
        let agreement = r.quote.terms.digest()?;
        if !self.public_eth_signing_ready() {
            return Err(Error::SigningHistory);
        }
        let retained = self.state.intents.get(&intent).ok_or(Error::Intent)?;
        if retained.swap != agreement || retained.action != Some(action) {
            return Err(Error::Intent);
        }
        let authorization = public_policy::authorize_nonce_retirement(
            self.public_policy
                .as_ref()
                .ok_or(Error::ProductionDisabled)?,
            &r.quote.terms,
            r.role,
            action,
            r.public_observation.as_ref().ok_or(Error::Stale)?,
            r.public_evidence.is_some(),
            nonce,
        )?;
        #[cfg(any(test, feature = "local-fault-tests"))]
        let test_now = authorization.safety_now;
        Ok(PublicPermit {
            authorization,
            policy: public_policy::PolicyVersion::from_agreement(&r.quote.terms)?.digest(),
            agreement,
            action,
            destination: public_contract(&r.quote.terms)?,
            intent,
            journal_sequence: self.version(),
            agreement_terms: &r.quote.terms,
            budget: match &self.journal {
                EngineJournal::Public(j) => j.budget(),
                _ => return Err(Error::State),
            },
            projection: {
                let p = r.public_projection.as_ref().ok_or(Error::Rollback)?;
                (p.baseline, p.started, p.horizon_end)
            },
            secret: if action.carries_secret() {
                Some(r.secret.as_ref().ok_or(Error::State)?)
            } else {
                None
            },
            value: if action == Action::FundExternal {
                r.quote.terms.external_gross
            } else {
                0
            },
            issued: std::time::Instant::now(),
            #[cfg(any(test, feature = "local-fault-tests"))]
            test_clock: Some(test_now),
        })
    }
    fn commit_public_financial(&mut self, mut next: State, class: WriteClass) -> Result<()> {
        if !matches!(self.journal, EngineJournal::Public(_)) {
            return Err(Error::ProductionDisabled);
        }
        if next
            .records
            .values()
            .any(|r| r.events.len() > MAX_INTENTS * 8)
        {
            return Err(Error::Limit);
        }
        self.append_state_with_class(&mut next, Some(class))?;
        retain_public_financial_facts(&mut self.public_financial_facts, &next);
        self.state = next;
        Ok(())
    }
    fn require_public_exposure_capacity(&self) -> Result<()> {
        let EngineJournal::Public(j) = &self.journal else {
            return Err(Error::State);
        };
        let budget = j.budget();
        if !budget.exposure_capacity()? {
            return Err(Error::Limit);
        }
        Ok(())
    }
    fn refresh_public_projection(&self, swap: Hash, now: u64) -> Result<()> {
        let r = self.state.records.get(&swap).ok_or(Error::Unknown)?;
        let projection = r.public_projection.as_ref().ok_or(Error::Rollback)?;
        let elapsed = now.checked_sub(projection.started).ok_or(Error::Rollback)?;
        if elapsed == 0 {
            return Ok(());
        }
        let remaining = projection.horizon_end.saturating_sub(now);
        let EngineJournal::Public(j) = &self.journal else {
            return Err(Error::State);
        };
        let budget = j.budget();
        if budget
            .usage()?
            .watermark_for_policy(budget.policy_version()?)?
            == crate::public_store::Watermark::RecoveryOnly
        {
            // Actual counters are monotonic and already permanently close new
            // exposure. Uncommitted routine polls must not debit the reserve
            // merely to restate a forecast; protective actions still debit their
            // required actual intent/outbox/evidence and native census strictly.
            return Ok(());
        }
        budget.update_measured_projection(projection.baseline, elapsed, remaining)
    }
    fn check_public_budget_identity(&self, swap: Hash, role: Role) -> Result<()> {
        let r = self.state.records.get(&swap).ok_or(Error::Unknown)?;
        let address: [u8; 20] = match role {
            Role::CecContributor => r.quote.terms.external_claim_destination.as_slice(),
            Role::ExternalContributor => r.quote.terms.external_refund_destination.as_slice(),
        }
        .try_into()
        .map_err(|_| Error::Terms)?;
        let EngineJournal::Public(j) = &self.journal else {
            return Err(Error::State);
        };
        let budget = j.budget();
        if budget.policy_version()? != public_policy::PolicyVersion::from_agreement(&r.quote.terms)?
        {
            return Err(Error::Terms);
        }
        budget.check_identity(public_policy::CHAIN_ID, address, swap)
    }
    fn adapter_matches(&self, a: &Agreement, adapter: &impl ChainAdapter) -> Result<()> {
        if adapter.external_network() != a.external || adapter.version() != a.adapter_version {
            return Err(Error::Network);
        }
        Ok(())
    }
    fn permit<'a>(
        &self,
        r: &'a Record,
        agreement: Hash,
        intent: Hash,
        action: Action,
    ) -> Result<ExposurePermit<'a>> {
        let o = r.observation.as_ref().ok_or(Error::Stale)?;
        let cutoff = if r.public_evidence.is_some() {
            None
        } else {
            Some(match action {
                Action::ClaimExternal => r.quote.terms.deadlines.latest_new_exposure,
                Action::ClaimCec => r.quote.terms.cec_expiry,
                _ => return Err(Error::State),
            })
        };
        let fresh_until = if cutoff.is_some() {
            freshness_gate(&r.quote.terms, o)?;
            Some(observation_fresh_until(&r.quote.terms, o)?)
        } else {
            None
        };
        Ok(ExposurePermit {
            secret: r.secret.as_ref().ok_or(Error::State)?,
            agreement,
            journal_sequence: self.version(),
            intent,
            cutoff,
            fresh_until,
            common_anchor: o.common_now_latest.max(safety_upper(&r.quote.terms)?),
            issued: std::time::Instant::now(),
            clock_uncertainty: r.quote.terms.deadlines.clock_uncertainty,
            public_native_storage: None,
        })
    }
    fn funding_permit(
        &self,
        r: &Record,
        agreement: Hash,
        intent: Hash,
        action: Action,
    ) -> Result<FundingPermit> {
        let o = r.observation.as_ref().ok_or(Error::Stale)?;
        let a = &r.quote.terms;
        let p = &a.deadlines;
        freshness_gate(a, o)?;
        let skew = p.clock_uncertainty.checked_mul(2).ok_or(Error::Deadline)?;
        let cutoff = match action {
            Action::FundCec => p
                .latest_new_exposure
                .min(a.quote_expiry)
                .min(
                    a.cec_activation_cutoff
                        .checked_sub(skew)
                        .ok_or(Error::Deadline)?,
                )
                .min(
                    a.cec_expiry
                        .checked_sub(a.cec_minimum_remaining)
                        .and_then(|v| v.checked_sub(skew))
                        .ok_or(Error::Deadline)?,
                ),
            Action::FundExternal => p.latest_new_exposure,
            _ => return Err(Error::State),
        };
        let fresh_until = observation_fresh_until(a, o)?;
        Ok(FundingPermit {
            agreement,
            intent,
            action,
            cutoff,
            fresh_until,
            common_anchor: o.common_now_latest.max(safety_upper(a)?),
            issued: std::time::Instant::now(),
            clock_uncertainty: p.clock_uncertainty,
            public_native_storage: None,
        })
    }
    fn check_version(&self, expected: u64) -> Result<()> {
        self.journal.check_current()?;
        if self.version() != expected {
            return Err(Error::Cas);
        }
        Ok(())
    }
    fn check_intent(&self, id: Hash, digest: Hash) -> Result<Option<&Intent>> {
        self.journal.check_current()?;
        if let Some(prior) = self.state.intents.get(&id) {
            if prior.digest != digest {
                return Err(Error::Intent);
            }
            return Ok(Some(prior));
        }
        Ok(None)
    }
    fn commit(&mut self, mut next: State) -> Result<()> {
        for r in next.records.values() {
            if r.events.len() > MAX_INTENTS * 8 {
                return Err(Error::Limit);
            }
        }
        #[cfg(feature = "local-fault-tests")]
        let (assurance, terminal, completion) = next.records.iter().fold(
            (false, false, false),
            |(assurance, terminal, completion), (id, r)| {
                let previous = self
                    .state
                    .records
                    .get(id)
                    .and_then(|r| r.observation.as_ref());
                let now = r.observation.as_ref();
                let assurance = assurance
                    || now.is_some_and(|o| assured_funding(&o.external))
                        && !previous.is_some_and(|o| assured_funding(&o.external));
                let terminal = terminal
                    || now.is_some_and(|o| {
                        o.cec.terminal() && !previous.is_some_and(|p| p.cec.terminal())
                            || o.external.terminal()
                                && !previous.is_some_and(|p| p.external.terminal())
                    });
                let completion = completion
                    || completed_record(r)
                        && !self.state.records.get(id).is_some_and(completed_record);
                (assurance, terminal, completion)
            },
        );
        #[cfg(feature = "local-fault-tests")]
        {
            if assurance {
                crate::local_fault::checkpoint("assurance-before", None)?;
            }
            if terminal {
                crate::local_fault::checkpoint("terminal-before", None)?;
            }
            if completion {
                crate::local_fault::checkpoint("completion-before", None)?;
            }
        }
        self.append_state(&mut next)?;
        if matches!(self.journal, EngineJournal::Public(_)) {
            retain_public_financial_facts(&mut self.public_financial_facts, &next);
        }
        self.state = next;
        #[cfg(feature = "local-fault-tests")]
        {
            if assurance {
                crate::local_fault::checkpoint("assurance-after", None)?;
            }
            if terminal {
                crate::local_fault::checkpoint("terminal-after", None)?;
            }
            if completion {
                crate::local_fault::checkpoint("completion-after", None)?;
            }
        }
        Ok(())
    }
}

fn encode(s: &State) -> Result<Zeroizing<Vec<u8>>> {
    // JSON map keys are strings; fixed hashes serialize as hex in envelope.
    #[derive(Serialize)]
    struct Envelope<'a> {
        schema: u16,
        records: Vec<(&'a Hash, &'a Record)>,
        intents: Vec<(&'a Hash, &'a Intent)>,
    }
    let e = Envelope {
        schema: s.schema,
        records: s.records.iter().collect(),
        intents: s.intents.iter().collect(),
    };
    let raw = Zeroizing::new(serde_json::to_vec(&e).map_err(|_| Error::Limit)?);
    if raw.len() > crate::store::MAX_PLAINTEXT / 2 {
        return Err(Error::Limit);
    }
    Ok(raw)
}
fn decode(raw: &[u8]) -> Result<State> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Envelope {
        schema: u16,
        records: Vec<(Hash, Record)>,
        intents: Vec<(Hash, Intent)>,
    }
    let e: Envelope = serde_json::from_slice(raw).map_err(|_| Error::Rollback)?;
    if !matches!(e.schema, 1 | 2)
        || e.records
            .iter()
            .any(|(_, r)| r.quote.terms.schema != e.schema)
        || e.records.len() > MAX_SWAPS
        || e.intents.len() > MAX_INTENTS
    {
        return Err(Error::Limit);
    }
    let nr = e.records.len();
    let ni = e.intents.len();
    let state = State {
        schema: e.schema,
        records: e.records.into_iter().collect(),
        intents: e.intents.into_iter().collect(),
    };
    if state.records.len() != nr || state.intents.len() != ni {
        return Err(Error::Rollback);
    }
    Ok(state)
}
fn validate_signer_refs(refs: &[SignerRef]) -> Result<()> {
    if refs.is_empty() || refs.len() > 8 {
        return Err(Error::Signer);
    }
    for s in refs {
        if s.provider.is_empty()
            || s.key_reference.is_empty()
            || s.provider.len() > 128
            || s.key_reference.len() > 256
        {
            return Err(Error::Signer);
        }
    }
    Ok(())
}
fn signer_bytes(b: &mut Vec<u8>, s: &SignerRef) {
    for v in [&s.provider, &s.key_reference] {
        b.extend((v.len() as u32).to_be_bytes());
        b.extend(v.as_bytes());
    }
    b.push(s.scheme as u8);
}
fn fee_for(a: &Agreement, action: Action) -> u128 {
    match action {
        Action::FundCec => a.fees.cec_native_fee as u128,
        Action::FundExternal => a.fees.external_funding_max,
        Action::ClaimExternal => a.fees.external_claim_max,
        Action::RefundExternal => a.fees.external_refund_max,
        Action::WithdrawExternal { .. } => a.fees.external_withdrawal_max,
        Action::ClaimCec | Action::RefundCec => 0,
    }
}
fn validate_recovery_signers(r: &Record, provider: &mut impl SignerProvider) -> Result<()> {
    let external = match r.quote.terms.external {
        ExternalNetwork::Bitcoin { .. } => SignerScheme::BitcoinP2wshV1,
        ExternalNetwork::BaseUsdc { .. } | ExternalNetwork::EthereumEth { .. } => {
            SignerScheme::EvmTransaction
        }
    };
    let required = match r.role {
        Role::CecContributor => [
            (Action::RefundCec, SignerScheme::CecNative),
            (Action::ClaimExternal, external),
        ],
        Role::ExternalContributor => [
            (Action::ClaimCec, SignerScheme::CecNative),
            (Action::RefundExternal, external),
        ],
    };
    for (action, scheme) in required {
        let fee = fee_for(&r.quote.terms, action);
        let withdrawal = withdrawal_suggestion_for_resolution(
            r,
            if r.role == Role::CecContributor {
                ExternalResolution::Claim
            } else {
                ExternalResolution::Refund
            },
        );
        let withdrawal_fee = if scheme == external && withdrawal.is_some() {
            r.quote.terms.fees.external_withdrawal_max
        } else {
            0
        };
        // Funding gas and its recovery gas are distinct obligations. On the
        // same EVM account, a per-operation check must not spend the reserve
        // promised to refund and deliver the original principal.
        let funding_fee = if scheme == external
            && r.role == Role::ExternalContributor
            && matches!(r.quote.terms.external, ExternalNetwork::EthereumEth { .. })
        {
            r.quote.terms.fees.external_funding_max
        } else {
            0
        };
        let reserve = fee
            .checked_add(withdrawal_fee)
            .and_then(|v| v.checked_add(funding_fee))
            .ok_or(Error::Fee)?;
        let mut available = false;
        for reference in r.signers.iter().filter(|s| s.scheme == scheme) {
            if let Ok(cap) = provider.capabilities(reference)
                && cap.reference == *reference
                && cap.supports(action)
                && cap.max_fee >= fee
                && cap.available_fee_reserve >= reserve
                && (withdrawal_fee == 0
                    || (cap.max_fee >= withdrawal_fee
                        && withdrawal.is_some_and(|a| cap.supports(a))))
            {
                available = true;
                break;
            }
        }
        if !available {
            return Err(Error::Signer);
        }
    }
    Ok(())
}
fn validate_effect(
    a: &Agreement,
    action: Action,
    signer: &SignerRef,
    e: &PreparedEffect,
) -> Result<()> {
    if (action.is_withdrawal()
        && (!matches!(a.external, ExternalNetwork::EthereumEth { .. })
            || matches!(action, Action::WithdrawExternal { destination } if destination == [0;20])))
        || e.action != action
        || e.agreement_digest != a.digest()?
        || e.adapter_version != a.adapter_version
        || e.signer != *signer
        || e.payload.is_empty()
        || e.payload.len() > MAX_EFFECT
        || hash(&e.payload) != e.payload_digest
        || e.fee > fee_for(a, action)
    {
        return Err(Error::Adapter);
    }
    Ok(())
}
fn validate_observation(a: &Agreement, branches: &BranchArtifacts, o: &Observation) -> Result<()> {
    if o.agreement_digest != a.digest()? || o.observed_at > o.common_now_latest {
        return Err(Error::Stale);
    }
    for (leg, cec) in [(&o.cec, true), (&o.external, false)] {
        if let LegState::Funded(f) = leg
            && (f.agreement_digest != o.agreement_digest
                || f.locator.is_empty()
                || f.locator.len() > 512
                || (cec && f.cec_branches != Some(branches.hashes())))
        {
            return Err(Error::Observation);
        }
    }
    for (leg, cec) in [(&o.cec, true), (&o.external, false)] {
        if let LegState::WithdrawalCredit {
            locator,
            beneficiary,
            amount,
            resolution,
            withdrawal,
            ..
        } = leg
        {
            let expected = match resolution {
                ExternalResolution::Claim => &a.external_claim_destination,
                ExternalResolution::Refund => &a.external_refund_destination,
            };
            if cec
                || !matches!(a.external, ExternalNetwork::EthereumEth { .. })
                || locator.is_empty()
                || locator.len() > 512
                || expected.as_slice() != beneficiary
                || *amount != a.external_gross
                || *amount == 0
            {
                return Err(Error::Observation);
            }
            if let WithdrawalState::Pending { locator } | WithdrawalState::Failed { locator } =
                withdrawal
                && (locator.is_empty() || locator.len() > 512)
            {
                return Err(Error::Observation);
            }
        }
    }
    if let Some(p) = &o.public_disclosure
        && (p.secret.hashlock() != a.hashlock
            || p.transaction.is_empty()
            || p.transaction.len() > MAX_EFFECT
            || hash(&p.transaction) != p.evidence_digest)
    {
        return Err(Error::Observation);
    }
    validate_assumption_failures(a, &o.assumption_failures)?;
    Ok(())
}
fn validate_assumption_failures(
    a: &Agreement,
    failures: &[AssumptionFailureEvidence],
) -> Result<()> {
    if failures.len() > 3 {
        return Err(Error::Limit);
    }
    for (index, f) in failures.iter().enumerate() {
        if !matches!(a.external, ExternalNetwork::BaseUsdc { .. })
            || f.agreement_digest != a.digest()?
            || [
                f.transaction_hash,
                f.evidence_digest,
                f.public_claim_digest,
                f.cursor.block_hash,
            ]
            .contains(&[0; 32])
            || failures[..index].iter().any(|old| old.kind == f.kind)
        {
            return Err(Error::Observation);
        }
    }
    Ok(())
}
fn validate_public_replayed_state(s: &State, policy: &PublicPolicy) -> Result<()> {
    if s.schema != 2 || s.records.len() > 1 || s.intents.len() > MAX_INTENTS {
        return Err(Error::Limit);
    }
    for (id, r) in &s.records {
        policy.accepts(&r.quote.terms)?;
        if r.quote.verify()? != *id
            || r.private_commitment != r.quote.terms.private_commitment(&r.salt)?
        {
            return Err(Error::Rollback);
        }
        r.branches.validate()?;
        validate_signer_refs(&r.signers)?;
        if !r.events.is_empty() || r.outbox.len() > 128 {
            return Err(Error::Limit);
        }
        if r.secret
            .as_ref()
            .is_some_and(|secret| secret.hashlock() != r.quote.terms.hashlock)
            || r.role == Role::CecContributor && r.secret.is_none()
        {
            return Err(Error::Rollback);
        }
        if let Some(o) = &r.public_observation {
            o.validate(&r.quote.terms)?;
        }
        for out in &r.outbox {
            validate_effect(
                &r.quote.terms,
                out.effect.action,
                &out.effect.signer,
                &out.effect,
            )?;
        }
    }
    for i in s.intents.values() {
        if !s.records.contains_key(&i.swap) {
            return Err(Error::Rollback);
        }
    }
    Ok(())
}
fn validate_public_retained_history(before: &State, after: &State) -> Result<()> {
    for (id, intent) in &before.intents {
        let next = after.intents.get(id).ok_or(Error::Rollback)?;
        if intent.digest != next.digest || intent.swap != next.swap || intent.action != next.action
        {
            return Err(Error::Rollback);
        }
    }
    for (id, r) in &before.records {
        let next = after.records.get(id).ok_or(Error::Rollback)?;
        if r.quote.terms.digest() != next.quote.terms.digest()
            || r.private_commitment != next.private_commitment
            || r.role != next.role
            || r.branches.hashes() != next.branches.hashes()
        {
            return Err(Error::Rollback);
        }
        if r.public_evidence.is_some() && next.public_evidence.is_none()
            || r.disclosure != DisclosureState::Private
                && next.disclosure == DisclosureState::Private
        {
            return Err(Error::Rollback);
        }
        for old in &r.outbox {
            if !next.outbox.iter().any(|out| {
                out.intent == old.intent
                    && out.effect.payload_digest == old.effect.payload_digest
                    && out.effect.payload == old.effect.payload
                    && out.effect.replacement_of == old.effect.replacement_of
                    && out.effect.signer == old.effect.signer
                    && out.effect.fee == old.effect.fee
            }) {
                return Err(Error::Rollback);
            }
        }
    }
    Ok(())
}

// Only the exact durable operation (or its explicitly requested replacement
// predecessor) may remove its local submission overlay for authorization.
fn public_execution_outbox(
    r: &Record,
    intent: Hash,
    action: Action,
    replacement: Option<Hash>,
) -> Result<Option<&Outbox>> {
    let out = r.outbox.iter().find(|x| x.intent == intent).or_else(|| {
        replacement.and_then(|previous| {
            r.outbox
                .iter()
                .rev()
                .find(|x| x.effect.payload_digest == previous)
        })
    });
    if let Some(out) = out {
        if !r.signers.contains(&out.effect.signer) {
            return Err(Error::Signer);
        }
        validate_effect(&r.quote.terms, action, &out.effect.signer, &out.effect)?;
    }
    Ok(out)
}

#[cfg(test)]
fn public_execution_observation(
    r: &Record,
    intent: Hash,
    action: Action,
    replacement: Option<Hash>,
) -> Result<PublicObservation> {
    public_execution_observation_owned(r, intent, action, replacement, false)
}
fn public_execution_observation_owned(
    r: &Record,
    intent: Hash,
    action: Action,
    replacement: Option<Hash>,
    retained_preparation: bool,
) -> Result<PublicObservation> {
    let mut o = r.public_observation.clone().ok_or(Error::Stale)?;
    let out = public_execution_outbox(r, intent, action, replacement)?;
    if out.is_some() || retained_preparation && action == Action::FundExternal {
        if let Some(e) = &mut o.eth {
            let states = if action == Action::FundExternal {
                vec![&mut e.latest_state, &mut e.finalized_state]
            } else {
                vec![&mut e.latest_state]
            };
            for state in states {
                match (state, action) {
                    (s @ LegState::Preparing, Action::FundExternal) => {
                        *s = LegState::Unfunded;
                    }
                    (s @ LegState::FundingPending { .. }, Action::FundExternal) => {
                        if let LegState::FundingPending { locator } = s {
                            if out
                                .and_then(|out| out.receipt.as_ref())
                                .is_some_and(|ack| ack.locator != *locator)
                            {
                                return Err(Error::Intent);
                            }
                        }
                        *s = LegState::Unfunded;
                    }
                    (
                        LegState::WithdrawalCredit { withdrawal, .. },
                        Action::WithdrawExternal { .. },
                    ) if matches!(withdrawal, WithdrawalState::Pending { .. }) => {
                        *withdrawal = WithdrawalState::Unpaid;
                    }
                    _ => {}
                }
            }
        }
        if let Some(c) = &mut o.cec_verified {
            if action == Action::FundCec
                && matches!(
                    c.state,
                    LegState::Preparing | LegState::FundingPending { .. }
                )
            {
                c.state = LegState::Unfunded;
            }
        }
    }
    // Unknown/Reorged and authenticated monetary state are never normalized.
    Ok(o)
}

fn public_contract(a: &Agreement) -> Result<[u8; 20]> {
    match a.external {
        ExternalNetwork::EthereumEth { contract, .. } => Ok(contract),
        _ => Err(Error::Network),
    }
}

fn install_public_observation(r: &mut Record, mut o: PublicObservation) -> Result<()> {
    if let Some(previous) = &r.public_observation {
        o.retained_safety_high_water = o.retained_safety_high_water.max(previous.safety_now()?);
        if let (Some(old), Some(new)) = (&previous.eth, &o.eth) {
            if new.extends_retained_finalized
                && (new.finalized.height < old.finalized.height
                    || new.finalized.height == old.finalized.height
                        && new.finalized.block_hash != old.finalized.block_hash)
            {
                return Err(Error::Observation);
            }
        }
    }
    let a = &r.quote.terms;
    o.validate(a)?;
    if let Some(c) = &o.cec_verified {
        if c.branches != r.branches.hashes() {
            return Err(Error::Observation);
        }
    }
    let old = r.observation.as_ref();
    let saved_fact = |state: &LegState| {
        matches!(state,LegState::Funded(f) if f.assurance.accepted())
            || state.terminal()
            || matches!(state,LegState::WithdrawalCredit{assurance,..} if assurance.accepted())
    };
    let cec = o
        .cec_verified
        .as_ref()
        .map(|c| c.state.clone())
        .or_else(|| old.filter(|x| saved_fact(&x.cec)).map(|x| x.cec.clone()))
        .unwrap_or(LegState::Unknown);
    let external = o
        .eth
        .as_ref()
        .filter(|e| e.coherent && e.exact_identity && e.extends_retained_finalized)
        .map(|e| e.finalized_state.clone())
        .or_else(|| {
            old.filter(|x| saved_fact(&x.external))
                .map(|x| x.external.clone())
        })
        .unwrap_or(LegState::Unknown);
    let empty = Cursor {
        height: 0,
        block_hash: [0; 32],
        parent_hash: [0; 32],
        native_time: 0,
        undo_digest: [0; 32],
    };
    let cec_cursor = o
        .cec_verified
        .as_ref()
        .map(|c| c.cursor.clone())
        .or_else(|| old.map(|x| x.cec_cursor.clone()))
        .unwrap_or(empty.clone());
    let external_cursor = o
        .eth
        .as_ref()
        .map(|e| e.finalized.clone())
        .or_else(|| old.map(|x| x.external_cursor.clone()))
        .unwrap_or(empty);
    let compat = Observation {
        agreement_digest: o.agreement_digest,
        cec,
        external,
        cec_cursor,
        external_cursor,
        common_now_latest: o.safety_now()?,
        observed_at: if o.eth.is_none() || o.cec_verified.is_none() {
            old.map(|x| x.observed_at).unwrap_or(o.ended_at.seconds)
        } else {
            o.ended_at.seconds
        },
        public_disclosure: o.public_disclosure.clone(),
        assumption_failures: vec![],
    };
    validate_observation(a, &r.branches, &compat)?;
    if let Some(p) = &o.public_disclosure {
        r.secret = Some(p.secret.clone());
        r.disclosure = DisclosureState::ObservedPublic;
        r.public_evidence = Some(p.evidence_digest);
    }
    let mut proof = r.public_terminal_proof.clone().unwrap_or_default();
    if let Some(e) = &o.eth {
        if e.coherent && e.exact_identity && e.extends_retained_finalized {
            proof.eth_paid |= e.canonical_payment;
            proof.account_closed |= e.canonical_payment && e.unresolved_obligations == 0;
        }
    }
    if let Some(c) = &o.cec_verified {
        proof.cec_spendable |= c.recipient_spendable;
    }
    proof.scan_complete |=
        o.scan_coverage.complete && proof.eth_paid && proof.cec_spendable && proof.account_closed;
    r.public_terminal_proof = Some(proof);
    r.observation = Some(compat);
    r.public_observation = Some(o);
    r.events.push("PUBLIC_VERIFIED_OBSERVATION".into());
    Ok(())
}

fn install_observation(r: &mut Record, o: Observation) -> Result<()> {
    // A diagnostic cannot manufacture public exposure. Require independent
    // disclosure bytes in this observation or the exact retained public proof.
    for failure in &o.assumption_failures {
        // Previously verified historical evidence survives subsequent reorgs
        // and head rewind. Only a new exact marker requires current ancestry.
        if !r.assumption_failures.contains(failure)
            && (failure.cursor.height > o.external_cursor.height
                || (failure.cursor.height == o.external_cursor.height
                    && failure.cursor.block_hash != o.external_cursor.block_hash))
        {
            return Err(Error::Observation);
        }
        let current_public = o.public_disclosure.as_ref().map(|p| p.evidence_digest);
        if Some(failure.public_claim_digest) != current_public
            && Some(failure.public_claim_digest) != r.public_evidence
            && !r.assumption_failures.contains(failure)
        {
            return Err(Error::Observation);
        }
    }
    if let Some(p) = &o.public_disclosure {
        r.secret = Some(p.secret.clone());
        r.disclosure = DisclosureState::ObservedPublic;
        r.public_evidence = Some(p.evidence_digest);
    }
    for failure in &o.assumption_failures {
        if !r
            .assumption_failures
            .iter()
            .any(|old| old.kind == failure.kind)
        {
            r.assumption_failures.push(failure.clone());
            r.events
                .push("EXTERNAL_ISSUER_RESTRICTION_ASSUMPTION_FAILURE".into());
        }
    }
    r.observation = Some(o);
    r.events.push("VERIFIED_OBSERVATION".into());
    Ok(())
}
fn assured_funding(leg: &LegState) -> bool {
    matches!(leg, LegState::Funded(f) if f.assurance.accepted())
}
fn effect_observed_at_assurance(o: &Observation, action: Action) -> bool {
    let leg = match action {
        Action::FundCec | Action::ClaimCec | Action::RefundCec => &o.cec,
        _ => &o.external,
    };
    match (action, leg) {
        (Action::FundCec | Action::FundExternal, LegState::Funded(f)) => f.assurance.accepted(),
        (
            Action::FundCec | Action::FundExternal | Action::ClaimCec | Action::ClaimExternal,
            LegState::Claimed { assurance, .. },
        ) => assurance.accepted(),
        (
            Action::FundCec | Action::FundExternal | Action::RefundCec | Action::RefundExternal,
            LegState::Refunded { assurance, .. },
        ) => assurance.accepted(),
        (Action::FundExternal, LegState::WithdrawalCredit { assurance, .. }) => {
            assurance.accepted()
        }
        (
            Action::ClaimExternal,
            LegState::WithdrawalCredit {
                assurance,
                resolution: ExternalResolution::Claim,
                ..
            },
        )
        | (
            Action::RefundExternal,
            LegState::WithdrawalCredit {
                assurance,
                resolution: ExternalResolution::Refund,
                ..
            },
        ) => assurance.accepted(),
        (
            Action::WithdrawExternal { .. },
            LegState::Claimed { assurance, .. } | LegState::Refunded { assurance, .. },
        ) => assurance.accepted(),
        (
            Action::WithdrawExternal { .. },
            LegState::WithdrawalCredit {
                assurance,
                withdrawal: WithdrawalState::Failed { .. },
                ..
            },
        ) => assurance.accepted(),
        _ => false,
    }
}
fn confirm_retained_effect(
    r: &mut Record,
    intent: Hash,
    action: Action,
    signer: &SignerRef,
    adapter: &mut impl ChainAdapter,
) -> Result<Option<Receipt>> {
    let Some(index) = r.outbox.iter().position(|out| out.intent == intent) else {
        return Ok(None);
    };
    let out = &r.outbox[index];
    let o = r.observation.as_ref().ok_or(Error::Stale)?;
    if !effect_observed_at_assurance(o, action) {
        return Ok(None);
    }
    validate_effect(&r.quote.terms, action, signer, &out.effect)?;
    // The confirmation method owns exact chain/control validation. Do not call
    // the general validation path here: a consumer could otherwise send an
    // already-private claim payload over IPC despite no disclosure permit.
    let Some(receipt) = adapter.confirmed_effect(&r.quote.terms, &out.effect, o)? else {
        return Ok(None);
    };
    if receipt.payload_digest != out.effect.payload_digest
        || receipt.locator.is_empty()
        || receipt.locator.len() > 512
    {
        return Err(Error::Adapter);
    }
    r.outbox[index].receipt = Some(receipt.clone());
    r.events.push("EXACT_EFFECT_CONFIRMED".into());
    Ok(Some(receipt))
}
fn withdrawal_suggestion_for_resolution(
    r: &Record,
    resolution: ExternalResolution,
) -> Option<Action> {
    if !matches!(r.quote.terms.external, ExternalNetwork::EthereumEth { .. }) {
        return None;
    }
    let destination = match resolution {
        ExternalResolution::Claim => &r.quote.terms.external_claim_destination,
        ExternalResolution::Refund => &r.quote.terms.external_refund_destination,
    };
    Some(Action::WithdrawExternal {
        destination: destination.as_slice().try_into().ok()?,
    })
}
fn withdrawal_suggestion(r: &Record) -> Option<Action> {
    let LegState::WithdrawalCredit {
        assurance,
        resolution,
        withdrawal,
        ..
    } = &r.observation.as_ref()?.external
    else {
        return None;
    };
    let owner = match resolution {
        ExternalResolution::Claim => Role::CecContributor,
        ExternalResolution::Refund => Role::ExternalContributor,
    };
    if r.role != owner
        || !assurance.accepted()
        || matches!(withdrawal, WithdrawalState::Pending { .. })
    {
        return None;
    }
    withdrawal_suggestion_for_resolution(r, *resolution)
}
/// A fresh withdrawal intent is allowed only after the previous attempt's
/// exact canonical failed transaction has been reconciled. Pending/uncertain
/// original operations require their own intent retry before any new bytes.
fn withdrawal_retryable(r: &Record, action: Action) -> bool {
    if !action.is_withdrawal() {
        return false;
    }
    let Some(Observation {
        external:
            LegState::WithdrawalCredit {
                assurance,
                withdrawal: WithdrawalState::Failed { locator },
                ..
            },
        ..
    }) = &r.observation
    else {
        return false;
    };
    if !assurance.accepted() {
        return false;
    }
    let Some(mut index) = r
        .outbox
        .iter()
        .rposition(|out| out.effect.action.is_withdrawal())
    else {
        return false;
    };
    let operation = r.outbox[index].effect.action;
    loop {
        let out = &r.outbox[index];
        if out.effect.action != operation {
            return false;
        }
        if out.receipt.as_ref().is_some_and(|receipt| {
            receipt.locator == *locator && receipt.payload_digest == out.effect.payload_digest
        }) {
            return true;
        }
        // Follow only the most recent business operation's fee lineage. A
        // distinct newer operation has no predecessor; an older failed nonce
        // cannot authorize another payout while that newer operation is pending.
        let Some(previous) = out.effect.replacement_of else {
            return false;
        };
        let Some(predecessor) = r.outbox[..index]
            .iter()
            .rposition(|candidate| candidate.effect.payload_digest == previous)
        else {
            return false;
        };
        index = predecessor;
    }
}

/// Advisory only: maturity comes from the retained authenticated native cursor,
/// never wall time. Execution still refreshes observations and applies gates.
fn refund_suggestion(r: &Record) -> Option<Action> {
    let o = r.observation.as_ref()?;
    let a = &r.quote.terms;
    match r.role {
        Role::CecContributor
            if o.cec_cursor.native_time >= a.cec_expiry
                && (assured_funding(&o.cec) || o.cec == LegState::RefundEligible) =>
        {
            Some(Action::RefundCec)
        }
        Role::ExternalContributor
            if (match a.external {
                ExternalNetwork::Bitcoin { .. } => {
                    o.external_cursor.native_time > a.external_expiry
                }
                ExternalNetwork::BaseUsdc { .. } | ExternalNetwork::EthereumEth { .. } => {
                    o.external_cursor.native_time >= a.external_expiry
                }
            }) && (assured_funding(&o.external) || o.external == LegState::RefundEligible) =>
        {
            Some(Action::RefundExternal)
        }
        _ => None,
    }
}
/// Local time is only a conservative veto. It cannot establish native claim,
/// refund maturity, checkpoint validity, assurance, or observed public bytes.
pub(crate) fn safety_time() -> Result<u64> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| Error::Stale)?;
    Ok(now
        .as_secs()
        .saturating_add(u64::from(now.subsec_nanos() != 0)))
}
fn safety_upper(a: &Agreement) -> Result<u64> {
    Ok(safety_time()?.saturating_add(a.deadlines.clock_uncertainty))
}
fn freshness_gate(a: &Agreement, o: &Observation) -> Result<()> {
    let wall = safety_time()?;
    let now = safety_upper(a)?.max(o.common_now_latest);
    let p = &a.deadlines;
    if now.saturating_sub(o.observed_at) > p.max_observation_age
        || now.saturating_sub(o.cec_cursor.native_time) > p.cec_clock_lag_max
        || now.saturating_sub(o.external_cursor.native_time) > p.external_clock_lag_max
        || o.cec_cursor.native_time > wall.saturating_add(p.clock_uncertainty)
        || o.external_cursor.native_time > wall.saturating_add(p.clock_uncertainty)
    {
        return Err(Error::Stale);
    }
    Ok(())
}
fn observation_fresh_until(a: &Agreement, o: &Observation) -> Result<u64> {
    let p = &a.deadlines;
    Ok(o.observed_at
        .checked_add(p.max_observation_age)
        .ok_or(Error::Deadline)?
        .min(
            o.cec_cursor
                .native_time
                .checked_add(p.cec_clock_lag_max)
                .ok_or(Error::Deadline)?,
        )
        .min(
            o.external_cursor
                .native_time
                .checked_add(p.external_clock_lag_max)
                .ok_or(Error::Deadline)?,
        ))
}
fn effect_gates(r: &Record, action: Action, replacing: bool) -> Result<()> {
    if !replacing {
        return gates(r, action);
    }
    let mut current = r.clone();
    let o = current.observation.as_mut().ok_or(Error::Stale)?;
    // A pending transaction can be replaced, but its input/nonce ownership and
    // exact output equivalence still require adapter.validate_effect. Ambiguous
    // reorged funding never acquires assurance through this normalization.
    match action {
        Action::FundCec
            if matches!(o.cec, LegState::Preparing | LegState::FundingPending { .. }) =>
        {
            o.cec = LegState::Unfunded
        }
        Action::FundExternal if matches!(o.external, LegState::FundingPending { .. }) => {
            o.external = LegState::Unfunded
        }
        Action::FundExternal
            if matches!(o.external, LegState::Reorged { .. } | LegState::Unknown) =>
        {
            o.external = LegState::Unfunded
        }
        Action::RefundExternal if matches!(o.external, LegState::RefundPending { .. }) => {
            o.external = LegState::RefundEligible
        }
        Action::WithdrawExternal { .. } => {
            if let LegState::WithdrawalCredit { withdrawal, .. } = &mut o.external
                && matches!(withdrawal, WithdrawalState::Pending { .. })
            {
                *withdrawal = WithdrawalState::Unpaid;
            }
        }
        Action::RefundCec if matches!(o.cec, LegState::RefundPending { .. }) => {
            o.cec = LegState::RefundEligible
        }
        _ => (),
    }
    gates(&current, action)
}
fn gates(r: &Record, action: Action) -> Result<()> {
    if r.cancelled {
        return Err(Error::State);
    }
    let a = &r.quote.terms;
    let o = r.observation.as_ref().ok_or(Error::Stale)?;
    if action.carries_secret() && r.secret.is_none() {
        return Err(Error::State);
    }
    // PossibleExposure and RestoreUncertain never bypass this cutoff.
    if action == Action::ClaimExternal
        && r.public_evidence.is_none()
        && o.common_now_latest.max(safety_upper(a)?) >= a.deadlines.latest_new_exposure
    {
        return Err(Error::Deadline);
    }
    if matches!(action, Action::FundCec | Action::FundExternal)
        || (action == Action::ClaimExternal && r.public_evidence.is_none())
    {
        freshness_gate(a, o)?;
    }
    match action {
        Action::FundCec => {
            if r.role != Role::CecContributor
                || o.cec != LegState::Unfunded
                || o.external != LegState::Unfunded
                || r.disclosure != DisclosureState::Private
                || o.common_now_latest.max(safety_upper(a)?) >= a.quote_expiry
                || o.common_now_latest.max(safety_upper(a)?) >= a.deadlines.latest_new_exposure
                || o.cec_cursor.native_time >= a.cec_activation_cutoff
                || a.cec_expiry.saturating_sub(o.cec_cursor.native_time) < a.cec_minimum_remaining
            {
                return Err(Error::State);
            }
        }
        Action::FundExternal => {
            if r.role != Role::ExternalContributor
                || !assured_funding(&o.cec)
                || o.external != LegState::Unfunded
                || r.disclosure != DisclosureState::Private
                || o.common_now_latest.max(safety_upper(a)?) >= a.deadlines.latest_new_exposure
            {
                return Err(Error::State);
            }
        }
        Action::ClaimExternal => {
            if r.role != Role::CecContributor
                || (!assured_funding(&o.external)
                    && !(r.public_evidence.is_some()
                        && matches!(
                            o.external,
                            LegState::ClaimPending { .. }
                                | LegState::Reorged { .. }
                                | LegState::RefundEligible
                                | LegState::RefundPending { .. }
                        )))
                || (!assured_funding(&o.cec)
                    && !matches!(
                        o.cec,
                        LegState::ClaimPending { .. } | LegState::Claimed { .. }
                    )
                    && !(r.public_evidence.is_some() && matches!(o.cec, LegState::Refunded { .. })))
            {
                return Err(Error::State);
            }
            if matches!(
                a.external,
                ExternalNetwork::BaseUsdc { .. } | ExternalNetwork::EthereumEth { .. }
            ) && o.external_cursor.native_time >= a.external_expiry
            {
                return Err(Error::Deadline);
            }
        }
        Action::ClaimCec => {
            if r.role != Role::ExternalContributor
                || !assured_funding(&o.cec)
                || o.cec_cursor.native_time >= a.cec_expiry
            {
                return Err(Error::Deadline);
            }
        }
        Action::RefundCec => {
            if r.role != Role::CecContributor
                || o.cec_cursor.native_time < a.cec_expiry
                || !(assured_funding(&o.cec) || o.cec == LegState::RefundEligible)
            {
                return Err(Error::Deadline);
            }
        }
        Action::WithdrawExternal { destination } => {
            let LegState::WithdrawalCredit {
                assurance,
                resolution,
                withdrawal,
                ..
            } = &o.external
            else {
                return Err(Error::State);
            };
            let owner = match resolution {
                ExternalResolution::Claim => Role::CecContributor,
                ExternalResolution::Refund => Role::ExternalContributor,
            };
            if !matches!(a.external, ExternalNetwork::EthereumEth { .. })
                || destination == [0; 20]
                || r.role != owner
                || !assurance.accepted()
                || matches!(withdrawal, WithdrawalState::Pending { .. })
            {
                return Err(Error::State);
            }
            freshness_gate(a, o)?;
        }
        Action::RefundExternal => {
            let mature = match a.external {
                ExternalNetwork::Bitcoin { .. } => {
                    o.external_cursor.native_time > a.external_expiry
                }
                ExternalNetwork::BaseUsdc { .. } | ExternalNetwork::EthereumEth { .. } => {
                    o.external_cursor.native_time >= a.external_expiry
                }
            };
            if r.role != Role::ExternalContributor
                || !mature
                || !(assured_funding(&o.external) || o.external == LegState::RefundEligible)
            {
                return Err(Error::Deadline);
            }
        }
    }
    Ok(())
}
fn workflow(c: &LegState, e: &LegState, d: DisclosureState) -> Workflow {
    match (c, e) {
        (_, LegState::WithdrawalCredit { assurance, .. }) if assurance.accepted() => {
            Workflow::WithdrawalRequired
        }
        (LegState::Claimed { assurance: a, .. }, LegState::Claimed { assurance: b, .. })
            if a.accepted() && b.accepted() =>
        {
            Workflow::Completed
        }
        (LegState::Refunded { assurance: a, .. }, LegState::Refunded { assurance: b, .. })
            if a.accepted() && b.accepted() =>
        {
            Workflow::Refunded
        }
        (LegState::Claimed { .. }, LegState::Refunded { .. })
        | (LegState::Refunded { .. }, LegState::Claimed { .. }) => Workflow::MixedOutcome,
        (LegState::Attention | LegState::Unknown, _)
        | (_, LegState::Attention | LegState::Unknown) => Workflow::Attention,
        _ if d != DisclosureState::Private => Workflow::MonitoringRecovery,
        (LegState::Unfunded, LegState::Unfunded) => Workflow::AwaitingFunding,
        (LegState::Funded(_), LegState::Funded(_)) => Workflow::ActionNeeded,
        _ => Workflow::Confirming,
    }
}

// Status only: retain the monetary observation and all execution/recovery gates.
// A locally retained funding attempt precludes an absence advisory even if a
// later adapter reports Unfunded. This includes intents without an outbox yet.
fn native_refund_without_external_funding(state: &State, swap: Hash, r: &Record) -> bool {
    matches!(
        r.observation.as_ref().map(|o| (&o.cec, &o.external)),
        Some((LegState::Refunded { assurance, .. }, LegState::Unfunded))
            if assurance.accepted()
    ) && r.disclosure == DisclosureState::Private
        && r.outbox.iter().all(|o| o.receipt.is_some())
        && !r
            .outbox
            .iter()
            .any(|o| o.effect.action == Action::FundExternal)
        && !state
            .intents
            .values()
            .any(|i| i.swap == swap && i.action == Some(Action::FundExternal))
}

/// CEC-only public settlement requires current, complete finalized evidence
/// that the ETH leg remained absent after its immutable funding expiry. Saved
/// empty state or an incomplete scan cannot supply this terminal conclusion.
fn public_external_absence_proven(r: &Record) -> bool {
    let Some(o) = &r.public_observation else {
        return false;
    };
    let Some(e) = &o.eth else {
        return false;
    };
    let Ok(now) = o.safety_now() else {
        return false;
    };
    r.public_terminal_proof
        .as_ref()
        .is_some_and(|p| p.cec_spendable)
        && o.scan_coverage.complete
        && !o.health.endpoint_quarantined
        && e.coherent
        && e.exact_identity
        && e.extends_retained_finalized
        && e.account_ready
        && e.unresolved_obligations == 0
        && e.latest_state == LegState::Unfunded
        && e.finalized_state == LegState::Unfunded
        && e.finalized.native_time >= r.quote.terms.external_expiry
        && now.checked_sub(e.observed_at).is_some_and(|age| age <= 30)
        && now
            .checked_sub(e.latest.native_time)
            .is_some_and(|lag| lag <= 90)
}

#[cfg(feature = "local-fault-tests")]
fn completed_record(r: &Record) -> bool {
    let Some(o) = &r.observation else {
        return false;
    };
    let assured_terminal = |leg: &LegState| match leg {
        LegState::Claimed { assurance, .. } | LegState::Refunded { assurance, .. } => {
            assurance.accepted()
        }
        _ => false,
    };
    assured_terminal(&o.cec)
        && assured_terminal(&o.external)
        && matches!(
            workflow(&o.cec, &o.external, r.disclosure),
            Workflow::Completed | Workflow::Refunded | Workflow::MixedOutcome
        )
}

#[cfg(test)]
mod tests;

#[cfg(test)]
#[path = "engine/public_tests.rs"]
pub(crate) mod public_tests;
