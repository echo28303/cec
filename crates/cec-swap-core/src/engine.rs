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
    outbox: Vec<Outbox>,
    events: Vec<String>,
    #[serde(default)]
    cancelled: bool,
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

/// One process/writer owns the durable lease. Public status is secret-free;
/// status itself does not scan. `reconcile` is the explicit persistent scan.
pub struct SwapEngine {
    journal: EncryptedJournal,
    state: State,
    policy: LocalPolicy,
}
// Stable frontend boundary carries separate CAS, intent, authority and adapter
// arguments; keep those explicit rather than folding authority into a boolean.
#[allow(clippy::too_many_arguments)]
impl SwapEngine {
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
            journal: EncryptedJournal::create(directory, keyring, &raw)?,
            state,
            policy,
        })
    }
    pub fn open(directory: &Path, keyring: &Path, policy: LocalPolicy) -> Result<Self> {
        policy.validate()?;
        let (journal, raw) = EncryptedJournal::open(directory, keyring)?;
        let state = decode(&raw)?;
        let s = Self {
            journal,
            state,
            policy,
        };
        s.validate_state()?;
        Ok(s)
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
        let swap = quote.verify()?;
        self.policy.accepts(&quote.terms)?;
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
        let workflow = if r.cancelled {
            Workflow::Cancelled
        } else if native_refund_without_external_funding(&self.state, swap, r) {
            Workflow::CecRefundedExternalUnfunded
        } else {
            workflow(&cec, &external, r.disclosure)
        };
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
            journal,
            state,
            policy,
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
            self.policy.accepts(&r.quote.terms)?;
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
    fn commit(&mut self, next: State) -> Result<()> {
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
        self.journal.append(self.version(), &encode(&next)?)?;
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
