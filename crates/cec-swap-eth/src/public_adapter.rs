//! Disabled Sepolia candidate composed with the actual shared native CEC leg.
//! All shipped constructors reject activation. Tests inject transport and clock
//! behind the same evidence/nonce/intent implementation, never local-fixture ETH.
use crate::public_account::*;
use crate::public_evidence::{self as evidence, *};
use crate::public_rpc::{RpcMethod, RpcTransport};
use crate::*;
use cec_swap_core::{
    Error, Result, Secret,
    adapter::{self, *},
    public_policy::*,
    terms::{Agreement, ExternalNetwork, Role},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    path::Path,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

// Private operation boundary: shipped callers have only the opaque engine
// permit. Tests may implement checked recovery authority inside this module;
// no constructor or alternate authority is exported by the candidate.
trait EthOperationAuthority {
    fn check(&self) -> Result<()>;
    fn authorization(&self) -> &PublicAuthorization;
    fn action(&self) -> Action;
    fn intent(&self) -> Hash;
    fn agreement_digest(&self) -> Hash;
    fn policy_digest(&self) -> Hash;
    fn journal_sequence(&self) -> u64;
    fn value(&self) -> u128;
    fn secret(&self) -> Option<&Hash>;
    fn write_class(&self) -> cec_swap_core::public_store::WriteClass;
    fn sign(
        &self,
        plan: &TransactionPlan,
        input: &[u8],
        key: &Hash,
        a: &Agreement,
    ) -> Result<Vec<u8>>;
    fn refresh<C: NativeCecLeg, T: RpcTransport, S: AdapterPersistence>(
        &self,
        adapter: &mut PublicPairAdapter<C, T, S>,
    ) -> Result<()>;
}
impl EthOperationAuthority for PublicPermit<'_> {
    fn check(&self) -> Result<()> {
        PublicPermit::check(self)
    }
    fn authorization(&self) -> &PublicAuthorization {
        PublicPermit::authorization(self)
    }
    fn action(&self) -> Action {
        PublicPermit::action(self)
    }
    fn intent(&self) -> Hash {
        PublicPermit::intent(self)
    }
    fn agreement_digest(&self) -> Hash {
        PublicPermit::agreement_digest(self)
    }
    fn policy_digest(&self) -> Hash {
        PublicPermit::policy_digest(self)
    }
    fn journal_sequence(&self) -> u64 {
        PublicPermit::journal_sequence(self)
    }
    fn value(&self) -> u128 {
        PublicPermit::value(self)
    }
    fn secret(&self) -> Option<&Hash> {
        PublicPermit::secret(self)
    }
    fn write_class(&self) -> cec_swap_core::public_store::WriteClass {
        PublicPermit::write_class(self)
    }
    fn sign(
        &self,
        plan: &TransactionPlan,
        input: &[u8],
        key: &Hash,
        a: &Agreement,
    ) -> Result<Vec<u8>> {
        cec_swap_base::transaction::sign_public_candidate(plan, input, key, self, a)
            .map_err(adapter_error)
    }
    fn refresh<C: NativeCecLeg, T: RpcTransport, S: AdapterPersistence>(
        &self,
        adapter: &mut PublicPairAdapter<C, T, S>,
    ) -> Result<()> {
        adapter.refresh_exposure_census(self)
    }
}

#[derive(Default)]
struct RetryState(
    std::sync::Mutex<Option<u64>>,
    std::sync::Mutex<Option<PublicErrorClass>>,
);
impl RetryState {
    fn failure(&self) -> Option<PublicErrorClass> {
        *self.1.lock().unwrap_or_else(|e| e.into_inner())
    }
    fn record_failure(&self, class: Option<PublicErrorClass>) {
        *self.1.lock().unwrap_or_else(|e| e.into_inner()) = class;
    }
    fn get(&self) -> Option<u64> {
        *self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
    fn set(&self, value: Option<u64>) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = value;
    }
}
/// All helper reads share the same rate-limit state, including headers,
/// historical receipts, EIP-1898 selectors and capability probes.
struct TrackedTransport<'a, T> {
    rpc: &'a T,
    retry_after: &'a RetryState,
    clock: fn() -> u64,
}
impl<T: RpcTransport> RpcTransport for TrackedTransport<'_, T> {
    fn request(
        &self,
        method: RpcMethod,
        params: Value,
        deadline: Instant,
        guard: &mut dyn FnMut() -> bool,
    ) -> std::result::Result<Value, crate::public_rpc::RpcError> {
        use crate::public_rpc::RpcError;
        if self.retry_after.get().is_some_and(|n| (self.clock)() < n) {
            return Err(RpcError::RateLimited {
                retry_at: Instant::now()
                    + Duration::from_secs(
                        self.retry_after
                            .get()
                            .unwrap_or((self.clock)())
                            .saturating_sub((self.clock)()),
                    ),
            });
        }
        let result = self.rpc.request(method, params, deadline, guard);
        if let Err(error) = &result {
            self.retry_after.record_failure(Some(match error {
                RpcError::Authentication | RpcError::Tls => PublicErrorClass::Authentication,
                RpcError::RateLimited { .. }
                | RpcError::RateLimitedBeyondDeadline
                | RpcError::HttpStatus(429 | 503) => PublicErrorClass::RateLimited,
                RpcError::CapabilityUnsupported | RpcError::MethodForbidden => {
                    PublicErrorClass::CapabilityUnsupported
                }
                _ => PublicErrorClass::Unavailable,
            }));
        }
        match &result {
            Err(RpcError::RateLimited { retry_at }) => {
                let delay = retry_at.saturating_duration_since(Instant::now());
                let seconds = delay
                    .as_secs()
                    .saturating_add(u64::from(delay.subsec_nanos() != 0));
                self.retry_after
                    .set(Some((self.clock)().saturating_add(seconds)));
            }
            Err(RpcError::HttpStatus(429 | 503)) => {
                self.retry_after.set(Some((self.clock)().saturating_add(5)))
            }
            _ => {}
        }
        result
    }
}

/// Essential transitions and independent bytes use encrypted, authenticated
/// durable state. Headers are separately appended as deltas, never replicated
/// inside each financial snapshot.
pub trait AdapterPersistence {
    fn transition(&mut self, bytes: &[u8]) -> Result<()>;
    fn transition_with_class(
        &mut self,
        bytes: &[u8],
        class: cec_swap_core::public_store::WriteClass,
    ) -> Result<()> {
        if matches!(
            class,
            cec_swap_core::public_store::WriteClass::EssentialRecovery
        ) {
            self.transition(bytes)
        } else {
            Err(Error::ProductionDisabled)
        }
    }
    fn submission_audit(&self) -> PublicSubmissionAudit {
        PublicSubmissionAudit::EngineRequired
    }
    fn headers(&mut self, headers: &[Header]) -> Result<()>;
    fn recovery_headers(&mut self, headers: &[Header]) -> Result<()> {
        self.headers(headers)
    }
    fn disclosure(&mut self, bytes: &[u8]) -> Result<()>;
    fn check(&self) -> Result<()>;
    fn exposure_capacity(&self) -> Result<bool> {
        // Missing native-history/budget binding is never public exposure
        // authority. Protective recovery does not depend on this capacity.
        Ok(false)
    }
}
/// Version-2 encrypted delta stream under the same role quota ledger used by
/// the engine and protected native history. Replay reads every earlier link.
pub struct PublicAdapterPersistence {
    journal: cec_swap_core::public_store::PublicJournal,
    state: Value,
}
#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
enum AdapterDelta {
    Recovery { patch: Value },
    Headers { headers: Vec<Header> },
    Disclosure { disclosure: Value },
}
impl PublicAdapterPersistence {
    pub fn retained_object_members(
        &self,
    ) -> Vec<(String, Hash, cec_swap_core::public_store::Usage)> {
        self.journal.retained_object_members()
    }
    pub fn create(
        directory: &Path,
        keyring: &Path,
        recovery: &[u8],
        forecast: cec_swap_core::public_store::Usage,
        budget: cec_swap_core::public_store::SharedRoleBudget,
    ) -> Result<Self> {
        let binding: AdapterRecovery =
            serde_json::from_slice(recovery).map_err(|_| Error::Rollback)?;
        if budget.identity()?
            != (
                SEPOLIA,
                binding.account.address,
                binding.agreement,
                policy_digest(),
            )
        {
            return Err(Error::Terms);
        }
        let state = json!({"recovery":serde_json::from_slice::<Value>(recovery).map_err(|_|Error::Adapter)?,"header_head":hx(&[0;32]),"disclosure":Value::Null});
        let bytes = serde_json::to_vec(&state).map_err(|_| Error::Adapter)?;
        let journal = cec_swap_core::public_store::PublicJournal::create(
            directory,
            keyring,
            policy_digest(),
            &bytes,
            "adapter-initialized",
            forecast,
            budget,
        )?;
        Ok(Self { journal, state })
    }
    pub fn open(
        directory: &Path,
        keyring: &Path,
        budget: cec_swap_core::public_store::SharedRoleBudget,
    ) -> Result<(Self, Vec<Header>)> {
        use cec_swap_core::public_store::Update;
        let identity = budget.identity()?;
        let mut state = Value::Null;
        let mut retained = Vec::new();
        let journal = cec_swap_core::public_store::PublicJournal::open(
            directory,
            keyring,
            policy_digest(),
            |record| {
                match &record.update {
                    Update::FullSnapshot { state: bytes } => {
                        let next: Value =
                            serde_json::from_slice(bytes).map_err(|_| Error::Rollback)?;
                        if !state.is_null() && next["header_head"] != state["header_head"] {
                            return Err(Error::Rollback);
                        }
                        state = next;
                    }
                    Update::ObservationUpdate { observation } => {
                        let delta: AdapterDelta =
                            serde_json::from_slice(observation).map_err(|_| Error::Rollback)?;
                        if let AdapterDelta::Headers { headers } = &delta {
                            retained.extend(headers.iter().cloned());
                        }
                        apply_delta(&mut state, &delta)?;
                    }
                    Update::RetainedObject { .. } => {}
                }
                Ok(digest(
                    &serde_json::to_vec(&state).map_err(|_| Error::Rollback)?,
                ))
            },
            budget,
        )?;
        let binding: AdapterRecovery =
            serde_json::from_value(state["recovery"].clone()).map_err(|_| Error::Rollback)?;
        if identity
            != (
                SEPOLIA,
                binding.account.address,
                binding.agreement,
                policy_digest(),
            )
        {
            return Err(Error::Terms);
        }
        Ok((Self { journal, state }, retained))
    }
    pub fn recovery_bytes(&self) -> Result<Vec<u8>> {
        self.journal.check_current()?;
        let mut r = self.state["recovery"].clone();
        if !self.state["disclosure"].is_null() {
            r["public_disclosure"] = self.state["disclosure"].clone();
        }
        serde_json::to_vec(&r).map_err(|_| Error::Adapter)
    }
    fn write_headers(
        &mut self,
        headers: &[Header],
        class: cec_swap_core::public_store::WriteClass,
    ) -> Result<()> {
        for page in headers.chunks(8) {
            self.delta(
                AdapterDelta::Headers {
                    headers: page.to_vec(),
                },
                "header-certificate-page",
                class,
            )?;
        }
        Ok(())
    }
    fn delta(
        &mut self,
        delta: AdapterDelta,
        name: &str,
        class: cec_swap_core::public_store::WriteClass,
    ) -> Result<()> {
        let mut next = self.state.clone();
        apply_delta(&mut next, &delta)?;
        let bytes = serde_json::to_vec(&delta).map_err(|_| Error::Adapter)?;
        let new = digest(&serde_json::to_vec(&next).map_err(|_| Error::Adapter)?);
        self.journal.append_observation(
            self.journal.sequence(),
            self.journal.state_digest(),
            &bytes,
            new,
            name,
            class,
        )?;
        self.state = next;
        Ok(())
    }
}
fn merge_patch(state: &mut Value, patch: &Value) -> Result<()> {
    let entries = patch.as_object().ok_or(Error::Rollback)?;
    let target = state.as_object_mut().ok_or(Error::Rollback)?;
    for (key, value) in entries {
        if value.is_object() && target.get(key).is_some_and(Value::is_object) {
            merge_patch(target.get_mut(key).ok_or(Error::Rollback)?, value)?;
        } else {
            target.insert(key.clone(), value.clone());
        }
    }
    Ok(())
}
fn difference(old: &Value, new: &Value) -> Value {
    if let (Some(a), Some(b)) = (old.as_object(), new.as_object()) {
        let mut patch = serde_json::Map::new();
        for (key, value) in b {
            if a.get(key) != Some(value) {
                patch.insert(
                    key.clone(),
                    if a.get(key).is_some_and(Value::is_object) && value.is_object() {
                        difference(&a[key], value)
                    } else {
                        value.clone()
                    },
                );
            }
        }

        Value::Object(patch)
    } else {
        new.clone()
    }
}
fn bounded_patches(patch: &Value, path: &[String], out: &mut Vec<Value>) -> Result<()> {
    let mut wrapped = patch.clone();
    for key in path.iter().rev() {
        wrapped = json!({key:wrapped});
    }
    if serde_json::to_vec(&wrapped)
        .map_err(|_| Error::Adapter)?
        .len()
        <= 2048
    {
        out.push(wrapped);
        return Ok(());
    }
    let object = patch.as_object().ok_or(Error::Limit)?;
    for (key, value) in object {
        let mut next = path.to_vec();
        next.push(key.clone());
        bounded_patches(value, &next, out)?;
    }
    Ok(())
}
fn apply_delta(state: &mut Value, delta: &AdapterDelta) -> Result<()> {
    match delta {
        AdapterDelta::Recovery { patch } => merge_patch(&mut state["recovery"], patch)?,
        AdapterDelta::Disclosure { disclosure } => state["disclosure"] = disclosure.clone(),
        AdapterDelta::Headers { headers } => {
            let mut head = hh(&state["header_head"])?;
            for h in headers {
                let bytes = serde_json::to_vec(h).map_err(|_| Error::Rollback)?;
                head = digest(&[head.as_slice(), bytes.as_slice()].concat());
            }
            state["header_head"] = json!(hx(&head));
        }
    }
    Ok(())
}
impl PublicAdapterPersistence {
    fn transition_classed(
        &mut self,
        bytes: &[u8],
        financial_class: cec_swap_core::public_store::WriteClass,
    ) -> Result<()> {
        use cec_swap_core::public_store::WriteClass;
        let recovery: Value = serde_json::from_slice(bytes).map_err(|_| Error::Adapter)?;
        if self.state["recovery"] == recovery {
            return self.check();
        }
        // A delta retains changed immutable intent/signature data; snapshots are
        // reserved for actual financial transitions, never each routine poll.
        let patch = difference(&self.state["recovery"], &recovery);
        let mut essential = serde_json::Map::new();
        let mut routine = serde_json::Map::new();
        for (key, value) in patch.as_object().ok_or(Error::Persistence)? {
            if matches!(
                key.as_str(),
                "retained_safety_high_water"
                    | "finalized_progress_at"
                    | "scan_next"
                    | "accepted_finalized"
            ) {
                routine.insert(key.clone(), value.clone());
            } else {
                essential.insert(key.clone(), value.clone());
            }
        }
        // Financial changes are atomic. A crash cannot expose a half-written
        // nonce, signed version or receipt proof to restoration. Header bytes
        // remain independent incremental records bound by header_head.
        if !essential.is_empty() {
            let mut next = self.state.clone();
            next["recovery"] = recovery;
            let bytes = Zeroizing::new(serde_json::to_vec(&next).map_err(|_| Error::Persistence)?);
            self.journal.append_full_snapshot(
                self.journal.sequence(),
                self.journal.state_digest(),
                &bytes,
                digest(&bytes),
                "adapter-financial-transition",
                financial_class,
            )?;
            self.state = next;
            return Ok(());
        }
        if routine.is_empty()
            || self.journal.budget().usage()?.watermark()?
                == cec_swap_core::public_store::Watermark::RecoveryOnly
        {
            return Ok(());
        }
        let mut patches = Vec::new();
        bounded_patches(&Value::Object(routine), &[], &mut patches)?;
        for patch in patches {
            self.delta(
                AdapterDelta::Recovery { patch },
                "adapter-routine-observation",
                WriteClass::Routine,
            )?;
        }
        Ok(())
    }
}
impl AdapterPersistence for PublicAdapterPersistence {
    fn transition(&mut self, bytes: &[u8]) -> Result<()> {
        self.transition_classed(
            bytes,
            cec_swap_core::public_store::WriteClass::EssentialRecovery,
        )
    }
    fn transition_with_class(
        &mut self,
        bytes: &[u8],
        class: cec_swap_core::public_store::WriteClass,
    ) -> Result<()> {
        self.transition_classed(bytes, class)
    }
    fn submission_audit(&self) -> PublicSubmissionAudit {
        PublicSubmissionAudit::ProtectedAdapterJournal
    }
    fn headers(&mut self, headers: &[Header]) -> Result<()> {
        self.write_headers(headers, cec_swap_core::public_store::WriteClass::Routine)
    }
    fn recovery_headers(&mut self, headers: &[Header]) -> Result<()> {
        self.write_headers(
            headers,
            cec_swap_core::public_store::WriteClass::EssentialRecovery,
        )
    }
    fn disclosure(&mut self, bytes: &[u8]) -> Result<()> {
        use cec_swap_core::public_store::WriteClass;
        let value = serde_json::from_slice(bytes).map_err(|_| Error::Adapter)?;
        if self.state["disclosure"] == value {
            return self.check();
        }
        self.delta(
            AdapterDelta::Disclosure { disclosure: value },
            "independent-public-disclosure",
            WriteClass::EssentialRecovery,
        )
    }
    fn exposure_capacity(&self) -> Result<bool> {
        self.journal.budget().exposure_capacity()
    }
    fn check(&self) -> Result<()> {
        self.journal.check_current()
    }
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdapterRecovery {
    pub schema: u32,
    pub policy: Hash,
    pub agreement: Hash,
    pub pins: DeploymentPins,
    pub terms: Terms,
    pub account: PublicAccount,
    pub signer: SignerRef,
    pub public_disclosure: Option<PublicDisclosure>,
    pub funding: Option<Hash>,
    pub funding_proven: bool,
    #[serde(default)]
    pub initial_provision_verified: bool,
    pub accepted_finalized: Option<Header>,
    #[serde(default)]
    pub quarantined: bool,
    #[serde(default)]
    pub contradictions: Vec<Hash>,
    pub finalized_progress_at: u64,
    pub retained_safety_high_water: u64,
    pub scan_next: u64,
    pub events: BTreeMap<String, RetainedEvent>,
    pub key: Option<Secret>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetainedEvent {
    pub transaction: Hash,
    pub block: Header,
    pub signature: Hash,
    #[serde(default)]
    pub funding_proof: Option<FundingProof>,
}

#[derive(Clone, Serialize)]
pub struct FundingProof {
    pub certificate: ReceiptCertificate,
    pub transaction: Value,
}
impl<'de> Deserialize<'de> for FundingProof {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let value = Value::deserialize(deserializer)?;
        let (certificate, transaction) = match value {
            Value::Object(mut object) => (
                object
                    .remove("certificate")
                    .ok_or_else(|| serde::de::Error::custom("funding certificate missing"))?,
                object
                    .remove("transaction")
                    .ok_or_else(|| serde::de::Error::custom("funding transaction missing"))?,
            ),
            Value::Array(mut array) if array.len() == 2 => {
                let transaction = array.pop().unwrap();
                (array.pop().unwrap(), transaction)
            }
            _ => return Err(serde::de::Error::custom("funding proof shape")),
        };
        // Deserialize u128 through serde_json directly; serde's untagged
        // buffering cannot represent these exact monetary integer fields.
        let certificate = serde_json::from_value(certificate)
            .map_err(|_| serde::de::Error::custom("funding certificate shape"))?;
        Ok(Self {
            certificate,
            transaction,
        })
    }
}

pub struct PublicPairAdapter<C: NativeCecLeg, T: RpcTransport, S: AdapterPersistence> {
    pub native: C,
    pub rpc: T,
    pub persistence: S,
    recovery: AdapterRecovery,
    certificates: Certificates,
    pub endpoint_id: String,
    pub clock_healthy: bool,
    pub monitor_ready: bool,
    pub storage_ready: bool,
    clock: fn() -> u64,
    eth_not_before: Option<u64>,
    monitor_controls_scan: bool,
    retry_after: RetryState,
    capabilities_ready: bool,
    last_heads: Option<PublicHeads>,
    last_native: Option<CecVerifiedEvidence>,
    fresh_eth_observation: bool,
    discovery_complete: bool,
}
impl<C: NativeCecLeg, T: RpcTransport, S: AdapterPersistence> PublicPairAdapter<C, T, S> {
    /// No deployment, endpoint, or fee setting opens the shipped execution gate.
    pub fn activate(
        _native: C,
        _rpc: T,
        _persistence: S,
        _recovery: AdapterRecovery,
    ) -> Result<Self> {
        Err(Error::ProductionDisabled)
    }
    #[cfg(test)]
    pub(crate) fn candidate(
        native: C,
        rpc: T,
        mut persistence: S,
        recovery: AdapterRecovery,
        certificates: Certificates,
        clock: fn() -> u64,
    ) -> Result<Self> {
        recovery.pins.validate()?;
        recovery.account.validate_restore()?;
        if recovery.schema != 2
            || recovery.policy != policy_digest()
            || recovery.agreement != recovery.account.agreement
            || recovery.terms.offer != recovery.agreement
        {
            return Err(Error::Terms);
        }
        persistence.transition(&serde_json::to_vec(&recovery).map_err(|_| Error::Adapter)?)?;
        Ok(Self {
            native,
            rpc,
            persistence,
            recovery,
            certificates,
            endpoint_id: "injected-operator-geth".into(),
            clock_healthy: true,
            monitor_ready: true,
            storage_ready: true,
            clock,
            eth_not_before: None,
            monitor_controls_scan: false,
            retry_after: RetryState::default(),
            capabilities_ready: false,
            last_heads: None,
            last_native: None,
            fresh_eth_observation: false,
            discovery_complete: false,
        })
    }
    pub fn reconnect(&mut self, endpoint_id: String, rpc: T) -> Result<()> {
        if endpoint_id.is_empty()
            || endpoint_id.len() > 128
            || !endpoint_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(Error::Terms);
        }
        self.rpc = rpc;
        self.endpoint_id = endpoint_id;
        self.capabilities_ready = false;
        // Existing anchors, intents and disclosure remain pinned. The next
        // observation performs the full capability/continuity reconciliation.
        Ok(())
    }
    fn deadline() -> Instant {
        Instant::now() + Duration::from_secs(30)
    }
    fn call(&self, m: RpcMethod, params: Value, d: Instant) -> Result<Value> {
        let tracked = TrackedTransport {
            rpc: &self.rpc,
            retry_after: &self.retry_after,
            clock: self.clock,
        };
        tracked.request(m, params, d, &mut || true).map_err(|_| {
            if self.retry_after.get().is_some_and(|n| (self.clock)() < n) {
                Error::Stale
            } else {
                Error::Adapter
            }
        })
    }
    fn id(&self) -> Hash {
        self.recovery.terms.id(SEPOLIA, self.recovery.pins.escrow)
    }
    fn commit(&mut self) -> Result<()> {
        self.recovery.accepted_finalized = self.certificates.accepted_finalized.clone();
        self.recovery.quarantined = self.certificates.quarantined;
        self.recovery.contradictions = self.certificates.contradictions.clone();
        self.recovery.scan_next = self.certificates.scan_next;
        let b = Zeroizing::new(serde_json::to_vec(&self.recovery).map_err(|_| Error::Adapter)?);
        self.persistence.transition(&b)
    }
    fn commit_with_permit(&mut self, permit: &PublicPermit<'_>) -> Result<()> {
        self.commit_with_authority(permit)
    }
    fn commit_with_authority<P: EthOperationAuthority>(&mut self, permit: &P) -> Result<()> {
        self.recovery.accepted_finalized = self.certificates.accepted_finalized.clone();
        self.recovery.quarantined = self.certificates.quarantined;
        self.recovery.contradictions = self.certificates.contradictions.clone();
        self.recovery.scan_next = self.certificates.scan_next;
        let bytes = Zeroizing::new(serde_json::to_vec(&self.recovery).map_err(|_| Error::Adapter)?);
        self.persistence
            .transition_with_class(&bytes, permit.write_class())
    }
    pub fn recovery_bytes(&self) -> Result<Vec<u8>> {
        self.persistence.check()?;
        serde_json::to_vec(&self.recovery).map_err(|_| Error::Adapter)
    }
    fn policy(&self, a: &Agreement) -> PublicPolicy {
        PublicPolicy {
            cec_genesis: a.cec_genesis,
            cec_network: a.cec_network,
            cec_configuration: a.cec_configuration,
            native_profile: a.native_profile,
            external: self.external_network(),
        }
    }
    fn check(&self, a: &Agreement) -> Result<()> {
        self.policy(a).accepts(a)?;
        let t = &self.recovery.terms;
        if a.digest()? != self.recovery.agreement
            || a.hashlock != t.hashlock
            || a.external_gross != t.amount
            || a.external_min_receive != t.amount
            || a.external_expiry != t.refund_at
            || a.nonce != t.nonce
            || a.external_claim_destination != t.recipient
            || a.external_refund_destination != t.refund_recipient
            || t.funder != t.refund_recipient
            || t.offer != a.digest()?
        {
            return Err(Error::Terms);
        }
        Ok(())
    }
    fn signer_check(&self, s: &SignerRef) -> Result<()> {
        if s != &self.recovery.signer
            || s.provider != "public-eth-software-candidate"
            || s.scheme != SignerScheme::EvmTransaction
            || s.key_reference.to_lowercase() != hx(&self.recovery.account.address)
        {
            return Err(Error::Signer);
        }
        self.recovery.account.frozen_check()
    }
    fn code_check(&self, h: Hash, d: Instant) -> Result<()> {
        evidence::verify_identity(
            &TrackedTransport {
                rpc: &self.rpc,
                retry_after: &self.retry_after,
                clock: self.clock,
            },
            &self.recovery.pins,
            h,
            d,
        )?;
        if !raw(&self.call(
            RpcMethod::GetCode,
            json!([hx(&self.recovery.account.address), at(h)]),
            d,
        )?)?
        .is_empty()
        {
            return Err(Error::Signer);
        }
        Ok(())
    }
    pub fn probe_capabilities(&mut self, d: Instant) -> Result<()> {
        self.probe_capabilities_inner(d).map_err(|e| {
            if self.retry_after.get().is_some_and(|n| (self.clock)() < n) {
                Error::Stale
            } else if self.retry_after.failure() == Some(PublicErrorClass::Authentication) {
                Error::Adapter
            } else if matches!(e, Error::Observation | Error::Adapter) {
                Error::CapabilityUnsupported
            } else {
                e
            }
        })
    }
    fn probe_capabilities_inner(&mut self, d: Instant) -> Result<()> {
        let pins = &self.recovery.pins;
        let l = header_tag(
            &TrackedTransport {
                rpc: &self.rpc,
                retry_after: &self.retry_after,
                clock: self.clock,
            },
            "latest",
            d,
        )?;
        let s = header_tag(
            &TrackedTransport {
                rpc: &self.rpc,
                retry_after: &self.retry_after,
                clock: self.clock,
            },
            "safe",
            d,
        )?;
        let f = header_tag(
            &TrackedTransport {
                rpc: &self.rpc,
                retry_after: &self.retry_after,
                clock: self.clock,
            },
            "finalized",
            d,
        )?;
        if f.number > s.number || s.number > l.number {
            return Err(Error::Observation);
        }
        self.code_check(l.hash, d)?;
        self.code_check(s.hash, d)?;
        self.code_check(f.hash, d)?;
        let missing = [0xff; 32];
        // Hash-bound absence must be an explicit error, never ignored selector.
        for m in [
            RpcMethod::GetCode,
            RpcMethod::GetBalance,
            RpcMethod::GetTransactionCount,
        ] {
            if (TrackedTransport {
                rpc: &self.rpc,
                retry_after: &self.retry_after,
                clock: self.clock,
            })
            .request(m, json!([hx(&pins.escrow), at(missing)]), d, &mut || true)
            .is_ok()
            {
                return Err(Error::Observation);
            }
        }
        if (TrackedTransport {
            rpc: &self.rpc,
            retry_after: &self.retry_after,
            clock: self.clock,
        })
        .request(
            RpcMethod::Call,
            json!([{"to":hx(&pins.escrow),"data":hx(&calldata("VERSION()",&[]))},at(missing)]),
            d,
            &mut || true,
        )
        .is_ok()
        {
            return Err(Error::Observation);
        }
        if !self
            .call(RpcMethod::GetBlockByHash, json!([hx(&missing), false]), d)?
            .is_null()
        {
            return Err(Error::Observation);
        }
        evidence::verify_identity(
            &TrackedTransport {
                rpc: &self.rpc,
                retry_after: &self.retry_after,
                clock: self.clock,
            },
            pins,
            pins.deployment.hash,
            d,
        )?;
        if pins.deployment.number == 0
            || !raw(&self.call(
                RpcMethod::GetCode,
                json!([hx(&pins.escrow), at(pins.deployment.parent)]),
                d,
            )?)?
            .is_empty()
        {
            return Err(Error::Observation);
        }
        let deployment = self.call(
            RpcMethod::GetTransactionByHash,
            json!([hx(&pins.deployment_transaction)]),
            d,
        )?;
        if !deployment["to"].is_null()
            || hh(&deployment["hash"])? != pins.deployment_transaction
            || raw(&deployment["input"])? != pins.creation_input
            || quantity(&deployment["value"])? != pins.creation_value
        {
            return Err(Error::Network);
        }
        let receipt = self.call(
            RpcMethod::GetTransactionReceipt,
            json!([hx(&pins.deployment_transaction)]),
            d,
        )?;
        if quantity(&receipt["status"])? != 1
            || hh(&receipt["blockHash"])? != pins.deployment.hash
            || raw(&receipt["contractAddress"])? != pins.escrow
        {
            return Err(Error::Network);
        }
        self.pool(d)?;
        for e in self.recovery.events.values() {
            evidence::verify_identity(
                &TrackedTransport {
                    rpc: &self.rpc,
                    retry_after: &self.retry_after,
                    clock: self.clock,
                },
                pins,
                e.block.hash,
                d,
            )?;
            let v = self.call(
                RpcMethod::GetTransactionReceipt,
                json!([hx(&e.transaction)]),
                d,
            )?;
            if v.is_null() || hh(&v["blockHash"])? != e.block.hash {
                return Err(Error::Observation);
            }
        }
        if self.call(RpcMethod::Syncing, json!([]), d)? != Value::Bool(false) {
            return Err(Error::Stale);
        }
        for selector in ["latest", "pending"] {
            let block = self.call(RpcMethod::GetBlockByNumber, json!([selector, true]), d)?;
            let transactions = block["transactions"]
                .as_array()
                .ok_or(Error::CapabilityUnsupported)?;
            if transactions.len() > 16_384 || transactions.iter().any(|v| !v.is_object()) {
                return Err(Error::CapabilityUnsupported);
            }
        }
        self.capabilities_ready = true;
        Ok(())
    }
    fn pool(&self, d: Instant) -> Result<Vec<Hash>> {
        let pool = self.call(
            RpcMethod::TxpoolContentFrom,
            json!([hx(&self.recovery.account.address)]),
            d,
        )?;
        let mut hashes = Vec::new();
        for kind in ["pending", "queued"] {
            for tx in pool[kind].as_object().ok_or(Error::Observation)?.values() {
                let hash = hh(&tx["hash"])?;
                let own = self
                    .recovery
                    .account
                    .prepared
                    .values()
                    .find(|p| p.transaction() == Some(hash))
                    .ok_or(Error::NonceConflict)?;
                if raw(&tx["from"])? != own.plan.signer
                    || raw(&tx["to"])? != own.plan.to
                    || raw(&tx["input"])? != own.input
                    || quantity(&tx["value"])? != own.plan.value
                    || quantity(&tx["nonce"])? != own.plan.nonce as u128
                {
                    return Err(Error::NonceConflict);
                }
                hashes.push(hash);
            }
        }
        Ok(hashes)
    }
    fn nonce_at(&self, h: Value, d: Instant) -> Result<u64> {
        quantity(&self.call(
            RpcMethod::GetTransactionCount,
            json!([hx(&self.recovery.account.address), h]),
            d,
        )?)?
        .try_into()
        .map_err(|_| Error::NonceConflict)
    }
    fn reconcile_account(&mut self, h: &PublicHeads, d: Instant) -> Result<()> {
        let l = self.nonce_at(at(h.latest.hash), d)?;
        let f = self.nonce_at(at(h.finalized.hash), d)?;
        let p = self.nonce_at(json!("pending"), d)?;
        let pool = self.pool(d)?;
        let mut receipts = BTreeMap::new();
        for own in self.recovery.account.prepared.values() {
            let Some(tx) = own.transaction() else {
                continue;
            };
            if let Some(r) = receipt(
                &TrackedTransport {
                    rpc: &self.rpc,
                    retry_after: &self.retry_after,
                    clock: self.clock,
                },
                tx,
                &self.certificates,
                &h.latest,
                d,
            )? {
                let value = exact_transaction(
                    &TrackedTransport {
                        rpc: &self.rpc,
                        retry_after: &self.retry_after,
                        clock: self.clock,
                    },
                    tx,
                    &self.recovery.pins,
                    own.plan.signer,
                    &own.input,
                    own.plan.value,
                    d,
                )?;
                if quantity(&value["nonce"])? != own.plan.nonce as u128
                    || quantity(&value["gas"])? != own.plan.gas as u128
                    || quantity(&value["maxFeePerGas"])? != own.plan.max_fee
                    || quantity(&value["maxPriorityFeePerGas"])? != own.plan.priority_fee
                    || quantity(&value["chainId"])? != SEPOLIA as u128
                    || hh(&value["blockHash"])? != r.block.hash
                    || r.gas_used > own.plan.gas
                    || r.effective_gas_price > own.plan.max_fee
                {
                    return Err(Error::Observation);
                }
                receipts.insert(tx, r);
            }
        }
        self.recovery.account.synchronize(l, f, p, receipts, pool)?;
        self.commit()
    }
    fn current_record(&self, h: Hash, d: Instant) -> Result<crate::Record> {
        decode_record(&contract(
            &TrackedTransport {
                rpc: &self.rpc,
                retry_after: &self.retry_after,
                clock: self.clock,
            },
            &self.recovery.pins,
            "swaps(bytes32)",
            &[self.id()],
            h,
            d,
        )?)
    }
    fn credit(&self, h: Hash, d: Instant) -> Result<u128> {
        number(
            &TrackedTransport {
                rpc: &self.rpc,
                retry_after: &self.retry_after,
                clock: self.clock,
            },
            &self.recovery.pins,
            "credits(bytes32)",
            &[self.id()],
            h,
            d,
        )
    }
    fn collect_transaction_secret(&mut self, tx: Hash, d: Instant) -> Result<()> {
        let v = self.call(RpcMethod::GetTransactionByHash, json!([hx(&tx)]), d)?;
        if v.is_null() {
            return Ok(());
        }
        self.collect_transaction_bytes(&v)
    }
    fn collect_transaction_bytes(&mut self, v: &Value) -> Result<()> {
        if v["to"].is_null() {
            return Ok(());
        }
        let input = raw(&v["input"])?;
        if input.len() != 68
            || input[..4] != calldata("claim(bytes32,bytes32)", &[])[..4]
            || input[4..36] != self.id()
            || raw(&v["to"])? != self.recovery.pins.escrow
        {
            return Ok(());
        }
        let _transaction_hash = hh(&v["hash"])?;
        let secret: Hash = input[36..].try_into().map_err(|_| Error::Observation)?;
        if digest(&secret) != self.recovery.terms.hashlock {
            return Ok(());
        }
        if self.recovery.public_disclosure.is_some() {
            // The first independently authenticated public byte record is
            // durable already; repeated polls and block scans do not rewrite it.
            return Ok(());
        }
        // This is independently fetched public bytes, including reverted or
        // pending claims. Persist before any subsequent observer invocation.
        let disclosure = PublicDisclosure {
            secret: Secret::from_bytes(secret),
            transaction: input.clone(),
            evidence_digest: digest(&input),
        };
        let b = Zeroizing::new(serde_json::to_vec(&disclosure).map_err(|_| Error::Adapter)?);
        self.persistence.disclosure(&b)?;
        self.recovery.public_disclosure = Some(disclosure);
        self.commit()
    }
    fn collect_block_inputs(
        &mut self,
        selector: Value,
        expected: Option<&Header>,
        d: Instant,
    ) -> Result<()> {
        let block = self.call(RpcMethod::GetBlockByNumber, json!([selector, true]), d)?;
        if block.is_null() {
            return Err(Error::CapabilityUnsupported);
        }
        if let Some(expected) = expected {
            if parse_header(&block)? != *expected {
                return Err(Error::Observation);
            }
        }
        let transactions = block["transactions"]
            .as_array()
            .ok_or(Error::CapabilityUnsupported)?;
        if transactions.len() > 16_384 {
            return Err(Error::Limit);
        }
        for transaction in transactions {
            if !transaction.is_object() {
                return Err(Error::CapabilityUnsupported);
            }
            // Public input is evidence even when this transaction is pending,
            // reverted, or later removed. Monetary checks happen separately.
            self.collect_transaction_bytes(transaction)?;
        }
        Ok(())
    }
    pub fn collect_locator(&mut self, transaction: Hash) -> Result<()> {
        self.collect_transaction_secret(transaction, Self::deadline())
    }
    fn scan(&mut self, h: &PublicHeads, d: Instant, maximum: u64) -> Result<bool> {
        let start = self
            .certificates
            .scan_next
            .max(self.recovery.pins.deployment.number);
        let end = start
            .checked_add(maximum.checked_sub(1).ok_or(Error::Limit)?)
            .ok_or(Error::Limit)?
            .min(h.latest.number);
        if start > h.latest.number {
            return Ok(true);
        }
        let topics = [
            "Funded(bytes32,address,address,address,uint256,bytes32,uint64,bytes32,bytes32)",
            "Claimed(bytes32,bytes32)",
            "Refunded(bytes32)",
            "Withdrawn(bytes32,address,address,uint256)",
        ];
        for n in start..=end {
            let block = self
                .certificates
                .headers
                .get(&n)
                .ok_or(Error::Observation)?
                .clone();
            self.collect_block_inputs(json!(format!("0x{n:x}")), Some(&block), d)?;
            for name in topics {
                let signature = code_hash(name.as_bytes());
                let v=self.call(RpcMethod::GetLogs,json!([{"address":hx(&self.recovery.pins.escrow),"blockHash":hx(&block.hash),"topics":[hx(&signature),hx(&self.id())]}]),d)?;
                for log in v.as_array().ok_or(Error::Observation)? {
                    if log["removed"].as_bool() == Some(true)
                        || hh(&log["blockHash"])? != block.hash
                        || raw(&log["address"])? != self.recovery.pins.escrow
                    {
                        return Err(Error::Observation);
                    }
                    let tx = hh(&log["transactionHash"])?;
                    // Collection occurs before receipt/code/CEC work that can fail.
                    if name.starts_with("Claimed") {
                        let data = raw(&log["data"])?;
                        let topics = log["topics"]
                            .as_array()
                            .ok_or(Error::Observation)?
                            .iter()
                            .map(hh)
                            .collect::<Result<Vec<_>>>()?;
                        if topics != vec![signature, self.id()]
                            || data.len() != 32
                            || digest(&data) != self.recovery.terms.hashlock
                        {
                            return Err(Error::Observation);
                        }
                        let secret: Hash =
                            data.as_slice().try_into().map_err(|_| Error::Observation)?;
                        let disclosure = PublicDisclosure {
                            secret: Secret::from_bytes(secret),
                            transaction: data.clone(),
                            evidence_digest: digest(&data),
                        };
                        let bytes = Zeroizing::new(
                            serde_json::to_vec(&disclosure).map_err(|_| Error::Adapter)?,
                        );
                        if self.recovery.public_disclosure.is_none() {
                            self.persistence.disclosure(&bytes)?;
                            self.recovery.public_disclosure = Some(disclosure);
                            self.commit()?;
                        }
                        self.collect_transaction_secret(tx, d)?;
                    }
                    let r = receipt(
                        &TrackedTransport {
                            rpc: &self.rpc,
                            retry_after: &self.retry_after,
                            clock: self.clock,
                        },
                        tx,
                        &self.certificates,
                        &h.latest,
                        d,
                    )?
                    .ok_or(Error::Observation)?;
                    let expected_topics = log["topics"]
                        .as_array()
                        .ok_or(Error::Observation)?
                        .iter()
                        .map(hh)
                        .collect::<Result<Vec<_>>>()?;
                    let data = raw(&log["data"])?;
                    if !r.success
                        || !r.logs.iter().any(|l| {
                            l.address == self.recovery.pins.escrow
                                && l.topics == expected_topics
                                && l.data == data
                        })
                    {
                        return Err(Error::Observation);
                    }
                    self.recovery.events.insert(
                        format!("{}:{}", hex::encode(signature), hex::encode(tx)),
                        RetainedEvent {
                            transaction: tx,
                            block: block.clone(),
                            signature,
                            funding_proof: None,
                        },
                    );
                }
            }
            self.certificates.scan_next = n.checked_add(1).ok_or(Error::Limit)?;
        }
        self.commit()?;
        Ok(self.certificates.scan_next > h.latest.number)
    }
    fn event(&self, signature: Hash, h: &Header) -> Result<Option<RetainedEvent>> {
        let events: Vec<_> = self
            .recovery
            .events
            .values()
            .filter(|e| e.signature == signature && self.certificates.extends(&e.block, h))
            .cloned()
            .collect();
        if events.len() > 1 {
            return Err(Error::Observation);
        }
        Ok(events.first().cloned())
    }
    fn verify_funding(&mut self, h: &Header, d: Instant) -> Result<Option<ReceiptCertificate>> {
        let signature = code_hash(
            b"Funded(bytes32,address,address,address,uint256,bytes32,uint64,bytes32,bytes32)",
        );
        let Some(event) = self.event(signature, h)? else {
            return Ok(None);
        };
        let l = self
            .last_heads
            .as_ref()
            .ok_or(Error::Observation)?
            .latest
            .clone();
        let (r, transaction) = if let Some(proof) = event.funding_proof.clone() {
            (proof.certificate, proof.transaction)
        } else {
            let r = receipt(
                &TrackedTransport {
                    rpc: &self.rpc,
                    retry_after: &self.retry_after,
                    clock: self.clock,
                },
                event.transaction,
                &self.certificates,
                &l,
                d,
            )?
            .ok_or(Error::Observation)?;
            let transaction = self.call(
                RpcMethod::GetTransactionByHash,
                json!([hx(&event.transaction)]),
                d,
            )?;
            (r, transaction)
        };
        if r.transaction != event.transaction
            || r.block != event.block
            || hh(&transaction["hash"])? != event.transaction
            || raw(&transaction["from"])? != self.recovery.terms.funder
            || raw(&transaction["to"])? != self.recovery.pins.escrow
            || raw(&transaction["input"])? != self.recovery.terms.fund_calldata()
            || quantity(&transaction["value"])? != self.recovery.terms.amount
        {
            return Err(Error::Observation);
        }
        let (topics, data) = self
            .recovery
            .terms
            .funding_event(SEPOLIA, self.recovery.pins.escrow);
        if !r.success
            || !self.certificates.extends(&r.block, h)
            || r.block.timestamp >= self.recovery.terms.refund_at
            || r.logs
                .iter()
                .filter(|x| {
                    x.address == self.recovery.pins.escrow && x.topics == topics && x.data == data
                })
                .count()
                != 1
        {
            return Err(Error::Observation);
        }
        let key = format!(
            "{}:{}",
            hex::encode(signature),
            hex::encode(event.transaction)
        );
        self.recovery
            .events
            .get_mut(&key)
            .ok_or(Error::Observation)?
            .funding_proof = Some(FundingProof {
            certificate: r.clone(),
            transaction,
        });
        self.recovery.funding = Some(event.transaction);
        if self
            .certificates
            .accepted_finalized
            .as_ref()
            .is_some_and(|f| self.certificates.extends(&r.block, f))
        {
            self.recovery.funding_proven = true;
        }
        Ok(Some(r))
    }
    fn state_at(&mut self, h: &Header, finalized: bool, d: Instant) -> Result<LegState> {
        let rec = self.current_record(h.hash, d)?;
        if rec.state == 0 {
            if self.recovery.funding_proven {
                return Ok(LegState::Reorged {
                    previous_locator: self.recovery.funding.unwrap_or([0; 32]).to_vec(),
                });
            }
            if let Some(tx) = self.recovery.funding {
                return Ok(LegState::FundingPending {
                    locator: tx.to_vec(),
                });
            }
            if self
                .recovery
                .account
                .prepared
                .values()
                .any(|p| p.action == Action::FundExternal)
            {
                return Ok(LegState::Preparing);
            }
            return Ok(if self.certificates.scan_next > h.number {
                LegState::Unfunded
            } else {
                LegState::Unknown
            });
        }
        if rec.terms != self.recovery.terms {
            return Err(Error::Observation);
        }
        let Some(funding) = self.verify_funding(h, d)? else {
            return Ok(LegState::Unknown);
        };
        let assurance = if finalized {
            Assurance::ProviderReportedFinalizedLocallyCrossChecked
        } else {
            Assurance::Unconfirmed
        };
        if rec.state == 1 {
            return Ok(LegState::Funded(FundedLeg {
                agreement_digest: self.recovery.agreement,
                locator: funding.transaction.to_vec(),
                assurance,
                block_hash: funding.block.hash,
                cec_branches: None,
            }));
        }
        let claim = rec.state == 2;
        let beneficiary = if claim {
            rec.terms.recipient
        } else {
            rec.terms.refund_recipient
        };
        let signature = code_hash(if claim {
            b"Claimed(bytes32,bytes32)".as_slice()
        } else {
            b"Refunded(bytes32)".as_slice()
        });
        let event = self.event(signature, h)?.ok_or(Error::Observation)?;
        let l = self
            .last_heads
            .as_ref()
            .ok_or(Error::Observation)?
            .latest
            .clone();
        let resolution = receipt(
            &TrackedTransport {
                rpc: &self.rpc,
                retry_after: &self.retry_after,
                clock: self.clock,
            },
            event.transaction,
            &self.certificates,
            &l,
            d,
        )?
        .ok_or(Error::Observation)?;
        let expected_data = if claim {
            let public = self
                .recovery
                .public_disclosure
                .as_ref()
                .ok_or(Error::Observation)?;
            public.secret.as_bytes().to_vec()
        } else {
            vec![]
        };
        if !resolution.success
            || resolution
                .logs
                .iter()
                .filter(|x| {
                    x.address == self.recovery.pins.escrow
                        && x.topics == vec![signature, self.id()]
                        && x.data == expected_data
                })
                .count()
                != 1
        {
            return Err(Error::Observation);
        }
        let input = if claim {
            claim_calldata(
                self.id(),
                self.recovery
                    .public_disclosure
                    .as_ref()
                    .ok_or(Error::Observation)?
                    .secret
                    .as_bytes(),
            )
            .map_err(adapter_error)?
        } else {
            refund_calldata(self.id())
        };
        let tx = self.call(
            RpcMethod::GetTransactionByHash,
            json!([hx(&event.transaction)]),
            d,
        )?;
        if hh(&tx["hash"])? != event.transaction
            || raw(&tx["to"])? != self.recovery.pins.escrow
            || raw(&tx["input"])? != input
            || quantity(&tx["value"])? != 0
        {
            return Err(Error::Observation);
        }
        let credit = self.credit(h.hash, d)?;
        if credit == self.recovery.terms.amount {
            let mut withdrawal = WithdrawalState::Unpaid;
            let latest_nonce = self
                .recovery
                .account
                .prepared
                .values()
                .filter(|p| p.action.is_withdrawal())
                .map(|p| p.plan.nonce)
                .max();
            if let Some(n) = latest_nonce {
                let mut canonical = false;
                for p in self
                    .recovery
                    .account
                    .prepared
                    .values()
                    .filter(|p| p.action.is_withdrawal() && p.plan.nonce == n)
                {
                    if let Some(r) = &p.receipt {
                        if self.certificates.extends(&r.block, h) {
                            if r.success {
                                return Err(Error::Observation);
                            }
                            withdrawal = WithdrawalState::Failed {
                                locator: r.transaction.to_vec(),
                            };
                            canonical = true;
                            break;
                        }
                    }
                }
                if !canonical {
                    if let Some(tx) = self
                        .recovery
                        .account
                        .prepared
                        .values()
                        .filter(|p| p.action.is_withdrawal() && p.plan.nonce == n)
                        .filter_map(PublicPreparation::transaction)
                        .last()
                    {
                        withdrawal = WithdrawalState::Pending {
                            locator: tx.to_vec(),
                        };
                    }
                }
            }
            return Ok(LegState::WithdrawalCredit {
                locator: event.transaction.to_vec(),
                assurance,
                beneficiary,
                amount: credit,
                resolution: if claim {
                    ExternalResolution::Claim
                } else {
                    ExternalResolution::Refund
                },
                withdrawal,
            });
        }
        if credit != 0 {
            return Err(Error::Observation);
        }
        let payout = self
            .event(code_hash(b"Withdrawn(bytes32,address,address,uint256)"), h)?
            .ok_or(Error::Observation)?;
        let r = receipt(
            &TrackedTransport {
                rpc: &self.rpc,
                retry_after: &self.retry_after,
                clock: self.clock,
            },
            payout.transaction,
            &self.certificates,
            &l,
            d,
        )?
        .ok_or(Error::Observation)?;
        let tx = self.call(
            RpcMethod::GetTransactionByHash,
            json!([hx(&payout.transaction)]),
            d,
        )?;
        let input = raw(&tx["input"])?;
        if input.len() != 68
            || input[..4] != calldata("withdrawTo(bytes32,address)", &[])[..4]
            || input[4..36] != self.id()
            || input[36..48] != [0; 12]
        {
            return Err(Error::Observation);
        }
        let destination: Address = input[48..].try_into().map_err(|_| Error::Observation)?;
        exact_transaction(
            &TrackedTransport {
                rpc: &self.rpc,
                retry_after: &self.retry_after,
                clock: self.clock,
            },
            payout.transaction,
            &self.recovery.pins,
            beneficiary,
            &withdraw_calldata(self.id(), destination),
            0,
            d,
        )?;
        if !r.success
            || destination == [0; 20]
            || r.logs
                .iter()
                .filter(|x| {
                    x.address == self.recovery.pins.escrow
                        && x.topics
                            == vec![
                                code_hash(b"Withdrawn(bytes32,address,address,uint256)"),
                                self.id(),
                                addr(beneficiary),
                                addr(destination),
                            ]
                        && x.data == word(self.recovery.terms.amount)
                })
                .count()
                != 1
        {
            return Err(Error::Observation);
        }
        let balance = quantity(&self.call(
            RpcMethod::GetBalance,
            json!([hx(&self.recovery.pins.escrow), at(h.hash)]),
            d,
        )?)?;
        let active = number(
            &TrackedTransport {
                rpc: &self.rpc,
                retry_after: &self.retry_after,
                clock: self.clock,
            },
            &self.recovery.pins,
            "activeLiabilities()",
            &[],
            h.hash,
            d,
        )?;
        let credits = number(
            &TrackedTransport {
                rpc: &self.rpc,
                retry_after: &self.retry_after,
                clock: self.clock,
            },
            &self.recovery.pins,
            "totalCredits()",
            &[],
            h.hash,
            d,
        )?;
        if balance < active.checked_add(credits).ok_or(Error::Observation)? {
            return Err(Error::Observation);
        }
        Ok(if claim {
            LegState::Claimed {
                locator: payout.transaction.to_vec(),
                assurance,
            }
        } else {
            LegState::Refunded {
                locator: payout.transaction.to_vec(),
                assurance,
            }
        })
    }
    fn observe_eth(&mut self, _a: &Agreement, now: u64, d: Instant) -> Result<EthCurrentEvidence> {
        if !self.capabilities_ready {
            self.probe_capabilities(d)?;
        }
        let h = PublicHeads {
            latest: header_tag(
                &TrackedTransport {
                    rpc: &self.rpc,
                    retry_after: &self.retry_after,
                    clock: self.clock,
                },
                "latest",
                d,
            )?,
            safe: header_tag(
                &TrackedTransport {
                    rpc: &self.rpc,
                    retry_after: &self.retry_after,
                    clock: self.clock,
                },
                "safe",
                d,
            )?,
            finalized: header_tag(
                &TrackedTransport {
                    rpc: &self.rpc,
                    retry_after: &self.retry_after,
                    clock: self.clock,
                },
                "finalized",
                d,
            )?,
            started_at: now,
            ended_at: (self.clock)(),
        };
        let old_header = self.certificates.headers.values().next_back().cloned();
        let old_last = self
            .certificates
            .headers
            .keys()
            .next_back()
            .copied()
            .unwrap_or(0);
        let old_f = self.certificates.accepted_finalized.clone();
        let complete = self.certificates.coherent(
            &TrackedTransport {
                rpc: &self.rpc,
                retry_after: &self.retry_after,
                clock: self.clock,
            },
            &h,
            d,
        )?;
        let delta: Vec<_> = self
            .certificates
            .headers
            .range(
                (if old_header
                    .as_ref()
                    .is_some_and(|h| self.certificates.headers.get(&h.number) != Some(h))
                {
                    old_f
                        .as_ref()
                        .map_or(self.recovery.pins.deployment.number, |f| f.number)
                        + 1
                } else {
                    old_last + 1
                })..,
            )
            .map(|(_, v)| v.clone())
            .collect();
        let recovery_needed = self.recovery.funding_proven
            || self.recovery.public_disclosure.is_some()
            || !self.recovery.account.prepared.is_empty()
            || !self.recovery.events.is_empty();
        if recovery_needed {
            self.persistence.recovery_headers(&delta)?;
        } else {
            self.persistence.headers(&delta)?;
        }
        if old_f.as_ref().is_none_or(|f| f.number < h.finalized.number) {
            self.recovery.finalized_progress_at = now;
        }
        self.last_heads = Some(h.clone());
        if !complete {
            self.commit()?;
            return Err(Error::Stale);
        }
        self.code_check(h.latest.hash, d)?;
        self.code_check(h.safe.hash, d)?;
        self.code_check(h.finalized.hash, d)?;
        self.reconcile_account(&h, d)?;
        // Current nonce and independent disclosure are handled before backlog.
        let mut latest_state = self
            .state_at(&h.latest, false, d)
            .unwrap_or(LegState::Unknown);
        let mut finalized_state = self
            .state_at(&h.finalized, true, d)
            .unwrap_or(LegState::Unknown);
        let own = self.recovery.account.address;
        let balance = quantity(&self.call(
            RpcMethod::GetBalance,
            json!([hx(&own), at(h.latest.hash)]),
            d,
        )?)?;
        let f_balance = quantity(&self.call(
            RpcMethod::GetBalance,
            json!([hx(&own), at(h.finalized.hash)]),
            d,
        )?)?;
        let outstanding =
            self.recovery
                .account
                .nonces
                .pending
                .values()
                .try_fold(0u128, |n, p| {
                    n.checked_add(p.maximum_cost().map_err(adapter_error)?)
                        .ok_or(Error::Fee)
                })?;
        let remaining = if self
            .recovery
            .account
            .prepared
            .values()
            .any(|p| p.action.is_withdrawal())
        {
            0
        } else if self
            .recovery
            .account
            .prepared
            .values()
            .any(|p| matches!(p.action, Action::ClaimExternal | Action::RefundExternal))
        {
            ACTION_FEE[3]
        } else {
            ACTION_FEE[1].max(ACTION_FEE[2]) + ACTION_FEE[3]
        };
        let gas_needed = outstanding
            .checked_add(remaining)
            .and_then(|n| n.checked_add(EXTRA_RESERVE))
            .ok_or(Error::Fee)?;
        let gas_ready =
            balance >= gas_needed && self.recovery.account.cumulative(None, remaining).is_ok();
        if !self.recovery.initial_provision_verified {
            let mut provision = true;
            for (address, min) in [
                (self.recovery.terms.recipient, ROLE_FEE[0] + EXTRA_RESERVE),
                (
                    self.recovery.terms.funder,
                    ROLE_FEE[1] + EXTRA_RESERVE + self.recovery.terms.amount,
                ),
            ] {
                let b = quantity(&self.call(
                    RpcMethod::GetBalance,
                    json!([hx(&address), at(h.finalized.hash)]),
                    d,
                )?)?;
                provision &= b >= min;
            }
            if provision {
                self.recovery.initial_provision_verified = true;
            }
        }
        let both_roles_initial_gas = self.recovery.initial_provision_verified;
        let principal_obligation = self.recovery.account.role == Role::ExternalContributor
            && (!self.recovery.funding_proven
                || self
                    .recovery
                    .account
                    .nonces
                    .pending
                    .values()
                    .any(|p| p.value != 0));
        let principal_ready = !principal_obligation
            || balance
                >= self
                    .recovery
                    .terms
                    .amount
                    .checked_add(EXTRA_RESERVE)
                    .ok_or(Error::Fee)?;
        // Admission uses gas that existed at F; provisional top-ups are only
        // available to recovery, not a new private reveal/funding obligation.
        let finalized_provision = f_balance >= gas_needed;
        self.certificates.recheck(
            &TrackedTransport {
                rpc: &self.rpc,
                retry_after: &self.retry_after,
                clock: self.clock,
            },
            &h,
            d,
        )?;
        let _scanned = if self.monitor_controls_scan {
            self.certificates.scan_next > h.latest.number
        } else {
            match self.scan(&h, d, 256) {
                Ok(complete) => complete,
                // Unrelated historical transaction/log availability never
                // changes verified current state or implies scan completion.
                Err(
                    Error::Adapter
                    | Error::Observation
                    | Error::CapabilityUnsupported
                    | Error::Limit
                    | Error::Stale,
                ) => false,
                Err(e) => return Err(e),
            }
        };
        // Header continuity is already proven. Transaction catch-up cannot
        // suppress an independently verified current recovery predicate.
        if matches!(latest_state, LegState::Unknown) {
            latest_state = self
                .state_at(&h.latest, false, d)
                .unwrap_or(LegState::Unknown);
        }
        if matches!(finalized_state, LegState::Unknown) {
            finalized_state = self
                .state_at(&h.finalized, true, d)
                .unwrap_or(LegState::Unknown);
        }
        self.commit()?;
        Ok(EthCurrentEvidence {
            latest: cursor(&h.latest),
            safe: cursor(&h.safe),
            finalized: cursor(&h.finalized),
            canonical_payment: finalized_state.terminal(),
            latest_state,
            finalized_state,
            observed_at: (self.clock)(),
            finalized_progress_at: self.recovery.finalized_progress_at,
            extends_retained_finalized: true,
            coherent: true,
            exact_identity: true,
            own_nonce: self.recovery.account.latest_nonce,
            account_ready: !self.recovery.account.frozen,
            unresolved_obligations: self
                .recovery
                .account
                .prepared
                .values()
                .filter(|p| {
                    !self
                        .recovery
                        .account
                        .prepared
                        .values()
                        .any(|other| other.plan.nonce == p.plan.nonce && other.finalized)
                })
                .map(|p| p.plan.nonce)
                .collect::<std::collections::BTreeSet<_>>()
                .len() as u64,
            gas_ready,
            both_roles_initial_gas: both_roles_initial_gas && finalized_provision,
            principal_ready,
            evidence_refs: vec![digest(&h.latest.hash), digest(&h.finalized.hash)],
        })
    }
    fn collect_impl(&mut self, a: &Agreement) -> Result<Option<PublicDisclosure>> {
        self.check(a)?;
        self.persistence.check()?;
        self.discovery_complete = false;
        if self.eth_not_before.is_some_and(|n| (self.clock)() < n) {
            return Ok(self.recovery.public_disclosure.clone());
        }
        let d = Self::deadline();
        // Independently discover counterparty and relayer inputs before either
        // chain observer. A failed receipt cannot hide a public claim preimage.
        let mut discovered = 0;
        for selector in ["latest", "pending"] {
            match self.collect_block_inputs(json!(selector), None, d) {
                Ok(()) => {
                    discovered += 1;
                }
                Err(
                    Error::Adapter
                    | Error::Stale
                    | Error::Observation
                    | Error::CapabilityUnsupported,
                ) => {}
                Err(e) => return Err(e),
            }
            if self.retry_after.get().is_some_and(|n| (self.clock)() < n) || Instant::now() >= d {
                break;
            }
        }
        self.discovery_complete = discovered == 2;
        let hashes: Vec<_> = self
            .recovery
            .account
            .prepared
            .values()
            .filter(|p| p.action == Action::ClaimExternal)
            .filter_map(PublicPreparation::transaction)
            .chain(
                self.recovery
                    .events
                    .values()
                    .filter(|e| e.signature == code_hash(b"Claimed(bytes32,bytes32)"))
                    .map(|e| e.transaction),
            )
            .collect();
        for tx in hashes {
            match self.collect_transaction_secret(tx, d) {
                Ok(()) => {}
                Err(Error::Adapter | Error::Stale | Error::Observation) => {
                    if Instant::now() >= d {
                        break;
                    }
                }
                Err(e) => return Err(e),
            }
        }
        Ok(self.recovery.public_disclosure.clone())
    }
    fn fees(&self, a: Action, h: &Header, d: Instant) -> Result<(u64, u128, u128)> {
        let estimate = if a == Action::FundExternal || a == Action::RefundExternal {
            let input = if a == Action::FundExternal {
                self.recovery.terms.fund_calldata()
            } else {
                refund_calldata(self.id())
            };
            let value = if a == Action::FundExternal {
                self.recovery.terms.amount
            } else {
                0
            };
            Some(quantity(&self.call(RpcMethod::EstimateGas,json!([{"from":hx(&self.recovery.account.address),"to":hx(&self.recovery.pins.escrow),"data":hx(&input),"value":format!("0x{value:x}")},at(h.hash)]),d)?)?.try_into().map_err(|_|Error::Fee)?)
        } else {
            None
        };
        let gas = gas_limit(a, estimate)?;
        let history = self.call(
            RpcMethod::FeeHistory,
            json!(["0x5", format!("0x{:x}", h.number), [50]]),
            d,
        )?;
        if quantity(&history["oldestBlock"])?
            != h.number.checked_sub(4).ok_or(Error::Observation)? as u128
        {
            return Err(Error::Observation);
        }
        let samples = history["reward"].as_array().ok_or(Error::Observation)?;
        let bases = history["baseFeePerGas"]
            .as_array()
            .ok_or(Error::Observation)?;
        if samples.len() != 5 || bases.len() != 6 {
            return Err(Error::Observation);
        }
        let mut rewards = [0; 5];
        for (i, v) in samples.iter().enumerate() {
            let row = v.as_array().ok_or(Error::Observation)?;
            if row.len() != 1 {
                return Err(Error::Observation);
            }
            rewards[i] = quantity(&row[0])?;
        }
        let (max, priority) = initial_fees(quantity(&bases[4])?, rewards, gas, a)?;
        if header_number(
            &TrackedTransport {
                rpc: &self.rpc,
                retry_after: &self.retry_after,
                clock: self.clock,
            },
            h.number,
            d,
        )? != *h
        {
            return Err(Error::Observation);
        }
        Ok((gas, max, priority))
    }
    fn refresh_native_exposure_budget(
        &mut self,
        agreement: &Agreement,
        budget: &cec_swap_core::public_store::SharedRoleBudget,
        class: cec_swap_core::public_store::WriteClass,
    ) -> Result<()> {
        self.check(agreement)?;
        if budget.identity()?
            != (
                SEPOLIA,
                self.recovery.account.address,
                self.recovery.agreement,
                policy_digest(),
            )
        {
            return Err(Error::Intent);
        }
        self.native
            .refresh_native_public_census(agreement, budget, class)?;
        if !budget.exposure_capacity()? {
            return Err(Error::Limit);
        }
        Ok(())
    }
    fn refresh_exposure_census(&mut self, permit: &PublicPermit<'_>) -> Result<()> {
        if permit.authorization().purpose != PermitPurpose::Exposure {
            return permit.check();
        }
        self.refresh_native_exposure_budget(
            permit.agreement_terms(),
            &permit.budget(),
            permit.write_class(),
        )?;
        permit.check()
    }
    fn guard(
        &mut self,
        a: &Agreement,
        action: Action,
        intent: Hash,
        p: &PublicPermit<'_>,
    ) -> Result<()> {
        self.guard_eth(a, action, intent, p)
    }
    fn guard_eth<P: EthOperationAuthority>(
        &mut self,
        a: &Agreement,
        action: Action,
        intent: Hash,
        p: &P,
    ) -> Result<()> {
        self.check(a)?;
        p.check()?;
        if p.action() != action
            || p.intent() != intent
            || p.agreement_digest() != self.recovery.agreement
            || p.policy_digest() != policy_digest()
            || p.journal_sequence() == 0
        {
            return Err(Error::Intent);
        }
        p.refresh(self)
    }
    fn effect(&self, p: &PublicPreparation) -> Result<PreparedEffect> {
        let payload = p.signed.clone().ok_or(Error::State)?;
        Ok(PreparedEffect {
            action: p.action,
            agreement_digest: self.recovery.agreement,
            adapter_version: 1,
            payload_digest: digest(&payload),
            payload,
            signer: self.recovery.signer.clone(),
            fee: gas_cost(&p.plan)?,
            replacement_of: p
                .replacement_of
                .map(|previous| {
                    self.recovery
                        .account
                        .prepared
                        .values()
                        .find(|old| old.transaction() == Some(previous))
                        .and_then(|old| old.signed.as_ref())
                        .map(|bytes| digest(bytes))
                        .ok_or(Error::Intent)
                })
                .transpose()?,
        })
    }
    fn prepare_impl(
        &mut self,
        a: &Agreement,
        action: Action,
        intent: Hash,
        s: &SignerRef,
        permit: &PublicPermit<'_>,
    ) -> Result<PreparedEffect> {
        if matches!(
            action,
            Action::FundCec | Action::ClaimCec | Action::RefundCec
        ) {
            self.guard_eth(a, action, intent, permit)?;
            return self
                .native
                .prepare_native_with_public_permit(a, action, intent, s, permit);
        }
        self.prepare_eth_impl(a, action, intent, s, permit)
    }
    fn prepare_eth_impl<P: EthOperationAuthority>(
        &mut self,
        a: &Agreement,
        action: Action,
        intent: Hash,
        s: &SignerRef,
        permit: &P,
    ) -> Result<PreparedEffect> {
        self.guard_eth(a, action, intent, permit)?;
        self.signer_check(s)?;
        self.persistence.check()?;
        if let Some(p) = self.recovery.account.prepared.get(&hex::encode(intent)) {
            if p.action != action {
                return Err(Error::Intent);
            }
            if p.signed.is_some() {
                return self.effect(p);
            }
        }
        let d = Self::deadline();
        let h = header_tag(
            &TrackedTransport {
                rpc: &self.rpc,
                retry_after: &self.retry_after,
                clock: self.clock,
            },
            "latest",
            d,
        )?;
        self.code_check(h.hash, d)?;
        let record = self.current_record(h.hash, d)?;
        let input = match action {
            Action::FundExternal => {
                if record.state != 0
                    || h.timestamp >= a.external_expiry
                    || self.recovery.account.address != self.recovery.terms.funder
                {
                    return Err(Error::State);
                }
                self.recovery.terms.fund_calldata()
            }
            Action::ClaimExternal => {
                let secret = permit.secret().ok_or(Error::State)?;
                if record.state != 1
                    || record.terms != self.recovery.terms
                    || h.timestamp >= a.external_expiry
                    || digest(secret) != a.hashlock
                {
                    return Err(Error::State);
                }
                claim_calldata(self.id(), secret).map_err(adapter_error)?
            }
            Action::RefundExternal => {
                if record.state != 1
                    || record.terms != self.recovery.terms
                    || h.timestamp < a.external_expiry
                {
                    return Err(Error::State);
                }
                refund_calldata(self.id())
            }
            Action::WithdrawExternal { destination } => {
                let owner = if record.state == 2 {
                    self.recovery.terms.recipient
                } else if record.state == 3 {
                    self.recovery.terms.refund_recipient
                } else {
                    return Err(Error::State);
                };
                if owner != self.recovery.account.address
                    || destination == [0; 20]
                    || destination == self.recovery.pins.escrow
                    || self.credit(h.hash, d)? != self.recovery.terms.amount
                {
                    return Err(Error::State);
                }
                withdraw_calldata(self.id(), destination)
            }
            _ => return Err(Error::State),
        };
        let (gas, max_fee, priority_fee) = self.fees(action, &h, d)?;
        let value = if action == Action::FundExternal {
            self.recovery.terms.amount
        } else {
            0
        };
        if permit.value() != value {
            return Err(Error::Intent);
        }
        let plan = TransactionPlan {
            chain: SEPOLIA,
            signer: self.recovery.account.address,
            to: self.recovery.pins.escrow,
            value,
            nonce: self.recovery.account.latest_nonce,
            calldata_digest: digest(&input),
            gas,
            max_fee,
            priority_fee,
            l1_fee_cap: 0,
        };
        let now = (self.clock)();
        let preparation = PublicPreparation {
            intent,
            action,
            plan,
            input,
            signed: None,
            replacement_of: None,
            created_at: now,
            last_replacement_at: now,
            broadcast_attempts: 0,
            possible_exposure: action == Action::ClaimExternal,
            retirement: false,
            receipt: None,
            historical_receipts: vec![],
            finalized: false,
        };
        let balance = quantity(&self.call(
            RpcMethod::GetBalance,
            json!([hx(&self.recovery.account.address), at(h.hash)]),
            d,
        )?)?;
        if !self
            .recovery
            .account
            .prepared
            .contains_key(&hex::encode(intent))
        {
            self.recovery.account.allocate(preparation, balance)?;
            self.commit_with_authority(permit)?;
        }
        // Exposure and exact nonce/calldata commit precede all signature bytes.
        self.guard_eth(a, action, intent, permit)?;
        let p = self
            .recovery
            .account
            .prepared
            .get(&hex::encode(intent))
            .ok_or(Error::Intent)?;
        let signed = permit.sign(
            &p.plan,
            &p.input,
            self.recovery.key.as_ref().ok_or(Error::Signer)?.as_bytes(),
            a,
        )?;
        self.recovery
            .account
            .prepared
            .get_mut(&hex::encode(intent))
            .ok_or(Error::Intent)?
            .signed = Some(signed);
        self.commit_with_authority(permit)?;
        self.effect(
            self.recovery
                .account
                .prepared
                .get(&hex::encode(intent))
                .ok_or(Error::Intent)?,
        )
    }
    fn replace_impl(
        &mut self,
        a: &Agreement,
        previous: &PreparedEffect,
        new_fee: u128,
        intent: Hash,
        s: &SignerRef,
        permit: &PublicPermit<'_>,
    ) -> Result<PreparedEffect> {
        self.guard(a, previous.action, intent, permit)?;
        self.signer_check(s)?;
        self.validate_effect(a, previous)?;
        let old = self
            .recovery
            .account
            .prepared
            .values()
            .find(|p| p.signed.as_ref() == Some(&previous.payload))
            .cloned()
            .ok_or(Error::Intent)?;
        if let Some(p) = self.recovery.account.prepared.get(&hex::encode(intent)) {
            return self.effect(p);
        }
        let d = Self::deadline();
        let h = header_tag(
            &TrackedTransport {
                rpc: &self.rpc,
                retry_after: &self.retry_after,
                clock: self.clock,
            },
            "latest",
            d,
        )?;
        self.code_check(h.hash, d)?;
        let mut p = old.clone();
        p.intent = intent;
        p.signed = None;
        p.replacement_of = old.transaction();
        p.plan.max_fee = new_fee.checked_div(p.plan.gas as u128).ok_or(Error::Fee)?;
        if gas_cost(&p.plan)? != new_fee {
            return Err(Error::Fee);
        }
        p.plan.priority_fee = old
            .plan
            .priority_fee
            .checked_mul(9)
            .and_then(|n| n.checked_add(7))
            .ok_or(Error::Fee)?
            / 8;
        p.plan.priority_fee = p
            .plan
            .priority_fee
            .max(old.plan.priority_fee.checked_add(1).ok_or(Error::Fee)?);
        let block_json = self.call(
            RpcMethod::GetBlockByNumber,
            json!([format!("0x{:x}", h.number), false]),
            d,
        )?;
        let current_base = quantity(&block_json["baseFeePerGas"])?;
        if p.plan.max_fee
            < current_base
                .checked_mul(2)
                .and_then(|n| n.checked_add(p.plan.priority_fee))
                .ok_or(Error::Fee)?
        {
            return Err(Error::Fee);
        }
        p.last_replacement_at = (self.clock)();
        p.broadcast_attempts = 0;
        p.receipt = None;
        p.finalized = false;
        let balance = quantity(&self.call(
            RpcMethod::GetBalance,
            json!([hx(&self.recovery.account.address), at(h.hash)]),
            d,
        )?)?;
        self.recovery
            .account
            .replace(old.intent, p, balance, (self.clock)(), false)?;
        self.commit_with_permit(permit)?;
        self.guard(a, previous.action, intent, permit)?;
        let p = self
            .recovery
            .account
            .prepared
            .get(&hex::encode(intent))
            .ok_or(Error::Intent)?;
        let signed = cec_swap_base::transaction::sign_public_candidate(
            &p.plan,
            &p.input,
            self.recovery.key.as_ref().ok_or(Error::Signer)?.as_bytes(),
            permit,
            a,
        )
        .map_err(adapter_error)?;
        self.recovery
            .account
            .prepared
            .get_mut(&hex::encode(intent))
            .ok_or(Error::Intent)?
            .signed = Some(signed);
        self.commit_with_permit(permit)?;
        self.effect(
            self.recovery
                .account
                .prepared
                .get(&hex::encode(intent))
                .ok_or(Error::Intent)?,
        )
    }
    fn prepare_retained_eth_impl<P: EthOperationAuthority>(
        &mut self,
        a: &Agreement,
        intent: Hash,
        s: &SignerRef,
        permit: &P,
    ) -> Result<PreparedEffect> {
        self.check(a)?;
        self.signer_check(s)?;
        let p = self
            .recovery
            .account
            .prepared
            .get(&hex::encode(intent))
            .cloned()
            .ok_or(Error::Intent)?;
        self.guard_eth(a, p.action, intent, permit)?;
        if permit.authorization().purpose != PermitPurpose::NonceRetirement {
            return Err(Error::Intent);
        }
        if p.signed.is_none() {
            self.commit_with_authority(permit)?;
            permit.check()?;
            let bytes = permit.sign(
                &p.plan,
                &p.input,
                self.recovery.key.as_ref().ok_or(Error::Signer)?.as_bytes(),
                a,
            )?;
            self.recovery
                .account
                .prepared
                .get_mut(&hex::encode(intent))
                .ok_or(Error::Intent)?
                .signed = Some(bytes);
            self.commit_with_authority(permit)?;
        }
        self.effect(
            self.recovery
                .account
                .prepared
                .get(&hex::encode(intent))
                .ok_or(Error::Intent)?,
        )
    }
    fn submit_impl(
        &mut self,
        e: &PreparedEffect,
        p: &PublicPermit<'_>,
    ) -> Result<adapter::Receipt> {
        p.check()?;
        if matches!(
            e.action,
            Action::FundCec | Action::ClaimCec | Action::RefundCec
        ) {
            return self.native.submit_native_with_public_permit(e, p);
        }
        self.submit_eth_impl(e, p)
    }
    fn submit_eth_impl<P: EthOperationAuthority>(
        &mut self,
        e: &PreparedEffect,
        p: &P,
    ) -> Result<adapter::Receipt> {
        p.check()?;
        self.signer_check(&e.signer)?;
        self.persistence.check()?;
        let own = self
            .recovery
            .account
            .prepared
            .values()
            .find(|v| v.signed.as_ref() == Some(&e.payload))
            .cloned()
            .ok_or(Error::Intent)?;
        if e.action != own.action
            || p.action() != own.action
            || p.authorization().nonce != Some(own.plan.nonce)
            || p.agreement_digest() != e.agreement_digest
            || p.agreement_digest() != self.recovery.agreement
            || p.policy_digest() != policy_digest()
            || p.intent() != own.intent
            || digest(&e.payload) != e.payload_digest
        {
            return Err(Error::Intent);
        }
        p.refresh(self)?;
        let d = Self::deadline();
        let h = header_tag(
            &TrackedTransport {
                rpc: &self.rpc,
                retry_after: &self.retry_after,
                clock: self.clock,
            },
            "latest",
            d,
        )?;
        self.code_check(h.hash, d)?;
        let mut own = own;
        if p.authorization().purpose == PermitPurpose::NonceRetirement {
            let rec = self.current_record(h.hash, d)?;
            let credit = self.credit(h.hash, d)?;
            let f = self
                .last_heads
                .as_ref()
                .ok_or(Error::Observation)?
                .finalized
                .clone();
            let owner = if rec.state == 2 {
                self.recovery.terms.recipient
            } else {
                self.recovery.terms.refund_recipient
            };
            own = self.recovery.account.retirement(
                own.intent,
                self.recovery
                    .public_disclosure
                    .as_ref()
                    .map(|v| v.secret.as_bytes()),
                self.recovery.terms.hashlock,
                credit,
                self.recovery.terms.amount,
                owner,
                rec.state == 2,
                f.timestamp,
                self.recovery.terms.refund_at,
                self.certificates.accepted_finalized.as_ref() == Some(&f),
            )?;
            self.recovery
                .account
                .prepared
                .get_mut(&hex::encode(own.intent))
                .ok_or(Error::Intent)?
                .retirement = true;
            self.commit_with_authority(p)?;
        }
        let balance = quantity(&self.call(
            RpcMethod::GetBalance,
            json!([hx(&own.plan.signer), at(h.hash)]),
            d,
        )?)?;
        let reserve = self.recovery.account.nonces.pending.values().try_fold(
            remaining_budget(own.action)?
                .checked_add(EXTRA_RESERVE)
                .ok_or(Error::Fee)?,
            |n, plan| {
                n.checked_add(plan.maximum_cost().map_err(adapter_error)?)
                    .ok_or(Error::Fee)
            },
        )?;
        if balance < reserve {
            return Err(Error::Fee);
        }
        self.recovery
            .account
            .cumulative(None, remaining_budget(own.action)?)?;
        if !own.retirement {
            let rec = self.current_record(h.hash, d)?;
            match own.action {
                Action::FundExternal
                    if h.timestamp >= self.recovery.terms.refund_at || rec.state != 0 =>
                {
                    return Err(Error::Deadline);
                }
                Action::ClaimExternal
                    if h.timestamp >= self.recovery.terms.refund_at || rec.state != 1 =>
                {
                    return Err(Error::Deadline);
                }
                Action::RefundExternal
                    if h.timestamp < self.recovery.terms.refund_at || rec.state != 1 =>
                {
                    return Err(Error::Deadline);
                }
                Action::WithdrawExternal { .. }
                    if self.credit(h.hash, d)? != self.recovery.terms.amount =>
                {
                    return Err(Error::State);
                }
                _ => {}
            }
        } else if p.authorization().purpose != PermitPurpose::NonceRetirement {
            return Err(Error::Intent);
        }
        let tx = code_hash(&e.payload);
        // Lost ACK: exact public hash reconciliation precedes every retry.
        let known = self.call(RpcMethod::GetTransactionByHash, json!([hx(&tx)]), d)?;
        if !known.is_null() {
            exact_transaction(
                &TrackedTransport {
                    rpc: &self.rpc,
                    retry_after: &self.retry_after,
                    clock: self.clock,
                },
                tx,
                &self.recovery.pins,
                own.plan.signer,
                &own.input,
                own.plan.value,
                d,
            )?;
            return Ok(adapter::Receipt {
                locator: tx.to_vec(),
                payload_digest: e.payload_digest,
            });
        }
        // Refresh under the genuine native writer again immediately before
        // reserving a raw submission. Recovery and retirement stay independent
        // of live native reads because their permit purpose skips this gate.
        p.refresh(self)?;
        let v = self
            .recovery
            .account
            .prepared
            .get_mut(&hex::encode(own.intent))
            .ok_or(Error::Intent)?;
        if v.broadcast_attempts >= 2 {
            return Err(Error::Limit);
        }
        v.broadcast_attempts += 1;
        self.commit_with_authority(p)?;
        p.check()?;
        let answer = self
            .rpc
            .request(
                RpcMethod::SendRawTransaction,
                json!([hx(&e.payload)]),
                d,
                &mut || p.check().is_ok(),
            )
            .map_err(|_| Error::Adapter)?;
        if hh(&answer)? != tx {
            return Err(Error::Observation);
        }
        if own.action == Action::FundExternal {
            self.recovery.funding = Some(tx);
            self.commit_with_authority(p)?;
        }
        Ok(adapter::Receipt {
            locator: tx.to_vec(),
            payload_digest: e.payload_digest,
        })
    }
}
fn cursor(h: &Header) -> Cursor {
    Cursor {
        height: h.number,
        block_hash: h.hash,
        parent_hash: h.parent,
        native_time: h.timestamp,
        undo_digest: digest(&h.hash),
    }
}
impl<C: NativeCecLeg, T: RpcTransport, S: AdapterPersistence> ChainAdapter
    for PublicPairAdapter<C, T, S>
{
    fn external_network(&self) -> ExternalNetwork {
        ExternalNetwork::EthereumEth {
            chain_id: SEPOLIA,
            genesis: evidence::GENESIS,
            contract: self.recovery.pins.escrow,
            bytecode: code_hash(&self.recovery.pins.runtime),
            template: domain(),
        }
    }
    fn version(&self) -> u32 {
        1
    }
    fn public_submission_audit(&self, action: Action) -> PublicSubmissionAudit {
        if matches!(
            action,
            Action::FundExternal
                | Action::ClaimExternal
                | Action::RefundExternal
                | Action::WithdrawExternal { .. }
        ) {
            self.persistence.submission_audit()
        } else {
            PublicSubmissionAudit::EngineRequired
        }
    }
    fn validate_artifacts(&mut self, a: &Agreement, c: &[u8], r: &[u8]) -> Result<()> {
        self.check(a)?;
        self.native.validate_native_artifacts(a, c, r)
    }
    fn validate_lock(&mut self, a: &Agreement, b: &[u8]) -> Result<()> {
        self.check(a)?;
        self.native.validate_native_lock(a, b)
    }
    fn observe(&mut self, _: &Agreement) -> Result<Observation> {
        Err(Error::ProductionDisabled)
    }
    fn refresh_public_exposure_census(
        &mut self,
        agreement: &Agreement,
        budget: &cec_swap_core::public_store::SharedRoleBudget,
    ) -> Result<()> {
        self.refresh_native_exposure_budget(
            agreement,
            budget,
            cec_swap_core::public_store::WriteClass::Routine,
        )
    }
    fn collect_public_disclosure(&mut self, a: &Agreement) -> Result<Option<PublicDisclosure>> {
        self.collect_impl(a)
    }
    fn observe_public(&mut self, a: &Agreement) -> Result<PublicObservation> {
        self.check(a)?;
        self.persistence.check()?;
        // A failed ETH read does not suppress authenticated native recovery;
        // collection was attempted first and every observed secret is durable.
        let start = (self.clock)();
        self.retry_after.record_failure(None);
        let disclosure_result = self.collect_impl(a);
        let eth_result = if self.eth_not_before.is_some_and(|n| start < n) {
            Err(Error::Stale)
        } else {
            self.observe_eth(a, start, Self::deadline())
        };
        self.fresh_eth_observation = eth_result.is_ok();
        let native_result = self.native.observe_native_public(a);
        let mut chain_failures = Vec::new();
        if let Err(error) = &eth_result {
            chain_failures.push(ChainFailure {
                chain: RecoveryChain::Ethereum,
                class: match error {
                    Error::CapabilityUnsupported => PublicErrorClass::CapabilityUnsupported,
                    Error::Network => PublicErrorClass::Identity,
                    Error::NonceConflict => PublicErrorClass::NonceConflict,
                    Error::Persistence => PublicErrorClass::Persistence,
                    _ if self.certificates.quarantined => PublicErrorClass::FinalizedConflict,
                    _ if self.retry_after.get().is_some_and(|n| start < n) => {
                        PublicErrorClass::RateLimited
                    }
                    _ => self
                        .retry_after
                        .failure()
                        .unwrap_or(PublicErrorClass::Unavailable),
                },
            });
        }
        if native_result.is_err() {
            chain_failures.push(ChainFailure {
                chain: RecoveryChain::Cec,
                class: PublicErrorClass::Unavailable,
            });
        }
        let cec_verified = native_result.ok().map(|(evidence, common)| {
            self.recovery.retained_safety_high_water =
                self.recovery.retained_safety_high_water.max(common);
            evidence
        });
        if matches!(&eth_result, Err(Error::Network)) {
            self.certificates.quarantined = true;
            if let Some(h) = &self.last_heads {
                self.certificates.contradictions.push(h.latest.hash);
            }
        }
        self.last_native = cec_verified.clone();
        let eth = eth_result.ok();
        let ended = (self.clock)();
        let rollback = ended < self.recovery.retained_safety_high_water;
        self.recovery.retained_safety_high_water =
            self.recovery.retained_safety_high_water.max(ended);
        let public_disclosure = disclosure_result
            .ok()
            .flatten()
            .or_else(|| self.recovery.public_disclosure.clone());
        self.commit()?;
        Ok(PublicObservation {
            agreement_digest: a.digest()?,
            endpoint_id: self.endpoint_id.clone(),
            started_at: NativeTime {
                seconds: start,
                nanoseconds: 0,
            },
            ended_at: NativeTime {
                seconds: ended,
                nanoseconds: 0,
            },
            common_upper: self.recovery.retained_safety_high_water,
            retained_safety_high_water: self.recovery.retained_safety_high_water,
            eth,
            cec_verified,
            chain_failures,
            public_disclosure,
            scan_coverage: ScanCoverage {
                complete: self.discovery_complete
                    && self
                        .last_heads
                        .as_ref()
                        .is_some_and(|h| self.certificates.scan_next > h.latest.number),
                from_height: self.recovery.pins.deployment.number,
                through_height: self.certificates.scan_next.saturating_sub(1),
                retained_headers: self.certificates.headers.len() as u64,
            },
            health: PublicHealth {
                clock_healthy: self.clock_healthy,
                clock_rollback: rollback,
                endpoint_quarantined: self.certificates.quarantined,
                monitor_ready: self.monitor_ready,
                storage_ready: self.storage_ready,
                exposure_capacity: self.storage_ready && self.persistence.exposure_capacity()?,
            },
        })
    }
    fn prepare(
        &mut self,
        _: &Agreement,
        _: Action,
        _: Hash,
        _: &SignerRef,
        _: Option<&ExposurePermit<'_>>,
    ) -> Result<PreparedEffect> {
        Err(Error::ProductionDisabled)
    }
    fn submit(
        &mut self,
        _: &PreparedEffect,
        _: Option<&ExposurePermit<'_>>,
    ) -> Result<adapter::Receipt> {
        Err(Error::ProductionDisabled)
    }
    fn prepare_with_public_permit(
        &mut self,
        a: &Agreement,
        action: Action,
        intent: Hash,
        s: &SignerRef,
        p: &PublicPermit<'_>,
    ) -> Result<PreparedEffect> {
        self.prepare_impl(a, action, intent, s, p)
    }
    fn prepare_replacement_with_public_permit(
        &mut self,
        a: &Agreement,
        old: &PreparedEffect,
        fee: u128,
        intent: Hash,
        s: &SignerRef,
        p: &PublicPermit<'_>,
    ) -> Result<PreparedEffect> {
        self.replace_impl(a, old, fee, intent, s, p)
    }
    fn submit_with_public_permit(
        &mut self,
        e: &PreparedEffect,
        p: &PublicPermit<'_>,
    ) -> Result<adapter::Receipt> {
        self.submit_impl(e, p)
    }
    fn validate_effect(&mut self, a: &Agreement, e: &PreparedEffect) -> Result<()> {
        self.check(a)?;
        if matches!(
            e.action,
            Action::FundCec | Action::ClaimCec | Action::RefundCec
        ) {
            return self.native.validate_native_effect(a, e);
        }
        self.signer_check(&e.signer)?;
        let p = self
            .recovery
            .account
            .prepared
            .values()
            .find(|p| p.signed.as_ref() == Some(&e.payload))
            .ok_or(Error::Intent)?;
        if e.action != p.action
            || e.agreement_digest != a.digest()?
            || e.adapter_version != 1
            || e.payload_digest != digest(&e.payload)
            || e.fee != gas_cost(&p.plan)?
            || e.replacement_of != self.effect(p)?.replacement_of
        {
            return Err(Error::Intent);
        }
        self.recovery.account.validate_plan(&p.plan, p.action)?;
        cec_swap_base::transaction::verify_signed(&e.payload, &p.plan, &p.input)
            .map_err(adapter_error)
    }
    fn retained_public_intent_nonce(&mut self, a: &Agreement, intent: Hash) -> Result<u64> {
        self.check(a)?;
        self.recovery
            .account
            .prepared
            .get(&hex::encode(intent))
            .map(|p| p.plan.nonce)
            .ok_or(Error::Intent)
    }
    fn prepare_retained_public_intent(
        &mut self,
        a: &Agreement,
        intent: Hash,
        s: &SignerRef,
        permit: &PublicPermit<'_>,
    ) -> Result<PreparedEffect> {
        self.prepare_retained_eth_impl(a, intent, s, permit)
    }
    fn retained_public_nonce(&mut self, e: &PreparedEffect) -> Result<u64> {
        self.recovery
            .account
            .prepared
            .values()
            .find(|p| p.signed.as_ref() == Some(&e.payload))
            .map(|p| p.plan.nonce)
            .ok_or(Error::Intent)
    }
    fn canonically_failed_public_effect(
        &mut self,
        a: &Agreement,
        effect: &PreparedEffect,
        observation: &PublicObservation,
    ) -> Result<bool> {
        self.validate_effect(a, effect)?;
        let Some(eth) = &observation.eth else {
            return Ok(false);
        };
        let preparation = self
            .recovery
            .account
            .prepared
            .values()
            .find(|p| p.signed.as_ref() == Some(&effect.payload))
            .ok_or(Error::Intent)?;
        Ok(preparation.plan.nonce < eth.own_nonce
            && preparation.receipt.as_ref().is_some_and(|r| {
                !r.success
                    && r.block.number <= eth.latest.height
                    && self.certificates.headers.get(&r.block.number) == Some(&r.block)
                    && self
                        .certificates
                        .headers
                        .get(&eth.latest.height)
                        .is_some_and(|latest| self.certificates.extends(&r.block, latest))
            }))
    }
    fn confirmed_public_effect(
        &mut self,
        a: &Agreement,
        e: &PreparedEffect,
        o: &PublicObservation,
    ) -> Result<Option<adapter::Receipt>> {
        self.validate_effect(a, e)?;
        let tx = code_hash(&e.payload);
        let Some(eth) = &o.eth else { return Ok(None) };
        let p = self
            .recovery
            .account
            .prepared
            .values()
            .find(|p| p.signed.as_ref() == Some(&e.payload))
            .ok_or(Error::Intent)?;
        if p.receipt.as_ref().is_some_and(|r| {
            r.block.number <= eth.finalized.height
                && r.block.hash
                    == self
                        .certificates
                        .headers
                        .get(&r.block.number)
                        .map_or([0; 32], |h| h.hash)
        }) {
            Ok(Some(adapter::Receipt {
                locator: tx.to_vec(),
                payload_digest: e.payload_digest,
            }))
        } else {
            Ok(None)
        }
    }
}

/// Archive validation authenticates original signing state; chain data never
/// recreates missing private history or resets the current nonce to zero.
pub fn validate_public_recovery(
    bytes: &[u8],
    a: &Agreement,
    pins: &DeploymentPins,
    signer: &SignerRef,
    address: Address,
) -> Result<AdapterRecovery> {
    let r: AdapterRecovery = serde_json::from_slice(bytes).map_err(|_| Error::Rollback)?;
    pins.validate()?;
    r.account.validate_restore()?;
    if r.schema != 2
        || r.policy != policy_digest()
        || r.agreement != a.digest()?
        || r.pins != *pins
        || r.signer != *signer
        || r.account.address != address
        || r.account.agreement != r.agreement
        || r.terms.offer != r.agreement
        || r.terms.hashlock != a.hashlock
        || r.terms.amount != a.external_gross
        || r.terms.nonce != a.nonce
        || r.terms.refund_at != a.external_expiry
        || r.terms.recipient.as_slice() != a.external_claim_destination
        || r.terms.refund_recipient.as_slice() != a.external_refund_destination
    {
        return Err(Error::Terms);
    }
    if cec_swap_base::transaction::address_for_key(r.key.as_ref().ok_or(Error::Signer)?.as_bytes())
        .map_err(adapter_error)?
        != address
    {
        return Err(Error::Signer);
    }
    if let Some(public) = &r.public_disclosure {
        validate_public_disclosure(a, public)?;
    }
    let id = r.terms.id(SEPOLIA, pins.escrow);
    for prepared in r.account.prepared.values() {
        let input = match prepared.action {
            Action::FundExternal => r.terms.fund_calldata(),
            Action::RefundExternal => refund_calldata(id),
            Action::ClaimExternal => {
                let secret: Hash = prepared
                    .input
                    .get(36..68)
                    .ok_or(Error::Intent)?
                    .try_into()
                    .map_err(|_| Error::Intent)?;
                if digest(&secret) != r.terms.hashlock {
                    return Err(Error::Intent);
                }
                claim_calldata(id, &secret).map_err(adapter_error)?
            }
            Action::WithdrawExternal { destination } => withdraw_calldata(id, destination),
            _ => return Err(Error::Intent),
        };
        if prepared.input != input
            || prepared.plan.to != pins.escrow
            || prepared.plan.value
                != if prepared.action == Action::FundExternal {
                    r.terms.amount
                } else {
                    0
                }
        {
            return Err(Error::Intent);
        }
    }
    for event in r.events.values() {
        if let Some(proof) = &event.funding_proof {
            let receipt = &proof.certificate;
            let transaction = &proof.transaction;
            let (topics, data) = r.terms.funding_event(SEPOLIA, pins.escrow);
            if event.signature != topics[0]
                || receipt.transaction != event.transaction
                || receipt.block != event.block
                || !receipt.success
                || receipt.block.timestamp >= r.terms.refund_at
                || receipt
                    .logs
                    .iter()
                    .filter(|l| l.address == pins.escrow && l.topics == topics && l.data == data)
                    .count()
                    != 1
                || hh(&transaction["hash"])? != event.transaction
                || raw(&transaction["from"])? != r.terms.funder
                || raw(&transaction["to"])? != pins.escrow
                || raw(&transaction["input"])? != r.terms.fund_calldata()
                || quantity(&transaction["value"])? != r.terms.amount
            {
                return Err(Error::Observation);
            }
        }
    }
    Ok(r)
}
impl<C: NativeCecLeg, T: RpcTransport, S: AdapterPersistence> crate::public_monitor::MonitorAdapter
    for PublicPairAdapter<C, T, S>
{
    fn monitor_unmined(&self) -> bool {
        self.recovery.account.prepared.values().any(|p| {
            p.signed.is_some()
                && p.receipt.is_none()
                && p.plan.nonce >= self.recovery.account.latest_nonce
        })
    }
    fn monitor_operation_complete(
        &self,
        intent: &crate::public_monitor::ScheduledIntent,
    ) -> Result<bool> {
        use crate::public_monitor::RecoveryAction;
        match &intent.candidate.action {
            RecoveryAction::RetireNonce { lineage, .. } => Ok(self
                .recovery
                .account
                .prepared
                .get(&hex::encode(lineage))
                .is_some_and(|p| {
                    p.plan.nonce < self.recovery.account.latest_nonce
                        && self
                            .recovery
                            .account
                            .prepared
                            .values()
                            .any(|v| v.plan.nonce == p.plan.nonce && v.receipt.is_some())
                })),
            RecoveryAction::RefundCec => Ok(self.last_native.as_ref().is_some_and(
                |e| matches!(&e.state,LegState::Refunded{assurance,..} if assurance.accepted()),
            )),
            RecoveryAction::ClaimCecPublic => Ok(self.last_native.as_ref().is_some_and(
                |e| matches!(&e.state,LegState::Claimed{assurance,..} if assurance.accepted()),
            )),
            _ => Ok(self
                .recovery
                .account
                .prepared
                .get(&hex::encode(intent.id))
                .is_some_and(|p| p.receipt.is_some())),
        }
    }
    fn configure_eth_not_before(&mut self, _now: u64, not_before: Option<u64>) {
        self.eth_not_before = not_before;
        self.monitor_controls_scan = true;
    }
    fn monitor_retry_after(&self) -> Option<u64> {
        self.retry_after.get()
    }
    fn monitor_account(&self) -> (u64, Address) {
        (SEPOLIA, self.recovery.account.address)
    }
    fn monitor_retained_receipts(
        &mut self,
        _cursor: crate::public_monitor::ScanCursor,
    ) -> Result<()> {
        let h = self.last_heads.clone().ok_or(Error::Stale)?;
        let d = Self::deadline();
        for event in self.recovery.events.values() {
            receipt(
                &TrackedTransport {
                    rpc: &self.rpc,
                    retry_after: &self.retry_after,
                    clock: self.clock,
                },
                event.transaction,
                &self.certificates,
                &h.latest,
                d,
            )?
            .ok_or(Error::Observation)?;
        }
        Ok(())
    }
    fn monitor_scan_page(
        &mut self,
        cursor: crate::public_monitor::ScanCursor,
        maximum: u16,
    ) -> Result<crate::public_monitor::ScanPage> {
        use crate::public_monitor::{ScanCursor, ScanPage};
        if maximum == 0 || maximum > 256 {
            return Err(Error::Limit);
        }
        let h = self.last_heads.clone().ok_or(Error::Stale)?;
        let start_height = self.certificates.scan_next.saturating_sub(1);
        let start = ScanCursor {
            height: start_height,
            hash: self
                .certificates
                .headers
                .get(&start_height)
                .map_or([0; 32], |h| h.hash),
        };
        if cursor != start {
            return Err(Error::Rollback);
        }
        let complete = self.scan(&h, Self::deadline(), maximum as u64)?;
        let height = self.certificates.scan_next.saturating_sub(1);
        let end = ScanCursor {
            height,
            hash: self
                .certificates
                .headers
                .get(&height)
                .map_or([0; 32], |h| h.hash),
        };
        Ok(ScanPage {
            start,
            end,
            headers: height
                .saturating_sub(start.height)
                .try_into()
                .map_err(|_| Error::Limit)?,
            complete,
        })
    }
    fn monitor_extra_candidates(
        &self,
        now: u64,
    ) -> Result<Vec<crate::public_monitor::RecoveryCandidate>> {
        use crate::public_monitor::{EthIntentKind, RecoveryAction, RecoveryCandidate};
        let mut candidates = Vec::new();
        if !self.fresh_eth_observation
            || self.eth_not_before.is_some_and(|n| now < n)
            || self.retry_after.get().is_some_and(|n| now < n)
            || self.certificates.quarantined
        {
            return Ok(candidates);
        }
        let Some(h) = &self.last_heads else {
            return Ok(candidates);
        };
        let public = self.recovery.public_disclosure.as_ref();
        let d = Self::deadline();
        let current = self.current_record(h.latest.hash, d)?;
        let current_credit = self.credit(h.latest.hash, d)?;
        let credit_owner = if current.state == 2 {
            self.recovery.terms.recipient
        } else {
            self.recovery.terms.refund_recipient
        };
        for p in self
            .recovery
            .account
            .prepared
            .values()
            .filter(|p| {
                p.signed.is_some()
                    && p.receipt.is_none()
                    && p.plan.nonce >= self.recovery.account.latest_nonce
            })
            .filter(|p| {
                !self.recovery.account.prepared.values().any(|other| {
                    other.plan.nonce == p.plan.nonce && other.plan.max_fee > p.plan.max_fee
                })
            })
        {
            let original = match p.action {
                Action::FundExternal => EthIntentKind::Fund,
                Action::ClaimExternal => EthIntentKind::Claim,
                Action::RefundExternal => EthIntentKind::Refund,
                Action::WithdrawExternal { .. } => EthIntentKind::Withdraw,
                _ => continue,
            };
            let funding_expired = p.action == Action::FundExternal
                && h.finalized.timestamp >= self.recovery.terms.refund_at;
            // The engine re-reads exact current credit and issues the opaque
            // retirement permit; this proposal never submits on its own.
            if self
                .recovery
                .account
                .retirement(
                    p.intent,
                    public.map(|v| v.secret.as_bytes()),
                    self.recovery.terms.hashlock,
                    current_credit,
                    self.recovery.terms.amount,
                    credit_owner,
                    current.state == 2,
                    h.finalized.timestamp,
                    self.recovery.terms.refund_at,
                    self.certificates.accepted_finalized.as_ref() == Some(&h.finalized),
                )
                .is_ok()
            {
                candidates.push(RecoveryCandidate {
                    action: RecoveryAction::RetireNonce {
                        original,
                        lineage: p.intent,
                    },
                    operation_key: p.intent,
                    evidence_digest: digest(&h.latest.hash),
                    permit_expires_at: now.checked_add(30).ok_or(Error::Deadline)?,
                    direct_evidence_sufficient: true,
                    independently_public_secret: public.is_some(),
                    finalized_funding_expired: funding_expired,
                });
                continue;
            }
            let versions: Vec<_> = self
                .recovery
                .account
                .prepared
                .values()
                .filter(|v| v.plan.nonce == p.plan.nonce)
                .collect();
            let last_replacement = versions
                .iter()
                .map(|v| v.last_replacement_at)
                .max()
                .unwrap_or(p.created_at);
            let eligible = match p.action {
                Action::FundExternal => {
                    current.state == 0 && h.latest.timestamp < self.recovery.terms.refund_at
                }
                Action::ClaimExternal => {
                    current.state == 1 && h.latest.timestamp < self.recovery.terms.refund_at
                }
                Action::RefundExternal => {
                    current.state == 1 && h.latest.timestamp >= self.recovery.terms.refund_at
                }
                Action::WithdrawExternal { .. } => {
                    current_credit == self.recovery.terms.amount
                        && credit_owner == self.recovery.account.address
                }
                _ => false,
            };
            if !eligible
                || versions.len() >= 4
                || now.saturating_sub(p.created_at) < 180
                || now.saturating_sub(last_replacement) < 60
            {
                continue;
            }
            let mut plan = p.plan.clone();
            plan.max_fee = plan
                .max_fee
                .checked_mul(9)
                .and_then(|n| n.checked_add(7))
                .ok_or(Error::Fee)?
                / 8;
            plan.priority_fee = plan
                .priority_fee
                .checked_mul(9)
                .and_then(|n| n.checked_add(7))
                .ok_or(Error::Fee)?
                / 8;
            if self
                .recovery
                .account
                .validate_plan(&plan, p.action)
                .is_err()
                || self
                    .recovery
                    .account
                    .cumulative(Some(&plan), remaining_budget(p.action)?)
                    .is_err()
            {
                continue;
            }
            let previous = digest(p.signed.as_ref().ok_or(Error::Intent)?);
            candidates.push(RecoveryCandidate {
                action: RecoveryAction::Replace {
                    original,
                    previous,
                    new_total_fee: gas_cost(&plan)?,
                },
                operation_key: p.intent,
                evidence_digest: digest(&h.latest.hash),
                permit_expires_at: now.checked_add(30).ok_or(Error::Deadline)?,
                direct_evidence_sufficient: true,
                independently_public_secret: public.is_some(),
                finalized_funding_expired: false,
            });
        }
        Ok(candidates)
    }
}

/// Reconstruct active ancestry while replay preserves every previous fork's
/// encrypted record. A current snapshot never skips historical journal links.
pub fn restore_certificates(
    recovery: &AdapterRecovery,
    retained: &[Header],
) -> Result<Certificates> {
    if retained.len().checked_add(1).ok_or(Error::Limit)? > 131072 {
        return Err(Error::Limit);
    }
    let mut c = Certificates::anchored(recovery.pins.deployment.clone());
    for h in retained {
        if h.number <= recovery.pins.deployment.number {
            if *h != recovery.pins.deployment {
                return Err(Error::Observation);
            }
            continue;
        }
        let previous = c
            .headers
            .get(&h.number.checked_sub(1).ok_or(Error::Observation)?)
            .ok_or(Error::Observation)?;
        if h.parent != previous.hash || h.timestamp < previous.timestamp {
            return Err(Error::Observation);
        }
        if c.headers.get(&h.number) != Some(h) {
            c.headers.retain(|n, _| *n < h.number);
            c.headers.insert(h.number, h.clone());
        }
    }
    c.retained_header_count = retained.len() as u64 + 1;
    c.scan_next = recovery.scan_next;
    c.quarantined = recovery.quarantined;
    c.contradictions = recovery.contradictions.clone();
    if let Some(f) = &recovery.accepted_finalized {
        if c.headers.get(&f.number) != Some(f) || !c.extends(&recovery.pins.deployment, f) {
            return Err(Error::Observation);
        }
        c.accepted_finalized = Some(f.clone());
    }
    if recovery.funding_proven
        && !recovery.events.values().any(|e| {
            e.funding_proof.as_ref().is_some_and(|proof| {
                let r = &proof.certificate;
                recovery.funding == Some(r.transaction)
                    && c.accepted_finalized
                        .as_ref()
                        .is_some_and(|f| c.extends(&r.block, f))
            })
        })
    {
        return Err(Error::Observation);
    }
    Ok(c)
}

#[cfg(test)]
mod signed_effect_tests {
    use super::*;
    use crate::public_policy::{Fixture, MemoryPersistence, TEST_CLOCK, clock};
    use std::{fs, os::unix::fs::PermissionsExt};

    #[test]
    #[ignore = "requires frozen CEC_PUBLIC_VECTOR_SIGNER; generates disposable owner-private component vectors"]
    fn actual_signed_replacement_ids_current_failure_and_finalized_consumption() {
        let _clock = TEST_CLOCK.lock().unwrap();
        let mut fixture = Fixture::new();
        let root = std::env::current_dir()
            .unwrap()
            .join(".local/eth-public-policy-v1/adapter-signature-vectors")
            .join(hex::encode(fixture.recovery.account.address));
        fs::create_dir_all(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        crate::public_policy::maximum_history::install(&root, &mut fixture);
        let mut adapter = PublicPairAdapter::candidate(
            fixture.native,
            fixture.rpc.clone(),
            MemoryPersistence::default(),
            fixture.recovery,
            fixture.certificates,
            clock,
        )
        .unwrap();
        let observation = adapter.observe_public(&fixture.agreement).unwrap();
        assert!(observation.eth.is_some());
        let preparations: Vec<_> = adapter
            .recovery
            .account
            .prepared
            .values()
            .cloned()
            .collect();
        for preparation in &preparations {
            let effect = adapter.effect(preparation).unwrap();
            adapter
                .validate_effect(&fixture.agreement, &effect)
                .unwrap();
            if let Some(previous_transaction) = preparation.replacement_of {
                let old = preparations
                    .iter()
                    .find(|p| p.transaction() == Some(previous_transaction))
                    .unwrap();
                let previous_payload = digest(old.signed.as_ref().unwrap());
                assert_eq!(effect.replacement_of, Some(previous_payload));
                assert_ne!(previous_transaction, previous_payload);
                let mut wrong = effect.clone();
                wrong.replacement_of = Some(previous_transaction);
                assert!(adapter.validate_effect(&fixture.agreement, &wrong).is_err());
            }
            let failed = adapter
                .canonically_failed_public_effect(&fixture.agreement, &effect, &observation)
                .unwrap();
            assert_eq!(
                failed,
                preparation.receipt.as_ref().is_some_and(|r| !r.success)
            );
            let consumed = adapter
                .confirmed_public_effect(&fixture.agreement, &effect, &observation)
                .unwrap();
            assert_eq!(
                consumed.is_some(),
                preparation.finalized && preparation.receipt.is_some()
            );
        }
    }
}

#[cfg(test)]
#[path = "public_adapter_variants.rs"]
mod variants;

#[cfg(test)]
#[path = "public_adapter_persistence_qualification.rs"]
mod persistence_qualification;

#[cfg(test)]
#[path = "public_adapter_fee_privacy.rs"]
mod fee_privacy;

#[cfg(test)]
#[path = "public_adapter_retirement_qualification.rs"]
mod retirement_qualification;
