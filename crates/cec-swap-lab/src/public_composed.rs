//! One agreement, two genuine native wallets and two owned loopback EVM roles.
//! The public-chain identity/finality tags are injected; all monetary execution,
//! signed native replay and durable role accounting use the actual consumers.
#![cfg(all(test, feature = "local-fault-tests"))]

use super::public_composed_evm::{LocalEvm, LoopbackEvmTransport};
use super::public_composed_joint::JointRoles;
use super::public_composed_lifecycle::Lifecycle;
use super::public_composed_native::{FreshNative, NativeHandle, SignedNativeTransport};
use super::public_composed_preflight::initial_role_manifest;
use super::public_composed_recovery::{
    open_budgeted_runtime_client, qualification_export_composed_role,
    qualification_import_composed_role,
};
use super::{Result, digest};
use cec_crypto::{NativeCrypto, swap::SwapBranch};
use cec_swap_core::{
    Hash, Secret,
    adapter::*,
    engine::{BranchArtifacts, SwapEngine, Workflow},
    public_monitor::{
        AccountLease, EncryptedMonitorStore, EngineMonitorDriver, Monitor, RecoveryPlan,
        ScanCursor, SchedulerState,
    },
    public_policy::{PolicyVersion, PublicPolicy, deadline_profile},
    public_store::{
        NativeCensusDomain, NativeCensusRoot, RoleLease, SharedRoleBudget, Usage, WriteClass,
        measure_live_native_census,
    },
    terms::*,
};
use cec_swap_eth::{
    Terms, code_hash, domain,
    public_account::PublicAccount,
    public_adapter::{
        AdapterPersistence, AdapterRecovery, PublicAdapterPersistence, PublicPairAdapter,
    },
    public_evidence::{Certificates, GENESIS, SEPOLIA},
};
use cec_wallet::{
    Wallet,
    swap_actor_client::ActorCecWallet,
    swap_native::{NativeCecWallet, VerifiedNativeRecipientSpendabilitySnapshot},
};
use ed25519_dalek::SigningKey;
use serde_json::{Value, json};
use std::{
    cell::{Cell, RefCell},
    collections::BTreeMap,
    fs,
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    rc::Rc,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU8, Ordering},
    },
    time::{Duration, Instant},
};

trait LocalRpcResult<T> {
    fn local(self) -> Result<T>;
}
impl<T> LocalRpcResult<T> for std::result::Result<T, cec_swap_eth::public_rpc::RpcError> {
    fn local(self) -> Result<T> {
        use cec_swap_eth::public_rpc::RpcError;
        self.map_err(|error| {
            match error {
                RpcError::Timeout => "COMPOSED_LOOPBACK_RPC_TIMEOUT",
                RpcError::Disconnected => "COMPOSED_LOOPBACK_RPC_DISCONNECTED",
                RpcError::Envelope => "COMPOSED_LOOPBACK_RPC_ENVELOPE",
                RpcError::GuardRejected => "COMPOSED_LOOPBACK_RPC_GUARD_REJECTED",
                RpcError::Remote { .. } => "COMPOSED_LOOPBACK_RPC_REMOTE_REJECTION",
                RpcError::Malformed => "COMPOSED_LOOPBACK_RPC_MALFORMED",
                RpcError::Quantity => "COMPOSED_LOOPBACK_RPC_QUANTITY",
                _ => "COMPOSED_LOOPBACK_RPC_OTHER_FIXED_CLASS",
            }
            .into()
        })
    }
}

fn leg_discriminant(state: &LegState) -> &'static str {
    match state {
        LegState::Unfunded => "Unfunded",
        LegState::Preparing => "Preparing",
        LegState::FundingPending { .. } => "FundingPending",
        LegState::Funded(_) => "Funded",
        LegState::ClaimPending { .. } => "ClaimPending",
        LegState::Claimed { .. } => "Claimed",
        LegState::RefundEligible => "RefundEligible",
        LegState::RefundPending { .. } => "RefundPending",
        LegState::Refunded { .. } => "Refunded",
        LegState::WithdrawalCredit { .. } => "WithdrawalCredit",
        LegState::Reorged { .. } => "Reorged",
        LegState::Unknown => "Unknown",
        LegState::Attention => "Attention",
    }
}

fn receipt_report(receipt: &Value) -> Value {
    // Claimed logs may contain the disclosed disposable preimage. Keep those
    // exact bytes solely in the original private authenticated adapter state.
    let fields = [
        "transactionHash",
        "transactionIndex",
        "blockHash",
        "blockNumber",
        "from",
        "to",
        "status",
        "gasUsed",
        "effectiveGasPrice",
        "cumulativeGasUsed",
        "type",
    ];
    Value::Object(
        fields
            .into_iter()
            .filter_map(|field| {
                receipt
                    .get(field)
                    .map(|value| (field.into(), value.clone()))
            })
            .collect(),
    )
}
fn usage_delta(before: Usage, after: Usage) -> Result<Value> {
    let before = serde_json::to_value(before)?;
    let after = serde_json::to_value(after)?;
    let mut delta = serde_json::Map::new();
    for (field, value) in before.as_object().ok_or("COMPOSED_USAGE_SCHEMA")? {
        let old = value.as_u64().ok_or("COMPOSED_USAGE_SCHEMA")?;
        let current = after[field].as_u64().ok_or("COMPOSED_USAGE_SCHEMA")?;
        delta.insert(
            field.clone(),
            json!(
                current
                    .checked_sub(old)
                    .ok_or("COMPOSED_USAGE_COUNTER_REWIND")?
            ),
        );
    }
    Ok(Value::Object(delta))
}

#[derive(Debug)]
struct ComposedStageError {
    stage: &'static str,
    class: String,
}
impl std::fmt::Display for ComposedStageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.stage, self.class)
    }
}
impl std::error::Error for ComposedStageError {}

fn staged_error(
    stage: &'static str,
    error: Box<dyn std::error::Error>,
) -> Box<dyn std::error::Error> {
    // Only known fixed classes are printable; never format an arbitrary native,
    // RPC, decryption or serialization error that might contain private bytes.
    let class = if let Some(error) = error.downcast_ref::<ComposedStageError>() {
        error.to_string()
    } else if let Some(error) =
        error.downcast_ref::<super::public_composed_joint::JointFinancialRefusal>()
    {
        error.to_string()
    } else if let Some(error) =
        error.downcast_ref::<super::public_composed_joint::JointControlError>()
    {
        error.to_string()
    } else if let Some(error) = error.downcast_ref::<cec_swap_core::Error>() {
        error.to_string()
    } else if let Some(error) = error.downcast_ref::<cec_wallet::WalletError>() {
        error.to_string()
    } else if let Some(error) = error.downcast_ref::<cec_wallet::runtime_client::ClientError>() {
        error.to_string()
    } else if let Some(error) =
        error.downcast_ref::<super::public_composed_native::FreshNativeSetupError>()
    {
        error.to_string()
    } else if let Some(error) = error.downcast_ref::<std::io::Error>() {
        format!("IO_{:?}", error.kind())
    } else {
        "OTHER_FIXED_CLASS".to_owned()
    };
    Box::new(ComposedStageError { stage, class })
}

thread_local! { static SAFETY_NOW: Cell<u64> = const { Cell::new(0) }; }
pub(super) fn clock() -> u64 {
    SAFETY_NOW.with(Cell::get)
}
pub(super) fn set_clock(now: u64) {
    SAFETY_NOW.with(|cell| cell.set(now));
}

enum ComposedNative<'a> {
    Direct(NativeCecWallet<'a, SignedNativeTransport>),
    Joint(ActorCecWallet),
    JointCaptured(
        ActorCecWallet,
        Rc<RefCell<Option<CapturedNativePreparation>>>,
    ),
}
struct CapturedNativePreparation {
    effect: PreparedEffect,
    intent: Hash,
    funding_valid_until: u64,
}
impl ComposedNative<'_> {
    fn leg(&mut self) -> &mut dyn NativeCecLeg {
        match self {
            Self::Direct(native) => native,
            Self::Joint(native) | Self::JointCaptured(native, _) => native,
        }
    }
    fn recipient_spendability(
        &mut self,
        agreement: &Agreement,
    ) -> cec_swap_core::Result<VerifiedNativeRecipientSpendabilitySnapshot> {
        match self {
            Self::Direct(native) => native.recipient_spendability(agreement),
            Self::Joint(native) | Self::JointCaptured(native, _) => {
                native.recipient_spendability(agreement)
            }
        }
    }
    fn accept_recipient_spendability(
        &mut self,
        agreement: &Agreement,
        snapshot: &VerifiedNativeRecipientSpendabilitySnapshot,
    ) -> cec_swap_core::Result<()> {
        match self {
            Self::Direct(native) => native.accept_recipient_spendability(agreement, snapshot),
            Self::Joint(native) | Self::JointCaptured(native, _) => {
                native.accept_recipient_spendability(agreement, snapshot)
            }
        }
    }
}
impl NativeCecLeg for ComposedNative<'_> {
    fn begin_public_operation(
        &mut self,
        agreement: &Agreement,
        budget: &SharedRoleBudget,
        class: WriteClass,
    ) -> cec_swap_core::Result<Option<Box<dyn PublicNativeOperationScope>>> {
        self.leg().begin_public_operation(agreement, budget, class)
    }
    fn observe_native(
        &mut self,
        agreement: &Agreement,
    ) -> cec_swap_core::Result<(LegState, Cursor, u64, u64)> {
        self.leg().observe_native(agreement)
    }
    fn observe_native_public(
        &mut self,
        agreement: &Agreement,
    ) -> cec_swap_core::Result<(cec_swap_core::public_policy::CecVerifiedEvidence, u64)> {
        self.leg().observe_native_public(agreement)
    }
    fn refresh_native_public_census(
        &mut self,
        agreement: &Agreement,
        budget: &SharedRoleBudget,
        class: WriteClass,
    ) -> cec_swap_core::Result<()> {
        self.leg()
            .refresh_native_public_census(agreement, budget, class)
    }
    fn validate_native_artifacts(
        &mut self,
        agreement: &Agreement,
        claim: &[u8],
        refund: &[u8],
    ) -> cec_swap_core::Result<()> {
        self.leg()
            .validate_native_artifacts(agreement, claim, refund)
    }
    fn validate_native_lock(
        &mut self,
        agreement: &Agreement,
        lock: &[u8],
    ) -> cec_swap_core::Result<()> {
        self.leg().validate_native_lock(agreement, lock)
    }
    fn prepare_native_with_public_permit(
        &mut self,
        agreement: &Agreement,
        action: Action,
        intent: Hash,
        signer: &SignerRef,
        permit: &cec_swap_core::public_policy::PublicPermit<'_>,
    ) -> cec_swap_core::Result<PreparedEffect> {
        let effect = self
            .leg()
            .prepare_native_with_public_permit(agreement, action, intent, signer, permit)?;
        if let Self::JointCaptured(_, capture) = self {
            if capture.borrow().is_none() {
                *capture.borrow_mut() = Some(CapturedNativePreparation {
                    effect: effect.clone(),
                    intent,
                    funding_valid_until: permit.authorization().absolute_expiry,
                });
            }
        }
        Ok(effect)
    }
    fn submit_native_with_public_permit(
        &mut self,
        effect: &PreparedEffect,
        permit: &cec_swap_core::public_policy::PublicPermit<'_>,
    ) -> cec_swap_core::Result<Receipt> {
        self.leg().submit_native_with_public_permit(effect, permit)
    }
    fn prepare_native(
        &mut self,
        agreement: &Agreement,
        action: Action,
        intent: Hash,
        signer: &SignerRef,
        permit: Option<&ExposurePermit<'_>>,
    ) -> cec_swap_core::Result<PreparedEffect> {
        self.leg()
            .prepare_native(agreement, action, intent, signer, permit)
    }
    fn validate_native_effect(
        &mut self,
        agreement: &Agreement,
        effect: &PreparedEffect,
    ) -> cec_swap_core::Result<()> {
        self.leg().validate_native_effect(agreement, effect)
    }
    fn confirmed_native_effect(
        &mut self,
        agreement: &Agreement,
        effect: &PreparedEffect,
        observed: &LegState,
    ) -> cec_swap_core::Result<Option<Receipt>> {
        self.leg()
            .confirmed_native_effect(agreement, effect, observed)
    }
    fn prepare_native_with_funding_guard(
        &mut self,
        agreement: &Agreement,
        action: Action,
        intent: Hash,
        signer: &SignerRef,
        permit: &FundingPermit,
    ) -> cec_swap_core::Result<PreparedEffect> {
        self.leg()
            .prepare_native_with_funding_guard(agreement, action, intent, signer, permit)
    }
    fn submit_native_with_funding_guard(
        &mut self,
        effect: &PreparedEffect,
        permit: &FundingPermit,
    ) -> cec_swap_core::Result<Receipt> {
        self.leg().submit_native_with_funding_guard(effect, permit)
    }
    fn submit_native(
        &mut self,
        effect: &PreparedEffect,
        permit: Option<&ExposurePermit<'_>>,
    ) -> cec_swap_core::Result<Receipt> {
        self.leg().submit_native(effect, permit)
    }
}
type Pair<'a> = PublicPairAdapter<ComposedNative<'a>, QualificationRpc, FaultPersistence>;
type SharedGasEstimateProbe = Arc<std::sync::Mutex<GasEstimateProbe>>;
#[derive(Clone)]
struct GasEstimateRequest {
    action: Action,
    head: Hash,
    calldata_digest: Hash,
    value: u128,
}
#[derive(Clone)]
struct GasEstimateWitness {
    request: GasEstimateRequest,
    actual_node_estimate: u64,
    returned_estimate: u64,
    synthetic_response: bool,
}
struct GasEstimateProbe {
    role: Role,
    address: cec_swap_eth::Address,
    escrow: cec_swap_eth::Address,
    version: PolicyVersion,
    amount: u128,
    fund_data: String,
    refund_data: String,
    pending: Option<GasEstimateWitness>,
    bound: BTreeMap<String, Value>,
    actual_response_count: u64,
    superseded_unbound_count: u64,
}
#[derive(serde::Deserialize)]
struct GasProbeRecoveryView {
    account: GasProbeAccountView,
}
#[derive(serde::Deserialize)]
struct GasProbeAccountView {
    address: cec_swap_eth::Address,
    role: Role,
    #[serde(default)]
    policy_version: PolicyVersion,
    nonces: cec_swap_eth::NonceBook,
    prepared: BTreeMap<String, GasProbePreparationView>,
}
#[derive(serde::Deserialize)]
struct GasProbePreparationView {
    intent: Hash,
    action: Action,
    plan: cec_swap_eth::TransactionPlan,
    signed: Option<serde::de::IgnoredAny>,
    retirement: bool,
}
impl GasEstimateProbe {
    fn new(
        role: Role,
        address: cec_swap_eth::Address,
        escrow: cec_swap_eth::Address,
        terms: &Terms,
        version: PolicyVersion,
    ) -> Self {
        Self {
            role,
            address,
            escrow,
            version,
            amount: terms.amount,
            fund_data: format!("0x{}", hex::encode(terms.fund_calldata())),
            refund_data: format!(
                "0x{}",
                hex::encode(cec_swap_eth::refund_calldata(terms.id(SEPOLIA, escrow)))
            ),
            pending: None,
            bound: BTreeMap::new(),
            actual_response_count: 0,
            superseded_unbound_count: 0,
        }
    }
    fn classify(&self, params: &Value) -> Option<GasEstimateRequest> {
        // Compare only the two exact public Terms encodings. Claim and other
        // calldata never enter this witness, even as a digest or logged prefix.
        if self.role != Role::ExternalContributor {
            return None;
        }
        let args = params.as_array()?;
        if args.len() != 2 {
            return None;
        }
        let call = &args[0];
        let data = call["data"].as_str()?;
        let action = if data.eq_ignore_ascii_case(&self.fund_data) {
            Action::FundExternal
        } else if data.eq_ignore_ascii_case(&self.refund_data) {
            Action::RefundExternal
        } else {
            return None;
        };
        if !call["from"]
            .as_str()?
            .eq_ignore_ascii_case(&format!("0x{}", hex::encode(self.address)))
            || !call["to"]
                .as_str()?
                .eq_ignore_ascii_case(&format!("0x{}", hex::encode(self.escrow)))
            || args[1]["requireCanonical"] != true
        {
            return None;
        }
        let value = gas_probe_quantity(call["value"].as_str()?)?;
        if value
            != if action == Action::FundExternal {
                self.amount
            } else {
                0
            }
        {
            return None;
        }
        let head = args[1]["blockHash"].as_str()?;
        if head.len() != 66 || !head.starts_with("0x") {
            return None;
        }
        let head: Hash = hex::decode(&head[2..]).ok()?.try_into().ok()?;
        let input = if action == Action::FundExternal {
            &self.fund_data
        } else {
            &self.refund_data
        };
        Some(GasEstimateRequest {
            action,
            head,
            value,
            calldata_digest: digest(&hex::decode(&input[2..]).ok()?),
        })
    }
    fn capture(
        &mut self,
        request: GasEstimateRequest,
        actual_node_estimate: u64,
        returned_estimate: u64,
        synthetic_response: bool,
    ) -> cec_swap_core::Result<()> {
        self.actual_response_count = self
            .actual_response_count
            .checked_add(1)
            .ok_or(cec_swap_core::Error::Limit)?;
        if self.pending.is_some() {
            self.superseded_unbound_count = self
                .superseded_unbound_count
                .checked_add(1)
                .ok_or(cec_swap_core::Error::Limit)?;
        }
        self.pending = Some(GasEstimateWitness {
            request,
            actual_node_estimate,
            returned_estimate,
            synthetic_response,
        });
        Ok(())
    }
    fn bind(&mut self, bytes: &[u8]) -> cec_swap_core::Result<()> {
        let Some(witness) = self.pending.as_ref() else {
            return Ok(());
        };
        let view: GasProbeRecoveryView =
            serde_json::from_slice(bytes).map_err(|_| cec_swap_core::Error::Adapter)?;
        if view.account.address != self.address
            || view.account.role != self.role
            || view.account.policy_version != self.version
            || view.account.prepared.len() > 32
        {
            return Err(cec_swap_core::Error::Intent);
        }
        let matches = view
            .account
            .prepared
            .iter()
            .filter(|(key, p)| {
                !self.bound.contains_key(*key)
                    && p.signed.is_none()
                    && !p.retirement
                    && p.action == witness.request.action
            })
            .collect::<Vec<_>>();
        if matches.is_empty() {
            return Ok(());
        }
        if matches.len() != 1 || self.bound.len() >= 32 {
            return Err(cec_swap_core::Error::Limit);
        }
        let (key, p) = matches[0];
        let plan = &p.plan;
        if *key != hex::encode(p.intent)
            || plan.chain != SEPOLIA
            || plan.signer != self.address
            || plan.to != self.escrow
            || plan.value != witness.request.value
            || plan.calldata_digest != witness.request.calldata_digest
            || view.account.nonces.pending.get(&plan.nonce) != Some(plan)
        {
            return Err(cec_swap_core::Error::Intent);
        }
        let chosen = cec_swap_eth::public_account::gas_limit_for(
            self.version,
            p.action,
            Some(witness.returned_estimate),
        )?;
        if plan.gas != chosen {
            return Err(cec_swap_core::Error::Fee);
        }
        let fee = cec_swap_eth::public_account::gas_cost(plan)?;
        let index = if p.action == Action::FundExternal {
            0
        } else {
            2
        };
        let remaining = cec_swap_eth::public_account::remaining_budget_for(self.version, p.action)?;
        let recovery = remaining
            .checked_add(cec_swap_core::public_policy::EXTRA_RESERVE)
            .ok_or(cec_swap_core::Error::Fee)?;
        let needed = view
            .account
            .nonces
            .pending
            .values()
            .try_fold(recovery, |sum, plan| {
                sum.checked_add(plan.maximum_cost().map_err(|_| cec_swap_core::Error::Fee)?)
                    .ok_or(cec_swap_core::Error::Fee)
            })?;
        if plan.max_fee > cec_swap_core::public_policy::MAX_FEE_PER_GAS
            || plan.priority_fee > cec_swap_core::public_policy::MAX_PRIORITY_FEE
            || plan.priority_fee > plan.max_fee
            || plan.l1_fee_cap != 0
            || fee > self.version.action_fee()[index]
        {
            return Err(cec_swap_core::Error::Fee);
        }
        self.bound.insert(key.clone(),json!({
            "intent":hex::encode(p.intent),"action":p.action,"role":self.role,"nonce":plan.nonce,
            "requested_canonical_head":hex::encode(witness.request.head),
            "public_calldata_digest":hex::encode(witness.request.calldata_digest),
            "actual_node_estimate":witness.actual_node_estimate,"returned_estimate":witness.returned_estimate,
            "synthetic_response":witness.synthetic_response,
            "ordinary_actual_node_margin_qualified":!witness.synthetic_response && witness.actual_node_estimate==witness.returned_estimate,
            "mandatory_margin":"checked ceil(estimate*6/5); no clamp",
            "chosen_gas":chosen,"gas_cap":self.version.gas()[index],
            "max_fee_per_gas":plan.max_fee.to_string(),"priority_fee_per_gas":plan.priority_fee.to_string(),
            "max_fee_per_gas_cap":cec_swap_core::public_policy::MAX_FEE_PER_GAS.to_string(),
            "priority_fee_per_gas_cap":cec_swap_core::public_policy::MAX_PRIORITY_FEE.to_string(),
            "action_fee_cap_wei":self.version.action_fee()[index].to_string(),"reserved_fee_wei":fee.to_string(),
            "principal_wei":plan.value.to_string(),"plan_maximum_cost_wei":plan.maximum_cost().map_err(|_|cec_swap_core::Error::Fee)?.to_string(),
            "remaining_action_budget_wei":remaining.to_string(),
            "extra_reserve_wei":cec_swap_core::public_policy::EXTRA_RESERVE.to_string(),
            "original_nonce_book_required_balance_wei":needed.to_string(),
            "bound_after_successful_original_unsigned_persistence":true,"exact_original_nonce_reservation_verified":true
        }));
        self.pending = None;
        Ok(())
    }
    fn report(&self) -> Value {
        json!({"schema":"cec-composed-numeric-gas-estimate-v1",
            "actual_response_count":self.actual_response_count,"superseded_unbound_count":self.superseded_unbound_count,
            "pending_unbound_estimate":self.pending.is_some(),"bound_preparations":self.bound.values().collect::<Vec<_>>(),
            "bound_limit":32,"bound_limit_source":"existing PublicAccount.prepared hard bound",
            "scope":"actual owned-loopback nonsecret Fund/Refund estimate responses bound to durable unsigned plans; no extra RPC calls; receipts remain separate",
            "private_claim_input_retained":false})
    }
}
fn gas_probe_quantity(raw: &str) -> Option<u128> {
    let digits = raw.strip_prefix("0x")?;
    if digits.is_empty() || digits.len() > 32 || digits.len() > 1 && digits.starts_with('0') {
        return None;
    }
    u128::from_str_radix(digits, 16).ok()
}
fn bind_gas_after_persist(
    probe: &SharedGasEstimateProbe,
    bytes: &[u8],
    persisted: cec_swap_core::Result<()>,
) -> cec_swap_core::Result<()> {
    persisted?;
    probe
        .lock()
        .map_err(|_| cec_swap_core::Error::Persistence)?
        .bind(bytes)
}
fn gas_probe_fixture(estimate: u64) -> (SharedGasEstimateProbe, Value, Value) {
    let terms = Terms {
        funder: [2; 20],
        recipient: [3; 20],
        refund_recipient: [2; 20],
        amount: 1_000_000_000_000_000_000,
        hashlock: [5; 32],
        refund_at: 43200,
        nonce: [6; 32],
        offer: [7; 32],
    };
    let probe = GasEstimateProbe::new(
        Role::ExternalContributor,
        [2; 20],
        [4; 20],
        &terms,
        PolicyVersion::V1_1,
    );
    let params = json!([{"from":format!("0x{}",hex::encode([2;20])),"to":format!("0x{}",hex::encode([4;20])),
        "data":probe.fund_data,"value":format!("0x{:x}",terms.amount)},
        {"blockHash":format!("0x{}",hex::encode([8;32])),"requireCanonical":true}]);
    let request = probe
        .classify(&params)
        .expect("exact public funding request");
    let plan = cec_swap_eth::TransactionPlan {
        chain: SEPOLIA,
        signer: [2; 20],
        to: [4; 20],
        value: terms.amount,
        nonce: 0,
        calldata_digest: request.calldata_digest,
        gas: cec_swap_eth::public_account::gas_limit_for(
            PolicyVersion::V1_1,
            Action::FundExternal,
            Some(estimate),
        )
        .unwrap(),
        max_fee: 1_000_000_000,
        priority_fee: 500_000_000,
        l1_fee_cap: 0,
    };
    let intent = [9; 32];
    let address = [2; 20];
    let prepared = BTreeMap::from([(
        hex::encode(intent),
        json!(
        {"intent":intent,"action":Action::FundExternal,"plan":plan,"signed":null,"retirement":false}),
    )]);
    let raw = json!({"account":{"address":address,"role":Role::ExternalContributor,"policy_version":PolicyVersion::V1_1,
        "nonces":{"pending":{"0":plan}},"prepared":prepared}});
    (Arc::new(std::sync::Mutex::new(probe)), params, raw)
}
#[test]
fn gas_probe_ignores_claim_and_mismatched_nonsecret_context() -> Result<()> {
    let (probe, params, _) = gas_probe_fixture(333333);
    let probe = probe
        .lock()
        .map_err(|_| cec_swap_core::Error::Persistence)?;
    assert!(probe.classify(&params).is_some());
    let mut claim = params.clone();
    claim[0]["data"] = json!(format!(
        "0x{}",
        hex::encode(
            cec_swap_eth::claim_calldata([6; 32], &[42; 32])
                .expect("fixed disposable claim encoding")
        )
    ));
    assert!(probe.classify(&claim).is_none());
    for (field, value) in [
        ("from", json!(format!("0x{}", hex::encode([3; 20])))),
        ("to", json!(format!("0x{}", hex::encode([3; 20])))),
        ("value", json!("0x0")),
        ("data", json!("0x12345678")),
    ] {
        let mut wrong = params.clone();
        wrong[0][field] = value;
        assert!(probe.classify(&wrong).is_none());
    }
    let mut wrong = params;
    wrong[1]["requireCanonical"] = json!(false);
    assert!(probe.classify(&wrong).is_none());
    assert!(probe.bound.is_empty() && probe.pending.is_none() && probe.actual_response_count == 0);
    Ok(())
}
#[test]
fn gas_probe_binds_only_after_successful_unsigned_persistence() -> Result<()> {
    let (probe, params, raw) = gas_probe_fixture(333333);
    {
        let mut state = probe
            .lock()
            .map_err(|_| cec_swap_core::Error::Persistence)?;
        let request = state.classify(&params).unwrap();
        state.capture(request, 333333, 333333, false)?;
    }
    let bytes = serde_json::to_vec(&raw)?;
    assert_eq!(
        bind_gas_after_persist(&probe, &bytes, Err(cec_swap_core::Error::Persistence)),
        Err(cec_swap_core::Error::Persistence)
    );
    {
        let state = probe
            .lock()
            .map_err(|_| cec_swap_core::Error::Persistence)?;
        assert!(state.bound.is_empty() && state.pending.is_some());
    }
    let mut signed = raw.clone();
    signed["account"]["prepared"][hex::encode([9; 32])]["signed"] = json!([1]);
    bind_gas_after_persist(&probe, &serde_json::to_vec(&signed)?, Ok(()))?;
    assert!(
        probe
            .lock()
            .map_err(|_| cec_swap_core::Error::Persistence)?
            .bound
            .is_empty()
    );
    bind_gas_after_persist(&probe, &bytes, Ok(()))?;
    let state = probe
        .lock()
        .map_err(|_| cec_swap_core::Error::Persistence)?;
    assert!(state.pending.is_none());
    assert_eq!(state.bound.len(), 1);
    let bound = state.bound.values().next().unwrap();
    assert_eq!(bound["chosen_gas"], 400000);
    assert_eq!(bound["ordinary_actual_node_margin_qualified"], true);
    assert_eq!(bound["exact_original_nonce_reservation_verified"], true);
    Ok(())
}
#[test]
fn gas_probe_rejects_margin_and_nonce_reservation_contradictions() -> Result<()> {
    assert_eq!(
        cec_swap_eth::public_account::gas_limit_for(
            PolicyVersion::V1_1,
            Action::FundExternal,
            Some(333333)
        )?,
        400000
    );
    assert_eq!(
        cec_swap_eth::public_account::gas_limit_for(
            PolicyVersion::V1_1,
            Action::FundExternal,
            Some(333334)
        ),
        Err(cec_swap_core::Error::Fee)
    );
    assert_eq!(
        cec_swap_eth::public_account::gas_limit_for(
            PolicyVersion::V1_1,
            Action::RefundExternal,
            Some(125000)
        )?,
        150000
    );
    assert_eq!(
        cec_swap_eth::public_account::gas_limit_for(
            PolicyVersion::V1_1,
            Action::RefundExternal,
            Some(125001)
        ),
        Err(cec_swap_core::Error::Fee)
    );
    for change in ["gas", "nonce_reservation"] {
        let (probe, params, mut raw) = gas_probe_fixture(333333);
        {
            let mut state = probe
                .lock()
                .map_err(|_| cec_swap_core::Error::Persistence)?;
            let request = state.classify(&params).unwrap();
            state.capture(request, 333333, 333333, false)?;
        }
        if change == "gas" {
            raw["account"]["prepared"][hex::encode([9; 32])]["plan"]["gas"] = json!(399999);
            raw["account"]["nonces"]["pending"]["0"]["gas"] = json!(399999);
        } else {
            raw["account"]["nonces"]["pending"] = json!({});
        }
        assert_eq!(
            bind_gas_after_persist(&probe, &serde_json::to_vec(&raw)?, Ok(())),
            Err(if change == "gas" {
                cec_swap_core::Error::Fee
            } else {
                cec_swap_core::Error::Intent
            })
        );
        assert!(
            probe
                .lock()
                .map_err(|_| cec_swap_core::Error::Persistence)?
                .bound
                .is_empty()
        );
    }
    Ok(())
}
#[test]
fn gas_probe_labels_actual_node_and_synthetic_return_separately() -> Result<()> {
    let (probe, params, raw) = gas_probe_fixture(21000);
    {
        let mut state = probe
            .lock()
            .map_err(|_| cec_swap_core::Error::Persistence)?;
        let request = state.classify(&params).unwrap();
        state.capture(request, 278069, 21000, true)?;
    }
    bind_gas_after_persist(&probe, &serde_json::to_vec(&raw)?, Ok(()))?;
    let state = probe
        .lock()
        .map_err(|_| cec_swap_core::Error::Persistence)?;
    let row = state.bound.values().next().unwrap();
    assert_eq!(row["actual_node_estimate"], 278069);
    assert_eq!(row["returned_estimate"], 21000);
    assert_eq!(row["chosen_gas"], 25200);
    assert_eq!(row["ordinary_actual_node_margin_qualified"], false);
    Ok(())
}
struct QualificationRpc {
    inner: LoopbackEvmTransport,
    fail_before_send: Arc<AtomicBool>,
    interruption: Arc<AtomicU8>,
    adversarial_estimate_once: Arc<AtomicBool>,
    adversarial_estimate_actual: Arc<std::sync::Mutex<Option<Value>>>,
    gas_probe: SharedGasEstimateProbe,
}
impl cec_swap_eth::public_rpc::RpcTransport for QualificationRpc {
    fn qualification_endpoint(&self) -> Option<std::net::SocketAddr> {
        self.inner.qualification_endpoint()
    }
    fn request(
        &self,
        method: cec_swap_eth::public_rpc::RpcMethod,
        params: Value,
        deadline: Instant,
        guard: &mut dyn FnMut() -> bool,
    ) -> std::result::Result<Value, cec_swap_eth::public_rpc::RpcError> {
        if method == cec_swap_eth::public_rpc::RpcMethod::SendRawTransaction
            && self.fail_before_send.swap(false, Ordering::SeqCst)
        {
            if !guard() {
                return Err(cec_swap_eth::public_rpc::RpcError::GuardRejected);
            }
            return Err(cec_swap_eth::public_rpc::RpcError::SubmissionUnknown);
        }
        let estimate_request = if method == cec_swap_eth::public_rpc::RpcMethod::EstimateGas {
            self.gas_probe
                .lock()
                .map_err(|_| cec_swap_eth::public_rpc::RpcError::Malformed)?
                .classify(&params)
        } else {
            None
        };
        let result = self.inner.request(method, params, deadline, guard);
        let synthetic = method == cec_swap_eth::public_rpc::RpcMethod::EstimateGas
            && result.is_ok()
            && self.adversarial_estimate_once.swap(false, Ordering::SeqCst);
        if let (Some(request), Ok(actual)) = (estimate_request, result.as_ref()) {
            let actual = u64::try_from(
                gas_probe_quantity(
                    actual
                        .as_str()
                        .ok_or(cec_swap_eth::public_rpc::RpcError::Malformed)?,
                )
                .ok_or(cec_swap_eth::public_rpc::RpcError::Malformed)?,
            )
            .map_err(|_| cec_swap_eth::public_rpc::RpcError::Malformed)?;
            self.gas_probe
                .lock()
                .map_err(|_| cec_swap_eth::public_rpc::RpcError::Malformed)?
                .capture(
                    request,
                    actual,
                    if synthetic { 21000 } else { actual },
                    synthetic,
                )
                .map_err(|_| cec_swap_eth::public_rpc::RpcError::Malformed)?;
        }
        if method == cec_swap_eth::public_rpc::RpcMethod::EstimateGas && result.is_ok() && synthetic
        {
            // Explicit adversarial endpoint answer, after the genuine owned
            // node request. The maintained candidate still applies ceil(6/5),
            // signs 25200 gas, and consumes the real EVM's canonical outcome.
            let actual = result
                .as_ref()
                .map_err(|_| cec_swap_eth::public_rpc::RpcError::Malformed)?;
            let quantity = actual
                .as_str()
                .ok_or(cec_swap_eth::public_rpc::RpcError::Malformed)?;
            if !quantity.starts_with("0x")
                || quantity.len() > 18
                || !quantity[2..].bytes().all(|byte| byte.is_ascii_hexdigit())
            {
                return Err(cec_swap_eth::public_rpc::RpcError::Malformed);
            }
            *self
                .adversarial_estimate_actual
                .lock()
                .map_err(|_| cec_swap_eth::public_rpc::RpcError::Malformed)? = Some(actual.clone());
            return Ok(json!("0x5208"));
        }
        if method == cec_swap_eth::public_rpc::RpcMethod::SendRawTransaction
            && result.is_ok()
            && self
                .interruption
                .compare_exchange(
                    FaultPoint::AfterBroadcast as u8,
                    0,
                    Ordering::SeqCst,
                    Ordering::SeqCst,
                )
                .is_ok()
        {
            panic!("COMPOSED_DETERMINISTIC_AFTER_REAL_BROADCAST_INTERRUPTION");
        }
        result
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum FaultPoint {
    BeforeSign = 1,
    SignedBeforeBody = 2,
    AfterBroadcast = 3,
    BeforeFinalReceipt = 4,
    BeforeEngineAck = 5,
}
struct FaultPersistence {
    inner: PublicAdapterPersistence,
    interruption: Arc<AtomicU8>,
    gas_probe: SharedGasEstimateProbe,
}
#[derive(serde::Deserialize)]
struct FaultRecoveryView {
    funding: Option<Hash>,
    account: AccountView,
}
impl FaultPersistence {
    fn transition_at(&mut self, bytes: &[u8], class: WriteClass) -> cec_swap_core::Result<()> {
        let armed = self.interruption.load(Ordering::SeqCst);
        let mut interrupt = false;
        if armed != 0 {
            let view: FaultRecoveryView =
                serde_json::from_slice(bytes).map_err(|_| cec_swap_core::Error::Adapter)?;
            interrupt = match armed {
                n if n == FaultPoint::BeforeSign as u8 => view
                    .account
                    .prepared
                    .values()
                    .any(|p| p.action == Action::FundExternal && p.signed.is_none()),
                n if n == FaultPoint::BeforeFinalReceipt as u8 => {
                    view.account.prepared.values().any(|p| {
                        p.action == Action::FundExternal && p.receipt.is_some() && p.finalized
                    })
                }
                n if n == FaultPoint::BeforeEngineAck as u8 => view.funding.is_some(),
                _ => false,
            };
        }
        if interrupt && armed == FaultPoint::BeforeFinalReceipt as u8 {
            self.interruption.store(0, Ordering::SeqCst);
            panic!("COMPOSED_DETERMINISTIC_BEFORE_VERIFIED_FINAL_RECEIPT_PERSISTENCE");
        }
        let persisted = self.inner.transition_with_class(bytes, class);
        bind_gas_after_persist(&self.gas_probe, bytes, persisted)?;
        if interrupt {
            self.interruption.store(0, Ordering::SeqCst);
            panic!("COMPOSED_DETERMINISTIC_AFTER_DURABLE_PREPARATION_OR_ADAPTER_ACK");
        }
        Ok(())
    }
}
impl AdapterPersistence for FaultPersistence {
    fn role_budget(&self) -> Option<SharedRoleBudget> {
        self.inner.role_budget()
    }
    fn transition(&mut self, bytes: &[u8]) -> cec_swap_core::Result<()> {
        self.transition_at(bytes, WriteClass::EssentialRecovery)
    }
    fn transition_with_class(
        &mut self,
        bytes: &[u8],
        class: WriteClass,
    ) -> cec_swap_core::Result<()> {
        self.transition_at(bytes, class)
    }
    fn submission_audit(&self) -> PublicSubmissionAudit {
        self.inner.submission_audit()
    }
    fn headers(&mut self, h: &[cec_swap_eth::Header]) -> cec_swap_core::Result<()> {
        self.inner.headers(h)
    }
    fn recovery_headers(&mut self, h: &[cec_swap_eth::Header]) -> cec_swap_core::Result<()> {
        self.inner.recovery_headers(h)
    }
    fn disclosure(&mut self, b: &[u8]) -> cec_swap_core::Result<()> {
        self.inner.disclosure(b)
    }
    fn check(&self) -> cec_swap_core::Result<()> {
        self.inner.check()
    }
    fn exposure_capacity(&self) -> cec_swap_core::Result<bool> {
        self.inner.exposure_capacity()
    }
}
struct RoleRuntime<'a> {
    root: PathBuf,
    engine: SwapEngine,
    adapter: Pair<'a>,
    budget: SharedRoleBudget,
    monitor: Monitor<EncryptedMonitorStore>,
    plan: RecoveryPlan,
    policy: PublicPolicy,
    native_signer: SignerRef,
    eth_signer: SignerRef,
    swap: Hash,
    last_tick: Option<Value>,
}

/// A restart closes the complete role, rather than retaining any public writer
/// through the reopen. The empty interval remains inspectable on failure.
struct JointRoleOwner(Option<RoleRuntime<'static>>);
impl JointRoleOwner {
    fn evidence(&self) -> Result<Value> {
        self.0
            .as_ref()
            .ok_or("COMPOSED_JOINT_ROLE_CLOSED_DURING_RESTART")?
            .evidence()
    }
}
impl std::ops::Deref for JointRoleOwner {
    type Target = RoleRuntime<'static>;
    fn deref(&self) -> &Self::Target {
        self.0.as_ref().expect("COMPOSED_JOINT_ROLE_OWNER_REQUIRED")
    }
}
impl std::ops::DerefMut for JointRoleOwner {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.0.as_mut().expect("COMPOSED_JOINT_ROLE_OWNER_REQUIRED")
    }
}

/// Capability discovery is backed by the actual role key/address and current
/// EVM balance. Native preparation/submission still uses the owned real wallet.
pub(super) struct OwnedSigners<'a> {
    pub(super) evm: &'a LocalEvm,
    pub(super) role: Role,
    pub(super) native: SignerRef,
    pub(super) eth: SignerRef,
}
impl SignerProvider for OwnedSigners<'_> {
    fn capabilities(&mut self, reference: &SignerRef) -> cec_swap_core::Result<SignerCapabilities> {
        let actions = if reference == &self.native {
            match self.role {
                Role::CecContributor => vec![Action::FundCec, Action::RefundCec],
                Role::ExternalContributor => vec![Action::ClaimCec],
            }
        } else if reference == &self.eth {
            let mut actions = match self.role {
                Role::CecContributor => vec![Action::ClaimExternal],
                Role::ExternalContributor => vec![Action::FundExternal, Action::RefundExternal],
            };
            actions.push(Action::WithdrawExternal {
                destination: self.evm.role_address(self.role),
            });
            actions
        } else {
            return Err(cec_swap_core::Error::Signer);
        };
        let (max_fee, available_fee_reserve) = if reference == &self.native {
            (1, 1)
        } else {
            (
                PolicyVersion::V1_1
                    .action_fee()
                    .into_iter()
                    .max()
                    .ok_or(cec_swap_core::Error::Fee)?,
                self.evm
                    .balance(self.evm.role_address(self.role))
                    .map_err(|_| cec_swap_core::Error::Fee)?,
            )
        };
        Ok(SignerCapabilities {
            reference: reference.clone(),
            actions,
            max_fee,
            available_fee_reserve,
        })
    }
}

pub(super) fn private_directory(path: &Path) -> Result<()> {
    fs::DirBuilder::new().mode(0o700).create(path)?;
    Ok(())
}
fn save(path: &Path, value: &Value) -> Result<()> {
    save_bytes(path, &serde_json::to_vec(value)?)
}
fn save_bytes(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut measurement =
        cec_swap_core::store::retention_measurement::PathMutation::begin(&[path])?;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    measurement.checkpoint()?;
    file.write_all(bytes)?;
    measurement.checkpoint()?;
    file.sync_all()?;
    Ok(())
}
/// An exact V1.1 external-member floor precedes its first publication. Legacy
/// V1 keeps its original post-publication registration interpretation.
pub(super) fn precharge_metadata_publication(
    budget: &SharedRoleBudget,
    path: &Path,
    bytes: &[u8],
    class: WriteClass,
) -> Result<()> {
    if budget.policy_version()? == PolicyVersion::V1_1 {
        budget.reserve_external_metadata(path, u64::try_from(bytes.len())?, 1, class)?;
    }
    Ok(())
}
fn save_precharged_metadata(
    budget: &SharedRoleBudget,
    path: &Path,
    value: &Value,
    class: WriteClass,
) -> Result<()> {
    let bytes = serde_json::to_vec(value)?;
    precharge_metadata_publication(budget, path, &bytes, class)?;
    save_bytes(path, &bytes)
}
fn metadata_publication_fixture(
    version: PolicyVersion,
) -> Result<(PathBuf, [u8; 20], SharedRoleBudget)> {
    let root = std::env::temp_dir().join(format!(
        "cec-composed-metadata-publication-{}",
        hex::encode(*Secret::generate()?.as_bytes())
    ));
    private_directory(&root)?;
    let address: [u8; 20] = Secret::generate()?.as_bytes()[..20].try_into()?;
    let budget = SharedRoleBudget::create(
        &root,
        &root.join("budget"),
        &root.join("budget-keyring"),
        version.digest(),
        Usage::default(),
        RoleLease::acquire_for_role_root(SEPOLIA, address, &root)?,
        [0x73; 32],
    )?;
    Ok((root, address, budget))
}
#[test]
fn metadata_precharge_refusal_precedes_dependent_file_publication() -> Result<()> {
    let (root, _, budget) = metadata_publication_fixture(PolicyVersion::V1_1)?;
    // An admitted essential reservation can exhaust the Routine partition
    // without materializing its payload. The floor is genuine quota history.
    budget.reserve_external_metadata(
        &root.join("essential-reserved-member.json"),
        1024 * 1024 * 1024,
        1,
        WriteClass::EssentialRecovery,
    )?;
    let head = budget.head()?;
    let usage = budget.usage()?;
    let allocations = budget.allocations()?;
    let target = root.join("must-not-publish.json");
    let error = save_precharged_metadata(
        &budget,
        &target,
        &json!({"action":"accept"}),
        WriteClass::Routine,
    )
    .expect_err("Routine pressure must refuse before the dependent file");
    assert_eq!(
        error.downcast_ref::<cec_swap_core::Error>(),
        Some(&cec_swap_core::Error::Limit)
    );
    assert!(!target.exists());
    assert_eq!(budget.head()?, head);
    assert_eq!(budget.usage()?, usage);
    assert_eq!(budget.allocations()?, allocations);
    Ok(())
}
#[test]
fn failed_metadata_publication_retains_exact_precharge_on_replay() -> Result<()> {
    let (root, address, budget) = metadata_publication_fixture(PolicyVersion::V1_1)?;
    let target = root.join("retained-operation.json");
    let value = json!({"action":"accept","retained_context":"original"});
    let bytes = serde_json::to_vec(&value)?;
    precharge_metadata_publication(&budget, &target, &bytes, WriteClass::Routine)?;
    let head = budget.head()?;
    let usage = budget.usage()?;
    // A competing create after the admitted floor prevents create_new. Its
    // exact original bytes survive, and the failed publication cannot refund.
    save_bytes(&target, &bytes)?;
    let error = save_precharged_metadata(&budget, &target, &value, WriteClass::Routine)
        .expect_err("an existing immutable member must not be overwritten");
    assert_eq!(
        error
            .downcast_ref::<std::io::Error>()
            .map(std::io::Error::kind),
        Some(std::io::ErrorKind::AlreadyExists)
    );
    assert_eq!(budget.head()?, head);
    assert_eq!(budget.usage()?, usage);
    assert_eq!(fs::read(&target)?, bytes);
    drop(budget);
    let reopened = SharedRoleBudget::open(
        &root,
        &root.join("budget"),
        &root.join("budget-keyring"),
        PolicyVersion::V1_1.digest(),
        RoleLease::acquire_for_role_root(SEPOLIA, address, &root)?,
        [0x73; 32],
    )?;
    assert_eq!(reopened.head()?, head);
    assert_eq!(reopened.usage()?, usage);
    register_metadata_tree(&reopened, &target)?;
    assert_eq!(reopened.head()?.0, head.0 + 1);
    assert_eq!(reopened.allocations()?.len(), 1);
    assert_eq!(fs::read(target)?, bytes);
    Ok(())
}
#[test]
fn metadata_publication_registers_exact_bytes_and_preserves_v1_record_count() -> Result<()> {
    for version in [PolicyVersion::V1, PolicyVersion::V1_1] {
        let (root, _, budget) = metadata_publication_fixture(version)?;
        let head = budget.head()?;
        let usage = budget.usage()?;
        let target = root.join("accept.json");
        let value = json!({"action":"accept","intent":[1,2,3]});
        let bytes = serde_json::to_vec(&value)?;
        save_precharged_metadata(&budget, &target, &value, WriteClass::Routine)?;
        register_metadata_tree(&budget, &target)?;
        let records = if version == PolicyVersion::V1_1 { 2 } else { 1 };
        assert_eq!(budget.head()?.0, head.0 + records);
        assert_eq!(budget.usage()?.files, usage.files + 1 + records);
        let allocations = budget.allocations()?;
        assert_eq!(allocations.len(), 1);
        assert_eq!(allocations[0].2, digest(&bytes));
        assert_eq!(allocations[0].3.metadata_bytes, bytes.len() as u64);
        assert_eq!(allocations[0].3.files, 1);
        assert_eq!(fs::read(target)?, bytes);
    }
    Ok(())
}
fn register_metadata_tree(budget: &SharedRoleBudget, path: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() {
        return Err("COMPOSED_ACTOR_METADATA_SYMLINK".into());
    }
    if metadata.is_dir() {
        let mut paths = fs::read_dir(path)?
            .map(|entry| entry.map(|entry| entry.path()))
            .collect::<std::io::Result<Vec<_>>>()?;
        paths.sort();
        for path in paths {
            register_metadata_tree(budget, &path)?;
        }
    } else if metadata.is_file() {
        budget.register_file(
            path,
            Usage {
                metadata_bytes: metadata.len(),
                files: 1,
                ..Usage::default()
            },
            WriteClass::Routine,
        )?;
    } else {
        return Err("COMPOSED_ACTOR_METADATA_TYPE".into());
    }
    Ok(())
}
/// Client bindings, requests and completed one-shot delivery records are
/// immutable. Verify existing debits; only a genuinely new file is charged.
fn register_immutable_client_metadata(budget: &SharedRoleBudget, path: &Path) -> Result<()> {
    use sha2::{Digest, Sha256};
    use std::{io::Read, os::unix::fs::MetadataExt};
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o777 != 0o600
    {
        return Err(cec_swap_core::Error::Permissions.into());
    }
    let mut file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    let mut hasher = Sha256::new();
    let mut block = zeroize::Zeroizing::new([0u8; 65536]);
    let mut bytes = 0u64;
    loop {
        let n = file.read(&mut block[..])?;
        if n == 0 {
            break;
        }
        hasher.update(&block[..n]);
        bytes = bytes
            .checked_add(n as u64)
            .ok_or(cec_swap_core::Error::Limit)?;
    }
    if bytes != metadata.len() {
        return Err(cec_swap_core::Error::Rollback.into());
    }
    let hash: Hash = hasher.finalize().into();
    let (root, _, _) = budget.paths()?;
    let canonical = path.canonicalize()?;
    let member = canonical
        .strip_prefix(root)?
        .to_str()
        .ok_or(cec_swap_core::Error::Permissions)?;
    let allocation = Usage {
        metadata_bytes: bytes,
        files: 1,
        ..Usage::default()
    };
    let retained = budget.allocations()?;
    let existing = retained
        .iter()
        .filter(|entry| entry.0 == member && entry.1 == 0)
        .collect::<Vec<_>>();
    if existing.is_empty() {
        budget.register_file(path, allocation, WriteClass::Routine)?;
    } else if existing.len() != 1 || existing[0].2 != hash || existing[0].3 != allocation {
        return Err(cec_swap_core::Error::Rollback.into());
    }
    Ok(())
}
fn register_completed_client_delivery(
    budget: &SharedRoleBudget,
    client: &cec_wallet::runtime_client::RuntimeClient,
    root: &Path,
    command: &cec_wallet::runtime_client::RetainedCommand,
) -> Result<()> {
    register_immutable_client_metadata(budget, &client.receipt_file(command)?)?;
    register_immutable_client_metadata(
        budget,
        &root.join(format!("{}.delivery.lock", command.local_request_id())),
    )
}
pub(super) fn output(label: &str) -> Result<PathBuf> {
    let base = PathBuf::from(std::env::var("CEC_ETH_PUBLIC_COMPOSED_OUTPUT")?);
    if !base.is_absolute() {
        return Err("COMPOSED_OUTPUT_ABSOLUTE".into());
    }
    let path = base.join(label);
    private_directory(&path)?;
    Ok(path)
}
pub(super) fn fresh(root: &Path, t0: u64) -> Result<(NativeHandle, [Wallet; 2])> {
    fresh_with_background_profile(root, t0, false)
}
fn fresh_with_background_profile(
    root: &Path,
    t0: u64,
    delayed_background: bool,
) -> Result<(NativeHandle, [Wallet; 2])> {
    let template = PathBuf::from(std::env::var("CEC_ETH_PUBLIC_WORKLOAD_TEMPLATE")?);
    let builder = PathBuf::from(std::env::var("CEC_ETH_PUBLIC_WORKLOAD_BUILDER")?);
    let (chain, mut wallets) = if delayed_background {
        FreshNative::fresh_delayed_background(&template, &builder, &root.join("native"), t0)?
    } else {
        FreshNative::fresh(&template, &builder, &root.join("native"), t0)?
    };
    chain.borrow_mut().append(vec![])?;
    chain.borrow_mut().publish()?;
    for (wallet, role) in wallets
        .iter_mut()
        .zip([Role::CecContributor, Role::ExternalContributor])
    {
        chain.borrow().synchronize(wallet, role)?;
    }
    Ok((chain, wallets))
}
pub(super) fn agreement(
    chain: &NativeHandle,
    evm: &LocalEvm,
    t0: u64,
    secret: &Secret,
) -> Result<SignedAgreement> {
    agreement_with_identity(chain, evm, t0, secret, None)
}
fn agreement_with_identity(
    chain: &NativeHandle,
    evm: &LocalEvm,
    t0: u64,
    secret: &Secret,
    identities: Option<(SigningKey, SigningKey, Hash)>,
) -> Result<SignedAgreement> {
    let profile = deadline_profile(t0)?;
    let fees = PolicyVersion::V1_1.action_fee();
    let a_id = Secret::generate()?;
    let b_id = Secret::generate()?;
    let (a_key, b_key, nonce) = identities.unwrap_or((
        SigningKey::from_bytes(a_id.as_bytes()),
        SigningKey::from_bytes(b_id.as_bytes()),
        *Secret::generate()?.as_bytes(),
    ));
    let mut terms = Agreement {
        schema: 2,
        protocol: 1,
        cec_genesis: [0; 32],
        cec_network: [0; 32],
        cec_configuration: [0; 32],
        native_suite: 1,
        native_profile: [0; 32],
        external: ExternalNetwork::EthereumEth {
            chain_id: SEPOLIA,
            genesis: GENESIS,
            contract: evm.pins().escrow,
            bytecode: code_hash(&evm.pins().runtime),
            template: domain(),
        },
        cec_gross: 101,
        cec_min_receive: 100,
        external_gross: 1_000_000_000_000_000_000,
        external_min_receive: 1_000_000_000_000_000_000,
        fees: FeePolicy {
            cec_native_fee: 1,
            external_funding_max: fees[0],
            external_claim_max: fees[1],
            external_refund_max: fees[2],
            external_withdrawal_max: fees[3],
            cec_payer: Role::CecContributor,
            external_payer: Role::ExternalContributor,
        },
        cec_claim_destination: vec![],
        cec_refund_destination: vec![],
        external_claim_destination: evm.role_address(Role::CecContributor).to_vec(),
        external_refund_destination: evm.role_address(Role::ExternalContributor).to_vec(),
        hashlock: secret.hashlock(),
        cec_expiry: profile.cec_expiry,
        cec_activation_cutoff: profile.activation,
        cec_minimum_remaining: profile.minimum_remaining,
        cec_fee_policy: [0; 32],
        external_expiry: profile.external_expiry,
        quote_expiry: profile.activation,
        confirmation_policy: PolicyVersion::V1_1.digest(),
        deadlines: profile.deadlines,
        nonce,
        cec_identity: a_key.verifying_key().to_bytes(),
        external_identity: b_key.verifying_key().to_bytes(),
        adapter_version: 1,
    };
    chain.borrow().bind_agreement(&mut terms)?;
    Ok(SignedAgreement::sign(terms, &a_key, &b_key)?)
}
pub(super) fn branches(chain: &NativeHandle, lock: Vec<u8>) -> Result<BranchArtifacts> {
    let chain = chain.borrow();
    let verified = chain.crypto.verify_swap_lock(
        &lock,
        &chain.ledger.payment_context(),
        &chain.ledger.genesis_hash(),
        chain.ledger.accepted_roots(),
    )?;
    Ok(BranchArtifacts {
        claim: verified.branch_bytes(SwapBranch::Claim).to_vec(),
        refund: verified.branch_bytes(SwapBranch::Refund).to_vec(),
        lock,
    })
}
// Explicit planning declaration. The preflight reports actual serialized initial
// state alongside this projection; passing admission alone is not qualification.
fn declared_usage() -> Usage {
    Usage {
        observation_bytes: 2 * 1024 * 1024 * 1024,
        snapshot_bytes: 1024 * 1024 * 1024,
        native_bytes: 1024 * 1024 * 1024,
        metadata_bytes: 512 * 1024 * 1024,
        observation_records: 61_440,
        snapshots: 256,
        audit_entries: 61_696,
        files: 450_000,
        chunks: 512,
        native_heights: 11_521,
    }
}
fn create_role<'a>(
    chain: &NativeHandle,
    wallet: &'a mut Wallet,
    crypto: &'a NativeCrypto,
    evm: &LocalEvm,
    quote: &SignedAgreement,
    role: Role,
    secret: Option<Secret>,
    salt: &Secret,
    branches: &BranchArtifacts,
) -> Result<RoleRuntime<'a>> {
    create_role_with_native(
        chain,
        evm,
        quote,
        role,
        secret,
        salt,
        branches,
        clock,
        |_| {
            Ok(ComposedNative::Direct(NativeCecWallet::new(
                wallet,
                crypto,
                FreshNative::transport(chain, role),
                branches.lock.clone(),
                Secret::from_bytes(*salt.as_bytes()),
                role,
            )))
        },
    )
}
fn create_role_with_native<'a>(
    chain: &NativeHandle,
    evm: &LocalEvm,
    quote: &SignedAgreement,
    role: Role,
    secret: Option<Secret>,
    salt: &Secret,
    branches: &BranchArtifacts,
    observation_clock: fn() -> u64,
    native_factory: impl FnOnce(&SharedRoleBudget) -> Result<ComposedNative<'a>>,
) -> Result<RoleRuntime<'a>> {
    let agreement = &quote.terms;
    let swap = quote.verify()?;
    let root = chain.borrow().role(role).root.clone();
    let address = evm.role_address(role);
    let ownership = RoleLease::acquire_for_role_root(SEPOLIA, address, &root)?;
    let budget = SharedRoleBudget::create(
        &root,
        &root.join("actor/public-budget"),
        &root.join("actor/public-budget-keyring"),
        agreement.confirmation_policy,
        declared_usage(),
        ownership.clone(),
        swap,
    )?;
    role_authority_evidence(&budget)?;
    for name in [
        "actor/private",
        "actor/keyring",
        "actor/public.json",
        "actor-config.json",
        "swap-peers.json",
        "swap-lock.bin",
    ] {
        register_metadata_tree(&budget, &root.join(name))?;
    }
    let native_paths = chain.borrow().role(role).clone();
    budget.register_file(
        &native_paths.genesis,
        Usage {
            native_bytes: fs::metadata(&native_paths.genesis)?.len(),
            files: 1,
            ..Usage::default()
        },
        WriteClass::Routine,
    )?;
    budget.register_file(
        &native_paths.config,
        Usage {
            metadata_bytes: fs::metadata(&native_paths.config)?.len(),
            files: 1,
            ..Usage::default()
        },
        WriteClass::Routine,
    )?;
    let census_roots = [
        (&native_paths.wallet, NativeCensusDomain::Native),
        (&native_paths.keyring, NativeCensusDomain::Metadata),
        (&native_paths.history, NativeCensusDomain::Native),
        (&native_paths.pages, NativeCensusDomain::Native),
    ]
    .into_iter()
    .map(|(path, domain)| {
        Ok(NativeCensusRoot {
            member: path
                .strip_prefix(&root)?
                .to_str()
                .ok_or("COMPOSED_CENSUS_PATH")?
                .into(),
            domain,
        })
    })
    .collect::<Result<Vec<_>>>()?;
    let census = measure_live_native_census(&root, &census_roots, chain.borrow().ledger.height())?;
    let binding = budget.native_census_binding(agreement, &census.roots)?;
    budget.observe_live_native_census(census.usage, binding, &census.roots, WriteClass::Routine)?;
    let policy = PublicPolicy {
        cec_genesis: agreement.cec_genesis,
        cec_network: agreement.cec_network,
        cec_configuration: agreement.cec_configuration,
        native_profile: agreement.native_profile,
        external: agreement.external.clone(),
    };
    let native_signer = SignerRef {
        provider: "cec-native-local".into(),
        key_reference: if role == Role::CecContributor {
            "A"
        } else {
            "B"
        }
        .into(),
        scheme: SignerScheme::CecNative,
    };
    let eth_signer = SignerRef {
        provider: "public-eth-software-candidate".into(),
        key_reference: format!("0x{}", hex::encode(address)),
        scheme: SignerScheme::EvmTransaction,
    };
    let pins = evm.pins();
    let recovery = AdapterRecovery {
        schema: 2,
        policy: agreement.confirmation_policy,
        agreement: swap,
        pins: pins.clone(),
        terms: Terms {
            funder: evm.role_address(Role::ExternalContributor),
            recipient: evm.role_address(Role::CecContributor),
            refund_recipient: evm.role_address(Role::ExternalContributor),
            amount: agreement.external_gross,
            hashlock: agreement.hashlock,
            refund_at: agreement.external_expiry,
            nonce: agreement.nonce,
            offer: swap,
        },
        account: PublicAccount::initialize_for(
            PolicyVersion::V1_1,
            address,
            role,
            swap,
            0,
            0,
            0,
            true,
            true,
            evm.balance(address).local()?,
            evm.balance(address).local()?,
            agreement.external_gross,
        )?,
        signer: eth_signer.clone(),
        public_disclosure: None,
        funding: None,
        funding_proven: false,
        initial_provision_verified: false,
        accepted_finalized: None,
        quarantined: false,
        contradictions: vec![],
        finalized_progress_at: clock(),
        retained_safety_high_water: clock(),
        scan_next: pins.deployment.number,
        events: BTreeMap::new(),
        key: Some(Secret::from_bytes(*evm.role_key(role))),
    };
    let persistence = PublicAdapterPersistence::create(
        &root.join("actor/adapter"),
        &root.join("actor/adapter-keyring"),
        &serde_json::to_vec(&recovery)?,
        budget.forecast()?,
        budget.clone(),
    )?;
    let interruption = Arc::new(AtomicU8::new(0));
    let gas_probe = Arc::new(std::sync::Mutex::new(GasEstimateProbe::new(
        role,
        address,
        recovery.pins.escrow,
        &recovery.terms,
        PolicyVersion::from_digest(recovery.policy)?,
    )));
    let persistence = FaultPersistence {
        inner: persistence,
        interruption: interruption.clone(),
        gas_probe: gas_probe.clone(),
    };
    let native = native_factory(&budget)?;
    let mut adapter = PublicPairAdapter::qualification(
        native,
        QualificationRpc {
            inner: evm.rpc(),
            fail_before_send: Arc::new(AtomicBool::new(false)),
            interruption,
            adversarial_estimate_once: Arc::new(AtomicBool::new(false)),
            adversarial_estimate_actual: Arc::new(std::sync::Mutex::new(None)),
            gas_probe,
        },
        persistence,
        recovery,
        Certificates::anchored(pins.deployment),
        observation_clock,
    )?;
    let mut engine = SwapEngine::create_public_fixture(
        &root.join("public-engine"),
        &root.join("public-engine-keyring"),
        policy.clone(),
        budget.clone(),
    )?;
    // All original candidate-owned monitor stores exist before the first
    // admission baseline is captured. Retained admissions are never rebased.
    let plan = RecoveryPlan {
        swap,
        agreement_digest: swap,
        policy_digest: agreement.confirmation_policy,
        chain: SEPOLIA,
        account: address,
        beneficiary: address,
        cec_refund: role == Role::CecContributor,
        eth_refund: role == Role::ExternalContributor,
        public_protective_claims: true,
        beneficiary_withdrawal: true,
        bounded_replacements: true,
        exact_nonce_retirement: true,
    };
    let store = EncryptedMonitorStore::create(
        &root.join("actor/public-monitor"),
        &root.join("actor/public-monitor-keyring"),
        SchedulerState::initial(
            plan.clone(),
            ScanCursor {
                height: evm.pins().deployment.number,
                hash: evm.pins().deployment.hash,
            },
        )?,
        budget.clone(),
    )?;
    let monitor = Monitor::open(AccountLease::from_role_lease(&root, ownership)?, store)?;
    let acceptance_intent = *Secret::generate()?.as_bytes();
    let requests = root.join("actor/requests");
    if !requests.exists() {
        private_directory(&requests)?;
    }
    let accept_request = requests.join("accept.json");
    save_precharged_metadata(
        &budget,
        &accept_request,
        &json!({"action":"accept","intent":acceptance_intent,"request":null,"output":null,"transaction":null,"fault":null,"role":role,"agreement":hex::encode(swap),"claim_branch":hex::encode(digest(&branches.claim)),"refund_branch":hex::encode(digest(&branches.refund)),"lock":hex::encode(digest(&branches.lock))}),
        WriteClass::Routine,
    )?;
    register_metadata_tree(&budget, &requests)?;
    let accepted = engine.accept(
        engine.version(),
        acceptance_intent,
        quote.clone(),
        role,
        secret,
        Secret::from_bytes(*salt.as_bytes()),
        BranchArtifacts {
            claim: branches.claim.clone(),
            refund: branches.refund.clone(),
            lock: branches.lock.clone(),
        },
        vec![native_signer.clone(), eth_signer.clone()],
        &mut adapter,
    )?;
    assert_eq!(accepted, swap);
    Ok(RoleRuntime {
        root,
        engine,
        adapter,
        budget,
        monitor,
        plan,
        policy,
        native_signer,
        eth_signer,
        swap,
        last_tick: None,
    })
}
impl RoleRuntime<'_> {
    fn reconcile(&mut self) -> Result<()> {
        self.last_tick = None;
        self.engine
            .reconcile(self.engine.version(), self.swap, &mut self.adapter)?;
        Ok(())
    }
    fn execute(&mut self, evm: &LocalEvm, action: Action) -> Result<Receipt> {
        self.execute_intent(evm, action, *Secret::generate()?.as_bytes())
    }
    fn execute_intent(&mut self, evm: &LocalEvm, action: Action, intent: Hash) -> Result<Receipt> {
        let operation_path = self
            .root
            .join("actor/requests")
            .join(format!("{}.json", hex::encode(intent)));
        let (command, request) = match action {
            Action::FundCec => ("fund-cec", None),
            Action::FundExternal => ("fund-external", None),
            Action::ClaimCec | Action::ClaimExternal => ("claim", None),
            Action::RefundCec | Action::RefundExternal => ("refund", None),
            Action::WithdrawExternal { destination } => {
                let request = self
                    .root
                    .join("actor/requests")
                    .join(format!("{}-destination.json", hex::encode(intent)));
                let destination_request = json!({"destination":destination});
                if request.exists() {
                    if serde_json::from_slice::<Value>(&fs::read(&request)?)? != destination_request
                    {
                        return Err("COMPOSED_EXACT_WITHDRAWAL_DESTINATION_REQUEST".into());
                    }
                } else {
                    save_precharged_metadata(
                        &self.budget,
                        &request,
                        &destination_request,
                        WriteClass::Routine,
                    )?;
                    register_metadata_tree(&self.budget, &request)?;
                }
                ("withdraw-to", Some(request))
            }
        };
        // Exact maintained CLI Operation schema. Additional public context binds
        // the request to the actual direct engine API invocation below.
        let operation = json!({"action":command,"intent":intent,"request":request,"output":null,
            "transaction":null,"fault":null,"qualification_action":action,
            "agreement":hex::encode(self.swap),"expected_engine_version":self.engine.version()});
        if operation_path.exists() {
            let previous: Value = serde_json::from_slice(&fs::read(&operation_path)?)?;
            if previous["action"] != operation["action"]
                || previous["qualification_action"] != operation["qualification_action"]
                || previous["request"] != operation["request"]
                || previous["intent"] != operation["intent"]
                || previous["agreement"] != operation["agreement"]
            {
                return Err("COMPOSED_EXACT_OPERATION_REQUEST".into());
            }
        } else {
            save_precharged_metadata(
                &self.budget,
                &operation_path,
                &operation,
                WriteClass::Routine,
            )?;
            register_metadata_tree(&self.budget, &operation_path)?;
        }
        let role = self.engine.role(self.swap)?;
        let signer = if matches!(
            action,
            Action::FundCec | Action::ClaimCec | Action::RefundCec
        ) {
            self.native_signer.clone()
        } else {
            self.eth_signer.clone()
        };
        let mut signers = OwnedSigners {
            evm,
            role,
            native: self.native_signer.clone(),
            eth: self.eth_signer.clone(),
        };
        let before_usage = self.budget.usage()?;
        let before_forecast = self.budget.forecast()?;
        let execution_started = Instant::now();
        let result = self.engine.execute(
            self.engine.version(),
            intent,
            self.swap,
            action,
            &signer,
            &mut self.adapter,
            &mut signers,
        );
        if let Err(error) = &result {
            // Harness diagnostics live outside original role authority. Record
            // public counters only, including failures which may have retained
            // a genuine prefix; do not serialize any key, signed body or note.
            let scenario = self
                .root
                .parent()
                .and_then(Path::parent)
                .ok_or("COMPOSED_ROLE_DIAGNOSTIC_ROOT")?;
            let (baseline, started, horizon_end) =
                self.engine.public_projection_basis(self.swap)?;
            let observation = self.engine.public_observation(self.swap)?;
            let after_usage = self.budget.usage()?;
            let after_forecast = self.budget.forecast()?;
            save(
                &scenario.join(format!(
                    "failed-execution-{}-{}.json",
                    hex::encode(intent),
                    self.engine.version()
                )),
                &json!({"schema":"cec-public-composed-failed-execution-v1.1",
                    "fixed_error":error.to_string(),"action":action,"role":role,
                    "injected_clock":clock(),"actual_evm_time":evm.now().local()?,
                    "execution_elapsed_ms":execution_started.elapsed().as_millis(),
                    "original_projection_baseline":baseline,"projection_started":started,
                    "projection_horizon_end":horizon_end,"observed_safety_now":observation.safety_now()?,
                    "engine_retained_status":self.engine.status(self.swap)?,
                    "engine_retained_legs":{
                        "native":observation.cec_verified.as_ref().map(|n|leg_discriminant(&n.state)),
                        "eth_latest":observation.eth.as_ref().map(|e|leg_discriminant(&e.latest_state)),
                        "eth_finalized":observation.eth.as_ref().map(|e|leg_discriminant(&e.finalized_state))},
                    "engine_retained_operations":operations_evidence(self)?,
                    "actual_adapter_signed_history":public_history(self)?,
                    "durable_adapter_signed_history":durable_public_history(self)?,
                    "actual_submitted_transaction_hashes":evm.submissions().local()?.iter().map(hex::encode).collect::<Vec<_>>(),
                    "native_cursor":observation.cec_verified.map(|n|n.cursor),
                    "before_usage":before_usage,"after_usage":after_usage,
                    "before_forecast":before_forecast,"after_forecast":after_forecast,
                    "projected_retained_or_declared":after_usage.projected(after_forecast),
                    "exposure_capacity":self.budget.exposure_capacity()?,
                    "budget_head":self.budget.head()?,"engine_durable_identity":self.engine.public_durable_recovery_identity()?,
                    "qualification":false,"scope":"failure diagnostics only; no workload or admission requirement changed"}),
            )?;
        }
        Ok(result?)
    }
    fn tick(&mut self, evm: &LocalEvm) -> Result<()> {
        let role = self.engine.role(self.swap)?;
        let mut signers = OwnedSigners {
            evm,
            role,
            native: self.native_signer.clone(),
            eth: self.eth_signer.clone(),
        };
        let mut driver = EngineMonitorDriver {
            engine: &mut self.engine,
            adapter: &mut self.adapter,
            signers: &mut signers,
            cec_signer: self.native_signer.clone(),
            eth_signer: self.eth_signer.clone(),
            plan: self.plan.clone(),
            policy: self.policy.clone(),
        };
        let result = self.monitor.tick(clock(), &mut driver);
        drop(driver);
        self.last_tick = Some(match &result {
            Ok(tick) => json!({"at":clock(),"headers_processed":tick.headers_processed,
                "ready":tick.ready,"next_poll":tick.next_poll,"dispatched":tick.dispatched.is_some(),
                "post_scan_reconciled":tick.post_scan_reconciled,"alarm_count":tick.alarms.len(),
                "fixed_error":null}),
            Err(error) => json!({"at":clock(),"headers_processed":null,"ready":null,
                "post_scan_reconciled":null,"fixed_error":error.to_string()}),
        });
        result?;
        Ok(())
    }
    fn evidence(&self) -> Result<Value> {
        let native = self.engine.public_observation(self.swap)?.cec_verified;
        let (_, engine_digest) = self.engine.public_durable_recovery_identity()?;
        let gas_estimate_probe = self
            .adapter
            .rpc
            .gas_probe
            .lock()
            .map_err(|_| cec_swap_core::Error::Persistence)?
            .report();
        Ok(
            json!({"agreement":hex::encode(self.swap),"status":self.engine.status(self.swap)?,"native_evidence":native,"budget_usage":self.budget.usage()?,"role_authority_inventory":role_authority_evidence(&self.budget)?,"budget_forecast":self.budget.forecast()?,"budget_head":self.budget.head()?,"budget_allocations":self.budget.allocations()?,"monitor":self.monitor.state(),"last_actual_tick":self.last_tick,"gas_estimate_probe":gas_estimate_probe,"engine_state_digest":hex::encode(engine_digest)}),
        )
    }
}
fn align(chain: &NativeHandle, evm: &LocalEvm) -> Result<()> {
    let now = chain.borrow().safety_seconds.max(evm.now().local()?);
    set_clock(now);
    if evm.now().local()? < now {
        evm.mine_at(now).local()?;
    }
    Ok(())
}

struct RestartBinding {
    root: PathBuf,
    policy: PublicPolicy,
    plan: RecoveryPlan,
    native_signer: SignerRef,
    eth_signer: SignerRef,
    swap: Hash,
    engine_head: Hash,
    engine_digest: Hash,
    budget_head: (u64, Hash),
    budget_usage: Usage,
    budget_forecast: Usage,
    budget_allocations: Value,
    adapter_digest: Hash,
    monitor_disk: Value,
    gas_probe: SharedGasEstimateProbe,
}
fn restart_binding(runtime: &RoleRuntime<'_>) -> Result<RestartBinding> {
    use cec_swap_core::public_monitor::DurableMonitorStore;
    let (engine_head, engine_digest) = runtime.engine.public_durable_recovery_identity()?;
    Ok(RestartBinding {
        root: runtime.root.clone(),
        policy: runtime.policy.clone(),
        plan: runtime.plan.clone(),
        native_signer: runtime.native_signer.clone(),
        eth_signer: runtime.eth_signer.clone(),
        swap: runtime.swap,
        engine_head,
        engine_digest,
        budget_head: runtime.budget.head()?,
        budget_usage: runtime.budget.usage()?,
        budget_forecast: runtime.budget.forecast()?,
        budget_allocations: serde_json::to_value(runtime.budget.allocations()?)?,
        adapter_digest: digest(&runtime.adapter.persistence.inner.recovery_bytes()?),
        monitor_disk: serde_json::to_value(runtime.monitor.store.load()?)?,
        gas_probe: runtime.adapter.rpc.gas_probe.clone(),
    })
}
fn reopen_role<'a>(
    chain: &NativeHandle,
    wallet: &'a mut Wallet,
    crypto: &'a NativeCrypto,
    evm: &LocalEvm,
    salt: &Secret,
    branches: &BranchArtifacts,
    binding: RestartBinding,
) -> Result<RoleRuntime<'a>> {
    reopen_role_with_native(
        evm,
        clock,
        |_, role| {
            Ok(ComposedNative::Direct(NativeCecWallet::new(
                wallet,
                crypto,
                FreshNative::transport(chain, role),
                branches.lock.clone(),
                Secret::from_bytes(*salt.as_bytes()),
                role,
            )))
        },
        binding,
    )
}
fn reopen_role_with_native<'a>(
    evm: &LocalEvm,
    observation_clock: fn() -> u64,
    native_factory: impl FnOnce(&SharedRoleBudget, Role) -> Result<ComposedNative<'a>>,
    binding: RestartBinding,
) -> Result<RoleRuntime<'a>> {
    use cec_swap_core::public_monitor::DurableMonitorStore;
    let role = if binding.plan.account == evm.role_address(Role::CecContributor) {
        Role::CecContributor
    } else {
        Role::ExternalContributor
    };
    let root = binding.root;
    let ownership = RoleLease::acquire_for_role_root(SEPOLIA, binding.plan.account, &root)?;
    let budget = SharedRoleBudget::open(
        &root,
        &root.join("actor/public-budget"),
        &root.join("actor/public-budget-keyring"),
        binding.plan.policy_digest,
        ownership.clone(),
        binding.swap,
    )?;
    role_authority_evidence(&budget)?;
    assert_eq!(budget.head()?, binding.budget_head);
    assert_eq!(budget.usage()?, binding.budget_usage);
    assert_eq!(budget.forecast()?, binding.budget_forecast);
    assert_eq!(
        serde_json::to_value(budget.allocations()?)?,
        binding.budget_allocations
    );
    let engine = SwapEngine::open_public_fixture_trusted_head(
        &root.join("public-engine"),
        &root.join("public-engine-keyring"),
        binding.policy.clone(),
        budget.clone(),
        binding.engine_head,
    )?;
    let (replayed_head, replayed_digest) = engine.public_durable_recovery_identity()?;
    assert_eq!(replayed_head, binding.engine_head);
    assert_eq!(replayed_digest, binding.engine_digest);
    let (persistence, headers) = PublicAdapterPersistence::open(
        &root.join("actor/adapter"),
        &root.join("actor/adapter-keyring"),
        budget.clone(),
    )?;
    let raw = zeroize::Zeroizing::new(persistence.recovery_bytes()?);
    assert_eq!(digest(&raw), binding.adapter_digest);
    let recovery: AdapterRecovery = serde_json::from_slice(&raw)?;
    let certificates = cec_swap_eth::public_adapter::restore_certificates(&recovery, &headers)?;
    let interruption = Arc::new(AtomicU8::new(0));
    let persistence = FaultPersistence {
        inner: persistence,
        interruption: interruption.clone(),
        gas_probe: binding.gas_probe.clone(),
    };
    let native = native_factory(&budget, role)?;
    let adapter = PublicPairAdapter::qualification(
        native,
        QualificationRpc {
            inner: evm.rpc(),
            fail_before_send: Arc::new(AtomicBool::new(false)),
            interruption,
            adversarial_estimate_once: Arc::new(AtomicBool::new(false)),
            adversarial_estimate_actual: Arc::new(std::sync::Mutex::new(None)),
            gas_probe: binding.gas_probe,
        },
        persistence,
        recovery,
        certificates,
        observation_clock,
    )?;
    let store = EncryptedMonitorStore::open(
        &root.join("actor/public-monitor"),
        &root.join("actor/public-monitor-keyring"),
        binding.plan.policy_digest,
        budget.clone(),
    )?;
    assert_eq!(serde_json::to_value(store.load()?)?, binding.monitor_disk);
    let monitor = Monitor::open(AccountLease::from_role_lease(&root, ownership)?, store)?;
    Ok(RoleRuntime {
        root,
        engine,
        adapter,
        budget,
        monitor,
        plan: binding.plan,
        policy: binding.policy,
        native_signer: binding.native_signer,
        eth_signer: binding.eth_signer,
        swap: binding.swap,
        last_tick: None,
    })
}
fn open_wallets(chain: &NativeHandle) -> Result<[Wallet; 2]> {
    let chain = chain.borrow();
    Ok([
        Wallet::open(&chain.roles[0].wallet, &chain.roles[0].keyring)?,
        Wallet::open(&chain.roles[1].wallet, &chain.roles[1].keyring)?,
    ])
}
fn operations_evidence(runtime: &RoleRuntime<'_>) -> Result<Value> {
    Ok(Value::Array(runtime.engine.public_operations(runtime.swap)?.into_iter().map(|operation|json!({"intent":hex::encode(operation.intent),"action":operation.action,"payload_digest":hex::encode(operation.payload_digest),"fee":operation.fee.to_string(),"signer":operation.signer,"acknowledged":operation.acknowledged})).collect()))
}
fn refresh_role_census(
    chain: &NativeHandle,
    runtime: &RoleRuntime<'_>,
    class: WriteClass,
) -> Result<Value> {
    refresh_budget_census(
        chain,
        &runtime.budget,
        runtime.engine.role(runtime.swap)?,
        &runtime.engine.agreement(runtime.swap)?,
        class,
    )
}
fn refresh_budget_census(
    chain: &NativeHandle,
    budget: &SharedRoleBudget,
    role: Role,
    agreement: &Agreement,
    class: WriteClass,
) -> Result<Value> {
    let paths = chain.borrow().role(role).clone();
    let roots = [
        (&paths.wallet, NativeCensusDomain::Native),
        (&paths.keyring, NativeCensusDomain::Metadata),
        (&paths.history, NativeCensusDomain::Native),
        (&paths.pages, NativeCensusDomain::Native),
    ]
    .into_iter()
    .map(|(path, domain)| {
        Ok(NativeCensusRoot {
            member: path
                .strip_prefix(&paths.root)?
                .to_str()
                .ok_or("COMPOSED_CENSUS_PATH")?
                .into(),
            domain,
        })
    })
    .collect::<Result<Vec<_>>>()?;
    let census = measure_live_native_census(&paths.root, &roots, chain.borrow().visible_height)?;
    let binding = budget.native_census_binding(agreement, &census.roots)?;
    budget.observe_live_native_census(census.usage, binding, &census.roots, class)?;
    Ok(serde_json::to_value(census)?)
}
// Prepared off-path while the intermediate qualification executable builds.
// This is source only, not measured history or acceptance evidence.
#[derive(serde::Deserialize)]
struct PreparationView {
    intent: Hash,
    action: Action,
    plan: cec_swap_eth::TransactionPlan,
    created_at: u64,
    last_replacement_at: u64,
    retirement: bool,
    finalized: bool,
    signed: Option<serde::de::IgnoredAny>,
    broadcast_attempts: u8,
    receipt: Option<ReceiptView>,
}
#[derive(serde::Deserialize)]
struct ReceiptView {
    success: bool,
}
#[derive(serde::Deserialize)]
struct AccountView {
    prepared: BTreeMap<String, PreparationView>,
    latest_nonce: u64,
    finalized_nonce: u64,
    pending_nonce: u64,
}
#[derive(serde::Deserialize)]
struct RecoveryView {
    account: AccountView,
}
fn typed_adapter_recovery_bytes(raw: &[u8]) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    // Persistence serializes a sorted JSON object; the live adapter serializes
    // its typed struct. Compare the complete model in the same field order,
    // including private input and exact signed bytes, without printing either.
    let recovery: AdapterRecovery = serde_json::from_slice(raw)?;
    Ok(zeroize::Zeroizing::new(serde_json::to_vec(&recovery)?))
}
fn account_view(runtime: &RoleRuntime<'_>) -> Result<AccountView> {
    let raw = zeroize::Zeroizing::new(runtime.adapter.recovery_bytes()?);
    // Input, signed bytes, secret and EOA private key are ignored by serde:
    // the diagnostic owns only public plans and aggregate lineage facts.
    Ok(serde_json::from_slice::<RecoveryView>(&raw)?.account)
}
fn public_history(runtime: &RoleRuntime<'_>) -> Result<Value> {
    Ok(account_history(account_view(runtime)?))
}
fn durable_public_history(runtime: &RoleRuntime<'_>) -> Result<Value> {
    let raw = zeroize::Zeroizing::new(runtime.adapter.persistence.inner.recovery_bytes()?);
    Ok(account_history(
        serde_json::from_slice::<RecoveryView>(&raw)?.account,
    ))
}
fn account_history(account: AccountView) -> Value {
    json!({"latest_nonce":account.latest_nonce,"finalized_nonce":account.finalized_nonce,
        "pending_nonce":account.pending_nonce,"versions":account.prepared.values().map(|p|
        json!({"intent":hex::encode(p.intent),"action":p.action,"nonce":p.plan.nonce,
            "max_fee_per_gas":p.plan.max_fee.to_string(),"priority_fee_per_gas":p.plan.priority_fee.to_string(),
            "gas":p.plan.gas,"created_at":p.created_at,"last_replacement_at":p.last_replacement_at,
            "signed":p.signed.is_some(),"broadcast_attempts":p.broadcast_attempts,"retirement":p.retirement,"finalized":p.finalized,
            "canonical_receipt_success":p.receipt.as_ref().map(|r|r.success)})).collect::<Vec<_>>() })
}
fn latest_preparation(runtime: &RoleRuntime<'_>, action: Action) -> Result<PreparationView> {
    account_view(runtime)?
        .prepared
        .into_values()
        .filter(|p| p.action == action)
        .max_by_key(|p| (p.plan.nonce, p.last_replacement_at, p.intent))
        .ok_or_else(|| "COMPOSED_MAX_LATEST_PREPARATION".into())
}
fn replacement_fee(preparation: &PreparationView) -> Result<u128> {
    let max = preparation
        .plan
        .max_fee
        .checked_mul(9)
        .and_then(|n| n.checked_add(7))
        .ok_or("COMPOSED_MAX_REPLACEMENT_FEE")?
        / 8;
    max.checked_mul(preparation.plan.gas as u128)
        .ok_or_else(|| "COMPOSED_MAX_REPLACEMENT_FEE".into())
}
fn replace_once(runtime: &mut RoleRuntime<'_>, evm: &LocalEvm, action: Action) -> Result<Receipt> {
    let old = latest_preparation(runtime, action)?;
    let previous = runtime
        .engine
        .public_operations(runtime.swap)?
        .into_iter()
        .find(|p| p.intent == old.intent)
        .ok_or("COMPOSED_MAX_PREVIOUS_EFFECT")?;
    let intent = *Secret::generate()?.as_bytes();
    let fee = replacement_fee(&old)?;
    let request = runtime
        .root
        .join("actor/requests")
        .join(format!("{}.json", hex::encode(intent)));
    save(
        &request,
        &json!({"action":"replace","intent":hex::encode(intent),"agreement":hex::encode(runtime.swap),
        "previous_payload":hex::encode(previous.payload_digest),"new_total_fee":fee.to_string()}),
    )?;
    register_metadata_tree(&runtime.budget, &request)?;
    let mut signers = OwnedSigners {
        evm,
        role: runtime.engine.role(runtime.swap)?,
        native: runtime.native_signer.clone(),
        eth: runtime.eth_signer.clone(),
    };
    Ok(runtime.engine.replace(
        runtime.engine.version(),
        intent,
        runtime.swap,
        previous.payload_digest,
        fee,
        &runtime.eth_signer,
        &mut runtime.adapter,
        &mut signers,
    )?)
}
fn advance_native_timeline(chain: &NativeHandle, seconds: u64) -> Result<()> {
    let (start, actual, visible) = {
        let chain = chain.borrow();
        (
            chain.start_seconds,
            chain.ledger.height(),
            chain.visible_height,
        )
    };
    let target = 1 + seconds
        .checked_sub(start)
        .ok_or("COMPOSED_NATIVE_TIME_REWIND")?
        .div_ceil(15);
    if visible < actual && target <= actual {
        chain.borrow_mut().set_visible_height(target)?;
    } else {
        if visible == actual {
            chain.borrow_mut().resume_live_visibility()?;
        }
        chain.borrow_mut().advance_to(target)?;
        chain.borrow_mut().publish()?;
    }
    Ok(())
}
struct QualificationTimeline {
    t0: u64,
    scheduled_polls: u64,
    recorded: Vec<Value>,
    receipt_followups: Vec<Value>,
    earlier_short_phases: Vec<Value>,
}
impl QualificationTimeline {
    fn new(t0: u64) -> Self {
        Self {
            t0,
            scheduled_polls: 0,
            recorded: Vec::new(),
            receipt_followups: Vec::new(),
            earlier_short_phases: Vec::new(),
        }
    }
    fn begin_short_phase(&mut self, phase_start: u64) {
        // Short expiry tests explicitly omit a continuous watch campaign. Keep
        // their actual earlier records; this changes no engine/budget baseline.
        self.earlier_short_phases.push(json!({"phase_start":self.t0,
            "scheduled_polls":self.scheduled_polls,"actual_records":std::mem::take(&mut self.recorded),
            "receipt_followups":std::mem::take(&mut self.receipt_followups)}));
        self.t0 = phase_start;
        self.scheduled_polls = 0;
    }
    fn next_elapsed(&self) -> Result<u64> {
        let n = self
            .scheduled_polls
            .checked_add(1)
            .ok_or("COMPOSED_TIMELINE_OVERFLOW")?;
        Ok(if n <= 5400 {
            30 * n
        } else {
            162000 + 5 * (n - 5400)
        })
    }
    fn next_time(&self) -> Result<u64> {
        self.t0
            .checked_add(self.next_elapsed()?)
            .ok_or_else(|| "COMPOSED_TIMELINE_OVERFLOW".into())
    }
    fn observe<'a>(
        &mut self,
        a: &mut RoleRuntime<'a>,
        b: &mut RoleRuntime<'a>,
        evm: &LocalEvm,
    ) -> Result<()> {
        let scheduled_at = self.next_time()?;
        if clock() < scheduled_at || clock() - scheduled_at > 15 {
            return Err("COMPOSED_TIMELINE_REAL_POLL_BOUNDARY".into());
        }
        let mut due_ticks = 0;
        for role in [&mut *a, &mut *b] {
            if clock() >= role.monitor.state().next_poll {
                role.tick(evm)?;
                due_ticks += 1;
            } else {
                role.reconcile()?;
            }
        }
        self.record_current(due_ticks, a, b)
    }
    fn record_current(
        &mut self,
        due_ticks: u64,
        a: &RoleRuntime<'_>,
        b: &RoleRuntime<'_>,
    ) -> Result<()> {
        let scheduled_at = self.next_time()?;
        if clock() < scheduled_at || clock() - scheduled_at > 15 || due_ticks > 2 {
            return Err("COMPOSED_TIMELINE_REAL_POLL_BOUNDARY".into());
        }
        let a_native = a
            .engine
            .public_observation(a.swap)?
            .cec_verified
            .ok_or("COMPOSED_TIMELINE_NATIVE_A")?;
        let b_native = b
            .engine
            .public_observation(b.swap)?
            .cec_verified
            .ok_or("COMPOSED_TIMELINE_NATIVE_B")?;
        if self.scheduled_polls == 0
            && self.earlier_short_phases.is_empty()
            && (a_native.cursor.height != 3
                || a_native.cursor.height != b_native.cursor.height
                || a_native.cursor.block_hash != b_native.cursor.block_hash)
        {
            return Err("COMPOSED_TIMELINE_NATIVE_SHARED_PREFIX".into());
        }
        self.scheduled_polls += 1;
        self.recorded.push(json!({"scheduled_at":scheduled_at,"observed_at":clock(),"monitor_due_ticks":due_ticks,
            "native_height":a_native.cursor.height,"native_block_hash":hex::encode(a_native.cursor.block_hash),
            "native_height_b":b_native.cursor.height,"native_block_hash_b":hex::encode(b_native.cursor.block_hash)}));
        Ok(())
    }
    fn advance_before<'a>(
        &mut self,
        chain: &NativeHandle,
        evm: &LocalEvm,
        target: u64,
        a: &mut RoleRuntime<'a>,
        b: &mut RoleRuntime<'a>,
    ) -> Result<()> {
        while self.next_time()? < target {
            let next = self.next_time()?;
            if next < clock() {
                return Err("COMPOSED_TIMELINE_UNRECORDED_POLL".into());
            }
            advance_native_timeline(chain, next)?;
            evm.mine_at(next).local()?;
            set_clock(next);
            self.observe(a, b, evm)?;
        }
        advance_native_timeline(chain, target)?;
        evm.mine_at(target).local()?;
        set_clock(target);
        Ok(())
    }
}
fn settle_receipt_at_scheduled_watch<'a>(
    timeline: &mut QualificationTimeline,
    chain: &NativeHandle,
    evm: &LocalEvm,
    a: &mut RoleRuntime<'a>,
    b: &mut RoleRuntime<'a>,
    phase: &str,
) -> Result<()> {
    let target = timeline.next_time()?;
    if target >= clock() {
        timeline.advance_before(chain, evm, target, a, b)?;
    }
    // Catch-up belongs to the maintained monitor. A foreground observation
    // alone authenticates headers but cannot claim that new events were scanned.
    timeline.observe(a, b, evm)?;
    align(chain, evm)?;
    let before = [a.budget.usage()?, b.budget.usage()?];
    a.reconcile()?;
    b.reconcile()?;
    for role in [&*a, &*b] {
        if !role
            .engine
            .public_observation(role.swap)?
            .scan_coverage
            .complete
        {
            return Err("COMPOSED_RECEIPT_SCHEDULED_CATCHUP_INCOMPLETE".into());
        }
    }
    timeline
        .receipt_followups
        .push(json!({"phase":phase,"scheduled_at":target,
        "actual_followup_at":clock(),"ancillary_foreground_reconciles":2,
        "role_a_usage_delta":usage_delta(before[0],a.budget.usage()?)?,
        "role_b_usage_delta":usage_delta(before[1],b.budget.usage()?)?}));
    Ok(())
}

fn maximum_versions<'a>(
    timeline: &mut QualificationTimeline,
    chain: &NativeHandle,
    evm: &LocalEvm,
    a: &mut RoleRuntime<'a>,
    b: &mut RoleRuntime<'a>,
    role: Role,
    action: Action,
    broadcast_final: bool,
) -> Result<Option<Receipt>> {
    let mut final_receipt = None;
    for ordinal in 1..=3 {
        let old = latest_preparation(
            if role == Role::CecContributor {
                &*a
            } else {
                &*b
            },
            action,
        )?;
        let eligible = if ordinal == 1 {
            old.created_at.checked_add(180)
        } else {
            old.last_replacement_at.checked_add(60)
        }
        .ok_or("COMPOSED_MAX_TIME")?;
        let elapsed = eligible
            .checked_sub(timeline.t0)
            .ok_or("COMPOSED_MAX_TIME")?;
        let target = timeline.t0 + elapsed.checked_add(29).ok_or("COMPOSED_MAX_TIME")? / 30 * 30;
        timeline.advance_before(chain, evm, target, a, b)?;
        let runtime = if role == Role::CecContributor {
            &mut *a
        } else {
            &mut *b
        };
        runtime
            .adapter
            .rpc
            .fail_before_send
            .store(true, Ordering::SeqCst);
        assert!(replace_once(runtime, evm, action).is_err());
        align(chain, evm)?;
        // The replacement is durable before this same-time scheduled monitor
        // observation; the candidate sees its genuine updated replacement age.
        timeline.observe(a, b, evm)?;
    }
    let runtime = if role == Role::CecContributor {
        &mut *a
    } else {
        &mut *b
    };
    let last = latest_preparation(runtime, action)?;
    let same_nonce = account_view(runtime)?
        .prepared
        .into_values()
        .filter(|p| p.plan.nonce == last.plan.nonce)
        .count();
    assert_eq!(same_nonce, 4);
    assert!(
        account_view(runtime)?
            .prepared
            .values()
            .filter(|p| p.plan.nonce == last.plan.nonce)
            .all(|p| p.signed.is_some())
    );
    assert!(
        replace_once(runtime, evm, action).is_err(),
        "a fifth version must be rejected by unchanged candidate gates"
    );
    assert_eq!(
        account_view(runtime)?
            .prepared
            .values()
            .filter(|p| p.plan.nonce == last.plan.nonce)
            .count(),
        4
    );
    if broadcast_final {
        let request: Value = serde_json::from_slice(&fs::read(
            runtime
                .root
                .join("actor/requests")
                .join(format!("{}.json", hex::encode(last.intent))),
        )?)?;
        let previous: Hash = hex::decode(
            request["previous_payload"]
                .as_str()
                .ok_or("COMPOSED_MAX_RETRY_REQUEST")?,
        )?
        .try_into()
        .map_err(|_| "COMPOSED_MAX_RETRY_REQUEST")?;
        let fee: u128 = request["new_total_fee"]
            .as_str()
            .ok_or("COMPOSED_MAX_RETRY_REQUEST")?
            .parse()?;
        let mut signers = OwnedSigners {
            evm,
            role,
            native: runtime.native_signer.clone(),
            eth: runtime.eth_signer.clone(),
        };
        runtime
            .adapter
            .rpc
            .fail_before_send
            .store(false, Ordering::SeqCst);
        evm.next_transaction_at_current_timestamp(evm.now().local()?)
            .local()?;
        final_receipt = Some(runtime.engine.replace(
            runtime.engine.version(),
            last.intent,
            runtime.swap,
            previous,
            fee,
            &runtime.eth_signer,
            &mut runtime.adapter,
            &mut signers,
        )?);
    }
    Ok(final_receipt)
}

fn canonical_failed_attempt_with_max_versions<'a>(
    timeline: &mut QualificationTimeline,
    chain: &NativeHandle,
    evm: &LocalEvm,
    a: &mut RoleRuntime<'a>,
    b: &mut RoleRuntime<'a>,
    action: Action,
) -> Result<Value> {
    b.adapter
        .rpc
        .adversarial_estimate_once
        .store(true, Ordering::SeqCst);
    b.adapter.rpc.fail_before_send.store(true, Ordering::SeqCst);
    assert!(b.execute(evm, action).is_err());
    assert!(
        !b.adapter
            .rpc
            .adversarial_estimate_once
            .load(Ordering::SeqCst)
    );
    let initial = latest_preparation(b, action)?;
    assert_eq!(initial.plan.gas, 25200);
    let actual_estimate = b
        .adapter
        .rpc
        .adversarial_estimate_actual
        .lock()
        .map_err(|_| "COMPOSED_ADVERSARIAL_ESTIMATE_DIAGNOSTIC")?
        .take()
        .ok_or("COMPOSED_ADVERSARIAL_ESTIMATE_NOT_MEASURED")?;
    let diagnostic = json!({"action":action,"agreement":hex::encode(b.swap),"intent":hex::encode(initial.intent),
        "actual_owned_rpc_estimate":actual_estimate,"adversarial_nonsecret_answer":21000,"signed_gas":25200});
    let path = b.root.join("actor/requests").join(format!(
        "{}-adversarial-gas.json",
        hex::encode(initial.intent)
    ));
    save(&path, &diagnostic)?;
    register_metadata_tree(&b.budget, &path)?;
    if timeline.next_time()? == clock() {
        timeline.observe(a, b, evm)?;
    }
    let submission = maximum_versions(
        timeline,
        chain,
        evm,
        a,
        b,
        Role::ExternalContributor,
        action,
        true,
    )?
    .ok_or("COMPOSED_MAX_CANONICAL_FAILURE")?;
    align(chain, evm)?;
    a.reconcile()?;
    b.reconcile()?;
    let receipt = evm
        .receipt(submission.locator.as_slice().try_into()?)
        .local()?;
    assert_eq!(receipt["status"], "0x0");
    assert_eq!(
        u64::from_str_radix(
            receipt["gasUsed"]
                .as_str()
                .ok_or("COMPOSED_MAX_FAILURE_GAS")?
                .trim_start_matches("0x"),
            16
        )?,
        25200
    );
    if action == Action::FundExternal {
        settle_receipt_at_scheduled_watch(timeline, chain, evm, a, b, "canonical-failed-fund")?;
    }
    let last = latest_preparation(b, action)?;
    assert!(last.finalized && last.receipt.as_ref().is_some_and(|r| !r.success));
    Ok(
        json!({"action":action,"adversarial_nonsecret_estimate":21000,
        "actual_owned_rpc_estimate":actual_estimate,
        "candidate_unmodified_gas_margin":"ceil(6/5)","signed_gas":25200,
        "actual_canonical_out_of_gas_receipt":receipt,"nonce":last.plan.nonce,
        "retained_signed_versions":4,"scope":"explicit adversarial gas estimate case; separate from honest L19 gas qualification"}),
    )
}

fn complete_horizon<'a>(
    chain: &NativeHandle,
    evm: &LocalEvm,
    t0: u64,
    a: &mut RoleRuntime<'a>,
    b: &mut RoleRuntime<'a>,
    timeline: &QualificationTimeline,
) -> Result<Value> {
    let started = Instant::now();
    assert!(timeline.earlier_short_phases.is_empty());
    chain.borrow_mut().freeze_visibility();
    chain.borrow_mut().advance_to(11_520)?;
    chain.borrow_mut().publish()?;
    let producer_root = chain.borrow().root.clone();
    let mut elapsed = 0u64;
    let mut changing_polls = 0u64;
    let mut changing_monitor_due_ticks = 0u64;
    let bootstrap_due_ticks = timeline
        .recorded
        .iter()
        .map(|record| {
            record["monitor_due_ticks"]
                .as_u64()
                .ok_or("COMPOSED_TIMELINE_COUNTER")
        })
        .collect::<std::result::Result<Vec<_>, _>>()?
        .into_iter()
        .sum::<u64>();
    let bootstrap_polls = timeline.scheduled_polls;
    let mut census_bound = chain.borrow().visible_height;
    let first_visible = chain.borrow().visible_height;
    let mut census_a = Value::Null;
    let mut census_b = Value::Null;
    for (interval, number) in [(30u64, 5400u64), (5, 2160)] {
        for _ in 0..number {
            elapsed += interval;
            let now = t0.checked_add(elapsed).ok_or("COMPOSED_TIME_OVERFLOW")?;
            if now <= clock() {
                let index = if elapsed <= 162000 {
                    elapsed / 30
                } else {
                    5400 + (elapsed - 162000) / 5
                };
                if index <= timeline.scheduled_polls {
                    continue;
                }
                return Err("COMPOSED_HORIZON_UNRECORDED_BOOTSTRAP".into());
            }
            let target = (1 + elapsed / 15).min(11_520);
            let mut last = evm.now().local()?;
            while last.checked_add(15).ok_or("COMPOSED_TIME_OVERFLOW")? < now {
                last += 15;
                evm.mine_at(last).local()?;
            }
            evm.mine_at(now).local()?;
            chain.borrow_mut().set_visible_height(target)?;
            set_clock(now);
            for role in [&mut *a, &mut *b] {
                if now >= role.monitor.state().next_poll {
                    role.tick(evm)?;
                    changing_monitor_due_ticks += 1;
                } else {
                    // A completed account has no fabricated urgent obligation.
                    // The prescribed extra watch still consumes real changing
                    // evidence, while the maintained scheduler retains its due time.
                    role.reconcile()?;
                }
            }
            let a_native = a
                .engine
                .public_observation(a.swap)?
                .cec_verified
                .ok_or("COMPOSED_NATIVE_CURRENT")?;
            let b_native = b
                .engine
                .public_observation(b.swap)?
                .cec_verified
                .ok_or("COMPOSED_NATIVE_CURRENT")?;
            assert_eq!(a_native.cursor.height, target);
            assert_eq!(b_native.cursor.height, target);
            assert!(now - a_native.time.seconds <= 15);
            assert_eq!(a_native.cursor.block_hash, b_native.cursor.block_hash);
            if target >= census_bound + 2048 || elapsed == 172800 {
                census_a = refresh_role_census(chain, a, WriteClass::Routine)?;
                census_b = refresh_role_census(chain, b, WriteClass::Routine)?;
                census_bound = target;
            }
            changing_polls += 1;
        }
    }
    assert_eq!(elapsed, 172800);
    assert_eq!(changing_polls + bootstrap_polls, 7560);
    assert_eq!(chain.borrow().ordinary_count, 16);
    assert_eq!(chain.borrow().visible_height, 11520);
    chain.borrow_mut().resume_live_visibility()?;
    Ok(
        json!({"injected_horizon_seconds":elapsed,"changing_poll_records":changing_polls,"same_stream_bootstrap_polls":bootstrap_polls,"actual_bootstrap_records":timeline.recorded,"receipt_followups":timeline.receipt_followups,
        "ancillary_receipt_foreground_reconciles":2*timeline.receipt_followups.len(),"total_scheduled_polls":changing_polls+bootstrap_polls,
        "scheduled_role_watch_calls":2*(changing_polls+bootstrap_polls),
        "actual_scheduled_monitor_due_ticks":changing_monitor_due_ticks+bootstrap_due_ticks,
        "actual_scheduled_extra_direct_watch_calls":2*(changing_polls+bootstrap_polls)-changing_monitor_due_ticks-bootstrap_due_ticks,"native_first_visible_height":first_visible,"native_horizon_prefix":11520,"reserved_final_recipient_payment_height":11521,"genuine_ordinary_payments":16,"original_role_a_live_census":census_a,"original_role_b_live_census":census_b,"producer_root":producer_root,"producer_scope":"separately owned signed network source; immutable role aliases counted in their original native histories; all producer files retained","run_ms":started.elapsed().as_millis(),"permitted_signed_history":"actual permitted same-agreement branches only; no synthetic failed receipts or impossible nonce combinations"}),
    )
}
fn source_binding() -> Result<Value> {
    // These bytes are part of the compiled executable, so qualification cannot
    // silently bind later workspace edits to an older frozen binary.
    let sources: &[(&str, &[u8])] = &[
        (
            "crates/cec-swap-lab/src/public_composed_preflight.rs",
            include_bytes!("public_composed_preflight.rs"),
        ),
        (
            "crates/cec-swap-lab/src/public_composed.rs",
            include_bytes!("public_composed.rs"),
        ),
        (
            "crates/cec-swap-lab/src/public_composed_joint.rs",
            include_bytes!("public_composed_joint.rs"),
        ),
        (
            "crates/cec-wallet/src/swap_actor_client.rs",
            include_bytes!("../../cec-wallet/src/swap_actor_client.rs"),
        ),
        (
            "crates/cec-wallet/src/swap_runtime_actor.rs",
            include_bytes!("../../cec-wallet/src/swap_runtime_actor.rs"),
        ),
        (
            "crates/cec-wallet/src/runtime_backend.rs",
            include_bytes!("../../cec-wallet/src/runtime_backend.rs"),
        ),
        (
            "crates/cec-swap-lab/src/public_composed_native.rs",
            include_bytes!("public_composed_native.rs"),
        ),
        (
            "crates/cec-swap-lab/src/public_composed_evm.rs",
            include_bytes!("public_composed_evm.rs"),
        ),
        (
            "crates/cec-swap-lab/src/public_composed_lifecycle.rs",
            include_bytes!("public_composed_lifecycle.rs"),
        ),
        (
            "crates/cec-swap-lab/src/public_composed_recovery.rs",
            include_bytes!("public_composed_recovery.rs"),
        ),
        (
            "crates/cec-swap-lab/src/recovery_bundle.rs",
            include_bytes!("recovery_bundle.rs"),
        ),
        (
            "crates/cec-swap-core/src/public_monitor.rs",
            include_bytes!("../../cec-swap-core/src/public_monitor.rs"),
        ),
        (
            "crates/cec-swap-eth/src/public_account.rs",
            include_bytes!("../../cec-swap-eth/src/public_account.rs"),
        ),
        (
            "crates/cec-swap-core/src/engine.rs",
            include_bytes!("../../cec-swap-core/src/engine.rs"),
        ),
        (
            "crates/cec-swap-core/src/public_policy.rs",
            include_bytes!("../../cec-swap-core/src/public_policy.rs"),
        ),
        (
            "crates/cec-swap-core/src/public_store.rs",
            include_bytes!("../../cec-swap-core/src/public_store.rs"),
        ),
        (
            "crates/cec-swap-core/src/store.rs",
            include_bytes!("../../cec-swap-core/src/store.rs"),
        ),
        (
            "crates/cec-swap-core/src/retention_measurement.rs",
            include_bytes!("../../cec-swap-core/src/retention_measurement.rs"),
        ),
        (
            "crates/cec-swap-eth/src/public_adapter.rs",
            include_bytes!("../../cec-swap-eth/src/public_adapter.rs"),
        ),
        (
            "crates/cec-wallet/src/swap_native.rs",
            include_bytes!("../../cec-wallet/src/swap_native.rs"),
        ),
        (
            "crates/cec-wallet/src/runtime_client.rs",
            include_bytes!("../../cec-wallet/src/runtime_client.rs"),
        ),
        (
            "crates/cec-crypto/src/tree_pages.rs",
            include_bytes!("../../cec-crypto/src/tree_pages.rs"),
        ),
        (
            "crates/cec-ledger/src/page_store.rs",
            include_bytes!("../../cec-ledger/src/page_store.rs"),
        ),
        (
            "crates/cec-lab/src/lib.rs",
            include_bytes!("../../cec-lab/src/lib.rs"),
        ),
    ];
    Ok(Value::Object(
        sources
            .iter()
            .map(|(path, bytes)| ((*path).into(), json!(hex::encode(digest(bytes)))))
            .collect(),
    ))
}

fn original_operation_files(root: &Path) -> Result<Vec<PathBuf>> {
    let mut files = fs::read_dir(root.join("actor/requests"))?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<std::io::Result<Vec<_>>>()?;
    files.sort();
    let mut commands = Vec::new();
    for file in files {
        let raw = fs::read(&file)?;
        let value: Value = serde_json::from_slice(&raw)?;
        if matches!(
            value["action"].as_str(),
            Some(
                "accept"
                    | "fund-cec"
                    | "fund-external"
                    | "claim"
                    | "refund"
                    | "withdraw"
                    | "withdraw-to"
            )
        ) {
            let operation: super::Operation = serde_json::from_slice(&raw)?;
            if operation.intent.is_none() || operation.fault.is_some() {
                return Err("COMPOSED_ORIGINAL_OPERATION_SCHEMA".into());
            }
            commands.push(file);
        } else {
            // Supplemental real API replacement/retirement and adversarial gas
            // records are kept by the original immutable budget allocations.
            // They are not relabeled as CLI commands for the Bundle parser.
            let name = file
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or("COMPOSED_OPERATION_MEMBER")?;
            if !matches!(
                value["action"].as_str(),
                Some("replace" | "retire-exact-nonce")
            ) && !name.ends_with("-destination.json")
                && !name.ends_with("-adversarial-gas.json")
            {
                return Err("COMPOSED_UNKNOWN_ORIGINAL_OPERATION_RECORD".into());
            }
        }
    }
    Ok(commands)
}
fn portable_recovery(lifecycle: &Lifecycle, chain: &NativeHandle, root: &Path) -> Result<Value> {
    let height = chain.borrow().ledger.height();
    let mut captures = Vec::new();
    for (role, name) in [
        (Role::CecContributor, "A"),
        (Role::ExternalContributor, "B"),
    ] {
        let config = lifecycle.config(role)?;
        captures.push(qualification_export_composed_role(
            lifecycle.config_path(role)?,
            config,
            height,
            &root.join(format!("portable-{name}")),
            &original_operation_files(&config.run)?,
        )?);
    }
    let mut results = Vec::new();
    for (capture, name) in captures.into_iter().zip(["A", "B"]) {
        let preserved = root.join(format!("preserved-source-{name}"));
        cec_swap_core::store::retention_measurement::join_registered_role(
            &capture.original_config.run,
            &preserved,
        )?;
        fs::rename(&capture.original_config.run, &preserved)?;
        fs::File::open(
            capture
                .original_config
                .run
                .parent()
                .ok_or("COMPOSED_RECOVERY_PARENT")?,
        )?
        .sync_all()?;
        let restored =
            qualification_import_composed_role(&capture, &root.join(format!("restored-{name}")))?;
        results.push(json!({"role":name,"preserved_unavailable_source":preserved,"restored_root":restored.root,"archive_counters":capture.counters,"trusted_latest_heads":capture.independent_latest_heads,"original_native_report":capture.native_report,"restored_native_report":restored.native_report,"runtime_readiness":restored.readiness,"original_native_census":capture.native_census,"restored_native_census":restored.native_census,"budget_head_after_export":capture.budget_head,"budget_head_after_restore":restored.budget_head,"budget_usage_after_export":capture.budget_usage,"budget_usage_after_restore":restored.budget_usage,"original_role_authority_inventory":capture.role_authority_inventory,"restored_role_authority_inventory":restored.role_authority_inventory,"complete_restored_target_retention":restored.complete_target_retention,"engine_original":hex::encode(capture.engine_digest),"engine_restored":hex::encode(restored.engine_digest),"adapter_original":hex::encode(capture.adapter_digest),"adapter_restored":hex::encode(restored.adapter_digest)}));
    }
    Ok(
        json!({"scope":"ordinary maintained Bundle export/import; source paths unavailable; original role identities, private signing history and independently retained latest heads; genuine protected native restore/cache repair/readiness","roles":results}),
    )
}
fn success(
    label: &str,
    crash_restart: bool,
    long_horizon: bool,
    recover: bool,
    maximum: bool,
    sparse_native_precheck: bool,
) -> Result<()> {
    assert!(!(sparse_native_precheck && (long_horizon || maximum || crash_restart)));
    let started = Instant::now();
    let root = output(label)?;
    let mut lifecycle =
        Lifecycle::fresh().map_err(|e| staged_error("COMPOSED_LIFECYCLE_FRESH", e))?;
    let evm = LocalEvm::spawn_with_keys(1_800_000_000, lifecycle.evm_keys()?).local()?;
    let t0 = evm.now().local()?;
    set_clock(t0);
    let (chain, mut wallets) =
        fresh(&root, t0).map_err(|e| staged_error("COMPOSED_NATIVE_FRESH", e))?;
    let crypto = chain.borrow().crypto.clone();
    lifecycle
        .initialize(&chain, &evm)
        .map_err(|e| staged_error("COMPOSED_ORIGINAL_ACTOR_INITIALIZE", e))?;
    let secret = lifecycle.secret()?;
    let quote = agreement_with_identity(
        &chain,
        &evm,
        t0,
        &secret,
        Some((
            lifecycle.identity_signing_key(Role::CecContributor),
            lifecycle.identity_signing_key(Role::ExternalContributor),
            lifecycle.nonce(),
        )),
    )?;
    lifecycle
        .persist_quote(&quote)
        .map_err(|e| staged_error("COMPOSED_ORIGINAL_QUOTE_PERSIST", e))?;
    let salt = lifecycle.salt()?;
    let lock = chain
        .borrow()
        .prepare_lock(&mut wallets[0], &quote, &salt)
        .map_err(|e| staged_error("COMPOSED_NATIVE_PREPARE_LOCK", e))?;
    let branches =
        branches(&chain, lock).map_err(|e| staged_error("COMPOSED_NATIVE_BRANCH_PROOFS", e))?;
    for role in [Role::CecContributor, Role::ExternalContributor] {
        cec_lab::write_new(
            &chain.borrow().role(role).root.join("swap-lock.bin"),
            &branches.lock,
        )?;
    }
    let [a_wallet, b_wallet] = &mut wallets;
    let mut a = create_role(
        &chain,
        a_wallet,
        &crypto,
        &evm,
        &quote,
        Role::CecContributor,
        Some(secret),
        &salt,
        &branches,
    )
    .map_err(|e| staged_error("COMPOSED_CREATE_ORIGINAL_ROLE_A", e))?;
    let mut b = create_role(
        &chain,
        b_wallet,
        &crypto,
        &evm,
        &quote,
        Role::ExternalContributor,
        None,
        &salt,
        &branches,
    )
    .map_err(|e| staged_error("COMPOSED_CREATE_ORIGINAL_ROLE_B", e))?;
    save(
        &root.join("initial-preflight.json"),
        &json!({
            "schema":"cec-public-composed-initial-census-v1.1",
            "sources":source_binding()?, "declaration":declared_usage(),
            "qualification":false,
            "projection_status":"planning declaration pending exact maximum workload serializer proof",
            "role_a":a.evidence().map_err(|e| staged_error("COMPOSED_INITIAL_EVIDENCE_A", e))?, "role_b":b.evidence().map_err(|e| staged_error("COMPOSED_INITIAL_EVIDENCE_B", e))?,
            "same_original_actor_material":true,
            "ordinary_network_producer_scope":"separately owned W; full original A/B alias/cache census is charged to their shared role budgets"
        }),
    )?;
    for (role, name) in [(&a, "A"), (&b, "B")] {
        let paths = chain.borrow().role(role.engine.role(role.swap)?).clone();
        let manifest = initial_role_manifest(
            &role.root,
            &role.budget,
            &root.join(format!("initial-manifest-{name}")),
            chain.borrow().visible_height,
            &[paths.history, paths.pages, paths.genesis],
        )?;
        save(
            &root.join(format!("initial-manifest-{name}.json")),
            &manifest,
        )?;
    }
    // Begin the actual thirty-second watch cadence after acceptance. The
    // original baseline and horizon remain unchanged. Both signed native
    // checkpoints and actual EVM headers advance before the first observation.
    let mut timeline = QualificationTimeline::new(t0);
    let first_poll = timeline.next_time()?;
    advance_native_timeline(&chain, first_poll)?;
    evm.mine_at(t0.checked_add(15).ok_or("COMPOSED_TIME_OVERFLOW")?)
        .local()?;
    evm.mine_at(first_poll).local()?;
    set_clock(first_poll);
    let before_initial_tick = [a.budget.usage()?, b.budget.usage()?];
    a.tick(&evm)
        .map_err(|e| staged_error("COMPOSED_INITIAL_MONITOR_A", e))?;
    b.tick(&evm)
        .map_err(|e| staged_error("COMPOSED_INITIAL_MONITOR_B", e))?;
    let initial_native_census = json!({
        "role_a":refresh_role_census(&chain,&a,WriteClass::Routine)?,
        "role_b":refresh_role_census(&chain,&b,WriteClass::Routine)?});
    assert_eq!(a.monitor.state().last_clock, Some(first_poll));
    assert_eq!(b.monitor.state().last_clock, Some(first_poll));
    // These are the real first scheduled ticks already executed above. Recording
    // them must not dispatch a duplicate watch or omit the first thirty seconds.
    timeline.record_current(2, &a, &b)?;
    save(
        &root.join("actual-initial-watch-growth.json"),
        &json!({
        "schema":"cec-public-composed-watch-growth-v1.1","sources":source_binding()?,
        "result":"MEASURED_INITIAL_REAL_TICKS_ONLY","injected_at":clock(),
        "first_scheduled_poll":timeline.recorded[0],
        "original_accepted_clock":t0,"initial_native_census":initial_native_census,
        "role_a_before":before_initial_tick[0],"role_b_before":before_initial_tick[1],
        "role_a_after":a.budget.usage()?,"role_b_after":b.budget.usage()?,
        "role_a_delta":usage_delta(before_initial_tick[0],a.budget.usage()?)?,
        "role_b_delta":usage_delta(before_initial_tick[1],b.budget.usage()?)?,
        "qualification":false,"maximum_future_serializer_and_restoration":"UNKNOWN"}),
    )?;
    let cec_funding = a
        .execute(&evm, Action::FundCec)
        .map_err(|e| staged_error("COMPOSED_REAL_NATIVE_FUND", e))?;
    assert_eq!(chain.borrow().visible_height, 5);
    assert_eq!(
        chain.borrow().safety_seconds,
        t0.checked_add(60).ok_or("COMPOSED_TIME_OVERFLOW")?
    );
    align(&chain, &evm)?;
    timeline.observe(&mut a, &mut b, &evm)?;
    let funding_intent = *Secret::generate()?.as_bytes();
    let mut restart_evidence = Value::Null;
    if crash_restart {
        let submitted_before = evm.submissions().local()?.len();
        let fault = match label {
            "l16-before-sign" => FaultPoint::BeforeSign,
            "l16-after-real-broadcast" => FaultPoint::AfterBroadcast,
            "l16-before-final-receipt" => FaultPoint::BeforeFinalReceipt,
            "l16-before-engine-ack" => FaultPoint::BeforeEngineAck,
            _ => FaultPoint::SignedBeforeBody,
        };
        let original_nonce = account_view(&b)?.latest_nonce;
        if fault == FaultPoint::SignedBeforeBody {
            b.adapter.rpc.fail_before_send.store(true, Ordering::SeqCst);
            assert!(
                b.execute_intent(&evm, Action::FundExternal, funding_intent)
                    .is_err()
            );
        } else {
            let interrupted =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Result<()> {
                    if fault == FaultPoint::BeforeFinalReceipt {
                        b.execute_intent(&evm, Action::FundExternal, funding_intent)?;
                        align(&chain, &evm)?;
                        b.adapter
                            .persistence
                            .interruption
                            .store(fault as u8, Ordering::SeqCst);
                        b.reconcile()?;
                    } else {
                        b.adapter
                            .persistence
                            .interruption
                            .store(fault as u8, Ordering::SeqCst);
                        b.execute_intent(&evm, Action::FundExternal, funding_intent)?;
                    }
                    Ok(())
                }));
            assert!(
                interrupted.is_err(),
                "the exact configured interruption must execute"
            );
        }
        let broadcast_before_restart = evm.submissions().local()?.len() - submitted_before;
        assert_eq!(
            broadcast_before_restart,
            usize::from(matches!(
                fault,
                FaultPoint::AfterBroadcast
                    | FaultPoint::BeforeFinalReceipt
                    | FaultPoint::BeforeEngineAck
            ))
        );
        let persistent_raw = zeroize::Zeroizing::new(b.adapter.persistence.inner.recovery_bytes()?);
        let persisted: RecoveryView = serde_json::from_slice(&persistent_raw)?;
        assert_eq!(persisted.account.prepared.len(), 1);
        assert_eq!(
            persisted
                .account
                .prepared
                .values()
                .next()
                .ok_or("COMPOSED_INTERRUPTION_INTENT")?
                .plan
                .nonce,
            original_nonce
        );
        assert_eq!(
            persisted
                .account
                .prepared
                .values()
                .next()
                .ok_or("COMPOSED_INTERRUPTION_INTENT")?
                .signed
                .is_some(),
            fault != FaultPoint::BeforeSign
        );
        if fault == FaultPoint::BeforeFinalReceipt {
            assert!(
                persisted
                    .account
                    .prepared
                    .values()
                    .all(|p| p.receipt.is_none() && !p.finalized)
            );
        }
        let a_binding = restart_binding(&a)?;
        let b_binding = restart_binding(&b)?;
        let signed_before = digest(&persistent_raw);
        let typed_recovery_before = typed_adapter_recovery_bytes(&persistent_raw)?;
        let signing_history_before = durable_public_history(&b)?;
        let operations_before = operations_evidence(&b)?;
        let a_head = a.budget.head()?;
        let b_head = b.budget.head()?;
        drop(a);
        drop(b);
        drop(wallets);
        wallets = open_wallets(&chain)?;
        let [a_wallet, b_wallet] = &mut wallets;
        let started = Instant::now();
        a = reopen_role(&chain, a_wallet, &crypto, &evm, &salt, &branches, a_binding)?;
        b = reopen_role(&chain, b_wallet, &crypto, &evm, &salt, &branches, b_binding)?;
        assert_eq!(
            digest(&b.adapter.persistence.inner.recovery_bytes()?),
            signed_before
        );
        let reopened_raw = zeroize::Zeroizing::new(b.adapter.recovery_bytes()?);
        let typed_recovery_after = typed_adapter_recovery_bytes(&reopened_raw)?;
        assert!(
            typed_recovery_before.as_slice() == typed_recovery_after.as_slice(),
            "COMPOSED_RESTART_COMPLETE_RECOVERY_SEMANTICS_CHANGED"
        );
        assert_eq!(public_history(&b)?, signing_history_before);
        assert_eq!(operations_evidence(&b)?, operations_before);
        restart_evidence = json!({"phase":match fault {
            FaultPoint::BeforeSign=>"exact unsigned plan durably persisted before signature",
            FaultPoint::SignedBeforeBody=>"exact signed plan durably persisted before EVM body",
            FaultPoint::AfterBroadcast=>"real EVM body accepted before returned ACK persistence",
            FaultPoint::BeforeFinalReceipt=>"real finalized receipt verified before canonical receipt persistence",
            FaultPoint::BeforeEngineAck=>"real adapter ACK durable before engine ACK persistence",
        },"both_native_wallets_reopened":true,"authenticated_original_budget_heads":[a_head,b_head],"signed_recovery_digest":hex::encode(signed_before),"complete_typed_recovery_digest":hex::encode(digest(&typed_recovery_before)),"original_durable_recovery_bytes_equal":true,"complete_recovery_semantics_equal":true,"exact_nonce_preparation_signed_history_equal":true,"operations_equal":true,"new_body_submissions_before_restart":broadcast_before_restart,"fault_point":format!("{fault:?}"),"model":"deterministic in-process durable interruption; all original writer leases and wallet handles dropped","reopen_ms":started.elapsed().as_millis()});
    }
    let eth_funding = if maximum {
        // Retrying the original unknown intent preserves its already signed bytes.
        b.adapter.rpc.fail_before_send.store(true, Ordering::SeqCst);
        assert!(
            b.execute_intent(&evm, Action::FundExternal, funding_intent)
                .is_err()
        );
        maximum_versions(
            &mut timeline,
            &chain,
            &evm,
            &mut a,
            &mut b,
            Role::ExternalContributor,
            Action::FundExternal,
            true,
        )?
        .ok_or("COMPOSED_MAX_FUNDING_RECEIPT")?
    } else {
        let before_resume = evm.submissions().local()?.len();
        let receipt = b.execute_intent(&evm, Action::FundExternal, funding_intent)?;
        if crash_restart {
            let prior = restart_evidence["new_body_submissions_before_restart"]
                .as_u64()
                .ok_or("COMPOSED_INTERRUPTION_BODY_COUNT")?;
            assert_eq!(
                evm.submissions().local()?.len() - before_resume,
                usize::from(prior == 0)
            );
            assert_eq!(account_view(&b)?.prepared.len(), 1);
            restart_evidence["resume_new_body_submissions"] =
                json!(evm.submissions().local()?.len() - before_resume);
            restart_evidence["same_intent_same_nonce_no_new_signed_version"] = json!(true);
        }
        receipt
    };
    align(&chain, &evm)?;
    settle_receipt_at_scheduled_watch(
        &mut timeline,
        &chain,
        &evm,
        &mut a,
        &mut b,
        "external-fund",
    )?;
    assert!(matches!(a.engine.status(a.swap)?.cec, LegState::Funded(_)));
    assert!(matches!(
        a.engine.status(a.swap)?.external,
        LegState::Funded(_)
    ));
    assert!(
        b.adapter
            .native
            .recipient_spendability(&quote.terms)
            .is_err()
    );
    let mut maximum_evidence = json!({});
    let mut pre_retirement_cec_claim = None;
    let eth_claim = if maximum {
        a.adapter.rpc.fail_before_send.store(true, Ordering::SeqCst);
        assert!(a.execute(&evm, Action::ClaimExternal).is_err());
        maximum_versions(
            &mut timeline,
            &chain,
            &evm,
            &mut a,
            &mut b,
            Role::CecContributor,
            Action::ClaimExternal,
            false,
        )?;
        let retained = latest_preparation(&a, Action::ClaimExternal)?;
        let relay = evm
            .relay_claim(
                Terms {
                    funder: evm.role_address(Role::ExternalContributor),
                    recipient: evm.role_address(Role::CecContributor),
                    refund_recipient: evm.role_address(Role::ExternalContributor),
                    amount: quote.terms.external_gross,
                    hashlock: quote.terms.hashlock,
                    refund_at: quote.terms.external_expiry,
                    nonce: quote.terms.nonce,
                    offer: quote.verify()?,
                }
                .id(SEPOLIA, evm.pins().escrow),
                &lifecycle.secret()?,
            )
            .local()?;
        align(&chain, &evm)?;
        a.reconcile()?;
        b.reconcile()?;
        // The recipient independently collects the relayed public calldata.
        // Complete its actual native branch before the next monitor tick could
        // legitimately dispatch the same public protective claim.
        pre_retirement_cec_claim = Some(b.execute(&evm, Action::ClaimCec)?);
        align(&chain, &evm)?;
        settle_receipt_at_scheduled_watch(
            &mut timeline,
            &chain,
            &evm,
            &mut a,
            &mut b,
            "relayed-claim-before-exact-retirement",
        )?;
        a.adapter
            .rpc
            .fail_before_send
            .store(false, Ordering::SeqCst);
        let retirement_intent = *Secret::generate()?.as_bytes();
        let request = a
            .root
            .join("actor/requests")
            .join(format!("{}.json", hex::encode(retirement_intent)));
        save(
            &request,
            &json!({"action":"retire-exact-nonce","agreement":hex::encode(a.swap),"intent":hex::encode(retirement_intent),"original_intent":hex::encode(retained.intent),"nonce":retained.plan.nonce}),
        )?;
        register_metadata_tree(&a.budget, &request)?;
        let retirement = a.engine.retire_public_nonce(
            a.engine.version(),
            retirement_intent,
            a.swap,
            retained.intent,
            &mut a.adapter,
        )?;
        align(&chain, &evm)?;
        a.reconcile()?;
        b.reconcile()?;
        let actual_receipt = evm
            .receipt(retirement.locator.as_slice().try_into()?)
            .local()?;
        assert_eq!(actual_receipt["status"], "0x0");
        maximum_evidence = json!({"claim_relay_receipt":receipt_report(&relay),"retirement_receipt":actual_receipt,
            "retirement_scope":"exact retained old claim bytes canonically revert after actual relay; nonce is genuinely consumed",
            "relayer":hex::encode(evm.relayer_address()),"relayer_initial_balance":evm.relayer_initial_balance().to_string(),
            "relayer_resource_scope":"separate owned fixture network participant, not either role account"});
        retirement
    } else {
        a.execute(&evm, Action::ClaimExternal)?
    };
    align(&chain, &evm)?;
    a.reconcile()?;
    b.reconcile()?;
    let cec_claim = if let Some(receipt) = pre_retirement_cec_claim {
        receipt
    } else {
        let receipt = b.execute(&evm, Action::ClaimCec)?;
        align(&chain, &evm)?;
        settle_receipt_at_scheduled_watch(
            &mut timeline,
            &chain,
            &evm,
            &mut a,
            &mut b,
            "external-claim-and-native-release",
        )?;
        receipt
    };
    align(&chain, &evm)?;
    a.reconcile()?;
    b.reconcile()?;
    assert!(
        b.engine
            .public_observation(b.swap)?
            .cec_verified
            .as_ref()
            .is_some_and(|e| e.recipient_spendable)
    );
    assert!(
        a.adapter
            .native
            .recipient_spendability(&quote.terms)
            .is_err()
    );
    let recipient_snapshot = b.adapter.native.recipient_spendability(&quote.terms)?;
    let captured_at = recipient_snapshot.captured_at();
    assert!(
        b.adapter
            .native
            .accept_recipient_spendability(&quote.terms, &recipient_snapshot)
            .is_err()
    );
    let mut wrong_agreement = quote.terms.clone();
    wrong_agreement.nonce[0] ^= 1;
    assert!(
        a.adapter
            .native
            .accept_recipient_spendability(&wrong_agreement, &recipient_snapshot)
            .is_err()
    );
    a.adapter
        .native
        .accept_recipient_spendability(&quote.terms, &recipient_snapshot)?;
    a.reconcile()?;
    assert!(
        a.engine
            .public_observation(a.swap)?
            .cec_verified
            .as_ref()
            .is_some_and(|e| e.recipient_spendable)
    );
    let mut before = evm
        .balance(evm.role_address(Role::CecContributor))
        .local()?;
    if maximum {
        let rejecting = evm.rejecting_destination(Role::CecContributor).local()?;
        align(&chain, &evm)?;
        let action = Action::WithdrawExternal {
            destination: rejecting,
        };
        a.adapter.rpc.fail_before_send.store(true, Ordering::SeqCst);
        assert!(a.execute(&evm, action).is_err());
        let failed = maximum_versions(
            &mut timeline,
            &chain,
            &evm,
            &mut a,
            &mut b,
            Role::CecContributor,
            action,
            true,
        )?
        .ok_or("COMPOSED_MAX_FAILED_WITHDRAWAL")?;
        align(&chain, &evm)?;
        a.reconcile()?;
        b.reconcile()?;
        let failed_receipt = evm.receipt(failed.locator.as_slice().try_into()?).local()?;
        assert_eq!(failed_receipt["status"], "0x0");
        assert!(matches!(
            a.engine.status(a.swap)?.external,
            LegState::WithdrawalCredit {
                withdrawal: WithdrawalState::Failed { .. },
                ..
            }
        ));
        maximum_evidence["failed_withdrawal_receipt"] = failed_receipt;
        maximum_evidence["rejecting_beneficiary_owned_target"] = json!(hex::encode(rejecting));
    }
    if maximum {
        before = evm
            .balance(evm.role_address(Role::CecContributor))
            .local()?;
    }
    let withdrawal_action = Action::WithdrawExternal {
        destination: evm.role_address(Role::CecContributor),
    };
    let withdrawal = if maximum {
        a.adapter.rpc.fail_before_send.store(true, Ordering::SeqCst);
        assert!(a.execute(&evm, withdrawal_action).is_err());
        maximum_versions(
            &mut timeline,
            &chain,
            &evm,
            &mut a,
            &mut b,
            Role::CecContributor,
            withdrawal_action,
            true,
        )?
        .ok_or("COMPOSED_MAX_FINAL_WITHDRAWAL")?
    } else {
        a.execute(&evm, withdrawal_action)?
    };
    align(&chain, &evm)?;
    settle_receipt_at_scheduled_watch(
        &mut timeline,
        &chain,
        &evm,
        &mut a,
        &mut b,
        "paid-withdrawal",
    )?;
    let receipt = evm
        .receipt(withdrawal.locator.as_slice().try_into()?)
        .local()?;
    let gas = u128::from_str_radix(
        receipt["gasUsed"]
            .as_str()
            .ok_or("COMPOSED_GAS")?
            .trim_start_matches("0x"),
        16,
    )?;
    let price = u128::from_str_radix(
        receipt["effectiveGasPrice"]
            .as_str()
            .ok_or("COMPOSED_GAS_PRICE")?
            .trim_start_matches("0x"),
        16,
    )?;
    let after = evm
        .balance(evm.role_address(Role::CecContributor))
        .local()?;
    assert_eq!(
        after
            .checked_add(gas.checked_mul(price).ok_or("COMPOSED_GAS_OVERFLOW")?)
            .ok_or("COMPOSED_BALANCE_OVERFLOW")?,
        before + quote.terms.external_gross
    );
    if maximum {
        assert!(
            a.adapter
                .native
                .accept_recipient_spendability(&quote.terms, &recipient_snapshot)
                .is_err()
        );
        maximum_evidence["old_recipient_snapshot_after_new_cursor_refused"] = json!(true);
    }
    for role in [&a, &b] {
        assert_eq!(role.engine.status(role.swap)?.workflow, Workflow::Completed);
        let observation = role.engine.public_observation(role.swap)?;
        assert!(observation.scan_coverage.complete);
        assert!(
            observation
                .eth
                .as_ref()
                .is_some_and(|e| e.canonical_payment && e.unresolved_obligations == 0)
        );
    }
    let mut horizon_evidence = Value::Null;
    if long_horizon {
        horizon_evidence = complete_horizon(&chain, &evm, t0, &mut a, &mut b, &timeline)?;
    } else if sparse_native_precheck {
        // This isolates actual full native retention/migration cost. It does not
        // substitute sparse watches for the prescribed L22 workload.
        chain.borrow_mut().freeze_visibility();
        chain.borrow_mut().advance_to(11_520)?;
        chain.borrow_mut().publish()?;
        chain.borrow_mut().set_visible_height(11_520)?;
        let native_end = t0.checked_add(172800).ok_or("COMPOSED_TIME_OVERFLOW")?;
        evm.mine_at(native_end).local()?;
        set_clock(native_end);
        a.reconcile()?;
        b.reconcile()?;
        for role in [&a, &b] {
            assert_eq!(
                role.engine
                    .public_observation(role.swap)?
                    .cec_verified
                    .ok_or("COMPOSED_PRECHECK_NATIVE_PREFIX")?
                    .cursor
                    .height,
                11520
            );
        }
        assert_eq!(chain.borrow().ordinary_count, 16);
        chain.borrow_mut().resume_live_visibility()?;
        horizon_evidence = json!({"result":"PRECHECK_NATIVE_SPARSE_FULL_HEIGHT_ONLY",
            "injected_horizon_seconds":172800,"native_prefix_height":11520,
            "reserved_final_recipient_payment_height":11521,"genuine_ordinary_payments":16,
            "actual_bootstrap_scheduled_polls":timeline.scheduled_polls,
            "additional_full_height_role_observations":2,"additional_horizon_evm_mines":1,
            "required_7560_watch_qualification":"NOT_RUN","maximum_signed_history":"NOT_RUN",
            "maximum_retained_eth_headers":"NOT_RUN",
            "original_role_a_live_census":refresh_role_census(&chain,&a,WriteClass::EssentialRecovery)?,
            "original_role_b_live_census":refresh_role_census(&chain,&b,WriteClass::EssentialRecovery)?,
            "producer_scope":"separately owned genuine signed network source; every original role alias retained and counted"});
    }
    if maximum {
        let account = account_view(&a)?;
        assert_eq!(account.prepared.len(), 12);
        assert_eq!(
            account
                .prepared
                .values()
                .map(|p| p.plan.nonce)
                .collect::<std::collections::BTreeSet<_>>()
                .len(),
            3
        );
        let before = account.prepared.len();
        for action in [
            Action::ClaimExternal,
            Action::WithdrawExternal {
                destination: evm.role_address(Role::CecContributor),
            },
        ] {
            assert!(a.execute(&evm, action).is_err());
            assert_eq!(account_view(&a)?.prepared.len(), before);
        }
        maximum_evidence["terminal_extra_financial_attempts_refused"] = json!(2);
    }
    let a_evidence = a.evidence()?;
    let b_evidence = b.evidence()?;
    let terminal_budget_usage = [a.budget.usage()?, b.budget.usage()?];
    let a_maximum_history = public_history(&a)?;
    let b_maximum_history = public_history(&b)?;
    let a_budget = a.budget.clone();
    let b_budget = b.budget.clone();
    drop(a);
    drop(b);
    let pending_payment =
        chain
            .borrow()
            .prepare_recipient_payment(&mut wallets[1], Role::ExternalContributor, 99)?;
    {
        let mut pending_recipient = NativeCecWallet::new(
            &mut wallets[1],
            &crypto,
            FreshNative::transport(&chain, Role::ExternalContributor),
            branches.lock.clone(),
            Secret::from_bytes(*salt.as_bytes()),
            Role::ExternalContributor,
        );
        assert!(
            pending_recipient
                .recipient_spendability(&quote.terms)
                .is_err()
        );
    }
    let recipient_payment = chain.borrow_mut().commit_recipient_payment(
        &mut wallets[1],
        Role::ExternalContributor,
        &pending_payment,
    )?;
    if sparse_native_precheck {
        assert_eq!(chain.borrow().visible_height, 11521);
        assert_eq!(chain.borrow().ledger.height(), 11521);
        assert_eq!(
            chain.borrow().safety_seconds,
            t0.checked_add(172800).ok_or("COMPOSED_TIME_OVERFLOW")?
        );
    }
    chain
        .borrow()
        .synchronize(&mut wallets[0], Role::CecContributor)?;
    {
        let mut spent_recipient = NativeCecWallet::new(
            &mut wallets[1],
            &crypto,
            FreshNative::transport(&chain, Role::ExternalContributor),
            branches.lock.clone(),
            Secret::from_bytes(*salt.as_bytes()),
            Role::ExternalContributor,
        );
        assert!(
            spent_recipient
                .recipient_spendability(&quote.terms)
                .is_err()
        );
    }
    let final_native_census = json!({
        "role_a":refresh_budget_census(&chain,&a_budget,Role::CecContributor,&quote.terms,WriteClass::EssentialRecovery)?,
        "role_b":refresh_budget_census(&chain,&b_budget,Role::ExternalContributor,&quote.terms,WriteClass::EssentialRecovery)?,
        "role_a_usage":a_budget.usage()?, "role_b_usage":b_budget.usage()?,
        "actual_final_native_height":chain.borrow().visible_height,
        "recipient_pending_capability_refused":true,"recipient_spent_capability_refused":true});
    let final_role_budgets = json!({
        "stage":"after actual recipient ordinary payment and final original native census; before portable recovery",
        "role_a":{"usage":a_budget.usage()?,"forecast":a_budget.forecast()?,"head":a_budget.head()?,
            "usage_growth_since_terminal_evidence":usage_delta(terminal_budget_usage[0],a_budget.usage()?)?},
        "role_b":{"usage":b_budget.usage()?,"forecast":b_budget.forecast()?,"head":b_budget.head()?,
            "usage_growth_since_terminal_evidence":usage_delta(terminal_budget_usage[1],b_budget.usage()?)?}
    });
    drop(a_budget);
    drop(b_budget);
    drop(wallets);
    if maximum {
        maximum_evidence["original_role_a_actual_denominator"] =
            json!({"nonces":3,"signed_versions":12});
        maximum_evidence["role_a_history"] = a_maximum_history;
        maximum_evidence["role_b_history"] = b_maximum_history;
    }
    let recovery_evidence = if recover {
        save(
            &root.join("pre-portable-financial-measurement.json"),
            &json!({"schema":"cec-eth-public-composed-intermediate-v1.1","selector":label,
                "stage":"actual financial assertions and recipient payment complete; portable recovery not started",
                "overall_qualification":"NOT_COMPLETE","sources":source_binding()?,
                "agreement":hex::encode(quote.verify()?),"policy":hex::encode(PolicyVersion::V1_1.digest()),
                "role_evidence_stage":"terminal workflow before recipient ordinary payment and final native census",
                "role_a":a_evidence,"role_b":b_evidence,"final_role_budgets":final_role_budgets,
                "final_original_native_census":final_native_census,"recipient_ordinary_payment":hex::encode(recipient_payment),
                "withdrawal_receipt":receipt,"withdrawal_balance_before":before.to_string(),"withdrawal_balance_after":after.to_string(),
                "permitted_maximum_history":maximum_evidence,"horizon":horizon_evidence}),
        )?;
        portable_recovery(&lifecycle, &chain, &root)?
    } else {
        Value::Null
    };
    save(
        &root.join("measurement.json"),
        &json!({"schema":"cec-eth-public-composed-v1.1","selector":label,"result":if sparse_native_precheck {"PASS_PRECHECK_NATIVE_SPARSE_FULL_HEIGHT_ONLY"} else {"PASS_LOCAL_COMPOSED_REACHED_SCENARIO"},"sources":source_binding()?,"policy":hex::encode(PolicyVersion::V1_1.digest()),"role_evidence_stage":"terminal workflow before recipient ordinary payment and final native census","role_a":a_evidence,"role_b":b_evidence,"final_role_budgets":final_role_budgets,"restart":restart_evidence,"horizon":horizon_evidence,"actual_cadence":{"phase_start":timeline.t0,"scheduled_polls":timeline.scheduled_polls,"records":timeline.recorded,"receipt_followups":timeline.receipt_followups,"earlier_short_phases":timeline.earlier_short_phases},"portable_recovery":recovery_evidence,"permitted_maximum_history":maximum_evidence,"cec_funding":hex::encode(cec_funding.locator),"eth_funding":hex::encode(eth_funding.locator),"eth_claim":hex::encode(eth_claim.locator),"cec_claim":hex::encode(cec_claim.locator),"withdrawal_receipt":receipt,"withdrawal_balance_before":before.to_string(),"withdrawal_balance_after":after.to_string(),"recipient_ordinary_payment":hex::encode(recipient_payment),"final_original_native_census":final_native_census,"recipient_handoff":{"scope":"cooperating local recipient authenticated same-checkpoint opaque snapshot","captured_at":captured_at,"wrong_agreement_refused":true,"wrong_receiver_role_refused":true,"pre_release_capture_refused":true},"rpc_counts":evm.method_counts().local()?,"submitted_transactions":evm.submissions().local()?.iter().map(hex::encode).collect::<Vec<_>>(),"elapsed_ms":started.elapsed().as_millis(),"scope":"owned loopback Anvil EVM with synthetic Sepolia genesis and finality tags; genuine native signed checkpoints and real recipient ordinary spend"}),
    )?;
    Ok(())
}

fn joint_policy_projection_report(
    role: &RoleRuntime<'_>,
    scheduler_now: u64,
) -> Result<(bool, Value)> {
    let version = role.budget.policy_version()?;
    let usage = role.budget.usage()?;
    let forecast = role.budget.forecast()?;
    let envelope = usage.projected(forecast);
    let exposure_capacity = role.budget.exposure_capacity()?;
    let admission_error = envelope.admission_for_policy(version).err();
    let (baseline, started, horizon_end) = role.engine.public_projection_basis(role.swap)?;
    let safety_now = role.engine.public_observation(role.swap)?.safety_now()?;
    let gib = 1024 * 1024 * 1024u64;
    let hard = Usage {
        observation_bytes: 4 * gib,
        snapshot_bytes: 2 * gib,
        native_bytes: 8 * gib,
        metadata_bytes: 2 * gib,
        observation_records: 65536,
        snapshots: 384,
        audit_entries: cec_swap_core::public_store::MAX_AUDIT,
        files: version.max_files(),
        chunks: 2048,
        native_heights: 65536,
    };
    let routine = Usage {
        metadata_bytes: gib,
        observation_records: 61440,
        snapshots: 256,
        audit_entries: cec_swap_core::public_store::MAX_AUDIT - 8192,
        files: version.routine_files(),
        chunks: 1920,
        ..hard
    };
    let admission = Usage {
        observation_bytes: 2 * gib,
        snapshot_bytes: gib,
        native_bytes: 4 * gib,
        metadata_bytes: gib / 2,
        ..routine
    };
    let mut violations = Vec::new();
    let counters = serde_json::to_value(envelope)?;
    for (partition, limits, aggregate) in [
        (
            "declared_forecast",
            declared_usage(),
            declared_usage().total_bytes()?,
        ),
        ("policy_admission", admission, 15 * gib / 2),
        ("policy_routine_retention", routine, 15 * gib),
        ("policy_hard_recovery_retention", hard, 16 * gib),
    ] {
        let limits = serde_json::to_value(limits)?;
        for (field, limit) in limits.as_object().ok_or("COMPOSED_USAGE_SCHEMA")? {
            let limit = limit.as_u64().ok_or("COMPOSED_USAGE_SCHEMA")?;
            let measured = counters[field].as_u64().ok_or("COMPOSED_USAGE_SCHEMA")?;
            if measured > limit {
                violations.push(json!({"partition":partition,"counter":field,
                    "projected_retained_or_forecast":measured,"limit":limit}));
            }
        }
        if envelope.total_bytes()? > aggregate {
            violations.push(json!({"partition":partition,"counter":"aggregate_bytes",
                "projected_retained_or_forecast":envelope.total_bytes()?,"limit":aggregate}));
        }
    }
    let admitted = exposure_capacity && admission_error.is_none();
    Ok((
        admitted,
        json!({"exposure_capacity":exposure_capacity,
        "admission_error":admission_error.map(|error|error.to_string()),
        "retained_usage":usage,"monotonic_forecast":forecast,"projected_retained_or_forecast":envelope,
        "limits":{"declared_forecast":declared_usage(),"policy_admission":admission,
            "policy_routine_retention":routine,"policy_hard_recovery_retention":hard,
            "aggregate_admission_bytes":15*gib/2,"aggregate_routine_bytes":15*gib,"aggregate_hard_bytes":16*gib},
        "violations":violations,"original_projection_baseline":baseline,
        "actual_retained_growth_since_original_baseline":usage_delta(baseline,usage)?,
        "original_projection_started":started,"original_projection_horizon_end":horizon_end,
        "engine_observation_safety_now":safety_now,"scheduler_now":scheduler_now,
        "engine_elapsed_seconds":safety_now.saturating_sub(started),
        "engine_remaining_seconds":horizon_end.saturating_sub(safety_now),
        "scheduler_elapsed_seconds":scheduler_now.saturating_sub(started),
        "scheduler_remaining_seconds":horizon_end.saturating_sub(scheduler_now),
        "periodic_projection_formula":"current + ceil((current - baseline) * remaining / elapsed)",
        "projection_adjustments":"maintained authenticated ledger excludes forecast bookkeeping and financial growth from the periodic rate, then retains their real debits and remaining declared financial snapshots; exact per-update operands are in the retained structured diagnostic",
        "diagnostic_scope":"aggregate limits only; declaration exceedance is separate from a binding policy violation; no projection or limit is changed"}),
    ))
}

fn require_joint_preflight_no_native_financial_requests(joint: &JointRoles) -> Result<()> {
    if joint.financial_requests() != 0 {
        return Err("COMPOSED_JOINT_PREFLIGHT_UNEXPECTED_NATIVE_FINANCIAL_REQUEST".into());
    }
    Ok(())
}

#[test]
#[ignore = "same original Joint actors before admission; genuine protected Sync and first maintained 30-second polls"]
fn precheck_same_original_joint_roles_admission_and_30s_poll_growth() -> Result<()> {
    original_joint_early_preflight("precheck-original-joint-30s", false)
}
#[test]
#[ignore = "NEW prospective 16-payment122+720i profile; genuine original Joint first polls and prepared financial guard"]
fn precheck_new_delayed122_original_joint_first_polls_and_native_preparation() -> Result<()> {
    original_joint_early_preflight("precheck-new-delayed122-original-joint", true)
}
// Separate fresh Joint monetary consumers. Original Direct selectors and their
// retained evidence remain distinct; this is never a suffix migration of one.
fn joint_watch(
    chain: &NativeHandle,
    joint: &JointRoles,
    evm: &LocalEvm,
    timeline: &mut QualificationTimeline,
    a: &mut RoleRuntime<'static>,
    b: &mut RoleRuntime<'static>,
    advance_prefix: bool,
) -> Result<()> {
    let raw = timeline.next_time()?;
    if advance_prefix {
        advance_native_timeline(chain, raw)?;
    }
    joint.advance_to(raw)?;
    let height = chain.borrow().visible_height;
    joint.sync(height)?;
    let upper = joint.upper_now()?;
    evm.mine_at(upper).local()?;
    set_clock(upper);
    timeline.observe(a, b, evm)?;
    Ok(())
}
fn joint_actual_cadence(timeline: &QualificationTimeline) -> Result<Value> {
    let extra_restart_due_ticks = timeline
        .receipt_followups
        .iter()
        .filter_map(|record| record["extra_actual_due_monitor_ticks"].as_u64())
        .sum::<u64>();
    let ancillary_attempted_observations = timeline
        .receipt_followups
        .iter()
        .filter_map(|record| record["attempted_role_observations"].as_u64())
        .sum::<u64>();
    let ancillary_completed_observations = timeline
        .receipt_followups
        .iter()
        .filter_map(|record| record["completed_role_observations"].as_u64())
        .sum::<u64>();
    Ok(
        json!({"scheduled_polls":timeline.scheduled_polls,"scheduled_role_watches":timeline.scheduled_polls*2,
        "records":timeline.recorded,"receipt_followups":timeline.receipt_followups,
        "extra_restart_due_ticks":extra_restart_due_ticks,
        "explicit_ancillary_attempted_role_observations":ancillary_attempted_observations,
        "explicit_ancillary_completed_role_observations":ancillary_completed_observations,
        "scope":"ancillary final observations and restart refreshes are separate from scheduled rounds; existing financial foreground operations remain in original authenticated stores"}),
    )
}
fn joint_actor<'n>(native: &'n ComposedNative<'_>) -> Result<&'n ActorCecWallet> {
    match native {
        ComposedNative::Joint(actor) | ComposedNative::JointCaptured(actor, _) => Ok(actor),
        ComposedNative::Direct(_) => Err("COMPOSED_ORIGINAL_JOINT_REQUIRED".into()),
    }
}
fn refresh_joint_role_census(runtime: &mut RoleRuntime<'_>, class: WriteClass) -> Result<Value> {
    let agreement = runtime.engine.agreement(runtime.swap)?;
    runtime
        .adapter
        .native
        .refresh_native_public_census(&agreement, &runtime.budget, class)?;
    let (binding, roots, usage) = runtime
        .budget
        .live_native_census()?
        .ok_or("COMPOSED_JOINT_ORIGINAL_CENSUS_REQUIRED")?;
    Ok(
        json!({"binding":hex::encode(binding),"roots":roots,"usage":usage,"scope":"same original actor gated protected native census"}),
    )
}
/// Sealed current-host side members are live role authority, outside the
/// portable role tree. Report exact kinds/lengths/hashes without host paths.
pub(super) fn role_authority_evidence(budget: &SharedRoleBudget) -> Result<Value> {
    use cec_swap_core::public_store::RoleAuthorityKind;
    let inventory = budget.role_authority_inventory()?;
    let members = inventory.members();
    let names = members
        .iter()
        .map(|member| match member.kind() {
            RoleAuthorityKind::Lock => "lock",
            RoleAuthorityKind::BudgetAnchor => "budget-anchor",
        })
        .collect::<std::collections::BTreeSet<_>>();
    let paths = members
        .iter()
        .map(|member| member.path())
        .collect::<std::collections::BTreeSet<_>>();
    let bytes = members.iter().try_fold(0u64, |sum, member| {
        sum.checked_add(member.bytes())
            .ok_or(cec_swap_core::Error::Limit)
    })?;
    if names.len() != 2
        || paths.len() != 2
        || inventory.usage()
            != (Usage {
                metadata_bytes: bytes,
                files: 2,
                ..Usage::default()
            })
    {
        return Err("COMPOSED_ROLE_AUTHORITY_SEALED_PAIR_REQUIRED".into());
    }
    Ok(
        json!({"usage":inventory.usage(),"members":members.iter().map(|member|json!({
        "kind":match member.kind(){RoleAuthorityKind::Lock=>"lock",RoleAuthorityKind::BudgetAnchor=>"budget-anchor"},
        "bytes":member.bytes(),"digest":hex::encode(member.digest()),
    })).collect::<Vec<_>>(),"scope":"exact sealed current-host lock and budget-anchor pair; external to the role root; no whole-host census or invented archive copy"}),
    )
}
fn original_retention_snapshots(chain: &NativeHandle) -> Value {
    let native = chain.borrow();
    json!({"role_a":native.role_retention_snapshot(Role::CecContributor),
        "role_b":native.role_retention_snapshot(Role::ExternalContributor),
        "scope":"same original role accumulators, including the exact sealed current-host authority pair; event peaks remain provisional; final census alone cannot prove complete historical publisher coverage"})
}
fn stopped_joint_role_accounting(
    joint: &JointRoles,
    chain: &NativeHandle,
    runtime: &RoleRuntime<'_>,
) -> Result<Value> {
    joint.require_stopped()?;
    let client_root = runtime.root.join("actor/recipient-payment-client");
    if client_root.exists() {
        let retained = runtime.budget.allocations()?;
        let expected = retained
            .iter()
            .filter(|entry| entry.1 == 0 && entry.0.starts_with("actor/recipient-payment-client/"))
            .map(|entry| runtime.root.join(&entry.0))
            .collect::<std::collections::BTreeSet<_>>();
        let actual = fs::read_dir(&client_root)?
            .map(|entry| entry.map(|entry| entry.path()))
            .collect::<std::io::Result<std::collections::BTreeSet<_>>>()?;
        if actual != expected || actual.len() != 7 {
            return Err(cec_swap_core::Error::Rollback.into());
        }
        for path in &actual {
            // Exact path sets above forbid creating any new client allocation
            // during stopped accounting; verify the original debits unchanged.
            register_immutable_client_metadata(&runtime.budget, path)?;
        }
    }
    let before = runtime.budget.usage()?;
    let agreement = runtime.engine.agreement(runtime.swap)?;
    let (_, roots, _) = runtime
        .budget
        .live_native_census()?
        .ok_or("COMPOSED_JOINT_ORIGINAL_CENSUS_REQUIRED")?;
    let height = chain.borrow().visible_height;
    let census = measure_live_native_census(&runtime.root, &roots, height)?;
    let binding = runtime
        .budget
        .native_census_binding(&agreement, &census.roots)?;
    runtime.budget.observe_live_native_census(
        census.usage,
        binding,
        &census.roots,
        WriteClass::Routine,
    )?;
    // Every original native writer has joined. These stat counters include the
    // final accounting ledger append, all retained aliases and original stores.
    let mut pending = vec![runtime.root.clone()];
    let mut regular_files = 0u64;
    let mut directories = 0u64;
    let mut file_bytes = 0u64;
    while let Some(path) = pending.pop() {
        let metadata = fs::symlink_metadata(&path)?;
        if metadata.is_dir() {
            directories = directories
                .checked_add(1)
                .ok_or(cec_swap_core::Error::Limit)?;
            for entry in fs::read_dir(path)? {
                pending.push(entry?.path());
            }
        } else if metadata.is_file() {
            regular_files = regular_files
                .checked_add(1)
                .ok_or(cec_swap_core::Error::Limit)?;
            file_bytes = file_bytes
                .checked_add(metadata.len())
                .ok_or(cec_swap_core::Error::Limit)?;
        } else {
            return Err(cec_swap_core::Error::Permissions.into());
        }
    }
    let authority = runtime.budget.role_authority_inventory()?;
    let authority_evidence = role_authority_evidence(&runtime.budget)?;
    let authority_usage = authority.usage();
    let complete_files = regular_files
        .checked_add(authority_usage.files)
        .ok_or(cec_swap_core::Error::Limit)?;
    let complete_bytes = file_bytes
        .checked_add(authority_usage.total_bytes()?)
        .ok_or(cec_swap_core::Error::Limit)?;
    let roots = {
        let native = chain.borrow();
        [
            native.role(Role::CecContributor).root.clone(),
            native.role(Role::ExternalContributor).root.clone(),
        ]
    };
    let role = if runtime.root == roots[0] {
        Role::CecContributor
    } else if runtime.root == roots[1] {
        Role::ExternalContributor
    } else {
        return Err("COMPOSED_ORIGINAL_RETENTION_ROLE_ROOT".into());
    };
    let verification = chain.borrow().verify_role_retention(role);
    let observed_retention = match verification {
        Ok(value) => value,
        Err(_) => {
            let head = hex::encode(runtime.budget.head()?.1);
            let scenario = runtime
                .root
                .parent()
                .and_then(Path::parent)
                .ok_or("COMPOSED_ORIGINAL_RETENTION_REPORT_PARENT")?;
            save(
                &scenario.join(format!(
                    "retention-unobserved-{}-{head}.json",
                    if role == Role::CecContributor {
                        "A"
                    } else {
                        "B"
                    }
                )),
                &json!({"result":"FAIL_RETENTION_OBSERVER_COMPLETENESS","role":role,
                    "recorder":chain.borrow().role_retention_snapshot(role),
                    "independent_complete_current_files":complete_files,"independent_complete_current_bytes":complete_bytes,"role_root_only_files":regular_files,"role_root_only_bytes":file_bytes,"role_authority_inventory":authority_evidence,
                    "scope":"original role root plus sealed current-host authority pair; no peak acceptance claim on incomplete coverage"}),
            )?;
            return Err(Box::new(ComposedStageError {
                stage: "COMPOSED_ORIGINAL_RETENTION_UNOBSERVED_MUTATION",
                class: cec_swap_core::Error::Observation.to_string(),
            }));
        }
    };
    if observed_retention.current_files != complete_files
        || observed_retention.current_bytes != complete_bytes
    {
        return Err(Box::new(ComposedStageError {
            stage: "COMPOSED_ORIGINAL_COMPLETE_RETENTION_CENSUS_DISAGREEMENT",
            class: cec_swap_core::Error::Observation.to_string(),
        }));
    }
    let final_usage = runtime.budget.usage()?;
    if complete_files > final_usage.files || complete_bytes > final_usage.total_bytes()? {
        return Err(Box::new(ComposedStageError {
            stage: "COMPOSED_JOINT_STOPPED_PHYSICAL_CENSUS_UNCOVERED",
            class: cec_swap_core::Error::Observation.to_string(),
        }));
    }
    Ok(
        json!({"stage":"after BOTH original native workers stopped; same original budgets and actor-validated census roots",
        "native_census":census,"usage":final_usage,"forecast":runtime.budget.forecast()?,
        "head":runtime.budget.head()?,"allocations":runtime.budget.allocations()?,
        "accounting_growth_since_stopped_reconciliation_start":usage_delta(before,runtime.budget.usage()?)?,
        "physical_original_role_root_only":{"regular_files":regular_files,"directories":directories,"file_bytes":file_bytes},
        "role_authority_inventory":authority_evidence,
        "physical_complete_original_role":{"regular_files":complete_files,"file_bytes":complete_bytes,"external_pair_counted_once":true,"charged_files_cover_retention":true,"charged_bytes_cover_retention":true},
        "write_class":"Routine final retained accounting for ordinary payment and shutdown artifacts; no financial effect",
        "shutdown_growth_attribution":"UNKNOWN_NO_CAUSE_INFERRED",
        "observed_event_retention_measurement":observed_retention,
        "physical_measurement_scope":"observed event counts and named-file logical lengths in the original role root plus its exact sealed current-host authority pair, from bootstrap through current stopped census; producer/network/harness outside role excluded",
        "source_bound_historical_publisher_audit":"PENDING_NOT_PROVED_BY_FINAL_CENSUS",
        "exhaustive_historical_physical_peak":"UNKNOWN_PENDING_COMPLETE_PUBLISHER_AUDIT",
        "final_current_census_cannot_detect_unobserved_net_zero_temporary_mutation":true,
        "reservation_and_forecast_are_physical_measurements":false}),
    )
}
fn joint_role_gas(evm: &LocalEvm, runtime: &RoleRuntime<'_>) -> Result<(u128, Vec<Value>)> {
    let raw = zeroize::Zeroizing::new(runtime.adapter.recovery_bytes()?);
    let recovery: AdapterRecovery = serde_json::from_slice(&raw)?;
    let mut hashes = std::collections::BTreeSet::new();
    let mut cost = 0u128;
    let mut receipts = Vec::new();
    for preparation in recovery.account.prepared.values() {
        let Some(hash) = preparation.transaction() else {
            continue;
        };
        if !hashes.insert(hash) {
            continue;
        }
        let receipt = evm.receipt(hash).local()?;
        if receipt.is_null() {
            continue;
        }
        let quantity = |field: &str| -> Result<u128> {
            Ok(u128::from_str_radix(
                receipt[field]
                    .as_str()
                    .ok_or("COMPOSED_CANONICAL_RECEIPT_QUANTITY")?
                    .trim_start_matches("0x"),
                16,
            )?)
        };
        cost = cost
            .checked_add(
                quantity("gasUsed")?
                    .checked_mul(quantity("effectiveGasPrice")?)
                    .ok_or("COMPOSED_GAS_OVERFLOW")?,
            )
            .ok_or("COMPOSED_GAS_OVERFLOW")?;
        receipts.push(receipt_report(&receipt));
    }
    Ok((cost, receipts))
}
fn gas_estimate_measurement(runtime: &RoleRuntime<'_>) -> Result<Value> {
    let raw = zeroize::Zeroizing::new(runtime.adapter.recovery_bytes()?);
    let recovery: AdapterRecovery = serde_json::from_slice(&raw)?;
    let probe = runtime
        .adapter
        .rpc
        .gas_probe
        .lock()
        .map_err(|_| cec_swap_core::Error::Persistence)?;
    for (key, p) in &recovery.account.prepared {
        if matches!(p.action, Action::FundExternal | Action::RefundExternal)
            && p.replacement_of.is_none()
            && !p.retirement
            && !probe.bound.contains_key(key)
        {
            return Err(staged_error(
                "COMPOSED_GAS_ESTIMATE_DURABLE_BINDING_MISSING",
                Box::new(cec_swap_core::Error::Observation),
            ));
        }
    }
    Ok(probe.report())
}
fn joint_filesystem_capacity(root: &Path) -> Result<Value> {
    use std::os::unix::ffi::OsStrExt;
    let path = std::ffi::CString::new(root.as_os_str().as_bytes())?;
    let mut sample = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    if unsafe { libc::statvfs(path.as_ptr(), sample.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let sample = unsafe { sample.assume_init() };
    let available_bytes = u128::from(sample.f_bavail) * u128::from(sample.f_frsize);
    let available_inodes = sample.f_favail;
    let declared_role_bytes = u128::from(declared_usage().total_bytes()?) * 2;
    let declared_role_files = declared_usage().files * 2;
    Ok(
        json!({"available_bytes":available_bytes.to_string(),"available_inodes":available_inodes,
        "block_bytes":sample.f_frsize,"declared_both_original_role_bytes":declared_role_bytes.to_string(),
        "declared_both_original_role_files":declared_role_files,
        "declared_role_bytes_fit":available_bytes>=declared_role_bytes,
        "declared_role_files_fit":available_inodes>=declared_role_files,
        "producer_and_portable_recovery_additional_requirement":"UNKNOWN_NOT_A_FULL_RUN_RESERVATION",
        "scope":"actual filesystem availability versus declared original role envelope; no quota or policy change"}),
    )
}
// These are the immutable original signed inputs and protected encrypted
// objects. Mutable current-head files are checked through authenticated native
// readiness and generation, rather than mistaken for immutable objects.
fn joint_native_retained_objects(root: &Path, role: Role) -> Result<BTreeMap<PathBuf, Hash>> {
    let name = if role == Role::CecContributor {
        "A"
    } else {
        "B"
    };
    let mut pending = vec![
        root.join("history"),
        root.join("wallets").join(name).join("indexed-objects-v2"),
        root.join("wallets").join(name).join("wallet.age"),
    ];
    for entry in fs::read_dir(root.join("keyrings").join(name))? {
        let entry = entry?;
        if entry
            .file_name()
            .to_str()
            .is_some_and(|name| name.starts_with(".retained-head-"))
        {
            pending.push(entry.path());
        }
    }
    let mut retained = BTreeMap::new();
    while let Some(path) = pending.pop() {
        let metadata = fs::symlink_metadata(&path)?;
        if metadata.is_dir() {
            for entry in fs::read_dir(&path)? {
                pending.push(entry?.path());
            }
        } else if metadata.is_file() {
            let bytes = zeroize::Zeroizing::new(fs::read(&path)?);
            retained.insert(path.strip_prefix(root)?.to_path_buf(), digest(&bytes));
        } else {
            return Err(cec_swap_core::Error::Permissions.into());
        }
    }
    if retained.is_empty() {
        return Err(cec_swap_core::Error::SigningHistory.into());
    }
    Ok(retained)
}
fn interrupt_and_restart_original_joint(
    root: &Path,
    chain: &NativeHandle,
    joint: &mut JointRoles,
    evm: &LocalEvm,
    quote: &SignedAgreement,
    salt: &Secret,
    branches: &BranchArtifacts,
    timeline: &mut QualificationTimeline,
    a: &mut JointRoleOwner,
    b: &mut JointRoleOwner,
    fault: FaultPoint,
    funding_intent: Hash,
) -> Result<(Value, Receipt)> {
    let native_http_before = joint.financial_requests();
    if native_http_before != 2 {
        return Err("COMPOSED_JOINT_RESTART_REQUIRES_REAL_SEAL_AND_FUND".into());
    }
    let native_operation = a
        .engine
        .public_operations(a.swap)?
        .into_iter()
        .find(|operation| operation.action == Action::FundCec)
        .ok_or("COMPOSED_JOINT_RESTART_NATIVE_FUND_INTENT_REQUIRED")?;
    let original_basis = [
        a.engine.public_projection_basis(a.swap)?,
        b.engine.public_projection_basis(b.swap)?,
    ];
    let original_nonce = account_view(b)?.latest_nonce;
    let submitted_before = evm.submissions().local()?.len();
    let interrupted_poll = timeline.scheduled_polls + 1;
    if fault == FaultPoint::SignedBeforeBody {
        b.adapter.rpc.fail_before_send.store(true, Ordering::SeqCst);
        if b.execute_intent(evm, Action::FundExternal, funding_intent)
            .is_ok()
        {
            return Err("COMPOSED_JOINT_SIGNED_BEFORE_BODY_FAULT_NOT_REACHED".into());
        }
    } else {
        let interrupted =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Result<()> {
                if fault == FaultPoint::BeforeFinalReceipt {
                    b.execute_intent(evm, Action::FundExternal, funding_intent)?;
                    b.adapter
                        .persistence
                        .interruption
                        .store(fault as u8, Ordering::SeqCst);
                    // The original monitor owns authenticated event/receipt scans.
                    // A foreground observation alone cannot manufacture this hook.
                    joint_watch(chain, joint, evm, timeline, a, b, true)?;
                } else {
                    b.adapter
                        .persistence
                        .interruption
                        .store(fault as u8, Ordering::SeqCst);
                    b.execute_intent(evm, Action::FundExternal, funding_intent)?;
                }
                Ok(())
            }));
        if interrupted.is_ok() {
            return Err("COMPOSED_JOINT_DURABLE_FAULT_NOT_REACHED".into());
        }
    }
    assert_eq!(b.adapter.persistence.interruption.load(Ordering::SeqCst), 0);
    let broadcast_before_restart = evm.submissions().local()?.len() - submitted_before;
    assert_eq!(
        broadcast_before_restart,
        usize::from(matches!(
            fault,
            FaultPoint::AfterBroadcast
                | FaultPoint::BeforeFinalReceipt
                | FaultPoint::BeforeEngineAck
        ))
    );
    let durable_raw = zeroize::Zeroizing::new(b.adapter.persistence.inner.recovery_bytes()?);
    let durable: RecoveryView = serde_json::from_slice(&durable_raw)?;
    assert_eq!(durable.account.prepared.len(), 1);
    let preparation = durable
        .account
        .prepared
        .values()
        .next()
        .ok_or("COMPOSED_JOINT_RESTART_EXACT_PREPARATION_REQUIRED")?;
    assert_eq!(preparation.intent, funding_intent);
    assert_eq!(preparation.plan.nonce, original_nonce);
    assert_eq!(
        preparation.signed.is_some(),
        fault != FaultPoint::BeforeSign
    );
    if fault == FaultPoint::BeforeFinalReceipt {
        assert!(preparation.receipt.is_none() && !preparation.finalized);
    }
    let typed_before = typed_adapter_recovery_bytes(&durable_raw)?;
    let signing_before = durable_public_history(b)?;
    let operations_before = operations_evidence(b)?;
    let native_before = joint.measurement()?;
    let original_upper = joint.upper_now()?;
    let native_height = chain.borrow().visible_height;
    // Actor shutdown is orderly and separately reported; the ETH interruption
    // above remains the exact durable fault. Both original workers join before
    // census or immutable native-history capture.
    joint.stop()?;
    let stopped = json!({
        "role_a":stopped_joint_role_accounting(joint,chain,a)?,
        "role_b":stopped_joint_role_accounting(joint,chain,b)?,
    });
    let native_objects_a = joint_native_retained_objects(&a.root, Role::CecContributor)?;
    let native_objects_b = joint_native_retained_objects(&b.root, Role::ExternalContributor)?;
    let native_heads = [
        digest(&fs::read(a.root.join("keyrings/A/current-head"))?),
        digest(&fs::read(b.root.join("keyrings/B/current-head"))?),
    ];
    let a_binding = restart_binding(a)?;
    let b_binding = restart_binding(b)?;
    let original_completed_a_tick = if fault == FaultPoint::BeforeFinalReceipt {
        let durable_a: SchedulerState = serde_json::from_value(a_binding.monitor_disk.clone())?;
        let durable_b: SchedulerState = serde_json::from_value(b_binding.monitor_disk.clone())?;
        assert_eq!(durable_a.last_clock, Some(original_upper));
        assert!(durable_a.next_poll > original_upper);
        assert!(durable_b.next_poll <= original_upper);
        json!({"last_clock":durable_a.last_clock,"next_poll":durable_a.next_poll,
            "durable_scheduler_digest":hex::encode(digest(&serde_json::to_vec(&durable_a)?)),
            "b_original_interrupted_tick_remains_due":true})
    } else {
        Value::Null
    };
    let binding_report = json!({
        "native_protected_current_heads":native_heads.map(hex::encode),
        "role_a":{"engine_head":hex::encode(a_binding.engine_head),"engine_digest":hex::encode(a_binding.engine_digest),"budget_head":a_binding.budget_head,"usage":a_binding.budget_usage,"forecast":a_binding.budget_forecast,"adapter_raw_digest":hex::encode(a_binding.adapter_digest)},
        "role_b":{"engine_head":hex::encode(b_binding.engine_head),"engine_digest":hex::encode(b_binding.engine_digest),"budget_head":b_binding.budget_head,"usage":b_binding.budget_usage,"forecast":b_binding.budget_forecast,"adapter_raw_digest":hex::encode(b_binding.adapter_digest)},
    });
    save(
        &root.join("restart-durable-boundary.json"),
        &json!({
            "fault_point":format!("{fault:?}"),"both_original_native_workers_stopped":true,
            "independently_retained_latest_heads":binding_report,"native_before":native_before,
            "stopped_original_accounting":stopped,"original_common_upper":original_upper,
            "original_native_height":native_height,"native_financial_http":native_http_before,
            "interrupted_monitor_poll":if fault==FaultPoint::BeforeFinalReceipt {Some(interrupted_poll)} else {None},
            "original_completed_a_tick":original_completed_a_tick,
            "durable_original_funding_intent":hex::encode(funding_intent),
            "exact_original_nonce":original_nonce,"signed":preparation.signed.is_some(),
            "model":"deterministic ETH durable interruption; subsequent original native actor shutdown is orderly, not an abrupt actor crash",
        }),
    )?;
    drop(a.0.take().ok_or("COMPOSED_JOINT_RESTART_ROLE_A_REQUIRED")?);
    drop(b.0.take().ok_or("COMPOSED_JOINT_RESTART_ROLE_B_REQUIRED")?);
    joint.release_authorities()?;
    let reopened_at = Instant::now();
    joint.restart_paused(native_height, native_heads)?;
    a.0 = Some(reopen_role_with_native(
        evm,
        super::public_composed_joint::clock,
        |budget, role| {
            Ok(ComposedNative::Joint(joint.attach_role(
                quote,
                role,
                &branches.lock,
                salt,
                budget.clone(),
            )?))
        },
        a_binding,
    )?);
    b.0 = Some(reopen_role_with_native(
        evm,
        super::public_composed_joint::clock,
        |budget, role| {
            Ok(ComposedNative::Joint(joint.attach_role(
                quote,
                role,
                &branches.lock,
                salt,
                budget.clone(),
            )?))
        },
        b_binding,
    )?);
    assert_eq!(joint.upper_now()?, original_upper);
    assert_eq!(joint.financial_requests(), native_http_before);
    joint.require_no_reconstructed_native_loan(
        Role::CecContributor,
        native_operation.intent,
        native_operation.payload_digest,
    )?;
    let reopened_raw = zeroize::Zeroizing::new(b.adapter.recovery_bytes()?);
    assert!(
        typed_before.as_slice() == typed_adapter_recovery_bytes(&reopened_raw)?.as_slice(),
        "COMPOSED_JOINT_RESTART_COMPLETE_SIGNING_HISTORY_CHANGED"
    );
    assert_eq!(public_history(b)?, signing_before);
    assert_eq!(operations_evidence(b)?, operations_before);
    assert_eq!(a.engine.public_projection_basis(a.swap)?, original_basis[0]);
    assert_eq!(b.engine.public_projection_basis(b.swap)?, original_basis[1]);
    let native_after = joint.measurement()?;
    for index in 0..2 {
        let before = &native_before["original_joint_roles"][index];
        let after = &native_after["original_joint_roles"][index];
        assert_eq!(after["verified_height"], json!(native_height));
        assert_eq!(after["private_scan_height"], json!(native_height));
        assert!(
            after["generation"]
                .as_u64()
                .ok_or("COMPOSED_JOINT_RESTART_GENERATION_REQUIRED")?
                >= before["generation"]
                    .as_u64()
                    .ok_or("COMPOSED_JOINT_RESTART_GENERATION_REQUIRED")?
        );
    }
    for (role, runtime, retained) in [
        (Role::CecContributor, &**a, &native_objects_a),
        (Role::ExternalContributor, &**b, &native_objects_b),
    ] {
        let reopened = joint_native_retained_objects(&runtime.root, role)?;
        for (path, hash) in retained {
            if reopened.get(path) != Some(hash) {
                return Err(cec_swap_core::Error::Rollback.into());
            }
        }
    }
    let reopened_census = json!({
        "role_a":refresh_joint_role_census(a,WriteClass::Routine)?,
        "role_b":refresh_joint_role_census(b,WriteClass::Routine)?,
    });
    let submitted_before_reissue = evm.submissions().local()?.len();
    let resumed_interrupted_poll = if fault == FaultPoint::BeforeFinalReceipt {
        // The original due watch already advanced the signed native prefix and
        // mined this exact ETH head. A's tick completed before B's receipt
        // persistence fault, as the independently retained durable disk proves.
        // Monitor::open requires fresh supervisor readiness by setting its live
        // next_poll=0. Honor A's additional immediate tick without counting it
        // as another original scheduled round, then resume B's original tick.
        assert_eq!(timeline.next_time()?.checked_add(5), Some(original_upper));
        assert_eq!(clock(), original_upper);
        assert_eq!(evm.now().local()?, original_upper);
        assert_eq!(a.monitor.state().last_clock, Some(original_upper));
        assert!(a.monitor.state().next_poll <= original_upper);
        assert!(b.monitor.state().next_poll <= original_upper);
        a.tick(evm)?;
        assert!(a.monitor.state().next_poll > original_upper);
        let refreshed_a_scheduler = serde_json::to_value(a.monitor.state())?;
        b.tick(evm)?;
        assert_eq!(
            serde_json::to_value(a.monitor.state())?,
            refreshed_a_scheduler
        );
        timeline
            .receipt_followups
            .push(json!({"kind":"restart_required_immediate_freshness",
            "original_scheduled_poll":interrupted_poll,"common_upper":original_upper,
            "role":Role::CecContributor,"extra_actual_due_monitor_ticks":1,
            "additional_original_scheduled_rounds":0,"repeat_mine_or_native_advance":false}));
        timeline.record_current(2, a, b)?;
        assert_eq!(timeline.scheduled_polls, interrupted_poll);
        json!({"scheduled_poll":interrupted_poll,"original_common_upper":original_upper,
            "original_a_completed_tick_preserved":original_completed_a_tick,"original_b_due_tick_resumed":true,
            "original_scheduled_round_due_ticks_counted_once":2,
            "extra_restart_required_a_due_ticks":1,"repeat_mine_or_native_advance":false})
    } else {
        Value::Null
    };
    let resumed_funding = b.execute_intent(evm, Action::FundExternal, funding_intent)?;
    assert_eq!(joint.financial_requests(), native_http_before);
    let final_raw = zeroize::Zeroizing::new(b.adapter.recovery_bytes()?);
    let before_model: AdapterRecovery = serde_json::from_slice(&durable_raw)?;
    let after_model: AdapterRecovery = serde_json::from_slice(&final_raw)?;
    assert_eq!(
        before_model.account.prepared.len(),
        after_model.account.prepared.len()
    );
    for (key, before) in &before_model.account.prepared {
        let after = after_model
            .account
            .prepared
            .get(key)
            .ok_or(cec_swap_core::Error::Intent)?;
        assert_eq!(before.intent, after.intent);
        assert_eq!(before.plan.nonce, after.plan.nonce);
        if before.signed.is_some() {
            let before_signed = zeroize::Zeroizing::new(serde_json::to_vec(&before.signed)?);
            let after_signed = zeroize::Zeroizing::new(serde_json::to_vec(&after.signed)?);
            assert!(
                before_signed.as_slice() == after_signed.as_slice(),
                "COMPOSED_JOINT_RESTART_ORIGINAL_SIGNED_BYTES_CHANGED"
            );
        }
    }
    let submitted_after_reissue = evm.submissions().local()?.len();
    if matches!(
        fault,
        FaultPoint::AfterBroadcast | FaultPoint::BeforeEngineAck | FaultPoint::BeforeFinalReceipt
    ) {
        assert_eq!(
            submitted_after_reissue, submitted_before_reissue,
            "COMPOSED_JOINT_RESTART_ALREADY_ACKED_ETH_BODY_REPEATED"
        );
    }
    let result = json!({"fault_point":format!("{fault:?}"),"exact_funding_intent":hex::encode(funding_intent),
        "exact_nonce":original_nonce,"both_complete_public_roles_reopened_against_latest_heads":true,
        "both_original_protected_native_stores_reopened":true,"native_before":native_before,"native_after":native_after,
        "original_native_signed_and_protected_object_counts":[native_objects_a.len(),native_objects_b.len()],
        "all_original_native_object_hashes_retained":true,"complete_typed_adapter_recovery_equal":true,
        "exact_durable_adapter_bytes_verified_by_reopen":true,"retained_signing_nonce_history_equal":true,
        "retained_engine_operations_equal":true,"original_projection_bases_unchanged":true,
        "original_clock_epoch_and_upper_unchanged":true,"original_native_funding_loans_not_reconstructed":true,
        "native_financial_http_before":native_http_before,"native_financial_http_after":joint.financial_requests(),
        "body_submissions_before_restart":broadcast_before_restart,"independent_latest_heads":binding_report,
        "body_submissions_during_exact_reissue":submitted_after_reissue-submitted_before_reissue,
        "resumed_original_interrupted_poll":resumed_interrupted_poll,
        "reissue_retained_original_intent_nonce_and_signed_versions":true,
        "actual_reopen_census":reopened_census,"reopen_ms":reopened_at.elapsed().as_millis(),
        "model":"deterministic in-process ETH persistence interruption; both original native runtimes then orderly stopped and reopened; no abrupt-actor-kill claim",
        "full_48h":"NOT_RUN","qualification":"CONTINUE_ORIGINAL_FINANCIAL_FLOW_BEFORE_PASS"});
    save(&root.join("restart-reopened-original-roles.json"), &result)?;
    Ok((result, resumed_funding))
}
fn horizon_role_watch_evidence(runtime: &RoleRuntime<'_>) -> Result<Value> {
    let observation = runtime.engine.public_observation(runtime.swap)?;
    let monitor = runtime.monitor.state();
    Ok(
        json!({"actual_tick":runtime.last_tick,"monitor_cursor":monitor.cursor,
        "monitor_catchup_complete":monitor.catchup_complete,"monitor_health":monitor.health,
        "monitor_last_clock":monitor.last_clock,"monitor_next_poll":monitor.next_poll,
        "engine_scan_coverage":observation.scan_coverage,"engine_health":observation.health,
        "native_cursor":observation.cec_verified.as_ref().map(|native|&native.cursor),
        "native_signed_seconds":observation.cec_verified.as_ref().map(|native|native.time.seconds),
        "eth_latest_cursor":observation.eth.as_ref().map(|eth|&eth.latest),
        "eth_latest_state":observation.eth.as_ref().map(|eth|leg_discriminant(&eth.latest_state)),
        "canonical_eth_payment":observation.eth.as_ref().map(|eth|eth.canonical_payment),
        "unresolved_eth_obligations":observation.eth.as_ref().map(|eth|eth.unresolved_obligations),
        "workflow":runtime.engine.status(runtime.swap)?.workflow,
        "budget_head":runtime.budget.head()?,"budget_usage":runtime.budget.usage()?,
        "budget_forecast":runtime.budget.forecast()?,"original_projection_basis":runtime.engine.public_projection_basis(runtime.swap)?,
        "scope":"actual Tick and retained monitor/engine counters only; no extra observation or complete-flag substitution"}),
    )
}
fn complete_original_joint_success_horizon(
    root: &Path,
    chain: &NativeHandle,
    joint: &JointRoles,
    evm: &LocalEvm,
    timeline: &mut QualificationTimeline,
    a: &mut RoleRuntime<'static>,
    b: &mut RoleRuntime<'static>,
    target_polls: u64,
) -> Result<Value> {
    if !matches!(target_polls, 62 | 7560)
        || !timeline.earlier_short_phases.is_empty()
        || timeline.scheduled_polls >= target_polls
    {
        return Err("COMPOSED_JOINT_UNDECLARED_HORIZON_PROFILE".into());
    }
    let horizon_elapsed = if target_polls <= 5400 {
        target_polls * 30
    } else {
        162000 + (target_polls - 5400) * 5
    };
    let final_native_height = 1 + horizon_elapsed / 15;
    let producer_height = final_native_height - 1;
    let original_bases = [
        a.engine.public_projection_basis(a.swap)?,
        b.engine.public_projection_basis(b.swap)?,
    ];
    let original_financial_http = joint.financial_requests();
    let original_eth_submissions = evm.submissions().local()?;
    let initial_usage = [a.budget.usage()?, b.budget.usage()?];
    let initial_polls = timeline.scheduled_polls;
    let initial_visible = chain.borrow().visible_height;
    let declared_payments = chain.borrow().background_payment_heights();
    save(
        &root.join("horizon-generation-preflight.json"),
        &json!({
        "scope":"same original financial roles; prospective producer prefix generation, not a full-run PASS",
        "sources":source_binding()?,"original_projection_bases":original_bases,
        "already_recorded_original_polls":initial_polls,"target_scheduled_polls":target_polls,
        "target_role_watches":target_polls*2,"producer_native_height":producer_height,
        "reserved_original_recipient_payment_height":final_native_height,
        "declared_background_payment_heights":declared_payments,
        "role_a_policy":joint_policy_projection_report(a,clock())?.1,
        "role_b_policy":joint_policy_projection_report(b,clock())?.1,
        "filesystem":joint_filesystem_capacity(root)?,
        "producer_strategy":"one authenticated full-prefix publication; monotonic visible frontier; all earlier publications retained",
        "full_48h":"NOT_RUN_UNTIL_ALL_ORIGINAL_POLLS_AND_FINAL_PAYMENT_COMPLETE",
        "maximum_attempt_history":"NOT_RUN_SEPARATE_REQUIREMENT"}),
    )?;
    let generation = Instant::now();
    chain.borrow_mut().freeze_visibility();
    chain.borrow_mut().advance_to(producer_height)?;
    chain.borrow_mut().publish()?;
    let generation_ms = generation.elapsed().as_millis();
    let (producer_root, actual_payment_count) = {
        let producer = chain.borrow();
        assert_eq!(producer.visible_height, initial_visible);
        assert_eq!(producer.ledger.height(), producer_height);
        (producer.root.clone(), producer.ordinary_count)
    };
    let expected_payments = declared_payments
        .iter()
        .filter(|h| **h <= producer_height)
        .count();
    assert_eq!(actual_payment_count, expected_payments);
    let mut samples = Vec::new();
    let mut total_sync_ms = 0u128;
    let mut total_watch_ms = 0u128;
    let mut maximum_sync_ms = 0u128;
    let mut maximum_watch_ms = 0u128;
    let mut minted_eth_headers = 0u64;
    let continued = Instant::now();
    while timeline.scheduled_polls < target_polls {
        let raw = timeline.next_time()?;
        let elapsed = raw
            .checked_sub(timeline.t0)
            .ok_or(cec_swap_core::Error::Rollback)?;
        let target = (1 + elapsed / 15).min(producer_height);
        let previous_height = chain.borrow().visible_height;
        let before = [a.budget.usage()?, b.budget.usage()?];
        let before_heads = [a.budget.head()?, b.budget.head()?];
        chain.borrow_mut().set_visible_height(target)?;
        joint.advance_to(raw)?;
        let sync = Instant::now();
        joint.sync(target)?;
        let sync_ms = sync.elapsed().as_millis();
        total_sync_ms += sync_ms;
        maximum_sync_ms = maximum_sync_ms.max(sync_ms);
        let upper = joint.upper_now()?;
        let mut last = evm.now().local()?;
        while last.checked_add(15).ok_or(cec_swap_core::Error::Limit)? < upper {
            last += 15;
            evm.mine_at(last).local()?;
            minted_eth_headers += 1;
        }
        evm.mine_at(upper).local()?;
        minted_eth_headers += 1;
        set_clock(upper);
        let watch = Instant::now();
        let attempted_poll = timeline.scheduled_polls + 1;
        if let Err(error) = timeline.observe(a, b, evm) {
            let error = staged_error("COMPOSED_JOINT_HORIZON_WATCH", error);
            save(
                &root.join(format!(
                    "horizon-failed-watch-poll-{attempted_poll:04}.json"
                )),
                &json!({"attempted_scheduled_poll":attempted_poll,"actual_recorded_polls":timeline.scheduled_polls,
                    "original_raw_elapsed":elapsed,"common_upper":upper,"fixed_error":error.to_string(),
                    "actual_tick_a":a.last_tick,"actual_tick_b":b.last_tick,
                    "role_a":horizon_role_watch_evidence(a).ok(),"role_b":horizon_role_watch_evidence(b).ok(),
                    "full_48h":"NOT_COMPLETE"}),
            )?;
            return Err(error);
        }
        let watch_ms = watch.elapsed().as_millis();
        total_watch_ms += watch_ms;
        maximum_watch_ms = maximum_watch_ms.max(watch_ms);
        let mut failed_check = None;
        for (index, runtime) in [&*a, &*b].into_iter().enumerate() {
            let observation = runtime.engine.public_observation(runtime.swap)?;
            let check = if !observation.cec_verified.as_ref().is_some_and(|native| {
                native.cursor.height == target
                    && upper >= native.time.seconds
                    && upper - native.time.seconds <= 20
            }) {
                Some(if index == 0 {
                    "COMPOSED_JOINT_HORIZON_NATIVE_COVERAGE_A"
                } else {
                    "COMPOSED_JOINT_HORIZON_NATIVE_COVERAGE_B"
                })
            } else if runtime.engine.status(runtime.swap)?.workflow != Workflow::Completed {
                Some(if index == 0 {
                    "COMPOSED_JOINT_HORIZON_WORKFLOW_A"
                } else {
                    "COMPOSED_JOINT_HORIZON_WORKFLOW_B"
                })
            } else if !observation.scan_coverage.complete {
                Some(if index == 0 {
                    "COMPOSED_JOINT_HORIZON_SCAN_COVERAGE_A"
                } else {
                    "COMPOSED_JOINT_HORIZON_SCAN_COVERAGE_B"
                })
            } else if !observation
                .eth
                .as_ref()
                .is_some_and(|eth| eth.canonical_payment && eth.unresolved_obligations == 0)
            {
                Some(if index == 0 {
                    "COMPOSED_JOINT_HORIZON_ETH_PAYMENT_A"
                } else {
                    "COMPOSED_JOINT_HORIZON_ETH_PAYMENT_B"
                })
            } else {
                None
            };
            if failed_check.is_none() {
                failed_check = check;
            }
        }
        if attempted_poll == initial_polls + 1 || failed_check.is_some() {
            save(
                &root.join(format!(
                    "horizon-watch-evidence-poll-{attempted_poll:04}.json"
                )),
                &json!({"scheduled_poll":attempted_poll,"original_raw_elapsed":elapsed,"common_upper":upper,
                    "actual_native_height":target,"actual_cadence":joint_actual_cadence(timeline)?,
                    "failed_check_stage":failed_check,"role_a":horizon_role_watch_evidence(a)?,
                    "role_b":horizon_role_watch_evidence(b)?,"full_48h":"NOT_COMPLETE"}),
            )?;
        }
        if let Some(stage) = failed_check {
            return Err(staged_error(
                stage,
                Box::new(cec_swap_core::Error::Observation),
            ));
        }
        assert_eq!(joint.financial_requests(), original_financial_http);
        assert_eq!(evm.submissions().local()?, original_eth_submissions);
        let poll = timeline.scheduled_polls;
        let payment_crossed = declared_payments
            .iter()
            .any(|h| *h > previous_height && *h <= target);
        if poll == initial_polls + 1
            || poll == target_polls
            || poll == 5400
            || poll == 5401
            || poll == 5406
            || payment_crossed
            || poll % 300 == 0
        {
            let census_a = refresh_joint_role_census(a, WriteClass::Routine)
                .map_err(|e| staged_error("COMPOSED_JOINT_HORIZON_SAMPLE_CENSUS_A", e))?;
            let census_b = refresh_joint_role_census(b, WriteClass::Routine)
                .map_err(|e| staged_error("COMPOSED_JOINT_HORIZON_SAMPLE_CENSUS_B", e))?;
            let census = json!({"role_a":census_a,"role_b":census_b});
            let after = [a.budget.usage()?, b.budget.usage()?];
            let after_heads = [a.budget.head()?, b.budget.head()?];
            let sample = json!({"scheduled_poll":poll,"original_raw_elapsed":elapsed,"common_upper":upper,
                "previous_native_height":previous_height,"native_height":target,"background_payment_crossed":payment_crossed,
                "sync_ms":sync_ms,"watch_ms":watch_ms,"budget_before":before,"budget_after":after,
                "budget_delta":[usage_delta(before[0],after[0])?,usage_delta(before[1],after[1])?],
                "budget_heads_before":before_heads,"budget_heads_after":after_heads,
                "actual_budget_records_appended_in_sync_watch_and_sample_census":[
                    after_heads[0].0.checked_sub(before_heads[0].0).ok_or(cec_swap_core::Error::Rollback)?,
                    after_heads[1].0.checked_sub(before_heads[1].0).ok_or(cec_swap_core::Error::Rollback)?],
                "original_actor_gated_census":census,"actual_due_tick_record":timeline.recorded.last(),
                "actual_watch_evidence":{"role_a":horizon_role_watch_evidence(a)?,"role_b":horizon_role_watch_evidence(b)?},
                "role_a_policy":joint_policy_projection_report(a,upper)?.1,
                "role_b_policy":joint_policy_projection_report(b,upper)?.1});
            samples.push(sample);
            save(
                &root.join(format!("horizon-progress-poll-{poll:04}.json")),
                &json!({"result":"IN_PROGRESS_ORIGINAL_JOINT",
                "original_projection_bases":original_bases,"actual_scheduled_polls":poll,"actual_role_watches":poll*2,
                "samples":samples,"producer_generation_ms":generation_ms,"full_48h":"NOT_COMPLETE",
                "maximum_attempt_history":"NOT_RUN_SEPARATE_REQUIREMENT"}),
            )?;
        }
    }
    assert_eq!(a.engine.public_projection_basis(a.swap)?, original_bases[0]);
    assert_eq!(b.engine.public_projection_basis(b.swap)?, original_bases[1]);
    assert_eq!(timeline.recorded.len() as u64, target_polls);
    assert_eq!(clock(), timeline.t0 + horizon_elapsed + 5);
    let native = chain.borrow();
    assert_eq!(native.visible_height, producer_height);
    assert_eq!(native.safety_seconds, timeline.t0 + horizon_elapsed - 15);
    drop(native);
    let due_ticks = timeline
        .recorded
        .iter()
        .map(|record| {
            record["monitor_due_ticks"]
                .as_u64()
                .ok_or("COMPOSED_TIMELINE_COUNTER")
        })
        .collect::<std::result::Result<Vec<_>, _>>()?
        .into_iter()
        .sum::<u64>();
    let result = json!({"result":"COMPLETE_ORIGINAL_POLLS_PENDING_FINAL_RECIPIENT_PAYMENT",
        "scope":if target_polls==7560 {"full original48h simple success workload; maximum history separate"} else {"bounded original Joint early-growth preflight; no full-horizon claim"},
        "original_projection_bases":original_bases,"original_t0":timeline.t0,"raw_elapsed":horizon_elapsed,
        "scheduled_polls":target_polls,"role_watches":target_polls*2,"actual_due_monitor_ticks":due_ticks,
        "actual_non_due_foreground_watches":target_polls*2-due_ticks,
        "initial_financial_polls_retained":initial_polls,"continued_original_polls":target_polls-initial_polls,
        "producer_prefix_height":producer_height,"reserved_final_recipient_height":final_native_height,
        "actual_native_new_heights_after_initial":producer_height-1,
        "declared_background_payment_heights":declared_payments,"genuine_background_payments":actual_payment_count,
        "producer_root":producer_root,"producer_scope":"separate owned signed source; all publications/prefix bytes retained; original role aliases/caches retained by actual Joint Sync",
        "producer_generation_ms":generation_ms,"continued_poll_ms":continued.elapsed().as_millis(),
        "total_sync_ms":total_sync_ms,"maximum_sync_ms":maximum_sync_ms,
        "total_watch_ms":total_watch_ms,"maximum_watch_ms":maximum_watch_ms,
        "actual_new_eth_headers_during_continued_polls":minted_eth_headers,
        "role_usage_growth":[usage_delta(initial_usage[0],a.budget.usage()?)?,usage_delta(initial_usage[1],b.budget.usage()?)?],
        "samples":samples,"maximum_attempt_history":"NOT_RUN_SEPARATE_REQUIREMENT"});
    save(&root.join("horizon-original-polls-complete.json"), &result)?;
    Ok(result)
}
fn original_joint_success(label: &str, recover: bool, initial_polls: u64) -> Result<()> {
    original_joint_success_with_fault(label, recover, initial_polls, None)
}
fn original_joint_success_with_fault(
    label: &str,
    recover: bool,
    initial_polls: u64,
    fault: Option<FaultPoint>,
) -> Result<()> {
    original_joint_success_with_workload(label, recover, initial_polls, fault, None)
}
fn original_joint_success_with_workload(
    label: &str,
    recover: bool,
    initial_polls: u64,
    fault: Option<FaultPoint>,
    horizon_polls: Option<u64>,
) -> Result<()> {
    original_joint_run(
        label,
        recover,
        initial_polls,
        fault,
        horizon_polls,
        OriginalJointScope::Financial,
    )
}
/// Independent restoration of admitted, unfunded original roles. No financial
/// guard is bypassed: this scope requests no financial operation or horizon poll.
fn original_joint_unfunded_portable(
    root: &Path,
    lifecycle: &Lifecycle,
    chain: &NativeHandle,
    evm: &LocalEvm,
    mut joint: JointRoles,
    a: JointRoleOwner,
    b: JointRoleOwner,
    initial_basis: [(Usage, u64, u64); 2],
    t0: u64,
    started: Instant,
) -> Result<()> {
    let timeline = QualificationTimeline::new(t0);
    let (admission_height, admission_ordinary_count) = {
        let native = chain.borrow();
        (native.visible_height, native.ordinary_count)
    };
    let admission = json!({"role_a":a.evidence()?,"role_b":b.evidence()?,
        "joint":joint.measurement()?,"original_projection_bases":initial_basis,
        "actual_cadence":joint_actual_cadence(&timeline)?,"native_height":admission_height,
        "ordinary_background_payments":admission_ordinary_count,
        "scope":"unfunded admitted original Joint roles; restoration only; no financial or horizon acceptance"});
    save(&root.join("unfunded-original-admission.json"), &admission)?;
    let balances_before = [
        evm.balance(evm.role_address(Role::CecContributor))
            .local()?,
        evm.balance(evm.role_address(Role::ExternalContributor))
            .local()?,
    ];
    let result = (|| -> Result<(Value, Value)> {
        require_joint_preflight_no_native_financial_requests(&joint)?;
        let native = chain.borrow();
        if native.visible_height != 1 || native.ledger.height() != 1 || native.ordinary_count != 0 {
            return Err(staged_error(
                "COMPOSED_UNFUNDED_ORIGINAL_NATIVE_FRONTIER",
                Box::new(cec_swap_core::Error::Observation),
            ));
        }
        drop(native);
        if joint.upper_now()? != t0 + 5 || !evm.submissions().local()?.is_empty() {
            return Err(staged_error(
                "COMPOSED_UNFUNDED_ORIGINAL_CLOCK_OR_ETH_BODY",
                Box::new(cec_swap_core::Error::Observation),
            ));
        }
        for runtime in [&*a, &*b] {
            let gas = runtime
                .adapter
                .rpc
                .gas_probe
                .lock()
                .map_err(|_| cec_swap_core::Error::Persistence)?;
            if !runtime.engine.public_operations(runtime.swap)?.is_empty()
                || !account_view(runtime)?.prepared.is_empty()
                || gas.actual_response_count != 0
                || gas.pending.is_some()
                || !gas.bound.is_empty()
                || runtime.monitor.state().last_clock.is_some()
            {
                return Err(staged_error(
                    "COMPOSED_UNFUNDED_FINANCIAL_OR_POLL_HISTORY",
                    Box::new(cec_swap_core::Error::Intent),
                ));
            }
        }
        if a.swap != b.swap {
            return Err(cec_swap_core::Error::Intent.into());
        }
        joint
            .stop()
            .map_err(|e| staged_error("COMPOSED_UNFUNDED_ORIGINAL_STOP", e))?;
        require_joint_preflight_no_native_financial_requests(&joint)?;
        let stopped_accounting = json!({
            "role_a":stopped_joint_role_accounting(&joint,chain,&a)
                .map_err(|e|staged_error("COMPOSED_UNFUNDED_STOPPED_ACCOUNTING_A",e))?,
            "role_b":stopped_joint_role_accounting(&joint,chain,&b)
                .map_err(|e|staged_error("COMPOSED_UNFUNDED_STOPPED_ACCOUNTING_B",e))?,
            "scope":"same original stopped role roots and exact sealed host pair; Routine accounting"});
        if [
            a.engine.public_projection_basis(a.swap)?,
            b.engine.public_projection_basis(b.swap)?,
        ] != initial_basis
        {
            return Err(cec_swap_core::Error::Rollback.into());
        }
        let original_retention = {
            let native = chain.borrow();
            json!([
                native.verify_role_retention(Role::CecContributor)?,
                native.verify_role_retention(Role::ExternalContributor)?
            ])
        };
        save(
            &root.join("stopped-original-role-accounting.json"),
            &stopped_accounting,
        )?;
        Ok((stopped_accounting, original_retention))
    })();
    let (stopped_accounting, original_retention) = match result {
        Ok(result) => result,
        Err(error) => {
            let error = staged_error("COMPOSED_UNFUNDED_ORIGINAL_CAPTURE", error);
            save(
                &root.join("measurement.json"),
                &json!({"result":"FAIL_UNFUNDED_ORIGINAL_JOINT_PORTABLE_PROBE",
                "fixed_error":error.to_string(),"sources":source_binding()?,"original_admission":admission,
                "current_role_a":a.evidence().ok(),"current_role_b":b.evidence().ok(),
                "actual_cadence":joint_actual_cadence(&timeline)?,"native_financial_http_requests":joint.financial_requests(),
                "combined_L01_L16_L22_L23":"NOT_QUALIFIED","full_48h":"NOT_RUN","elapsed_ms":started.elapsed().as_millis()}),
            )?;
            return Err(error);
        }
    };
    // No original writer or ephemeral authority survives into the maintained
    // exporter. The original event accumulators remain alive through both imports.
    drop(a);
    drop(b);
    drop(joint);
    let restored = (|| -> Result<Value> {
        let recovery = portable_recovery(lifecycle, chain, root)
            .map_err(|e| staged_error("COMPOSED_UNFUNDED_BOTH_ROLE_PORTABLE_RESTORATION", e))?;
        let (retained_native_height, retained_ordinary_count) = {
            let native = chain.borrow();
            (native.ledger.height(), native.ordinary_count)
        };
        if !evm.submissions().local()?.is_empty()
            || retained_native_height != 1
            || retained_ordinary_count != 0
            || clock() != t0 + 5
        {
            return Err(cec_swap_core::Error::Observation.into());
        }
        let balances_after = [
            evm.balance(evm.role_address(Role::CecContributor))
                .local()?,
            evm.balance(evm.role_address(Role::ExternalContributor))
                .local()?,
        ];
        if balances_before != balances_after {
            return Err(cec_swap_core::Error::Observation.into());
        }
        let combined_retention = chain.borrow_mut().finish_role_retention()?;
        Ok(
            json!({"schema":"cec-eth-public-unfunded-original-joint-portable-v1",
            "result":"PASS_LOCAL_UNFUNDED_STATE_RESTORATION_ONLY","sources":source_binding()?,
            "original_admission":admission,"original_projection_bases":initial_basis,
            "stopped_original_role_accounting":stopped_accounting,
            "observed_original_role_retention_measurements":original_retention,
            "observed_same_event_combined_role_retention_measurements":combined_retention,
            "combined_retention_scope":"same original per-role event accumulator including sealed host pair and joined preserved-source/export/extraction/restored/diagnostic named-file scopes",
            "historical_exhaustive_physical_peak":"UNKNOWN_PENDING_COMPLETE_PUBLISHER_AUDIT",
            "logical_file_lengths_are_st_blocks":false,"portable_recovery":recovery,
            "actual_cadence":joint_actual_cadence(&timeline)?,"native_height":1,
            "background_payments":0,"original_native_financial_http_requests":0,"ETH_financial_broadcasts":0,
            "ETH_gas_estimates":0,"balances_before":balances_before.map(|v|v.to_string()),
            "balances_after":balances_after.map(|v|v.to_string()),
            "combined_L01_L16_L22_L23":"NOT_QUALIFIED","financial_success":"NOT_RUN",
            "native_recipient_spendability":"NOT_RUN","full_48h":"NOT_RUN",
            "scope":"fresh original Joint admission h1 before first scheduled poll; ordinary maintained both-role unfunded-state export/import, source absence, protected restore/cache repair/readiness and full target coverage",
            "elapsed_ms":started.elapsed().as_millis()}),
        )
    })();
    match restored {
        Ok(measurement) => save(&root.join("measurement.json"), &measurement),
        Err(error) => {
            let error = staged_error("COMPOSED_UNFUNDED_PORTABLE_PROBE", error);
            save(
                &root.join("measurement.json"),
                &json!({"result":"FAIL_UNFUNDED_ORIGINAL_JOINT_PORTABLE_PROBE",
                "fixed_error":error.to_string(),"sources":source_binding()?,"original_admission":admission,
                "stopped_original_role_accounting":stopped_accounting,
                "observed_original_role_retention_measurements":original_retention,
                "actual_current_retention_snapshot":original_retention_snapshots(chain),
                "actual_cadence":joint_actual_cadence(&timeline)?,"native_height":chain.borrow().ledger.height(),
                "ETH_financial_broadcasts":evm.submissions().local()?.len(),
                "combined_L01_L16_L22_L23":"NOT_QUALIFIED","full_48h":"NOT_RUN","elapsed_ms":started.elapsed().as_millis()}),
            )?;
            Err(error)
        }
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum OriginalJointScope {
    Financial,
    UnfundedPortableBeforeFirstPoll,
}
fn original_joint_run(
    label: &str,
    recover: bool,
    initial_polls: u64,
    fault: Option<FaultPoint>,
    horizon_polls: Option<u64>,
    scope: OriginalJointScope,
) -> Result<()> {
    use cec_wallet::{
        runtime_client::QueryBudget,
        runtime_ipc::{NativeBranch, ResponseStatus},
    };
    let started = Instant::now();
    let root = output(label)?;
    let mut lifecycle = Lifecycle::fresh()?;
    let evm = LocalEvm::spawn_with_keys(1_800_000_000, lifecycle.evm_keys()?).local()?;
    let t0 = evm.now().local()?;
    if scope == OriginalJointScope::UnfundedPortableBeforeFirstPoll
        && (!recover || fault.is_some() || horizon_polls.is_some())
    {
        return Err("COMPOSED_JOINT_UNFUNDED_PORTABLE_SCOPE".into());
    }
    if !matches!(initial_polls, 2 | 30) {
        return Err("COMPOSED_JOINT_UNDECLARED_FINANCIAL_START_PROFILE".into());
    }
    let financial_offset = (initial_polls - 2) * 30;
    let native_height_offset = financial_offset / 15;
    let financial_start_profile = if scope == OriginalJointScope::UnfundedPortableBeforeFirstPoll {
        json!({"scope":"independent unfunded original Joint portable restoration before first scheduled poll",
            "financial_start":"NOT_REQUESTED","scheduled_polls":0,"scheduled_role_watches":0,
            "capture_native_height":1,"original_t0_preserved":true,"original_accepted_basis_preserved":true})
    } else {
        json!({
            "initial_scheduled_polls":initial_polls,
            "initial_role_watches":initial_polls*2,
            "first_financial_raw_offset":83+financial_offset,
            "first_financial_common_upper_offset":88+financial_offset,
            "pre_dispatch_native_height":5+native_height_offset,
            "seal_native_height":6+native_height_offset,
            "fund_native_height":7+native_height_offset,
            "original_t0_preserved":true,"original_accepted_basis_preserved":true,
            "scope":"prospectively declared finite financial-start cadence; all due initial polls retained; no 48-hour completion claim"
        })
    };
    let (chain, mut wallets) = fresh_with_background_profile(&root, t0, true)?;
    lifecycle.initialize(&chain, &evm)?;
    let secret = lifecycle.secret()?;
    let quote = agreement_with_identity(
        &chain,
        &evm,
        t0,
        &secret,
        Some((
            lifecycle.identity_signing_key(Role::CecContributor),
            lifecycle.identity_signing_key(Role::ExternalContributor),
            lifecycle.nonce(),
        )),
    )?;
    lifecycle.persist_quote(&quote)?;
    let salt = lifecycle.salt()?;
    let lock = chain
        .borrow()
        .prepare_lock(&mut wallets[0], &quote, &salt)?;
    let branches = branches(&chain, lock)?;
    for role in [Role::CecContributor, Role::ExternalContributor] {
        cec_lab::write_new(
            &chain.borrow().role(role).root.join("swap-lock.bin"),
            &branches.lock,
        )?;
    }
    drop(wallets);
    let mut joint = JointRoles::start(&chain, t0)?;
    set_clock(joint.upper_now()?);
    let mut a = JointRoleOwner(Some(create_role_with_native(
        &chain,
        &evm,
        &quote,
        Role::CecContributor,
        Some(secret),
        &salt,
        &branches,
        super::public_composed_joint::clock,
        |budget| {
            Ok(ComposedNative::Joint(joint.attach_role(
                &quote,
                Role::CecContributor,
                &branches.lock,
                &salt,
                budget.clone(),
            )?))
        },
    )?));
    let mut b = JointRoleOwner(Some(create_role_with_native(
        &chain,
        &evm,
        &quote,
        Role::ExternalContributor,
        None,
        &salt,
        &branches,
        super::public_composed_joint::clock,
        |budget| {
            Ok(ComposedNative::Joint(joint.attach_role(
                &quote,
                Role::ExternalContributor,
                &branches.lock,
                &salt,
                budget.clone(),
            )?))
        },
    )?));
    require_joint_preflight_no_native_financial_requests(&joint)?;
    let initial_basis = [
        a.engine.public_projection_basis(a.swap)?,
        b.engine.public_projection_basis(b.swap)?,
    ];
    let initial_balances = [
        evm.balance(evm.role_address(Role::CecContributor))
            .local()?,
        evm.balance(evm.role_address(Role::ExternalContributor))
            .local()?,
    ];
    save(
        &root.join("initial-preflight.json"),
        &json!({"sources":source_binding()?,"prospective_workload_profile":"ordinary16_h122_plus720i","financial_start_profile":financial_start_profile,"declared_background_payment_heights":chain.borrow().background_payment_heights(),"original_projection_bases":initial_basis,"declaration":declared_usage(),"joint":joint.measurement()?,"role_a":a.evidence()?,"role_b":b.evidence()?,"full_48h":"NOT_RUN"}),
    )?;
    for (role, name) in [(&a, "A"), (&b, "B")] {
        let paths = chain.borrow().role(role.engine.role(role.swap)?).clone();
        let manifest = initial_role_manifest(
            &role.root,
            &role.budget,
            &root.join(format!("initial-manifest-{name}")),
            chain.borrow().visible_height,
            &[paths.history, paths.pages, paths.genesis],
        )?;
        save(
            &root.join(format!("initial-manifest-{name}.json")),
            &manifest,
        )?;
    }
    if scope == OriginalJointScope::UnfundedPortableBeforeFirstPoll {
        return original_joint_unfunded_portable(
            &root,
            &lifecycle,
            &chain,
            &evm,
            joint,
            a,
            b,
            initial_basis,
            t0,
            started,
        );
    }
    let mut timeline = QualificationTimeline::new(t0);
    let result = (|| -> Result<Value> {
        for _ in 0..initial_polls {
            joint_watch(&chain, &joint, &evm, &mut timeline, &mut a, &mut b, true)?;
        }
        require_joint_preflight_no_native_financial_requests(&joint)?;
        let (admitted_a, projection_a) = joint_policy_projection_report(&a, clock())?;
        let (admitted_b, projection_b) = joint_policy_projection_report(&b, clock())?;
        let (pre_financial_height, pre_financial_seconds) = {
            let native = chain.borrow();
            (native.visible_height, native.safety_seconds)
        };
        save(
            &root.join("pre-financial-guard.json"),
            &json!({
                "financial_start_profile":financial_start_profile,
                "actual_native_height":pre_financial_height,
                "actual_native_consensus_seconds":pre_financial_seconds,
                "actual_cadence":joint_actual_cadence(&timeline)?,
                "actual_native_financial_http_requests":joint.financial_requests(),
                "role_a":projection_a,"role_b":projection_b,
                "planning_stress_estimate":{"report_sha256":"07cf05b88e10c13feec58c653cf826b5ef56faef7b9b85c358c676500295e937",
                    "raw900_native_bytes":2796609363u64,"raw900_files":506508u64,
                    "status":"CONDITIONAL_MEASURED_INPUT_ESTIMATE_NOT_JOINT_UPPER_BOUND"},
                "filesystem":joint_filesystem_capacity(&root)?,
                "postfinancial_joint_growth":"UNKNOWN_UNTIL_ACTUAL_STAGE_MEASUREMENT",
                "full_48h":"NOT_RUN"
            }),
        )?;
        if !admitted_a || !admitted_b {
            return Err(staged_error(
                "COMPOSED_JOINT_POLICY_PROJECTION_REFUSED",
                cec_swap_core::Error::Limit.into(),
            ));
        }
        assert_eq!(pre_financial_height, 5 + native_height_offset);
        assert_eq!(pre_financial_seconds, t0 + initial_polls * 30);
        // Mint the genuine original funding loan at this declared raw instant.
        // Its selected worker retains the clock while the next two genuine
        // signed native checkpoints execute, after every declared initial poll.
        joint.advance_to(t0 + 83 + financial_offset)?;
        set_clock(joint.upper_now()?);
        // Keep the independently scanned ETH head fresh. Mining an extra
        // unscanned ancillary header here would turn it Unknown.
        a.reconcile()?;
        let funding_observation = a.engine.public_observation(a.swap)?;
        if !funding_observation.scan_coverage.complete
            || !funding_observation.eth.as_ref().is_some_and(|e| {
                matches!(e.latest_state, LegState::Unfunded)
                    && matches!(e.finalized_state, LegState::Unfunded)
            })
        {
            return Err("COMPOSED_JOINT_FUNDING_RECONCILIATION_NOT_READY".into());
        }
        let funding_refusals = joint.first_refusals(Role::CecContributor)?;
        joint.set_paused(Role::CecContributor, false)?;
        let cec_fund = a
            .execute(&evm, Action::FundCec)
            .map_err(|e| staged_error("COMPOSED_JOINT_REAL_NATIVE_FUND", e))?;
        joint
            .await_native_height(
                &chain,
                7 + native_height_offset,
                Role::CecContributor,
                &funding_refusals,
            )
            .map_err(|e| staged_error("COMPOSED_JOINT_NATIVE_FUND_INCLUSION", e))?;
        assert_eq!(chain.borrow().safety_seconds, t0 + 90 + financial_offset);
        joint_watch(&chain, &joint, &evm, &mut timeline, &mut a, &mut b, true)?;
        save(
            &root.join("native-fund-stage.json"),
            &json!({
            "stage":"actual Seal and Fund signed inclusion; original Joint scans and next due watch complete",
            "original_projection_bases":initial_basis,"role_a":a.evidence()?,"role_b":b.evidence()?,
            "actor_first_refusals_a":joint.first_refusals(Role::CecContributor)?,
            "actor_first_refusals_b":joint.first_refusals(Role::ExternalContributor)?,
            "actual_cadence":joint_actual_cadence(&timeline)?,
            "full_48h":"NOT_RUN"}),
        )?;
        let funding_intent = *Secret::generate()?.as_bytes();
        let (restart, eth_fund) = if let Some(point) = fault {
            interrupt_and_restart_original_joint(
                &root,
                &chain,
                &mut joint,
                &evm,
                &quote,
                &salt,
                &branches,
                &mut timeline,
                &mut a,
                &mut b,
                point,
                funding_intent,
            )?
        } else {
            (
                Value::Null,
                b.execute_intent(&evm, Action::FundExternal, funding_intent)
                    .map_err(|e| staged_error("COMPOSED_JOINT_REAL_ETH_FUND", e))?,
            )
        };
        if fault != Some(FaultPoint::BeforeFinalReceipt) {
            joint_watch(&chain, &joint, &evm, &mut timeline, &mut a, &mut b, true)?;
        }
        a.reconcile()?;
        b.reconcile()?;
        let claim = a
            .execute(&evm, Action::ClaimExternal)
            .map_err(|e| staged_error("COMPOSED_JOINT_REAL_ETH_CLAIM", e))?;
        joint_watch(&chain, &joint, &evm, &mut timeline, &mut a, &mut b, true)?;
        a.reconcile()?;
        b.reconcile()?;
        // Pause can leave the genuine protective preparation unacknowledged.
        // Resume and reissue its exact original intent through the maintained
        // engine, rather than treating preparation membership as queue proof.
        let retained_claim = b
            .engine
            .public_operations(b.swap)?
            .into_iter()
            .find(|op| op.action == Action::ClaimCec)
            .map(|op| op.intent);
        joint.advance_to(t0 + 160 + financial_offset)?;
        set_clock(joint.upper_now()?);
        let claim_refusals = joint.first_refusals(Role::ExternalContributor)?;
        joint.set_paused(Role::ExternalContributor, false)?;
        let native_claim = if let Some(intent) = retained_claim {
            b.execute_intent(&evm, Action::ClaimCec, intent)
        } else {
            b.execute(&evm, Action::ClaimCec)
        }
        .map_err(|e| staged_error("COMPOSED_JOINT_REAL_NATIVE_CLAIM", e))?;
        joint
            .await_native_height(
                &chain,
                12 + native_height_offset,
                Role::ExternalContributor,
                &claim_refusals,
            )
            .map_err(|e| staged_error("COMPOSED_JOINT_NATIVE_CLAIM_INCLUSION", e))?;
        joint_watch(&chain, &joint, &evm, &mut timeline, &mut a, &mut b, true)?;
        a.reconcile()?;
        b.reconcile()?;
        save(
            &root.join("native-claim-stage.json"),
            &json!({
            "stage":"actual native Claim signed inclusion; original Joint scans and next due watch complete",
            "original_projection_bases":initial_basis,"role_a":a.evidence()?,"role_b":b.evidence()?,
            "actor_first_refusals_a":joint.first_refusals(Role::CecContributor)?,
            "actor_first_refusals_b":joint.first_refusals(Role::ExternalContributor)?,
            "actual_cadence":joint_actual_cadence(&timeline)?,
            "full_48h":"NOT_RUN"}),
        )?;
        assert!(
            b.engine
                .public_observation(b.swap)?
                .cec_verified
                .is_some_and(|e| e.recipient_spendable)
        );
        assert!(
            a.adapter
                .native
                .recipient_spendability(&quote.terms)
                .is_err()
        );
        let original_snapshot = b.adapter.native.recipient_spendability(&quote.terms)?;
        assert!(
            b.adapter
                .native
                .accept_recipient_spendability(&quote.terms, &original_snapshot)
                .is_err()
        );
        let mut wrong = quote.terms.clone();
        wrong.nonce[0] ^= 1;
        assert!(
            a.adapter
                .native
                .accept_recipient_spendability(&wrong, &original_snapshot)
                .is_err()
        );
        let old_capture = original_snapshot.captured_at();
        let original_cursor = a
            .engine
            .public_observation(a.swap)?
            .cec_verified
            .ok_or("COMPOSED_JOINT_RECIPIENT_CURSOR")?
            .cursor;
        // Retain the same signed cursor for the age negative, and execute the
        // actual due watch at raw210. No native head or clock is rewound.
        joint_watch(&chain, &joint, &evm, &mut timeline, &mut a, &mut b, false)?;
        joint.advance_to(t0 + 211 + financial_offset)?;
        set_clock(joint.upper_now()?);
        evm.mine_at(clock()).local()?;
        assert!(
            a.adapter
                .native
                .accept_recipient_spendability(&quote.terms, &original_snapshot)
                .is_err()
        );
        a.reconcile()?;
        let old_observation = a
            .engine
            .public_observation(a.swap)?
            .cec_verified
            .ok_or("COMPOSED_JOINT_AGE_NEGATIVE_NATIVE_EVIDENCE")?;
        assert_eq!(old_observation.cursor, original_cursor);
        assert!(!old_observation.recipient_spendable);
        let same_cursor_fresh_snapshot = b.adapter.native.recipient_spendability(&quote.terms)?;
        assert!(same_cursor_fresh_snapshot.captured_at() > old_capture);
        // Authenticate the next genuine empty signed prefix under the same
        // clock. The retained old-head capability must not cross this cursor.
        advance_native_timeline(&chain, t0 + 210 + financial_offset)?;
        let changed_height = chain.borrow().visible_height;
        joint.sync(changed_height)?;
        assert!(
            a.adapter
                .native
                .accept_recipient_spendability(&quote.terms, &same_cursor_fresh_snapshot)
                .is_err()
        );
        a.reconcile()?;
        let changed_observation = a
            .engine
            .public_observation(a.swap)?
            .cec_verified
            .ok_or("COMPOSED_JOINT_CURSOR_NEGATIVE_NATIVE_EVIDENCE")?;
        assert!(changed_observation.cursor.height > original_cursor.height);
        assert!(!changed_observation.recipient_spendable);
        let fresh_snapshot = b.adapter.native.recipient_spendability(&quote.terms)?;
        a.adapter
            .native
            .accept_recipient_spendability(&quote.terms, &fresh_snapshot)?;
        a.reconcile()?;
        // Protective withdrawal may already have executed in the real watch.
        // Use that retained account effect rather than fabricating a new nonce.
        let withdrawal_observation = a.engine.public_observation(a.swap)?;
        let fresh_withdrawal = withdrawal_observation.eth.as_ref().is_some_and(|e| {
            matches!(
                e.latest_state,
                LegState::WithdrawalCredit {
                    withdrawal: WithdrawalState::Unpaid | WithdrawalState::Failed { .. },
                    ..
                }
            )
        });
        if fresh_withdrawal {
            a.execute(
                &evm,
                Action::WithdrawExternal {
                    destination: evm.role_address(Role::CecContributor),
                },
            )?;
        }
        joint_watch(&chain, &joint, &evm, &mut timeline, &mut a, &mut b, true)?;
        a.reconcile()?;
        b.reconcile()?;
        for role in [&a, &b] {
            assert_eq!(role.engine.status(role.swap)?.workflow, Workflow::Completed);
            let observation = role.engine.public_observation(role.swap)?;
            assert!(observation.scan_coverage.complete);
            assert!(
                observation
                    .eth
                    .is_some_and(|e| e.canonical_payment && e.unresolved_obligations == 0)
            );
        }
        let (gas_a, receipts_a) = joint_role_gas(&evm, &a)?;
        let (gas_b, receipts_b) = joint_role_gas(&evm, &b)?;
        let balances = [
            evm.balance(evm.role_address(Role::CecContributor))
                .local()?,
            evm.balance(evm.role_address(Role::ExternalContributor))
                .local()?,
        ];
        assert_eq!(
            balances[0]
                .checked_add(gas_a)
                .ok_or("COMPOSED_BALANCE_OVERFLOW")?,
            initial_balances[0] + quote.terms.external_gross
        );
        assert_eq!(
            balances[1]
                .checked_add(gas_b)
                .ok_or("COMPOSED_BALANCE_OVERFLOW")?
                + quote.terms.external_gross,
            initial_balances[1]
        );
        // Retain the already verified financial facts before any later horizon
        // or recipient-payment storage guard can refuse. This harness record
        // is outside the candidate role roots and grants no further authority.
        save(
            &root.join("pre-recipient-financial-checkpoint.json"),
            &json!({
                "schema":"cec-eth-public-original-joint-financial-checkpoint-v1.1",
                "stage":"VERIFIED_PRE_RECIPIENT_FINANCIAL_CHECKPOINT",
                "scope":"actual native funding and claim, cooperating recipient spendability, completed workflows and canonical ETH payment accounting; recipient ordinary99 and final retention acceptance remain pending",
                "overall_acceptance":"PENDING_NOT_A_COMPLETE_FLOW_PASS",
                "recipient_ordinary_payment":"NOT_RUN_AT_THIS_CHECKPOINT",
                "remaining_declared_horizon_polls":"NOT_RUN_AT_THIS_CHECKPOINT",
                "portable_recovery":"NOT_RUN_AT_THIS_CHECKPOINT",
                "full_48h":"NOT_RUN_AT_THIS_CHECKPOINT",
                "sources":source_binding()?,
                "financial_start_profile":financial_start_profile,
                "original_projection_bases":initial_basis,
                "actual_cadence":joint_actual_cadence(&timeline)?,
                "current_common_upper":joint.upper_now()?,
                "actual_native_height":chain.borrow().visible_height,
                "actual_native_financial_http_requests":joint.financial_requests(),
                "cec_funding":hex::encode(&cec_fund.locator),
                "eth_funding":hex::encode(&eth_fund.locator),
                "eth_claim":hex::encode(&claim.locator),
                "native_claim":hex::encode(&native_claim.locator),
                "both_workflows_completed":true,
                "both_public_scans_complete":true,
                "canonical_eth_payment_without_unresolved_obligations":true,
                "recipient_owned_native_spendability_and_opaque_handoff_verified":true,
                "balances_before":initial_balances.map(|v|v.to_string()),
                "balances_after":balances.map(|v|v.to_string()),
                "gas_charged":[gas_a.to_string(),gas_b.to_string()],
                "actual_balance_equations_verified":true,
                "role_a_receipts":&receipts_a,"role_b_receipts":&receipts_b,
                "receipt_scope":"existing whitelist excludes logs and transaction input",
                "gas_estimate_measurement":{"role_a":gas_estimate_measurement(&a)?,"role_b":gas_estimate_measurement(&b)?},
                "role_budgets":[
                    {"usage":a.budget.usage()?,"forecast":a.budget.forecast()?,"head":a.budget.head()?},
                    {"usage":b.budget.usage()?,"forecast":b.budget.forecast()?,"head":b.budget.head()?}
                ]
            }),
        )?;
        let horizon = if let Some(polls) = horizon_polls {
            complete_original_joint_success_horizon(
                &root,
                &chain,
                &joint,
                &evm,
                &mut timeline,
                &mut a,
                &mut b,
                polls,
            )?
        } else {
            Value::Null
        };
        // Ordinary payment uses the recipient's actual original WalletV2 and
        // retained same-ID Prepare/Release bytes. B had zero genesis funds.
        if horizon_polls.is_none() {
            joint.advance_to(t0 + 250 + financial_offset)?;
            set_clock(joint.upper_now()?);
            evm.mine_at(clock()).local()?;
        } else {
            chain.borrow_mut().resume_live_visibility()?;
        }
        let client_root = b.root.join("actor/recipient-payment-client");
        let client = open_budgeted_runtime_client(
            joint.socket(Role::ExternalContributor),
            &client_root,
            &b.budget,
        )
        .map_err(|e| staged_error("COMPOSED_JOINT_ORDINARY_CLIENT_OPEN", e))?;
        register_immutable_client_metadata(&b.budget, &client_root.join("context.json"))
            .map_err(|e| staged_error("COMPOSED_JOINT_ORDINARY_CONTEXT_VERIFY", e))?;
        let address = chain
            .borrow()
            .role(Role::ExternalContributor)
            .address
            .clone();
        joint.set_paused(Role::ExternalContributor, false)?;
        let prepared = client
            .prepare_send(address, 99)
            .map_err(|e| staged_error("COMPOSED_JOINT_ORDINARY_PREPARE_RETAIN", Box::new(e)))?;
        register_immutable_client_metadata(&b.budget, &client.request_file(&prepared)?)
            .map_err(|e| staged_error("COMPOSED_JOINT_ORDINARY_PREPARE_REGISTRATION", e))?;
        let preparation = client
            .deliver_once(&prepared)
            .map_err(|e| staged_error("COMPOSED_JOINT_ORDINARY_PREPARE_DELIVERY", Box::new(e)))?;
        register_completed_client_delivery(&b.budget, &client, &client_root, &prepared)
            .map_err(|e| staged_error("COMPOSED_JOINT_ORDINARY_PREPARE_IMMUTABLE_CAPTURE", e))?;
        assert!(matches!(
            preparation.status,
            ResponseStatus::Accepted | ResponseStatus::Deferred | ResponseStatus::Observed
        ));
        let held = client
            .wait_prepared(
                &prepared,
                QueryBudget {
                    timeout: Duration::from_secs(180),
                    interval: Duration::from_millis(50),
                    max_queries: 3600,
                },
            )
            .map_err(|e| {
                staged_error("COMPOSED_JOINT_ORDINARY_PREPARED_PROOF_WAIT", Box::new(e))
            })?;
        let tx: Hash = hex::decode(
            held.transaction_id_hex
                .as_ref()
                .ok_or("COMPOSED_JOINT_ORDINARY_PREPARED_TX")?,
        )?
        .try_into()
        .map_err(|_| "COMPOSED_JOINT_ORDINARY_TX_LENGTH")?;
        assert!(
            b.adapter
                .native
                .recipient_spendability(&quote.terms)
                .is_err()
        );
        let released = client
            .release_prepared(
                prepared
                    .command_id()
                    .ok_or("COMPOSED_JOINT_ORIGINAL_ORDINARY_ID")?,
            )
            .map_err(|e| staged_error("COMPOSED_JOINT_ORDINARY_RELEASE_RETAIN", Box::new(e)))?;
        register_immutable_client_metadata(&b.budget, &client.request_file(&released)?)
            .map_err(|e| staged_error("COMPOSED_JOINT_ORDINARY_RELEASE_REGISTRATION", e))?;
        let target = chain.borrow().visible_height + 1;
        let ordinary_refusals = joint.first_refusals(Role::ExternalContributor)?;
        client
            .deliver_once(&released)
            .map_err(|e| staged_error("COMPOSED_JOINT_ORDINARY_RELEASE_DELIVERY", Box::new(e)))?;
        register_completed_client_delivery(&b.budget, &client, &client_root, &released)
            .map_err(|e| staged_error("COMPOSED_JOINT_ORDINARY_RELEASE_IMMUTABLE_CAPTURE", e))?;
        joint
            .await_native_height(
                &chain,
                target,
                Role::ExternalContributor,
                &ordinary_refusals,
            )
            .map_err(|e| staged_error("COMPOSED_JOINT_RECIPIENT_PAYMENT_INCLUSION", e))?;
        if let Some(polls) = horizon_polls {
            let elapsed = if polls <= 5400 {
                polls * 30
            } else {
                162000 + (polls - 5400) * 5
            };
            let native = chain.borrow();
            assert_eq!(native.visible_height, 1 + elapsed / 15);
            assert_eq!(native.ledger.height(), native.visible_height);
            assert_eq!(native.safety_seconds, t0 + elapsed);
        }
        let final_upper = joint.upper_now()?;
        let final_native_height = chain.borrow().visible_height;
        let final_eth_timestamp = evm.now().local()?;
        let final_http_requests = joint.financial_requests();
        let final_submissions = evm.submissions().local()?;
        let final_followup = timeline.receipt_followups.len();
        timeline.receipt_followups.push(json!({"kind":"final_recipient_current_head_foreground",
            "common_upper":final_upper,"native_height":final_native_height,"eth_timestamp":final_eth_timestamp,
            "attempted_role_observations":0,"completed_role_observations":0,
            "extra_scheduled_rounds":0,"extra_due_monitor_ticks":0,
            "mine_native_advance_or_clock_update":false}));
        for (index, runtime) in [&mut *a, &mut *b].into_iter().enumerate() {
            timeline.receipt_followups[final_followup]["attempted_role_observations"] =
                json!(index + 1);
            runtime.reconcile().map_err(|e| {
                staged_error(
                    if index == 0 {
                        "COMPOSED_JOINT_FINAL_CURRENT_HEAD_OBSERVATION_A"
                    } else {
                        "COMPOSED_JOINT_FINAL_CURRENT_HEAD_OBSERVATION_B"
                    },
                    e,
                )
            })?;
            timeline.receipt_followups[final_followup]["completed_role_observations"] =
                json!(index + 1);
            assert_eq!(
                runtime
                    .engine
                    .public_observation(runtime.swap)?
                    .cec_verified
                    .ok_or(cec_swap_core::Error::Observation)?
                    .cursor
                    .height,
                final_native_height
            );
            assert_eq!(
                runtime.engine.status(runtime.swap)?.workflow,
                Workflow::Completed
            );
        }
        assert_eq!(joint.upper_now()?, final_upper);
        assert_eq!(evm.now().local()?, final_eth_timestamp);
        assert_eq!(chain.borrow().visible_height, final_native_height);
        assert_eq!(joint.financial_requests(), final_http_requests);
        assert_eq!(evm.submissions().local()?, final_submissions);
        assert_eq!(a.engine.public_projection_basis(a.swap)?, initial_basis[0]);
        assert_eq!(b.engine.public_projection_basis(b.swap)?, initial_basis[1]);
        save(
            &root.join("final-recipient-current-head-observations.json"),
            &json!({
            "actual_cadence":joint_actual_cadence(&timeline)?,"role_a":a.evidence()?,"role_b":b.evidence()?,
            "original_projection_bases_unchanged":true,"current_head_and_clock_unchanged":true}),
        )?;
        // Check every retained client path after completion. This verifies all
        // seven original immutable records without a second debit.
        let mut client_files = fs::read_dir(&client_root)?
            .map(|entry| entry.map(|entry| entry.path()))
            .collect::<std::io::Result<Vec<_>>>()?;
        client_files.sort();
        if client_files.len() != 7 {
            return Err(cec_swap_core::Error::Observation.into());
        }
        for path in &client_files {
            register_immutable_client_metadata(&b.budget, path)
                .map_err(|e| staged_error("COMPOSED_JOINT_ORDINARY_FINAL_IMMUTABLE_CAPTURE", e))?;
        }
        let lock_id = {
            let native = chain.borrow();
            *native
                .crypto
                .verify_swap_lock(
                    &branches.lock,
                    &native.ledger.payment_context(),
                    &native.ledger.genesis_hash(),
                    native.ledger.accepted_roots(),
                )?
                .lock_id()
        };
        let provenance = joint_actor(&b.adapter.native)?.released_note_provenance(
            lock_id,
            NativeBranch::Claim,
            tx,
        )?;
        assert_eq!(provenance.consumed_by_ordinary_tx, 1);
        assert!(provenance.ordinary_included);
        assert!(
            b.adapter
                .native
                .recipient_spendability(&quote.terms)
                .is_err()
        );
        let census_a = refresh_joint_role_census(&mut a, WriteClass::Routine)
            .map_err(|e| staged_error("COMPOSED_JOINT_FINAL_RECIPIENT_CENSUS_A", e))?;
        let census_b = refresh_joint_role_census(&mut b, WriteClass::Routine)
            .map_err(|e| staged_error("COMPOSED_JOINT_FINAL_RECIPIENT_CENSUS_B", e))?;
        let census = json!({"role_a":census_a,"role_b":census_b});
        let financial = json!({"cec_funding":hex::encode(cec_fund.locator),"eth_funding":hex::encode(eth_fund.locator),"eth_claim":hex::encode(claim.locator),"native_claim":hex::encode(native_claim.locator),"native_claim_reused_protective_intent":retained_claim.is_some(),"restart":restart,"horizon":horizon,"recipient_ordinary_payment":hex::encode(tx),"released_note_provenance":{"lock_id":hex::encode(provenance.lock_id),"ordinary_txid":hex::encode(provenance.ordinary_txid),"owned_outputs":provenance.owned_outputs,"spendable_outputs":provenance.spendable_outputs,"consumed_by_ordinary_tx":provenance.consumed_by_ordinary_tx,"ordinary_included":provenance.ordinary_included,"release_height":provenance.release_height,"release_index":provenance.release_index,"release_first_position":provenance.release_first_position,"checkpoint":provenance.checkpoint},"recipient_handoff":{"original_captured_at":old_capture,"fresh_captured_at":fresh_snapshot.captured_at(),"same_cursor_age_refused":true,"changed_protected_cursor_refused":true,"wrong_agreement_refused":true,"wrong_role_refused":true,"pending_and_spent_capture_refused":true},"balances_before":initial_balances.map(|v|v.to_string()),"balances_after":balances.map(|v|v.to_string()),"gas_charged":[gas_a.to_string(),gas_b.to_string()],"role_a_receipts":receipts_a,"role_b_receipts":receipts_b,"role_a_signed_history":public_history(&a)?,"role_b_signed_history":public_history(&b)?,"gas_estimate_measurement":{"role_a":gas_estimate_measurement(&a)?,"role_b":gas_estimate_measurement(&b)?},"actual_final_native_census":census,"actual_original_retention_snapshot":original_retention_snapshots(&chain),"role_a":a.evidence()?,"role_b":b.evidence()?,"joint":joint.measurement()?,"final_role_budgets":[{"usage":a.budget.usage()?,"forecast":a.budget.forecast()?,"head":a.budget.head()?},{"usage":b.budget.usage()?,"forecast":b.budget.forecast()?,"head":b.budget.head()?}]});
        save(&root.join("completed-financial-path.json"), &financial)?;
        Ok(financial)
    })();
    let financial = match result {
        Ok(value) => value,
        Err(error) => {
            save(
                &root.join("measurement.json"),
                &json!({"result":"FAIL_ORIGINAL_JOINT_FINANCIAL","fixed_error":staged_error("COMPOSED_JOINT_FINANCIAL",error).to_string(),"financial_start_profile":financial_start_profile,"sources":source_binding()?,"original_projection_bases":initial_basis,"role_a":a.evidence().ok(),"role_b":b.evidence().ok(),"joint":joint.measurement().ok(),"actual_original_retention_snapshot":original_retention_snapshots(&chain),"actual_cadence":joint_actual_cadence(&timeline)?,"full_48h":"NOT_RUN","elapsed_ms":started.elapsed().as_millis()}),
            )?;
            return Err("COMPOSED_ORIGINAL_JOINT_FINANCIAL_FAILED".into());
        }
    };
    joint.stop()?;
    let stopped_accounting = json!({
        "role_a":stopped_joint_role_accounting(&joint,&chain,&a)
            .map_err(|e|staged_error("COMPOSED_JOINT_STOPPED_ACCOUNTING_A",e))?,
        "role_b":stopped_joint_role_accounting(&joint,&chain,&b)
            .map_err(|e|staged_error("COMPOSED_JOINT_STOPPED_ACCOUNTING_B",e))?,
        "scope":"actual final stopped original retention; preceding live financial census remains separately preserved"
    });
    save(
        &root.join("stopped-original-role-accounting.json"),
        &stopped_accounting,
    )?;
    // Preserve the original-only point before recovery joins any disjoint
    // export, preserved-source, extraction or restored scopes. Keep the same
    // event accumulators alive throughout the optional portable lifecycle.
    let original_retention = {
        let native = chain.borrow();
        [
            native.verify_role_retention(Role::CecContributor)?,
            native.verify_role_retention(Role::ExternalContributor)?,
        ]
    };
    drop(a);
    drop(b);
    drop(joint);
    let recovery = if recover {
        portable_recovery(&lifecycle, &chain, &root)?
    } else {
        Value::Null
    };
    let combined_retention = chain.borrow_mut().finish_role_retention()?;
    save(
        &root.join("measurement.json"),
        &json!({"schema":"cec-eth-public-original-joint-financial-v1.1","result":if horizon_polls==Some(7560) {"PASS_LOCAL_ORIGINAL_JOINT_SIMPLE_SUCCESS_48H"} else if horizon_polls.is_some() {"PASS_BOUNDED_ORIGINAL_JOINT_GROWTH_PRECHECK"} else {"PASS_LOCAL_ORIGINAL_JOINT_SUCCESS"},"sources":source_binding()?,"prospective_workload_profile":"ordinary16_h122_plus720i","financial_start_profile":financial_start_profile,"original_projection_bases":initial_basis,"financial":financial,"stopped_original_role_accounting":stopped_accounting,"observed_original_role_retention_measurements":original_retention,"source_bound_historical_publisher_audit":"PENDING_NOT_PROVED_BY_FINAL_CENSUS","observed_same_event_combined_role_retention_measurements":combined_retention,"combined_retention_scope":if recover {"same per-role event accumulator across original root and sealed current-host authority pair, preserved-source and joined portable export/extraction/restored/diagnostic named-file scopes"} else {"original role root and exact sealed current-host authority pair only; portable recovery NOT_RUN"},"logical_file_lengths_are_st_blocks":false,"portable_recovery_exhaustive_physical_peak":"UNKNOWN_PENDING_COMPLETE_PUBLISHER_AUDIT","portable_recovery":recovery,"actual_cadence":joint_actual_cadence(&timeline)?,"full_48h":if horizon_polls==Some(7560) {"PASS_SIMPLE_SUCCESS_VARIANT_ONLY"} else {"NOT_RUN"},"maximum_history":"NOT_RUN_SEPARATE_OPEN_REQUIREMENT","scope":"same original Joint actors before admission; synthetic Sepolia identity/finality over owned loopback real EVM and genuine native monetary execution","elapsed_ms":started.elapsed().as_millis()}),
    )?;
    Ok(())
}
#[test]
#[ignore = "independent fresh original Joint h1 unfunded BOTH-role portable restore before first horizon poll; no combined financial qualification"]
fn original_joint_unfunded_h1_both_role_portable_restoration() -> Result<()> {
    original_joint_run(
        "joint-unfunded-h1-both-role-portable",
        true,
        2,
        None,
        None,
        OriginalJointScope::UnfundedPortableBeforeFirstPoll,
    )
}
#[test]
#[ignore = "fresh original Joint actors from admission, real ETH/native payout and recipient ordinary99"]
fn original_joint_l01_success_and_recipient_spend() -> Result<()> {
    original_joint_success("joint-l01-success", false, 2)
}
#[test]
#[ignore = "same original Joint monetary roles followed by maintained both-role portable Bundle restore"]
fn original_joint_l23_success_and_portable_recovery() -> Result<()> {
    original_joint_success("joint-l23-success-recovery", true, 2)
}
#[test]
#[ignore = "NEW prospective 30 initial polls/15min; genuine original Joint short financial growth measurement"]
fn original_joint_l01_15min_success_and_recipient_spend() -> Result<()> {
    original_joint_success("joint-l01-15min-success", false, 30)
}
#[test]
#[ignore = "NEW prospective 30 initial polls/15min Joint financial path and maintained both-role Bundle restore"]
fn original_joint_l23_15min_success_and_portable_recovery() -> Result<()> {
    original_joint_success("joint-l23-15min-success-recovery", true, 30)
}
#[test]
#[ignore = "bounded SAME original Joint success cadence through W122 and final native125; no full48h claim"]
fn precheck_original_joint_success_growth_through_first_background_payment() -> Result<()> {
    original_joint_success_with_workload(
        "precheck-joint-success-native125",
        false,
        30,
        None,
        Some(62),
    )
}
#[test]
#[ignore = "full original Joint simple success:7560polls/15120watches/11520new native heights/16W; maximum history separate"]
fn original_joint_l22_success_48h_and_final_recipient_spend() -> Result<()> {
    original_joint_success_with_workload("joint-l22-success-48h", false, 30, None, Some(7560))
}
#[test]
#[ignore = "same original Joint48h success followed by BOTH original-role portable Bundle restoration"]
fn original_joint_l22_success_48h_and_both_role_portable_recovery() -> Result<()> {
    original_joint_success_with_workload(
        "joint-l22-success-48h-recovery",
        true,
        30,
        None,
        Some(7560),
    )
}

#[test]
#[ignore = "original Joint L16: durable unsigned ETH plan, both native/public roles reopen, full monetary completion"]
fn original_joint_l16_before_sign_full_role_restart() -> Result<()> {
    original_joint_success_with_fault(
        "joint-l16-before-sign",
        false,
        30,
        Some(FaultPoint::BeforeSign),
    )
}
#[test]
#[ignore = "original Joint L16: durable signed ETH plan before body, both native/public roles reopen"]
fn original_joint_l16_signed_before_body_full_role_restart() -> Result<()> {
    original_joint_success_with_fault(
        "joint-l16-signed-before-body",
        false,
        30,
        Some(FaultPoint::SignedBeforeBody),
    )
}
#[test]
#[ignore = "original Joint L16: real ETH broadcast before ACK, both native/public roles reopen"]
fn original_joint_l16_after_broadcast_full_role_restart() -> Result<()> {
    original_joint_success_with_fault(
        "joint-l16-after-broadcast",
        false,
        30,
        Some(FaultPoint::AfterBroadcast),
    )
}
#[test]
#[ignore = "original Joint L16: maintained monitor verifies final receipt before persistence, both roles reopen"]
fn original_joint_l16_before_final_receipt_full_role_restart() -> Result<()> {
    original_joint_success_with_fault(
        "joint-l16-before-final-receipt",
        false,
        30,
        Some(FaultPoint::BeforeFinalReceipt),
    )
}
#[test]
#[ignore = "original Joint L16: durable adapter ACK before engine ACK, both native/public roles reopen"]
fn original_joint_l16_before_engine_ack_full_role_restart() -> Result<()> {
    original_joint_success_with_fault(
        "joint-l16-before-engine-ack",
        false,
        30,
        Some(FaultPoint::BeforeEngineAck),
    )
}

fn original_joint_early_preflight(label: &str, delayed_background: bool) -> Result<()> {
    let started = Instant::now();
    let root = output(label)?;
    let mut lifecycle = Lifecycle::fresh()?;
    let evm = LocalEvm::spawn_with_keys(1_800_000_000, lifecycle.evm_keys()?).local()?;
    let t0 = evm.now().local()?;
    set_clock(t0);
    let (chain, mut wallets) = fresh_with_background_profile(&root, t0, delayed_background)?;
    lifecycle.initialize(&chain, &evm)?;
    let secret = lifecycle.secret()?;
    let quote = agreement_with_identity(
        &chain,
        &evm,
        t0,
        &secret,
        Some((
            lifecycle.identity_signing_key(Role::CecContributor),
            lifecycle.identity_signing_key(Role::ExternalContributor),
            lifecycle.nonce(),
        )),
    )?;
    lifecycle.persist_quote(&quote)?;
    let salt = lifecycle.salt()?;
    let lock = chain
        .borrow()
        .prepare_lock(&mut wallets[0], &quote, &salt)?;
    let branches = branches(&chain, lock)?;
    for role in [Role::CecContributor, Role::ExternalContributor] {
        cec_lab::write_new(
            &chain.borrow().role(role).root.join("swap-lock.bin"),
            &branches.lock,
        )?;
    }
    drop(wallets);
    // The original role keys, history, quote and native roots are migrated
    // before either original admission or the first counted watch. No suffix
    // of a Direct campaign is used as Joint evidence.
    let mut joint = JointRoles::start(&chain, t0)?;
    require_joint_preflight_no_native_financial_requests(&joint)?;
    set_clock(joint.upper_now()?);
    let capture = Rc::new(RefCell::new(None));
    let mut a = create_role_with_native(
        &chain,
        &evm,
        &quote,
        Role::CecContributor,
        Some(secret),
        &salt,
        &branches,
        super::public_composed_joint::clock,
        |budget| {
            let actor = joint.attach_role(
                &quote,
                Role::CecContributor,
                &branches.lock,
                &salt,
                budget.clone(),
            )?;
            Ok(if delayed_background {
                ComposedNative::JointCaptured(actor, Rc::clone(&capture))
            } else {
                ComposedNative::Joint(actor)
            })
        },
    )?;
    require_joint_preflight_no_native_financial_requests(&joint)?;
    let mut b = create_role_with_native(
        &chain,
        &evm,
        &quote,
        Role::ExternalContributor,
        None,
        &salt,
        &branches,
        super::public_composed_joint::clock,
        |budget| {
            Ok(ComposedNative::Joint(joint.attach_role(
                &quote,
                Role::ExternalContributor,
                &branches.lock,
                &salt,
                budget.clone(),
            )?))
        },
    )?;
    require_joint_preflight_no_native_financial_requests(&joint)?;
    save(
        &root.join("initial-preflight.json"),
        &json!({"schema":"cec-public-original-joint-preflight-v1.1",
            "sources":source_binding()?,"original_raw_t0":t0,"declaration":declared_usage(),
            "prospective_workload_profile":if delayed_background {"ordinary16_h122_plus720i"} else {"original_ordinary16_h2_plus720i"},
            "declared_background_payment_heights":chain.borrow().background_payment_heights(),
            "role_a":a.evidence()?,"role_b":b.evidence()?,"joint":joint.measurement()?,
            "qualification":false,"full_48h":"NOT_RUN","urgent_5s":"NOT_RUN"}),
    )?;
    for (role, name) in [(&a, "A"), (&b, "B")] {
        let paths = chain.borrow().role(role.engine.role(role.swap)?).clone();
        let manifest = initial_role_manifest(
            &role.root,
            &role.budget,
            &root.join(format!("initial-manifest-{name}")),
            chain.borrow().visible_height,
            &[paths.history, paths.pages, paths.genesis],
        )?;
        save(
            &root.join(format!("initial-manifest-{name}.json")),
            &manifest,
        )?;
    }
    let mut timeline = QualificationTimeline::new(t0);
    let mut samples = Vec::new();
    for ordinal in 1..=2u64 {
        let raw_target = timeline.next_time()?;
        let before = [a.budget.usage()?, b.budget.usage()?];
        advance_native_timeline(&chain, raw_target)?;
        joint.advance_to(raw_target)?;
        let visible_height = chain.borrow().visible_height;
        let sync_result = joint.sync(visible_height);
        require_joint_preflight_no_native_financial_requests(&joint)?;
        sync_result?;
        let upper = joint.upper_now()?;
        evm.mine_at(upper).local()?;
        set_clock(upper);
        let a_result = a.tick(&evm);
        let mut attempted_role_watch_calls = 1;
        let (a_admitted, a_projection) = joint_policy_projection_report(&a, upper)?;
        let result: Result<()> = match a_result {
            Ok(()) if a_admitted => {
                attempted_role_watch_calls += 1;
                b.tick(&evm)
            }
            Ok(()) => Err("COMPOSED_JOINT_POLICY_PROJECTION_REFUSED".into()),
            Err(error) => Err(error),
        };
        let (b_admitted, b_projection) = joint_policy_projection_report(&b, upper)?;
        let result: Result<()> = if result.is_ok() && !b_admitted {
            Err("COMPOSED_JOINT_POLICY_PROJECTION_REFUSED".into())
        } else {
            result
        };
        require_joint_preflight_no_native_financial_requests(&joint)?;
        let fixed_error = if !a_admitted || !b_admitted {
            Some("COMPOSED_JOINT_POLICY_PROJECTION_REFUSED".to_owned())
        } else {
            result
                .err()
                .map(|error| staged_error("COMPOSED_ORIGINAL_JOINT_30S_TICK", error).to_string())
        };
        let after_tick = [a.budget.usage()?, b.budget.usage()?];
        let observation_exposure_negative = if fixed_error.as_deref()
            == Some("COMPOSED_JOINT_POLICY_PROJECTION_REFUSED")
        {
            let original_basis = a.engine.public_projection_basis(a.swap)?;
            let before = a.budget.usage()?;
            let observation_result = a.reconcile();
            let observation_error = observation_result.err().map(|error| {
                staged_error("COMPOSED_JOINT_POST_REFUSAL_OBSERVATION", error).to_string()
            });
            let native = a.engine.public_observation(a.swap)?.cec_verified;
            let retained_native_height = native.as_ref().map(|evidence| evidence.cursor.height);
            let funding_result = a.execute(&evm, Action::FundCec);
            let exact_limit = funding_result.as_ref().err().is_some_and(|error| {
                matches!(
                    error.downcast_ref::<cec_swap_core::Error>(),
                    Some(cec_swap_core::Error::Limit)
                )
            });
            let funding_error = funding_result.err().map(|error| {
                staged_error("COMPOSED_JOINT_POST_REFUSAL_FUNDING", error).to_string()
            });
            require_joint_preflight_no_native_financial_requests(&joint)?;
            if a.engine.public_projection_basis(a.swap)? != original_basis {
                return Err("COMPOSED_JOINT_POST_REFUSAL_PROJECTION_REBASED".into());
            }
            Some(
                json!({"scope":"separate ancillary observation versus exposure regression after real admission refusal",
                "ancillary_reconciles":1,"ancillary_funding_attempts":1,
                "observation_fixed_error":observation_error,"authenticated_native_height":retained_native_height,
                "expected_native_height":visible_height,"funding_fixed_error":funding_error,
                "funding_exact_limit":exact_limit,"passed":observation_error.is_none() && retained_native_height==Some(visible_height) && exact_limit,
                "original_projection_basis":original_basis,"projection_basis_unchanged":true,
                "actual_usage_before":before,"actual_usage_after":a.budget.usage()?,
                "retained_forecast_after":a.budget.forecast()?,"actual_native_financial_http_requests":joint.financial_requests()}),
            )
        } else {
            None
        };
        let before_explicit_census = [a.budget.usage()?, b.budget.usage()?];
        let census_a = refresh_joint_role_census(&mut a, WriteClass::EssentialRecovery)?;
        let census_b = refresh_joint_role_census(&mut b, WriteClass::EssentialRecovery)?;
        let sample = json!({"ordinal":ordinal,"raw_scheduled_at":raw_target,
            "observation_exposure_negative":observation_exposure_negative,
            "role_a_policy_projection":a_projection,"role_b_policy_projection":b_projection,
            "role_b_tick":if attempted_role_watch_calls==2 {"ATTEMPTED"} else {"NOT_RUN_FIRST_ROLE_REFUSAL"},
            "usage_before_prefix_sync_and_watch":before,"usage_after_ticks_before_explicit_census":after_tick,
            "role_a_prefix_sync_and_tick_growth":usage_delta(before[0],after_tick[0])?,
            "role_b_prefix_sync_and_tick_growth":usage_delta(before[1],after_tick[1])?,
            "usage_before_explicit_census":before_explicit_census,
            "role_a_explicit_census_growth":usage_delta(before_explicit_census[0],a.budget.usage()?)?,
            "role_b_explicit_census_growth":usage_delta(before_explicit_census[1],b.budget.usage()?)?,
            "actual_common_upper":upper,"attempted_role_watch_calls":attempted_role_watch_calls,
            "result":if fixed_error.is_some() {"FAIL_EXISTING_GUARD"} else {"MEASURED_30S_TICKS"},
            "fixed_error":fixed_error,"role_a_usage_growth":usage_delta(before[0],a.budget.usage()?)?,
            "role_b_usage_growth":usage_delta(before[1],b.budget.usage()?)?,
            "role_a":a.evidence()?,"role_b":b.evidence()?,"native_census_a":census_a,"native_census_b":census_b,
            "joint":joint.measurement()?,"qualification":false,"urgent_5s":"NOT_RUN","full_48h":"NOT_RUN"});
        save(
            &root.join(format!("joint-30s-sample-{ordinal}.json")),
            &sample,
        )?;
        samples.push(sample);
        if let Some(error) = fixed_error {
            save(
                &root.join("measurement.json"),
                &json!({"schema":"cec-public-original-joint-preflight-v1.1",
                    "result":"FAIL_JOINT_PREFLIGHT","fixed_error":error,"sources":source_binding()?,
                    "original_raw_t0":t0,"completed_two_role_scheduled_polls":timeline.scheduled_polls,
                    "failed_attempted_poll":ordinal,"attempted_role_watch_calls_in_failed_poll":attempted_role_watch_calls,
                    "actual_records":timeline.recorded,"samples":samples,"joint":joint.measurement()?,
                    "urgent_5s":"NOT_RUN","native_financial_branch":"NOT_RUN","full_48h":"NOT_RUN",
                    "qualification":false,"elapsed_ms":started.elapsed().as_millis()}),
            )?;
            joint.stop()?;
            return Err(error.into());
        }
        timeline.record_current(2, &a, &b)?;
    }
    let finite_financial_guard = if delayed_background {
        let original_basis = a.engine.public_projection_basis(a.swap)?;
        let before = a.budget.usage()?;
        let intent = *Secret::generate()?.as_bytes();
        let result = a.execute_intent(&evm, Action::FundCec, intent);
        require_joint_preflight_no_native_financial_requests(&joint)?;
        let fixed_error = result.as_ref().err().map(|error| {
            error
                .downcast_ref::<cec_swap_core::Error>()
                .map(|error| error.to_string())
                .unwrap_or_else(|| "COMPOSED_JOINT_NEW_PROFILE_FINANCIAL_FIXED_CLASS".to_owned())
        });
        let expected_paused_submission_refusal = result.as_ref().err().is_some_and(|error| {
            matches!(
                error.downcast_ref::<cec_swap_core::Error>(),
                Some(cec_swap_core::Error::Adapter)
            )
        });
        let prepared = capture.borrow_mut().take();
        let preparation = if let Some(prepared) = prepared {
            let operation = a
                .engine
                .public_operations(a.swap)?
                .into_iter()
                .find(|op| op.intent == intent);
            let durable = operation.as_ref().is_some_and(|op| {
                op.action == Action::FundCec
                    && !op.acknowledged
                    && op.payload_digest == prepared.effect.payload_digest
            });
            let loans = [
                joint.check_retained_native_loan(Role::CecContributor, 0, intent)?,
                joint.check_retained_native_loan(
                    Role::CecContributor,
                    1,
                    prepared.effect.payload_digest,
                )?,
            ];
            let valid = loans
                .iter()
                .all(|loan| loan.get("check_result") == Some(&Value::Null));
            json!({"phase":"PREPARED_NOT_QUEUED","exact_durable_unacknowledged_effect":durable,
                "retained_original_loans":loans,"original_loans_valid":valid,
                "expected_paused_submission_refusal":expected_paused_submission_refusal,
                "passed":durable && valid && expected_paused_submission_refusal})
        } else {
            json!({"phase":"PREPARATION_REFUSED","passed":false})
        };
        if a.engine.public_projection_basis(a.swap)? != original_basis {
            return Err("COMPOSED_JOINT_NEW_PROFILE_FINANCIAL_BASELINE_CHANGED".into());
        }
        Some(
            json!({"scope":"one separately counted real native preparation while original actor remains paused",
            "ancillary_financial_attempts":1,"fixed_submission_or_preparation_error":fixed_error,
            "original_projection_basis":original_basis,"original_basis_unchanged":true,
            "preparation":preparation,"actual_usage_before":before,"actual_usage_after":a.budget.usage()?,
            "retained_forecast_after":a.budget.forecast()?,"actual_native_financial_http_requests":joint.financial_requests()}),
        )
    } else {
        None
    };
    let guard_passed = finite_financial_guard
        .as_ref()
        .is_none_or(|guard| guard["preparation"]["passed"] == true);
    save(
        &root.join("measurement.json"),
        &json!({"schema":"cec-public-original-joint-preflight-v1.1",
            "result":if !guard_passed {"FAIL_NEW_PROFILE_NATIVE_PREPARATION_GUARD"}
                else if delayed_background {"PASS_NEW_PROFILE_ORIGINAL_JOINT_EARLY_PREFLIGHT_ONLY"}
                else {"MEASURED_ORIGINAL_JOINT_30S_PREFLIGHT_ONLY"},"sources":source_binding()?,
            "prospective_workload_profile":if delayed_background {"ordinary16_h122_plus720i"} else {"original_ordinary16_h2_plus720i"},
            "declared_background_payment_heights":chain.borrow().background_payment_heights(),
            "finite_financial_guard":finite_financial_guard,
            "original_raw_t0":t0,"scheduled_polls":timeline.scheduled_polls,
            "actual_records":timeline.recorded,"samples":samples,"joint":joint.measurement()?,
            "urgent_5s":"NOT_RUN_PENDING_GENUINE_NATIVE_FUND_AND_UNMINED_ETH_LINEAGE",
            "full_48h":"NOT_RUN","qualification":false,"elapsed_ms":started.elapsed().as_millis()}),
    )?;
    joint.stop()?;
    if !guard_passed {
        return Err("COMPOSED_JOINT_NEW_PROFILE_NATIVE_PREPARATION_GUARD_REFUSED".into());
    }
    Ok(())
}

fn isolated_original_joint_prepared_loan_expiry(label: &str, virtual_advance: bool) -> Result<()> {
    let started = Instant::now();
    let root = output(label)?;
    let mut lifecycle = Lifecycle::fresh()?;
    let evm = LocalEvm::spawn_with_keys(1_800_000_000, lifecycle.evm_keys()?).local()?;
    let t0 = evm.now().local()?;
    set_clock(t0);
    let (chain, mut wallets) = fresh(&root, t0)?;
    lifecycle.initialize(&chain, &evm)?;
    let secret = lifecycle.secret()?;
    let quote = agreement_with_identity(
        &chain,
        &evm,
        t0,
        &secret,
        Some((
            lifecycle.identity_signing_key(Role::CecContributor),
            lifecycle.identity_signing_key(Role::ExternalContributor),
            lifecycle.nonce(),
        )),
    )?;
    lifecycle.persist_quote(&quote)?;
    let salt = lifecycle.salt()?;
    let lock = chain
        .borrow()
        .prepare_lock(&mut wallets[0], &quote, &salt)?;
    let branches = branches(&chain, lock)?;
    for role in [Role::CecContributor, Role::ExternalContributor] {
        cec_lab::write_new(
            &chain.borrow().role(role).root.join("swap-lock.bin"),
            &branches.lock,
        )?;
    }
    drop(wallets);
    // The original role keys, history, quote and native roots are migrated
    // before either original admission or the first counted watch. No suffix
    // of a Direct campaign is used as Joint evidence.
    let mut joint = JointRoles::start(&chain, t0)?;
    require_joint_preflight_no_native_financial_requests(&joint)?;
    set_clock(joint.upper_now()?);
    let capture = Rc::new(RefCell::new(None));
    let capture_for_adapter = Rc::clone(&capture);
    let mut a = create_role_with_native(
        &chain,
        &evm,
        &quote,
        Role::CecContributor,
        Some(secret),
        &salt,
        &branches,
        super::public_composed_joint::clock,
        |budget| {
            Ok(ComposedNative::JointCaptured(
                joint.attach_role(
                    &quote,
                    Role::CecContributor,
                    &branches.lock,
                    &salt,
                    budget.clone(),
                )?,
                Rc::clone(&capture_for_adapter),
            ))
        },
    )?;
    require_joint_preflight_no_native_financial_requests(&joint)?;
    let b = create_role_with_native(
        &chain,
        &evm,
        &quote,
        Role::ExternalContributor,
        None,
        &salt,
        &branches,
        super::public_composed_joint::clock,
        |budget| {
            Ok(ComposedNative::Joint(joint.attach_role(
                &quote,
                Role::ExternalContributor,
                &branches.lock,
                &salt,
                budget.clone(),
            )?))
        },
    )?;
    require_joint_preflight_no_native_financial_requests(&joint)?;

    let basis = a.engine.public_projection_basis(a.swap)?;
    let original_height = chain.borrow().visible_height;
    if original_height != 1 || basis.1 != t0 + 10 || basis.2 != t0 + 172_800 {
        return Err("COMPOSED_JOINT_LOAN_ORIGINAL_BASIS".into());
    }
    // This isolated safety case has no counted horizon polls. Native funding
    // also requires the actual signed tip to satisfy max_observation_age, so
    // deliver the genuine sixty-second prefix through both original actors.
    advance_native_timeline(&chain, t0 + 60)?;
    joint.advance_to(t0 + 60)?;
    let prepared_native_height = chain.borrow().visible_height;
    let sync_result = joint.sync(prepared_native_height);
    require_joint_preflight_no_native_financial_requests(&joint)?;
    sync_result?;
    if prepared_native_height != 5 {
        return Err("COMPOSED_JOINT_LOAN_REAL_PREPARATION_PREFIX".into());
    }
    let upper = joint.upper_now()?;
    evm.mine_at(upper).local()?;
    set_clock(upper);
    let intent = *Secret::generate()?.as_bytes();
    let observation_result = a.reconcile();
    let preparation_result = match observation_result {
        Ok(()) => a.execute_intent(&evm, Action::FundCec, intent),
        Err(error) => Err(error),
    };
    require_joint_preflight_no_native_financial_requests(&joint)?;
    let preparation_error = preparation_result.as_ref().err().map(|error| {
        error
            .downcast_ref::<cec_swap_core::Error>()
            .map(|error| error.to_string())
            .unwrap_or_else(|| {
                "COMPOSED_JOINT_ORIGINAL_LOAN_PREPARATION_OTHER_FIXED_CLASS".to_owned()
            })
    });
    let prepared = capture.borrow_mut().take();
    let Some(prepared) = prepared else {
        save(
            &root.join("measurement.json"),
            &json!({
                "schema":"cec-public-original-joint-loan-expiry-v1.1",
                "result":"FAIL_ORIGINAL_PREPARATION","expiry_assertions":"NOT_RUN",
                "fixed_error":preparation_error,"sources":source_binding()?,
                "original_raw_t0":t0,"raw_prepare_at":t0+60,"common_upper":upper,
                "original_native_height":original_height,"prepared_native_height":prepared_native_height,
                "original_projection_basis":basis,
                "role_a":a.evidence()?,"role_b":b.evidence()?,"joint":joint.measurement()?,
                "qualification":false,"full_48h":"NOT_RUN","elapsed_ms":started.elapsed().as_millis()
            }),
        )?;
        joint.stop()?;
        return Err("COMPOSED_JOINT_ORIGINAL_LOAN_PREPARATION_REFUSED".into());
    };
    // Pause deliberately prevents AuthorizeFunding from queueing. A real
    // prepared effect and its durable engine row are required; no queue ACK or
    // payment is claimed by this guard regression.
    if preparation_result.is_ok()
        || prepared.intent != intent
        || prepared.effect.action != Action::FundCec
        || prepared.effect.agreement_digest != a.swap
    {
        return Err("COMPOSED_JOINT_LOAN_EXPECTED_PREPARED_NOT_QUEUED".into());
    }
    let operation = a
        .engine
        .public_operations(a.swap)?
        .into_iter()
        .find(|operation| operation.intent == intent)
        .ok_or("COMPOSED_JOINT_LOAN_DURABLE_PREPARATION_REQUIRED")?;
    if operation.action != Action::FundCec
        || operation.acknowledged
        || operation.payload_digest != prepared.effect.payload_digest
    {
        return Err("COMPOSED_JOINT_LOAN_EXACT_DURABLE_PREPARATION".into());
    }
    let before = [
        joint.check_retained_native_loan(Role::CecContributor, 0, intent)?,
        joint.check_retained_native_loan(Role::CecContributor, 1, operation.payload_digest)?,
    ];
    let original_joint = joint.measurement()?;
    save(
        &root.join("prepared-original-loan.json"),
        &json!({
            "schema":"cec-public-original-joint-loan-expiry-v1.1",
            "phase":"PREPARED_NOT_QUEUED","sources":source_binding()?,
            "original_raw_t0":t0,"raw_prepare_at":t0+60,"original_projection_basis":basis,
            "original_native_height":original_height,"prepared_native_height":prepared_native_height,
            "intent":hex::encode(intent),"effect_payload_digest":hex::encode(operation.payload_digest),
            "durable_operation_acknowledged":false,"fixed_submission_refusal":preparation_error,
            "original_funding_authorization_argument":prepared.funding_valid_until,
            "retained_loan_checks":before,"role_a":a.evidence()?,"joint":original_joint,
            "absolute_loan_expiry":"UNKNOWN_NOT_EXPOSED","issued_age":"UNKNOWN_NOT_EXPOSED",
            "qualification":false,"full_48h":"NOT_RUN"
        }),
    )?;
    if before
        .iter()
        .any(|loan| loan.get("check_result") != Some(&Value::Null))
    {
        save(
            &root.join("measurement.json"),
            &json!({
                "schema":"cec-public-original-joint-loan-expiry-v1.1",
                "result":"FAIL_ORIGINAL_LOAN_GUARD","phase":"PREPARED_NOT_QUEUED",
                "expiry_assertions":"NOT_RUN","sources":source_binding()?,
                "retained_loan_checks":before,"role_a":a.evidence()?,"joint":joint.measurement()?,
                "original_projection_basis":basis,"qualification":false,"full_48h":"NOT_RUN"
            }),
        )?;
        joint.stop()?;
        return Err("COMPOSED_JOINT_ORIGINAL_LOAN_GUARD_REFUSED".into());
    }
    let original_engine = a.engine.public_durable_recovery_identity()?;
    let wait_started = Instant::now();
    if virtual_advance {
        joint.advance_to(t0 + 91)?;
        set_clock(joint.upper_now()?);
        if wait_started.elapsed() >= Duration::from_secs(1) {
            return Err("COMPOSED_JOINT_LOAN_VIRTUAL_ADVANCE_WALL_BOUND".into());
        }
    } else {
        std::thread::sleep(Duration::from_secs(31));
    }
    let after = [
        joint.check_retained_native_loan(Role::CecContributor, 0, intent)?,
        joint.check_retained_native_loan(Role::CecContributor, 1, operation.payload_digest)?,
    ];
    let replay = joint.replay_authorize_funding(
        Role::CecContributor,
        &quote,
        &branches.lock,
        &salt,
        &prepared.effect,
        intent,
        prepared.funding_valid_until,
    )?;
    require_joint_preflight_no_native_financial_requests(&joint)?;
    let same_map = before.iter().zip(&after).all(|(old, new)| {
        [
            "kind",
            "key_digest",
            "agreement_digest",
            "write_class",
            "retained_entries",
        ]
        .iter()
        .all(|field| old.get(*field) == new.get(*field))
    });
    let deadline_code = cec_swap_core::Error::Deadline.to_string();
    let deadline = after
        .iter()
        .all(|loan| loan["check_result"] == deadline_code.as_str());
    let actual_actor_deadline = replay["actor_diagnostics"].as_array().is_some_and(|rows| {
        rows.iter()
            .any(|row| row[0] == "actor.loan.command_refused" && row[1] == deadline_code.as_str())
    });
    let old_actor_deadline = original_joint["original_joint_roles"][0]["actor_diagnostics"]
        .as_array()
        .is_some_and(|rows| {
            rows.iter().any(|row| {
                row[0] == "actor.loan.command_refused" && row[1] == deadline_code.as_str()
            })
        });
    let original_basis_unchanged = a.engine.public_projection_basis(a.swap)? == basis;
    let durable_preparation_unchanged =
        a.engine.public_durable_recovery_identity()? == original_engine;
    let expected_upper = if virtual_advance { t0 + 96 } else { t0 + 65 };
    let wall_ms = wait_started.elapsed().as_millis();
    let wall_bound = if virtual_advance {
        wall_ms < 1000
    } else {
        wall_ms >= 31_000
    };
    let actual_ipc_refusal = replay["status"] == "refused"
        && replay["error_code"] == "AUTHORITY_GUARDED"
        && replay["native_response_present"] == false;
    let passed = same_map
        && deadline
        && actual_ipc_refusal
        && actual_actor_deadline
        && !old_actor_deadline
        && original_basis_unchanged
        && durable_preparation_unchanged
        && wall_bound
        && joint.upper_now()? == expected_upper
        && chain.borrow().visible_height == prepared_native_height;
    save(
        &root.join("measurement.json"),
        &json!({
            "schema":"cec-public-original-joint-loan-expiry-v1.1",
            "result":if passed {"PASS_ISOLATED_ORIGINAL_PREPARED_LOAN_EXPIRY"} else {"FAIL_ORIGINAL_PREPARED_LOAN_EXPIRY"},
            "phase":"PREPARED_NOT_QUEUED","mode":if virtual_advance {"virtual31_under1s_wall"} else {"real31_raw_clock_paused"},
            "sources":source_binding()?,"original_raw_t0":t0,"original_projection_basis":basis,
            "original_native_height":original_height,"prepared_native_height":prepared_native_height,
            "elapsed_wait_and_checks_ms":wall_ms,
            "original_funding_authorization_argument":prepared.funding_valid_until,
            "before_existing_loans":before,"after_same_existing_loans":after,
            "same_original_map":same_map,"same_original_projection_basis":original_basis_unchanged,
            "same_durable_preparation":durable_preparation_unchanged,
            "actual_actor_ipc_replay":replay,"new_actual_actor_deadline":actual_actor_deadline && !old_actor_deadline,
            "actual_ipc_refusal":actual_ipc_refusal,
            "role_a":a.evidence()?,"role_b":b.evidence()?,"joint":joint.measurement()?,
            "actual_native_financial_http_requests":joint.financial_requests(),"loan_mint_or_renewal_after_wait":false,
            "qualification":false,"full_joint_financial_flow":"NOT_RUN","full_48h":"NOT_RUN",
            "elapsed_ms":started.elapsed().as_millis()
        }),
    )?;
    joint.stop()?;
    if !passed {
        return Err("COMPOSED_JOINT_ORIGINAL_PREPARED_LOAN_EXPIRY_ASSERTION".into());
    }
    Ok(())
}

#[test]
#[ignore = "fresh original Joint actors; genuine paused preparation and virtual loan expiry"]
fn original_joint_prepared_native_loan_virtual31_expiry_before_http() -> Result<()> {
    isolated_original_joint_prepared_loan_expiry("joint-original-loan-virtual31", true)
}

#[test]
#[ignore = "separate fresh original Joint actors; actual31s original-loan expiry with raw clock paused"]
fn original_joint_prepared_native_loan_real31_expiry_before_http() -> Result<()> {
    isolated_original_joint_prepared_loan_expiry("joint-original-loan-real31", false)
}

#[test]
#[ignore = "fresh genuine native proofs and owned Anvil; exact private output and workload inputs required"]
fn l01_success_same_agreement_real_evm_native_shared_roles() -> Result<()> {
    success("l01-success", false, false, false, false, false)
}
#[test]
#[ignore = "same original role journals and wallets; injected crash after signing before body"]
fn l16_signed_before_body_crash_reopen_exact_intent_real_evm_native() -> Result<()> {
    success("l16-signed-before-body", true, false, false, false, false)
}
#[test]
#[ignore = "original unsigned persisted preparation interrupted before actual signature"]
fn l16_before_sign_reopen_original_intent_real_native_evm() -> Result<()> {
    success("l16-before-sign", true, false, false, false, false)
}
#[test]
#[ignore = "actual EVM body accepted before deterministic interruption and original ACK persistence"]
fn l16_after_real_broadcast_reopen_no_extra_body() -> Result<()> {
    success("l16-after-real-broadcast", true, false, false, false, false)
}
#[test]
#[ignore = "actual receipt independently verified then interrupted before canonical receipt persistence"]
fn l16_before_final_receipt_persistence_reopen_exact_history() -> Result<()> {
    success("l16-before-final-receipt", true, false, false, false, false)
}
#[test]
#[ignore = "actual adapter ACK durably persisted then interrupted before engine ACK commit"]
fn l16_before_engine_ack_reopen_no_extra_body() -> Result<()> {
    success("l16-before-engine-ack", true, false, false, false, false)
}
#[test]
#[ignore = "actual maximal reachable signed lineages, rejecting beneficiary target and relayed exact-nonce retirement"]
fn maximum_reachable_histories_short_actual_same_roles() -> Result<()> {
    success("maximum-short-same-roles", true, false, true, true, false)
}
#[test]
#[ignore = "same-role 48h actual signed native prefixes and 7560 changing polls"]
fn l22_same_agreement_48h_shared_roles_actual_native_evm_monitor() -> Result<()> {
    success("l22-48h-same-agreement", true, true, true, true, false)
}

#[test]
#[ignore = "actual original actor records and private state; genuine protected Bundle restore and cache repair"]
fn l23_same_agreement_portable_export_import_original_roles() -> Result<()> {
    success(
        "l23-portable-original-roles",
        true,
        false,
        true,
        false,
        false,
    )
}

#[test]
#[ignore = "native full-height retention/migration precheck only; sparse ETH watches are not L22 qualification"]
fn precheck_sparse_full_native_height_same_original_roles_portable() -> Result<()> {
    success(
        "precheck-native-sparse-full-height",
        false,
        false,
        true,
        false,
        true,
    )
}

fn refund(both_funded: bool, maximum: bool, long_horizon: bool) -> Result<()> {
    let started = Instant::now();
    let label = if long_horizon {
        "l22-48h-max-refund-same-agreement"
    } else if maximum {
        "maximum-refund-short-same-roles"
    } else if both_funded {
        "l02-both-refund"
    } else {
        "l02-cec-refund"
    };
    let root = output(label)?;
    let mut lifecycle =
        Lifecycle::fresh().map_err(|e| staged_error("COMPOSED_LIFECYCLE_FRESH", e))?;
    let evm = LocalEvm::spawn_with_keys(1_800_000_000, lifecycle.evm_keys()?).local()?;
    let t0 = evm.now().local()?;
    set_clock(t0);
    let (chain, mut wallets) =
        fresh(&root, t0).map_err(|e| staged_error("COMPOSED_NATIVE_FRESH", e))?;
    let crypto = chain.borrow().crypto.clone();
    lifecycle
        .initialize(&chain, &evm)
        .map_err(|e| staged_error("COMPOSED_ORIGINAL_ACTOR_INITIALIZE", e))?;
    let secret = lifecycle.secret()?;
    let quote = agreement_with_identity(
        &chain,
        &evm,
        t0,
        &secret,
        Some((
            lifecycle.identity_signing_key(Role::CecContributor),
            lifecycle.identity_signing_key(Role::ExternalContributor),
            lifecycle.nonce(),
        )),
    )?;
    lifecycle
        .persist_quote(&quote)
        .map_err(|e| staged_error("COMPOSED_ORIGINAL_QUOTE_PERSIST", e))?;
    let salt = lifecycle.salt()?;
    let lock = chain
        .borrow()
        .prepare_lock(&mut wallets[0], &quote, &salt)
        .map_err(|e| staged_error("COMPOSED_NATIVE_PREPARE_LOCK", e))?;
    let branches =
        branches(&chain, lock).map_err(|e| staged_error("COMPOSED_NATIVE_BRANCH_PROOFS", e))?;
    for role in [Role::CecContributor, Role::ExternalContributor] {
        cec_lab::write_new(
            &chain.borrow().role(role).root.join("swap-lock.bin"),
            &branches.lock,
        )?;
    }
    let [a_wallet, b_wallet] = &mut wallets;
    let mut a = create_role(
        &chain,
        a_wallet,
        &crypto,
        &evm,
        &quote,
        Role::CecContributor,
        Some(secret),
        &salt,
        &branches,
    )
    .map_err(|e| staged_error("COMPOSED_CREATE_ORIGINAL_ROLE_A", e))?;
    let mut b = create_role(
        &chain,
        b_wallet,
        &crypto,
        &evm,
        &quote,
        Role::ExternalContributor,
        None,
        &salt,
        &branches,
    )
    .map_err(|e| staged_error("COMPOSED_CREATE_ORIGINAL_ROLE_B", e))?;
    save(
        &root.join("initial-preflight.json"),
        &json!({
            "schema":"cec-public-composed-initial-census-v1.1",
            "sources":source_binding()?, "declaration":declared_usage(),
            "qualification":false,
            "projection_status":"planning declaration pending exact maximum workload serializer proof",
            "role_a":a.evidence().map_err(|e| staged_error("COMPOSED_INITIAL_EVIDENCE_A", e))?, "role_b":b.evidence().map_err(|e| staged_error("COMPOSED_INITIAL_EVIDENCE_B", e))?,
            "same_original_actor_material":true,
            "ordinary_network_producer_scope":"separately owned W; full original A/B alias/cache census is charged to their shared role budgets"
        }),
    )?;
    for (role, name) in [(&a, "A"), (&b, "B")] {
        let paths = chain.borrow().role(role.engine.role(role.swap)?).clone();
        let manifest = initial_role_manifest(
            &role.root,
            &role.budget,
            &root.join(format!("initial-manifest-{name}")),
            chain.borrow().visible_height,
            &[paths.history, paths.pages, paths.genesis],
        )?;
        save(
            &root.join(format!("initial-manifest-{name}.json")),
            &manifest,
        )?;
    }
    // Begin the actual thirty-second watch cadence after acceptance. The
    // original baseline and horizon remain unchanged. Both signed native
    // checkpoints and actual EVM headers advance before the first observation.
    let mut timeline = QualificationTimeline::new(t0);
    let first_poll = timeline.next_time()?;
    advance_native_timeline(&chain, first_poll)?;
    evm.mine_at(t0.checked_add(15).ok_or("COMPOSED_TIME_OVERFLOW")?)
        .local()?;
    evm.mine_at(first_poll).local()?;
    set_clock(first_poll);
    let before_initial_tick = [a.budget.usage()?, b.budget.usage()?];
    a.tick(&evm)
        .map_err(|e| staged_error("COMPOSED_INITIAL_MONITOR_A", e))?;
    b.tick(&evm)
        .map_err(|e| staged_error("COMPOSED_INITIAL_MONITOR_B", e))?;
    let initial_native_census = json!({
        "role_a":refresh_role_census(&chain,&a,WriteClass::Routine)?,
        "role_b":refresh_role_census(&chain,&b,WriteClass::Routine)?});
    assert_eq!(a.monitor.state().last_clock, Some(first_poll));
    assert_eq!(b.monitor.state().last_clock, Some(first_poll));
    // These are the real first scheduled ticks already executed above. Recording
    // them must not dispatch a duplicate watch or omit the first thirty seconds.
    timeline.record_current(2, &a, &b)?;
    save(
        &root.join("actual-initial-watch-growth.json"),
        &json!({
        "schema":"cec-public-composed-watch-growth-v1.1","sources":source_binding()?,
        "result":"MEASURED_INITIAL_REAL_TICKS_ONLY","injected_at":clock(),
        "first_scheduled_poll":timeline.recorded[0],
        "original_accepted_clock":t0,"initial_native_census":initial_native_census,
        "role_a_before":before_initial_tick[0],"role_b_before":before_initial_tick[1],
        "role_a_after":a.budget.usage()?,"role_b_after":b.budget.usage()?,
        "role_a_delta":usage_delta(before_initial_tick[0],a.budget.usage()?)?,
        "role_b_delta":usage_delta(before_initial_tick[1],b.budget.usage()?)?,
        "qualification":false,"maximum_future_serializer_and_restoration":"UNKNOWN"}),
    )?;
    a.execute(&evm, Action::FundCec)
        .map_err(|e| staged_error("COMPOSED_REAL_NATIVE_FUND", e))?;
    assert_eq!(chain.borrow().visible_height, 5);
    assert_eq!(
        chain.borrow().safety_seconds,
        t0.checked_add(60).ok_or("COMPOSED_TIME_OVERFLOW")?
    );
    align(&chain, &evm)?;
    timeline.observe(&mut a, &mut b, &evm)?;
    let mut maximum_evidence = Value::Null;
    let mut eth_refund = Value::Null;
    if both_funded {
        if maximum {
            maximum_evidence = json!({"first_funding_attempt":
                canonical_failed_attempt_with_max_versions(&mut timeline, &chain, &evm,
                    &mut a, &mut b, Action::FundExternal)?});
            b.adapter.rpc.fail_before_send.store(true, Ordering::SeqCst);
            assert!(b.execute(&evm, Action::FundExternal).is_err());
            maximum_versions(
                &mut timeline,
                &chain,
                &evm,
                &mut a,
                &mut b,
                Role::ExternalContributor,
                Action::FundExternal,
                true,
            )?
            .ok_or("COMPOSED_MAX_REFUND_FUNDING")?;
        } else {
            b.execute(&evm, Action::FundExternal)?;
        }
        align(&chain, &evm)?;
        settle_receipt_at_scheduled_watch(
            &mut timeline,
            &chain,
            &evm,
            &mut a,
            &mut b,
            "external-fund-before-refund-horizon",
        )?;
        if long_horizon {
            chain.borrow_mut().freeze_visibility();
            let native_cec_expiry_height = 1 + (quote.terms.cec_expiry - t0).div_ceil(15);
            chain.borrow_mut().advance_to(native_cec_expiry_height)?;
            chain.borrow_mut().publish()?;
            timeline.advance_before(&chain, &evm, quote.terms.external_expiry, &mut a, &mut b)?;
        } else {
            chain
                .borrow_mut()
                .advance_to_seconds(quote.terms.external_expiry)?;
            chain.borrow_mut().publish()?;
            evm.mine_at(quote.terms.external_expiry).local()?;
            set_clock(quote.terms.external_expiry);
            timeline.begin_short_phase(quote.terms.external_expiry);
        }
        assert_eq!(evm.now().local()?, quote.terms.external_expiry);
        b.reconcile()?;
        let refund = if maximum {
            maximum_evidence["first_refund_attempt"] = canonical_failed_attempt_with_max_versions(
                &mut timeline,
                &chain,
                &evm,
                &mut a,
                &mut b,
                Action::RefundExternal,
            )?;
            b.adapter.rpc.fail_before_send.store(true, Ordering::SeqCst);
            assert!(b.execute(&evm, Action::RefundExternal).is_err());
            if timeline.next_time()? == clock() {
                timeline.observe(&mut a, &mut b, &evm)?;
            }
            maximum_versions(
                &mut timeline,
                &chain,
                &evm,
                &mut a,
                &mut b,
                Role::ExternalContributor,
                Action::RefundExternal,
                false,
            )?;
            let retained = latest_preparation(&b, Action::RefundExternal)?;
            let relay = evm
                .relay_refund(
                    Terms {
                        funder: evm.role_address(Role::ExternalContributor),
                        recipient: evm.role_address(Role::CecContributor),
                        refund_recipient: evm.role_address(Role::ExternalContributor),
                        amount: quote.terms.external_gross,
                        hashlock: quote.terms.hashlock,
                        refund_at: quote.terms.external_expiry,
                        nonce: quote.terms.nonce,
                        offer: quote.verify()?,
                    }
                    .id(SEPOLIA, evm.pins().escrow),
                )
                .local()?;
            align(&chain, &evm)?;
            settle_receipt_at_scheduled_watch(
                &mut timeline,
                &chain,
                &evm,
                &mut a,
                &mut b,
                "relayed-refund-before-exact-retirement",
            )?;
            b.adapter
                .rpc
                .fail_before_send
                .store(false, Ordering::SeqCst);
            let retirement_intent = *Secret::generate()?.as_bytes();
            let request = b
                .root
                .join("actor/requests")
                .join(format!("{}.json", hex::encode(retirement_intent)));
            save(
                &request,
                &json!({"action":"retire-exact-nonce","agreement":hex::encode(b.swap),
                "intent":hex::encode(retirement_intent),"original_intent":hex::encode(retained.intent),"nonce":retained.plan.nonce}),
            )?;
            register_metadata_tree(&b.budget, &request)?;
            let retirement = b.engine.retire_public_nonce(
                b.engine.version(),
                retirement_intent,
                b.swap,
                retained.intent,
                &mut b.adapter,
            )?;
            align(&chain, &evm)?;
            a.reconcile()?;
            b.reconcile()?;
            let receipt = evm
                .receipt(retirement.locator.as_slice().try_into()?)
                .local()?;
            assert_eq!(receipt["status"], "0x0");
            maximum_evidence["relay_and_retirement"] = json!({"refund_relay_receipt":relay,"retirement_receipt":receipt,
                "retirement_scope":"exact retained refund bytes canonically revert after actual relay; original nonce consumed",
                "relayer":hex::encode(evm.relayer_address()),"relayer_resource_scope":"separate owned network participant"});
            retirement
        } else {
            evm.next_transaction_at_current_timestamp(quote.terms.external_expiry)
                .local()?;
            let receipt = b.execute(&evm, Action::RefundExternal)?;
            assert_eq!(
                evm.receipt_block_timestamp(receipt.locator.as_slice().try_into()?)
                    .local()?,
                quote.terms.external_expiry
            );
            receipt
        };
        align(&chain, &evm)?;
        if !maximum {
            settle_receipt_at_scheduled_watch(
                &mut timeline,
                &chain,
                &evm,
                &mut a,
                &mut b,
                "external-refund-at-equality",
            )?;
        }
        b.reconcile()?;
        assert!(matches!(
            b.engine.status(b.swap)?.external,
            LegState::WithdrawalCredit { .. }
        ));
        if maximum {
            let rejecting = evm
                .rejecting_destination(Role::ExternalContributor)
                .local()?;
            align(&chain, &evm)?;
            let action = Action::WithdrawExternal {
                destination: rejecting,
            };
            b.adapter.rpc.fail_before_send.store(true, Ordering::SeqCst);
            assert!(b.execute(&evm, action).is_err());
            let failed = maximum_versions(
                &mut timeline,
                &chain,
                &evm,
                &mut a,
                &mut b,
                Role::ExternalContributor,
                action,
                true,
            )?
            .ok_or("COMPOSED_MAX_REFUND_FAILED_WITHDRAWAL")?;
            align(&chain, &evm)?;
            a.reconcile()?;
            b.reconcile()?;
            let receipt = evm.receipt(failed.locator.as_slice().try_into()?).local()?;
            assert_eq!(receipt["status"], "0x0");
            assert!(matches!(
                b.engine.status(b.swap)?.external,
                LegState::WithdrawalCredit {
                    withdrawal: WithdrawalState::Failed { .. },
                    ..
                }
            ));
            maximum_evidence["failed_withdrawal_receipt"] = receipt;
            maximum_evidence["rejecting_beneficiary_owned_target"] = json!(hex::encode(rejecting));
        }
        let before = evm
            .balance(evm.role_address(Role::ExternalContributor))
            .local()?;
        let action = Action::WithdrawExternal {
            destination: evm.role_address(Role::ExternalContributor),
        };
        let withdrawal = if maximum {
            b.adapter.rpc.fail_before_send.store(true, Ordering::SeqCst);
            assert!(b.execute(&evm, action).is_err());
            maximum_versions(
                &mut timeline,
                &chain,
                &evm,
                &mut a,
                &mut b,
                Role::ExternalContributor,
                action,
                true,
            )?
            .ok_or("COMPOSED_MAX_REFUND_PAID_WITHDRAWAL")?
        } else {
            b.execute(&evm, action)?
        };
        align(&chain, &evm)?;
        settle_receipt_at_scheduled_watch(
            &mut timeline,
            &chain,
            &evm,
            &mut a,
            &mut b,
            "refund-paid-withdrawal",
        )?;
        let receipt = evm
            .receipt(withdrawal.locator.as_slice().try_into()?)
            .local()?;
        let gas = u128::from_str_radix(
            receipt["gasUsed"]
                .as_str()
                .ok_or("COMPOSED_GAS")?
                .trim_start_matches("0x"),
            16,
        )?;
        let price = u128::from_str_radix(
            receipt["effectiveGasPrice"]
                .as_str()
                .ok_or("COMPOSED_GAS_PRICE")?
                .trim_start_matches("0x"),
            16,
        )?;
        let after = evm
            .balance(evm.role_address(Role::ExternalContributor))
            .local()?;
        assert_eq!(
            after + gas.checked_mul(price).ok_or("COMPOSED_GAS_OVERFLOW")?,
            before + quote.terms.external_gross
        );
        assert!(b.engine.status(b.swap)?.external.terminal());
        eth_refund = json!({"refund":hex::encode(refund.locator),"withdrawal_receipt":receipt,"balance_before":before.to_string(),"balance_after":after.to_string()});
    }
    if long_horizon {
        timeline.advance_before(&chain, &evm, quote.terms.cec_expiry, &mut a, &mut b)?;
    } else {
        chain
            .borrow_mut()
            .advance_to_seconds(quote.terms.cec_expiry)?;
        chain.borrow_mut().publish()?;
        evm.mine_at(quote.terms.cec_expiry).local()?;
        set_clock(quote.terms.cec_expiry);
        timeline.begin_short_phase(quote.terms.cec_expiry);
    }
    assert_eq!(chain.borrow().safety_seconds, quote.terms.cec_expiry);
    a.reconcile()?;
    if long_horizon {
        chain.borrow_mut().resume_live_visibility()?;
    }
    let refund = a.execute(&evm, Action::RefundCec)?;
    let release_inclusion_seconds = chain.borrow().safety_seconds;
    align(&chain, &evm)?;
    a.reconcile()?;
    b.reconcile()?;
    assert!(matches!(
        a.engine.status(a.swap)?.cec,
        LegState::Refunded { .. }
    ));
    assert!(
        a.engine
            .public_observation(a.swap)?
            .cec_verified
            .as_ref()
            .is_some_and(|e| e.recipient_spendable)
    );
    let recipient_snapshot = a.adapter.native.recipient_spendability(&quote.terms)?;
    assert!(
        a.adapter
            .native
            .accept_recipient_spendability(&quote.terms, &recipient_snapshot)
            .is_err()
    );
    let mut wrong_agreement = quote.terms.clone();
    wrong_agreement.nonce[0] ^= 1;
    assert!(
        b.adapter
            .native
            .accept_recipient_spendability(&wrong_agreement, &recipient_snapshot)
            .is_err()
    );
    b.adapter
        .native
        .accept_recipient_spendability(&quote.terms, &recipient_snapshot)?;
    a.reconcile()?;
    b.reconcile()?;
    settle_receipt_at_scheduled_watch(
        &mut timeline,
        &chain,
        &evm,
        &mut a,
        &mut b,
        "native-refund-final-external-catchup",
    )?;
    for role in [&a, &b] {
        assert_eq!(
            role.engine.status(role.swap)?.workflow,
            if both_funded {
                Workflow::Refunded
            } else {
                Workflow::CecRefundedExternalUnfunded
            }
        );
        if both_funded {
            assert!(
                role.engine
                    .public_observation(role.swap)?
                    .eth
                    .as_ref()
                    .is_some_and(|e| e.canonical_payment && e.unresolved_obligations == 0)
            );
        }
    }
    assert!(!a.engine.status(a.swap)?.secret_exposed);
    assert!(!b.engine.status(b.swap)?.secret_exposed);
    if long_horizon {
        if timeline.next_time()? <= clock() {
            timeline.observe(&mut a, &mut b, &evm)?;
        }
    }
    let horizon_evidence = if long_horizon {
        complete_horizon(&chain, &evm, t0, &mut a, &mut b, &timeline)?
    } else {
        Value::Null
    };
    if maximum {
        let account = account_view(&b)?;
        assert_eq!(account.prepared.len(), 24);
        assert_eq!(
            account
                .prepared
                .values()
                .map(|p| p.plan.nonce)
                .collect::<std::collections::BTreeSet<_>>()
                .len(),
            6
        );
        let before = account.prepared.len();
        for action in [
            Action::FundExternal,
            Action::RefundExternal,
            Action::WithdrawExternal {
                destination: evm.role_address(Role::ExternalContributor),
            },
        ] {
            assert!(b.execute(&evm, action).is_err());
            assert_eq!(account_view(&b)?.prepared.len(), before);
        }
        maximum_evidence["original_role_b_actual_denominator"] = json!({"nonces":6,"signed_versions":24,
            "terminal_extra_financial_attempts_refused":3});
        maximum_evidence["role_a_history"] = public_history(&a)?;
        maximum_evidence["role_b_history"] = public_history(&b)?;
    }
    let a_evidence = a.evidence()?;
    let b_evidence = b.evidence()?;
    let terminal_budget_usage = [a.budget.usage()?, b.budget.usage()?];
    let a_budget = a.budget.clone();
    let b_budget = b.budget.clone();
    drop(a);
    drop(b);
    let pending_payment =
        chain
            .borrow()
            .prepare_recipient_payment(&mut wallets[0], Role::CecContributor, 99)?;
    {
        let mut recipient = NativeCecWallet::new(
            &mut wallets[0],
            &crypto,
            FreshNative::transport(&chain, Role::CecContributor),
            branches.lock.clone(),
            Secret::from_bytes(*salt.as_bytes()),
            Role::CecContributor,
        );
        assert!(recipient.recipient_spendability(&quote.terms).is_err());
    }
    let recipient_payment = chain.borrow_mut().commit_recipient_payment(
        &mut wallets[0],
        Role::CecContributor,
        &pending_payment,
    )?;
    chain
        .borrow()
        .synchronize(&mut wallets[1], Role::ExternalContributor)?;
    {
        let mut recipient = NativeCecWallet::new(
            &mut wallets[0],
            &crypto,
            FreshNative::transport(&chain, Role::CecContributor),
            branches.lock.clone(),
            Secret::from_bytes(*salt.as_bytes()),
            Role::CecContributor,
        );
        assert!(recipient.recipient_spendability(&quote.terms).is_err());
    }
    let final_native_census = json!({
        "role_a":refresh_budget_census(&chain,&a_budget,Role::CecContributor,&quote.terms,WriteClass::EssentialRecovery)?,
        "role_b":refresh_budget_census(&chain,&b_budget,Role::ExternalContributor,&quote.terms,WriteClass::EssentialRecovery)?,
        "role_a_usage":a_budget.usage()?, "role_b_usage":b_budget.usage()?,
        "actual_final_native_height":chain.borrow().visible_height,
        "recipient_pending_capability_refused":true,"recipient_spent_capability_refused":true});
    let final_role_budgets = json!({
        "stage":"after actual recipient ordinary payment and final original native census; before portable recovery",
        "role_a":{"usage":a_budget.usage()?,"forecast":a_budget.forecast()?,"head":a_budget.head()?,
            "usage_growth_since_terminal_evidence":usage_delta(terminal_budget_usage[0],a_budget.usage()?)?},
        "role_b":{"usage":b_budget.usage()?,"forecast":b_budget.forecast()?,"head":b_budget.head()?,
            "usage_growth_since_terminal_evidence":usage_delta(terminal_budget_usage[1],b_budget.usage()?)?}
    });
    drop(a_budget);
    drop(b_budget);
    drop(wallets);
    let recovery_evidence = if maximum {
        save(
            &root.join("pre-portable-financial-measurement.json"),
            &json!({"schema":"cec-eth-public-composed-intermediate-v1.1","selector":"L02","variant":label,
                "stage":"actual financial assertions and recipient payment complete; portable recovery not started",
                "overall_qualification":"NOT_COMPLETE","sources":source_binding()?,
                "agreement":hex::encode(quote.verify()?),"policy":hex::encode(PolicyVersion::V1_1.digest()),
                "role_evidence_stage":"terminal workflow before recipient ordinary payment and final native census",
                "role_a":a_evidence,"role_b":b_evidence,"final_role_budgets":final_role_budgets,
                "final_original_native_census":final_native_census,"recipient_ordinary_payment":hex::encode(recipient_payment),
        "cec_refund":hex::encode(&refund.locator),"eth_refund":eth_refund,
                "permitted_maximum_history":maximum_evidence,"horizon":horizon_evidence}),
        )?;
        portable_recovery(&lifecycle, &chain, &root)?
    } else {
        Value::Null
    };
    save(
        &root.join("measurement.json"),
        &json!({"schema":"cec-eth-public-composed-v1.1","selector":"L02","variant":label,"result":"PASS_LOCAL_COMPOSED","sources":source_binding()?,"policy":hex::encode(PolicyVersion::V1_1.digest()),"role_evidence_stage":"terminal workflow before recipient ordinary payment and final native census","role_a":a_evidence,"role_b":b_evidence,"final_role_budgets":final_role_budgets,"cec_refund":hex::encode(refund.locator),"eth_refund":eth_refund,"recipient_ordinary_payment":hex::encode(recipient_payment),"native_policy_eligibility_equality":quote.terms.cec_expiry,"native_release_inclusion_seconds":release_inclusion_seconds,"final_original_native_census":final_native_census,"horizon":horizon_evidence,"actual_cadence":{"phase_start":timeline.t0,"scheduled_polls":timeline.scheduled_polls,"records":timeline.recorded,"receipt_followups":timeline.receipt_followups,"earlier_short_phases":timeline.earlier_short_phases},"permitted_maximum_history":maximum_evidence,"portable_recovery":recovery_evidence,"eth_expiry_equality":if both_funded && !maximum {Some(quote.terms.external_expiry)} else {None},"rpc_counts":evm.method_counts().local()?,"elapsed_ms":started.elapsed().as_millis(),"scope":"owned loopback Anvil EVM with synthetic Sepolia genesis/finality; genuine signed native history; same accepted agreement and full original role state"}),
    )?;
    Ok(())
}
#[test]
#[ignore = "fresh native proofs, exact expiry horizon and owned Anvil"]
fn l02_cec_only_refund_equality_real_native_shared_role() -> Result<()> {
    refund(false, false, false)
}
#[test]
#[ignore = "fresh native proofs, both expiry horizons and owned Anvil"]
fn l02_both_funded_refund_equality_real_evm_native_shared_roles() -> Result<()> {
    refund(true, false, false)
}

#[test]
#[ignore = "same original B refund account maximum replacements, actual relay retirement and failed/paid withdrawals"]
fn maximum_refund_histories_short_actual_same_roles() -> Result<()> {
    refund(true, true, false)
}
#[test]
#[ignore = "same-agreement B maximum refund history within genuine 48h shared role cadence and portable recovery"]
fn l22_same_agreement_48h_maximum_refund_native_evm_monitor() -> Result<()> {
    refund(true, true, true)
}
