//! The current owner wallet's bounded local claim path. All economic plans come
//! from its authenticated selected native replay, never caller-supplied results.
use crate::{
    CurrentWallet, Id, Result, WalletError,
    wallet_store::{
        NamNoteData,
        dpos_owner_store::{PlanData, ResultData},
        pndr_import::ImportAssociation,
    },
};
use cec_nam::{
    dpos::{self, Action, Units, Witness},
    note::{self, FieldBytes, Opening},
    operation::{Candidate, Kind},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
pub const RUN_ROOT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/CEC-DPoS/S04-I5/run-r3-01";
// Preserve the existing numeric representation in its supported range while
// keeping lifetime flow exact even after repeated recycling exceeds u64 stock.
pub(crate) fn lifetime_value(value: u128) -> serde_json::Value {
    u64::try_from(value)
        .map(serde_json::Value::from)
        .unwrap_or_else(|_| value.to_string().into())
}

// Small quantities keep their existing JSON number representation. Wide
// private counters use exact canonical decimal strings through Value-based IPC.
mod private_quantity {
    use serde::{Deserialize, Deserializer, Serializer, de::Error};
    pub fn serialize<S: Serializer>(value: &u128, serializer: S) -> Result<S::Ok, S::Error> {
        if let Ok(value) = u64::try_from(*value) {
            serializer.serialize_u64(value)
        } else {
            serializer.serialize_str(&value.to_string())
        }
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u128, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Quantity {
            Small(u64),
            Wide(String),
        }
        let value = match Quantity::deserialize(deserializer)? {
            Quantity::Small(value) => u128::from(value),
            Quantity::Wide(value) => {
                let n = value.parse::<u128>().map_err(D::Error::custom)?;
                if n.to_string() != value || n <= u128::from(u64::MAX) {
                    return Err(D::Error::custom("noncanonical private quantity"));
                }
                n
            }
        };
        if value > cec_nam::dpos::MAX_CLAIM_SHARES {
            return Err(D::Error::custom("private quantity out of range"));
        }
        Ok(value)
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Command {
    Deposit {
        fee: u64,
        pool: String,
        role: DepositRole,
        principal_atoms: u64,
        source: String,
    },
    /// Read only the existing protected Deposit selected by these exact terms.
    LookupDeposit {
        fee: u64,
        pool: String,
        role: DepositRole,
        principal_atoms: u64,
        source: String,
    },
    RealizeEntry {
        fee: u64,
        claim: String,
    },
    RefundEntry {
        fee: u64,
        claim: String,
    },
    Move {
        fee: u64,
        claim: String,
        #[serde(with = "private_quantity")]
        units: u128,
        destination: String,
    },
    RealizeMove {
        fee: u64,
        claim: String,
    },
    Adopt {
        fee: u64,
        entitlement: String,
    },
    /// Audit only the original entitlement and any exact retained Adopt plan.
    LookupAdopt {
        fee: u64,
        entitlement: String,
    },
    /// Exact original claim preparation DATA, never a request to prepare again.
    LookupPreparation {
        original: Box<Command>,
    },
    /// Only the requested cutoff is supplied. The verified owner history owns
    /// its financial key, pool, cursor, exact earned units and origin binding.
    Commission {
        fee: u64,
        pool: String,
        through_height: u64,
    },
    /// ALL_CURRENT_AT_EXECUTION; the pool alone selects the live source lane.
    CaptureReserve {
        fee: u64,
        pool: String,
    },
    /// Select one authenticated, already protected finalized capture result.
    RealizeReserve {
        fee: u64,
        result: String,
    },
    Split {
        fee: u64,
        claim: String,
        #[serde(with = "private_quantity")]
        units: u128,
    },
    Request {
        fee: u64,
        claim: String,
        #[serde(with = "private_quantity")]
        units: u128,
    },
    /// Full withdrawal of one realized captured asset claim; core/archive only.
    WithdrawReserve {
        fee: u64,
        claim: String,
    },
    WithdrawAboveTarget {
        fee: u64,
        claim: String,
        target_atoms: u64,
    },
    RealizeTarget {
        fee: u64,
        claim: String,
    },
    Realize {
        fee: u64,
        claim: String,
    },
    Close {
        fee: u64,
        claim: String,
    },
    Redeem {
        fee: u64,
        claim: String,
    },
    Merge {
        fee: u64,
        left: String,
        right: String,
    },
    Prove {
        plan: String,
    },
    Check {
        plan: String,
    },
    Submit {
        plan: String,
    },
    Confirm {
        plan: String,
    },
    /// Observe fully validated, already durable private confirmation only.
    LookupConfirmation {
        plan: String,
    },
    Sync {
        height: u64,
    },
    Status,
}
#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DepositRole {
    Delegation,
    SelfBond,
}
impl DepositRole {
    fn native(self) -> cec_nam::genesis_partition::Role {
        match self {
            Self::Delegation => cec_nam::genesis_partition::Role::Delegation,
            Self::SelfBond => cec_nam::genesis_partition::Role::SelfBond,
        }
    }
}
impl Command {
    pub(crate) fn prepares_plan(&self) -> bool {
        !matches!(
            self,
            Self::LookupDeposit { .. }
                | Self::LookupAdopt { .. }
                | Self::LookupPreparation { .. }
                | Self::Prove { .. }
                | Self::Check { .. }
                | Self::Submit { .. }
                | Self::Confirm { .. }
                | Self::LookupConfirmation { .. }
                | Self::Sync { .. }
                | Self::Status
        )
    }

    fn claim_preparation(&self) -> bool {
        matches!(
            self,
            Self::RealizeEntry { .. }
                | Self::RefundEntry { .. }
                | Self::Move { .. }
                | Self::RealizeMove { .. }
                | Self::Request { .. }
                | Self::Realize { .. }
                | Self::Close { .. }
                | Self::Redeem { .. }
        )
    }

    pub(crate) fn preparation_lookup(&self) -> Option<Self> {
        if !self.valid() {
            return None;
        }
        match self {
            Self::Deposit {
                fee,
                pool,
                role,
                principal_atoms,
                source,
            } => Some(Self::LookupDeposit {
                fee: *fee,
                pool: pool.clone(),
                role: *role,
                principal_atoms: *principal_atoms,
                source: source.clone(),
            }),
            Self::Adopt { fee, entitlement } => Some(Self::LookupAdopt {
                fee: *fee,
                entitlement: entitlement.clone(),
            }),
            original if original.claim_preparation() => Some(Self::LookupPreparation {
                original: Box::new(original.clone()),
            }),
            _ => None,
        }
    }

    /// IPC shape checks carry no financial or replay authority.
    pub fn valid(&self) -> bool {
        let identity = |s: &str| id(s).is_ok_and(|id| id != [0; 32]);
        match self {
            Self::Deposit {
                pool,
                principal_atoms,
                source,
                ..
            }
            | Self::LookupDeposit {
                pool,
                principal_atoms,
                source,
                ..
            } => {
                identity(pool)
                    && identity(source)
                    && *principal_atoms > 0
                    && principal_atoms.checked_mul(dpos::Q).is_some()
            }
            Self::Move {
                claim,
                units,
                destination,
                ..
            } => {
                identity(claim)
                    && identity(destination)
                    && *units > 0
                    && *units <= dpos::MAX_CLAIM_SHARES
            }
            Self::Split { claim, units, .. } | Self::Request { claim, units, .. } => {
                identity(claim) && *units > 0 && *units <= dpos::MAX_CLAIM_SHARES
            }
            Self::RealizeEntry { claim, .. }
            | Self::RefundEntry { claim, .. }
            | Self::RealizeMove { claim, .. }
            | Self::WithdrawReserve { claim, .. }
            | Self::WithdrawAboveTarget { claim, .. }
            | Self::RealizeTarget { claim, .. }
            | Self::Realize { claim, .. }
            | Self::Close { claim, .. }
            | Self::Redeem { claim, .. } => identity(claim),
            Self::Adopt { entitlement, .. } | Self::LookupAdopt { entitlement, .. } => {
                identity(entitlement)
            }
            Self::Commission {
                pool,
                through_height,
                ..
            } => identity(pool) && *through_height > 0,
            Self::CaptureReserve { pool, .. } => identity(pool),
            Self::RealizeReserve { result, .. } => identity(result),
            Self::Merge { left, right, .. } => identity(left) && identity(right) && left != right,
            Self::Prove { plan }
            | Self::Check { plan }
            | Self::Submit { plan }
            | Self::Confirm { plan }
            | Self::LookupConfirmation { plan } => identity(plan),
            Self::Sync { height } => *height > 0,
            Self::Status => true,
            Self::LookupPreparation { original } => {
                original.claim_preparation() && original.valid()
            }
        }
    }
}

struct ClaimPreparationTerms {
    action: Action,
    fee: u64,
    claim: Id,
    units: Option<u128>,
    destination: Option<Id>,
}
impl ClaimPreparationTerms {
    fn original(command: &Command) -> Result<Self> {
        if !command.valid() {
            return Err(WalletError::Request);
        }
        let (action, fee, claim, units, destination) = match command {
            Command::RealizeEntry { fee, claim } => (Action::RealizeEntry, fee, claim, None, None),
            Command::RefundEntry { fee, claim } => (Action::RefundEntry, fee, claim, None, None),
            Command::RealizeMove { fee, claim } => (Action::RealizeMove, fee, claim, None, None),
            Command::Request { fee, claim, units } => {
                (Action::RequestExit, fee, claim, Some(*units), None)
            }
            Command::Move {
                fee,
                claim,
                units,
                destination,
            } => (
                Action::RequestMove,
                fee,
                claim,
                Some(*units),
                Some(id(destination)?),
            ),
            Command::Realize { fee, claim } => (Action::RealizeExit, fee, claim, None, None),
            Command::Close { fee, claim } => (Action::Settle, fee, claim, None, None),
            Command::Redeem { fee, claim } => (Action::Redeem, fee, claim, None, None),
            _ => return Err(WalletError::Request),
        };
        Ok(Self {
            action,
            fee: *fee,
            claim: id(claim)?,
            units,
            destination,
        })
    }

    fn matches(&self, plan: &PlanData, statement: &dpos::Statement) -> bool {
        statement.action == self.action
            && plan.fee == self.fee
            && statement.move_destination == self.destination
            && self.units.is_none_or(|units| {
                statement.outputs.last().is_some_and(|(_, metadata)| {
                    metadata.units.get() == units
                        && metadata.class
                            == if self.action == Action::RequestMove {
                                dpos::Class::MoveReserved
                            } else {
                                dpos::Class::Reserved
                            }
                })
            })
    }
}

/// Exact bounded key for an informational lookup of original claim preparation.
/// The typed original includes every fee/source/units/destination selector.
pub(crate) fn preparation_observation_key(original: &Command) -> Option<Vec<u8>> {
    ClaimPreparationTerms::original(original).ok()?;
    let encoded = serde_json::to_vec(original).ok()?;
    (encoded.len() <= crate::runtime_ipc::MAX_FRAME).then_some(encoded)
}

/// Closed retained DATA only; the current owner performs all preparation lookup
/// checks before producing it. This shape check carries no execution authority.
pub(crate) fn current_preparation_observation(value: &Value, original: &[u8]) -> bool {
    fn fields(value: &Value, names: &[&str]) -> bool {
        value.as_object().is_some_and(|object| {
            object.len() == names.len() && names.iter().all(|name| object.contains_key(*name))
        })
    }
    fn hash(value: &Value) -> bool {
        value.as_str().is_some_and(|s| {
            s.len() == 64
                && s.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
    }
    fn hashes(value: &Value, minimum: usize, maximum: usize) -> bool {
        value.as_array().is_some_and(|rows| {
            (minimum..=maximum).contains(&rows.len())
                && rows.iter().all(hash)
                && rows
                    .iter()
                    .enumerate()
                    .all(|(i, row)| !rows[..i].contains(row))
        })
    }
    fn position(value: &Value) -> bool {
        value.is_null()
            || value.as_array().is_some_and(|at| {
                at.len() == 2
                    && at[0].as_u64().is_some_and(|height| height > 0)
                    && at[1]
                        .as_u64()
                        .is_some_and(|index| u32::try_from(index).is_ok())
            })
    }
    if original.len() > crate::runtime_ipc::MAX_FRAME {
        return false;
    }
    let Ok(command) = serde_json::from_slice::<Command>(original) else {
        return false;
    };
    let Ok(terms) = ClaimPreparationTerms::original(&command) else {
        return false;
    };
    if preparation_observation_key(&command).as_deref() != Some(original) {
        return false;
    }
    let Ok(expected_original) = serde_json::to_value(&command) else {
        return false;
    };
    let output_maximum = match terms.action {
        Action::RequestExit | Action::RequestMove | Action::RealizeMove | Action::RealizeEntry => 2,
        _ => 1,
    };
    fields(
        value,
        &[
            "schema",
            "freshness",
            "audited",
            "retained",
            "plan",
            "action",
            "original",
            "inputs",
            "input_claims",
            "outputs",
            "fee",
            "payout_atoms",
            "funding_inputs",
            "owner",
            "binding",
            "profile",
            "nam_context",
            "policy",
            "transaction",
            "proof_started",
            "confirmed",
            "included",
            "original_advice_available",
        ],
    ) && serde_json::to_vec(value).is_ok_and(|raw| raw.len() <= crate::runtime_ipc::MAX_RESPONSE)
        && value["schema"] == "cec-dpos-retained-preparation-v1"
        && value["freshness"] == "current"
        && value["audited"] == true
        && value["retained"] == true
        && value["original"] == expected_original
        && value["action"].as_u64() == Some(terms.action as u64)
        && value["fee"].as_u64() == Some(terms.fee)
        && value["input_claims"] == json!([hex::encode(terms.claim)])
        && [
            "plan",
            "owner",
            "binding",
            "profile",
            "nam_context",
            "policy",
        ]
        .iter()
        .all(|key| hash(&value[*key]))
        && hashes(&value["inputs"], 1, 1)
        && hashes(&value["outputs"], 1, output_maximum)
        && hashes(
            &value["funding_inputs"],
            usize::from(terms.fee > 0),
            cec_nam::note::INPUTS,
        )
        && value["payout_atoms"].as_u64().is_some()
        && value["proof_started"].is_boolean()
        && (value["transaction"].is_null() || hash(&value["transaction"]))
        && ((value["transaction"].is_null()
            && value["included"].is_null()
            && value["confirmed"].is_null())
            || value["proof_started"] == true)
        && position(&value["included"])
        && position(&value["confirmed"])
        && (!value["transaction"].is_null() || value["included"].is_null())
        && (value["confirmed"].is_null() || value["confirmed"] == value["included"])
        && value["original_advice_available"] == false
}

fn retained_claim_preparation(
    plans: Vec<PlanData>,
    terms: &ClaimPreparationTerms,
    secret: FieldBytes,
) -> Result<PlanData> {
    let mut selected = None;
    for plan in plans {
        let witness = plan.witness(secret)?;
        let statement = &witness.statement;
        let inputs = witness
            .input_claims()
            .iter()
            .map(|claim| {
                checked(claim.commitment(statement.binding, statement.profile)).map(|cm| cm.bytes())
            })
            .collect::<Result<Vec<_>>>()?;
        if inputs.contains(&terms.claim) {
            if inputs.len() != 1
                || !terms.matches(&plan, statement)
                || selected.replace(plan).is_some()
            {
                return Err(WalletError::RecoveryGuarded);
            }
        }
    }
    selected.ok_or(WalletError::RecoveryGuarded)
}

fn deposit_terms_match(
    statement: &dpos::Statement,
    actual_fee: u64,
    fee: u64,
    pool: Id,
    role: DepositRole,
    principal_atoms: u64,
    source: Id,
) -> bool {
    statement.action == Action::Deposit
        && actual_fee == fee
        && statement.entitlement == source
        && statement
            .principal_atoms()
            .is_ok_and(|atoms| atoms == principal_atoms)
        && statement.outputs.len() == 1
        && statement.outputs[0].1.class == dpos::Class::PendingEntry
        && statement.outputs[0].1.pool == pool
        && statement.outputs[0].1.role == role.native()
}

/// Select only an existing durable source. Decoding and duplicate failures are
/// errors; neither one is evidence that preparation never committed.
fn retained_deposit_for_source(plans: Vec<PlanData>, source: Id) -> Result<Option<PlanData>> {
    let mut selected = None;
    for plan in plans {
        let statement = plan.public()?;
        if statement.action == Action::Deposit && statement.entitlement == source {
            if selected.replace(plan).is_some() {
                return Err(WalletError::RecoveryGuarded);
            }
        }
    }
    Ok(selected)
}

fn retained_adopt_for_entitlement(
    plans: Vec<PlanData>,
    entitlement: Id,
) -> Result<Option<PlanData>> {
    let mut selected = None;
    for plan in plans {
        let statement = plan.public()?;
        if crate::wallet_store::dpos_owner_store::financial_source(&statement)? == Some(entitlement)
            && (statement.action != Action::Adopt || selected.replace(plan).is_some())
        {
            return Err(WalletError::RecoveryGuarded);
        }
    }
    Ok(selected)
}

fn adopt_terms_match(
    statement: &dpos::Statement,
    actual_fee: u64,
    fee: u64,
    entitlement: Id,
    owner: FieldBytes,
    metadata: &dpos::Metadata,
) -> bool {
    statement.action == Action::Adopt
        && actual_fee == fee
        && statement.entitlement == entitlement
        && statement.genesis_owner == owner
        && statement.outputs.len() == 1
        && statement.outputs[0].1 == *metadata
}

fn check_adopt_lookup_source(
    entitlement: &cec_nam::genesis_partition::Entitlement,
    requested: Id,
    owner: FieldBytes,
) -> Result<()> {
    if entitlement.identity != requested || entitlement.owner != owner || entitlement.consumed {
        return Err(WalletError::RecoveryGuarded);
    }
    Ok(())
}

fn check_retained_adopt_inclusion(
    consumed: bool,
    confirmed: Option<(u64, u32)>,
    inclusion: Option<(u64, u32)>,
) -> Result<()> {
    match (consumed, inclusion) {
        (false, None) if confirmed.is_none() => Ok(()),
        (true, Some(at)) if confirmed.is_none_or(|saved| saved == at) => Ok(()),
        _ => Err(WalletError::RecoveryGuarded),
    }
}

/// DATA only, after the selected owner graph and authenticated source audit.
fn absent_adopt_lookup(
    fee: u64,
    entitlement: Id,
    owner: FieldBytes,
    binding: Id,
    nam_context: Id,
    policy: Id,
) -> Value {
    json!({"schema":"cec-dpos-retained-adopt-v1","audited":true,"retained":false,
        "owner":hex::encode(owner.bytes()),"binding":hex::encode(binding),
        "profile":hex::encode(dpos::Artifacts::profile()),"nam_context":hex::encode(nam_context),
        "policy":hex::encode(policy),"entitlement":hex::encode(entitlement),"fee":fee})
}

/// A response shape only. The caller must first complete dpos_gate's selected
/// owner/plan/source/lock audit and refuse any live public or private source.
fn absent_deposit_lookup(
    command: Command,
    owner: FieldBytes,
    binding: Id,
    nam_context: Id,
    policy: Id,
) -> Result<Value> {
    if !command.valid() {
        return Err(WalletError::Request);
    }
    let Command::LookupDeposit {
        fee,
        pool,
        role,
        principal_atoms,
        source,
    } = command
    else {
        return Err(WalletError::Request);
    };
    Ok(
        json!({"schema":"cec-dpos-retained-deposit-v1","audited":true,"retained":false,
        "owner":hex::encode(owner.bytes()),"binding":hex::encode(binding),
        "profile":hex::encode(dpos::Artifacts::profile()),"nam_context":hex::encode(nam_context),
        "policy":hex::encode(policy),"source":source,"pool":pool,"role":role,
        "principal_atoms":principal_atoms,"fee":fee}),
    )
}

#[derive(Clone, Copy)]
enum PrepareStage {
    Witness,
    Funding,
    Advice,
    Reserve,
    Refresh,
}
impl PrepareStage {
    fn tag(self) -> &'static str {
        match self {
            Self::Witness => "witness",
            Self::Funding => "funding",
            Self::Advice => "advice",
            Self::Reserve => "reserve",
            Self::Refresh => "refresh",
        }
    }
}
// Both error enums have payload-free variants. Keep identifiers, amounts,
// paths, witnesses and private context out of these narrowly enabled tags.
fn s06_prepare_stage<T>(active: bool, stage: PrepareStage, result: Result<T>) -> Result<T> {
    if active && let Err(error) = &result {
        eprintln!("S06_OWNER_PREPARE stage={} error={error:?}", stage.tag());
    }
    result
}
fn s06_prepare_checked<T>(active: bool, stage: PrepareStage, result: dpos::Result<T>) -> Result<T> {
    result.map_err(|error| {
        if active {
            eprintln!(
                "S06_OWNER_PREPARE stage={} dpos_error={error:?}",
                stage.tag()
            );
        }
        WalletError::History
    })
}

/// Borrow the sole owner's authenticated state; this never opens or copies a wallet.
pub(crate) struct DposOwnerContext<'a> {
    pub(crate) wallet: &'a mut crate::wallet_v2::WalletV2,
    pub(crate) view: &'a mut cec_abci::incremental::VerifiedIncremental,
    pub(crate) config: &'a crate::cli::Config,
    pub(crate) genesis: &'a std::sync::Arc<cec_abci::genesis::ApplicationGenesis>,
}

#[derive(Serialize)]
pub struct PlanSummary {
    pub plan: String,
    pub action: u8,
    pub inputs: Vec<String>,
    pub outputs: Vec<String>,
    pub payout_atoms: u64,
    pub fee: u64,
    pub policy: String,
    pub estimate: crate::fee_estimator::FeeEstimate,
    pub funding_inputs: Vec<String>,
    pub target_atoms: Option<u64>,
    pub commission_selection: Option<CommissionSummary>,
    pub reserve_selection: Option<ReserveSummary>,
    pub reserve_result: Option<String>,
    pub reserve_display: Option<ReserveDisplay>,
}
#[derive(Serialize)]
pub struct ReserveDisplay {
    pub height: u64,
    pub units: u64,
    pub nonbinding: bool,
}
#[derive(Serialize)]
pub struct ReserveSummary {
    pub pool: String,
    pub predecessor: u64,
    pub source: String,
}
#[derive(Serialize)]
pub struct CommissionSummary {
    pub pool: String,
    pub predecessor: u64,
    pub through_height: u64,
    pub units: Value,
    pub quote: String,
}
fn id(value: &str) -> Result<Id> {
    cec_api::id(value).map_err(|_| WalletError::Artifact)
}
fn checked<T>(result: std::result::Result<T, dpos::Reject>) -> Result<T> {
    result.map_err(|_| WalletError::History)
}

/// Closed informational DTO accepted by the actor's one-shot lost-read handoff.
/// This checks shape only; current signing/publication authority is never carried.
pub(crate) fn current_status_observation(value: &Value) -> bool {
    fn fields(value: &Value, names: &[&str]) -> bool {
        value.as_object().is_some_and(|object| {
            object.len() == names.len() && names.iter().all(|name| object.contains_key(*name))
        })
    }
    fn hash(value: &Value) -> bool {
        value.as_str().is_some_and(|s| {
            s.len() == 64
                && s.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
    }
    fn optional(value: &Value, check: impl Fn(&Value) -> bool) -> bool {
        value.is_null() || check(value)
    }
    fn rows(value: &Value, check: impl Fn(&Value) -> bool) -> bool {
        value.as_array().is_some_and(|rows| rows.iter().all(check))
    }
    fn numbers(value: &Value, names: &[&str]) -> bool {
        names.iter().all(|name| value[*name].as_u64().is_some())
    }
    fn hashes(value: &Value, names: &[&str]) -> bool {
        names.iter().all(|name| hash(&value[*name]))
    }
    fn submission(value: &Value, plan: &Value, tx: &Value) -> bool {
        if value.is_null() {
            return true;
        }
        if !fields(
            value,
            &["plan", "transaction", "candidate_sha256", "submission"],
        ) || &value["plan"] != plan
            || &value["transaction"] != tx
            || !hashes(value, &["plan", "transaction", "candidate_sha256"])
        {
            return false;
        }
        let reply = &value["submission"];
        match (reply["status"].as_str(), reply["observation"].as_str()) {
            (Some("PENDING_UNKNOWN"), None) if fields(reply, &["status", "tx_id_hex"]) => {
                &reply["tx_id_hex"] == tx
            }
            (Some(status @ ("PENDING_UNKNOWN" | "CHECKPOINTED")), None) => {
                // Node::local_status is also the already-checkpointed Submit
                // reply. Keep its exact DATA shape and the existing 64 KiB
                // native response bound; receipt bytes grant no authority here.
                fields(
                    reply,
                    &[
                        "tx_id_hex",
                        "status",
                        "receipt_b64",
                        "checkpoint_height",
                        "last_error",
                    ],
                ) && &reply["tx_id_hex"] == tx
                    && serde_json::to_vec(reply).is_ok_and(|raw| raw.len() <= 64 * 1024)
                    && optional(&reply["last_error"], |code| {
                        serde_json::from_value::<cec_api::Code>(code.clone()).is_ok()
                    })
                    && optional(&reply["receipt_b64"], |receipt| {
                        receipt.as_str().is_some_and(|encoded| {
                            cec_api::decode(encoded, 64 * 1024).is_ok_and(|raw| !raw.is_empty())
                        })
                    })
                    && if status == "CHECKPOINTED" {
                        reply["checkpoint_height"]
                            .as_u64()
                            .is_some_and(|height| height > 0)
                    } else {
                        reply["checkpoint_height"].is_null() && reply["receipt_b64"].is_null()
                    }
            }
            (
                Some("UNKNOWN"),
                Some("JOB_DEADLINE" | "READY_WITHOUT_PARENT" | "MALFORMED_REPLY"),
            ) => fields(reply, &["status", "observation"]),
            (Some("UNKNOWN"), Some("TRANSPORT_UNCERTAIN"))
            | (Some("DEFERRED"), Some("NATIVE_ERROR_REPLY")) => {
                fields(reply, &["status", "observation", "api_code"])
                    && serde_json::from_value::<cec_api::Code>(reply["api_code"].clone()).is_ok()
            }
            _ => false,
        }
    }
    fields(
        value,
        &[
            "schema",
            "freshness",
            "height",
            "claims",
            "plans",
            "reserve_results",
        ],
    ) && value["schema"] == "cec-dpos-owner-status-v1"
        && value["freshness"] == "current"
        && value["height"].as_u64().is_some()
        && rows(&value["claims"], |claim| {
            fields(
                claim,
                &[
                    "claim",
                    "class",
                    "units",
                    "pool",
                    "effective_height",
                    "exposures",
                    "locked",
                ],
            ) && hashes(claim, &["claim", "pool"])
                && private_quantity::deserialize(&claim["units"]).is_ok()
                && numbers(claim, &["effective_height"])
                && claim["class"]
                    .as_u64()
                    .is_some_and(|class| (1..=13).contains(&class))
                && claim["locked"].is_boolean()
                && rows(&claim["exposures"], |exposure| {
                    fields(exposure, &["history", "basis", "accounted", "paid", "debt"])
                        && hash(&exposure["history"])
                        && private_quantity::deserialize(&exposure["basis"]).is_ok()
                        && numbers(exposure, &["accounted", "paid", "debt"])
                })
        })
        && rows(&value["plans"], |plan| {
            fields(
                plan,
                &[
                    "submission_reply",
                    "plan",
                    "tx",
                    "confirmed",
                    "proof_started",
                    "action",
                    "source",
                    "inputs",
                    "nullifiers",
                    "outputs",
                ],
            ) && hashes(plan, &["plan", "source"])
                && optional(&plan["tx"], hash)
                && optional(&plan["confirmed"], |at| {
                    at.as_array().is_some_and(|at| {
                        at.len() == 2
                            && at[0].as_u64().is_some_and(|height| height > 0)
                            && at[1]
                                .as_u64()
                                .is_some_and(|index| u32::try_from(index).is_ok())
                    })
                })
                && plan["proof_started"].is_boolean()
                && plan["action"]
                    .as_u64()
                    .is_some_and(|action| (1..=20).contains(&action))
                && ["inputs", "nullifiers", "outputs"]
                    .iter()
                    .all(|name| rows(&plan[*name], hash))
                && submission(&plan["submission_reply"], &plan["plan"], &plan["tx"])
        })
        && rows(&value["reserve_results"], |result| {
            fields(
                result,
                &[
                    "plan",
                    "transaction",
                    "index",
                    "binding",
                    "profile",
                    "nam_context",
                    "identity",
                    "source",
                    "statement",
                    "pool",
                    "predecessor",
                    "applied_height",
                    "applied_seconds",
                    "applied_nanos",
                    "block",
                    "origin",
                    "origin_height",
                    "amount",
                    "units",
                    "outcome",
                    "realized_height",
                ],
            ) && hashes(
                result,
                &[
                    "plan",
                    "transaction",
                    "binding",
                    "profile",
                    "nam_context",
                    "identity",
                    "source",
                    "statement",
                    "pool",
                    "block",
                    "origin",
                ],
            ) && numbers(
                result,
                &[
                    "predecessor",
                    "applied_height",
                    "applied_seconds",
                    "origin_height",
                    "amount",
                    "units",
                ],
            ) && result["index"]
                .as_u64()
                .is_some_and(|index| u32::try_from(index).is_ok())
                && result["applied_nanos"]
                    .as_u64()
                    .is_some_and(|nanos| nanos < 1_000_000_000)
                && result["units"] == result["amount"]
                && result["outcome"]
                    == if result["amount"] == 0 {
                        "EMPTY"
                    } else {
                        "POSITIVE"
                    }
                && optional(&result["realized_height"], |height| {
                    height.as_u64().is_some()
                })
        })
}

/// Closed informational result of the read-only confirmation lookup.
/// It carries neither current spending authority nor permission to skip guards.
pub(crate) fn confirmation_observation(value: &Value, plan: &str, current_only: bool) -> bool {
    fn fields(value: &Value, names: &[&str]) -> bool {
        value.as_object().is_some_and(|object| {
            object.len() == names.len() && names.iter().all(|name| object.contains_key(*name))
        })
    }
    fn hash(value: &Value) -> bool {
        value.as_str().is_some_and(|s| {
            s.len() == 64
                && s.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
    }
    if !serde_json::to_vec(value).is_ok_and(|raw| raw.len() <= 64 * 1024)
        || value["schema"] != "cec-dpos-confirmation-observation-v1"
        || !(value["freshness"] == "current" || (!current_only && value["freshness"] == "cached"))
        || value["plan"].as_str() != Some(plan)
        || !hash(&value["plan"])
    {
        return false;
    }
    if value["completed"] == false {
        return fields(value, &["schema", "freshness", "plan", "completed"]);
    }
    if value["completed"] != true
        || !fields(
            value,
            &[
                "schema",
                "freshness",
                "completed",
                "plan",
                "transaction",
                "height",
                "action",
                "outputs",
                "payout_atoms",
                "payout_nullifier",
                "reserve_result",
            ],
        )
        || !hash(&value["transaction"])
        || !value["height"].as_u64().is_some_and(|height| height > 0)
        || !value["action"]
            .as_u64()
            .is_some_and(|action| (1..=20).contains(&action))
        || !value["outputs"]
            .as_u64()
            .is_some_and(|outputs| u16::try_from(outputs).is_ok())
        || value["payout_atoms"].as_u64().is_none()
        || !(value["payout_nullifier"].is_null() || hash(&value["payout_nullifier"]))
    {
        return false;
    }
    let result = &value["reserve_result"];
    if !matches!(value["action"].as_u64(), Some(11 | 12)) {
        return result.is_null();
    }
    fields(
        result,
        &[
            "plan",
            "transaction",
            "index",
            "binding",
            "profile",
            "nam_context",
            "identity",
            "source",
            "statement",
            "pool",
            "predecessor",
            "applied_height",
            "applied_seconds",
            "applied_nanos",
            "block",
            "origin",
            "origin_height",
            "amount",
            "units",
            "outcome",
            "realized_height",
        ],
    ) && [
        "plan",
        "transaction",
        "binding",
        "profile",
        "nam_context",
        "identity",
        "source",
        "statement",
        "pool",
        "block",
        "origin",
    ]
    .iter()
    .all(|key| hash(&result[*key]))
        && [
            "predecessor",
            "applied_height",
            "applied_seconds",
            "origin_height",
            "amount",
            "units",
        ]
        .iter()
        .all(|key| result[*key].as_u64().is_some())
        && result["index"]
            .as_u64()
            .is_some_and(|index| u32::try_from(index).is_ok())
        && result["applied_nanos"]
            .as_u64()
            .is_some_and(|nanos| nanos < 1_000_000_000)
        && result["units"] == result["amount"]
        && result["outcome"]
            == if result["amount"] == 0 {
                "EMPTY"
            } else {
                "POSITIVE"
            }
        && (result["realized_height"].is_null()
            || result["realized_height"]
                .as_u64()
                .is_some_and(|height| height > 0))
        && if value["action"] == 11 {
            result["plan"] == value["plan"]
                && result["transaction"] == value["transaction"]
                && result["applied_height"] == value["height"]
        } else {
            result["realized_height"] == value["height"]
        }
}

fn result_summary(row: &ResultData, realized_height: Option<u64>) -> Value {
    json!({"plan":hex::encode(row.plan),"transaction":hex::encode(row.transaction),
        "index":row.index,"binding":hex::encode(row.binding),"profile":hex::encode(row.profile),
        "nam_context":hex::encode(row.nam_context),"identity":hex::encode(row.identity),
        "source":hex::encode(row.source),"statement":hex::encode(row.statement),
        "pool":hex::encode(row.pool),"predecessor":row.predecessor,
        "applied_height":row.applied_height,"applied_seconds":row.applied_seconds,
        "applied_nanos":row.applied_nanos,"block":hex::encode(row.block),
        "origin":hex::encode(row.origin),"origin_height":row.origin_height,
        "amount":row.amount,"units":row.amount,"outcome":if row.amount==0 {"EMPTY"}else{"POSITIVE"},
        "realized_height":realized_height})
}
fn summary(
    plan: &PlanData,
    policy: Id,
    estimate: crate::fee_estimator::FeeEstimate,
) -> Result<PlanSummary> {
    let s = plan.public()?;
    Ok(PlanSummary {
        plan: hex::encode(plan.id),
        action: s.action as u8,
        inputs: s
            .nullifiers
            .iter()
            .map(|n| hex::encode(n.bytes()))
            .collect(),
        outputs: s
            .outputs
            .iter()
            .map(|(c, _)| hex::encode(c.bytes()))
            .collect(),
        payout_atoms: s.payout_atoms,
        fee: plan.fee,
        policy: hex::encode(policy),
        estimate,
        funding_inputs: plan.funding.iter().map(hex::encode).collect(),
        target_atoms: s.target_atoms,
        commission_selection: s.commission_selection.map(|selection| CommissionSummary {
            pool: hex::encode(s.outputs[0].1.pool),
            predecessor: selection.predecessor,
            through_height: selection.through_height,
            units: lifetime_value(s.outputs[0].1.units.get()),
            quote: hex::encode(s.entitlement),
        }),
        reserve_selection: s.reserve_selection.map(|selection| ReserveSummary {
            pool: hex::encode(selection.pool),
            predecessor: selection.predecessor,
            source: hex::encode(selection.source(s.binding)),
        }),
        reserve_result: (s.action == Action::RealizeReserve).then(|| hex::encode(s.entitlement)),
        reserve_display: None,
    })
}
/// The admitted live owner profiles retain their earlier action sets. Extending
/// the closed accountant/inventory never appoints a live SelfBond withdrawal path.
pub(crate) fn check_live_claim_actions(statement: &dpos::Statement) -> Result<()> {
    if matches!(
        statement.action,
        Action::Deposit
            | Action::RealizeEntry
            | Action::RefundEntry
            | Action::RequestTarget
            | Action::RealizeTarget
            | Action::RequestReserve
            | Action::RequestMove
            | Action::RealizeMove
    ) {
        return Err(WalletError::Network);
    }
    if matches!(
        statement.action,
        Action::RequestExit | Action::RealizeExit | Action::Settle | Action::Redeem | Action::Merge
    ) && statement
        .inputs
        .iter()
        .chain(statement.outputs.iter().map(|(_, metadata)| metadata))
        .any(|metadata| metadata.role == cec_nam::genesis_partition::Role::SelfBond)
    {
        return Err(WalletError::Network);
    }
    if statement
        .inputs
        .iter()
        .chain(statement.outputs.iter().map(|(_, m)| m))
        .any(|m| m.move_lineage != [0; 32])
    {
        return Err(WalletError::Network);
    }
    Ok(())
}
fn check_admitted_history(
    genesis: &cec_abci::genesis::ApplicationGenesis,
    replayed: &cec_ledger::descriptor::NetworkDescriptor,
    context: cec_core::wire::Context,
    genesis_hash: Id,
) -> Result<()> {
    // Public replay reconstructs canonical descriptor data without carrying
    // transient local authority. Only the independently admitted original
    // genesis can authorize this owner; the replay must bind that same context.
    let admitted = genesis.ledger().descriptor();
    let raw: Value = serde_json::from_slice(admitted.bytes()).map_err(|_| WalletError::Artifact)?;
    if !matches!(
        raw.get("schema_version").and_then(Value::as_str),
        Some(
            "cec-network-dpos-i5-local-v1"
                | "cec-network-dpos-s06-local-v3"
                | "cec-network-dpos-s05-p7-local-v1"
                | "cec-network-dpos-s05-p9-local-v1"
                | "cec-network-dpos-s05-p10-local-v1"
                | "cec-network-dpos-s05-p11-local-v1"
                | "cec-network-nam-s10-local-v1"
                | "cec-network-nam-s12-local-v1"
        )
    ) || !admitted.dpos_enabled()
        || !admitted.network_admission_allowed()
        || replayed.bytes() != admitted.bytes()
        || context != genesis.ledger().context()
        || genesis_hash != genesis.ledger().genesis_hash()
    {
        return Err(WalletError::Network);
    }
    Ok(())
}
/// Shared owner composition from authenticated state and private consumed claims.
/// This grants no live admission, replay capability or writable archive authority.
pub(crate) fn continuation_witness(
    state: &cec_ledger::staking::State,
    secret: FieldBytes,
    mut inputs: Vec<dpos::Claim>,
    action: Action,
    units: Option<u128>,
    context: Id,
    native_root: Id,
) -> Result<Witness> {
    if inputs.len() != if action == Action::Merge { 2 } else { 1 } {
        return Err(WalletError::Request);
    }
    inputs.sort_by_key(|c| {
        c.nullifier(state.binding(), dpos::Artifacts::profile(), secret.field())
            .map(|n| n.bytes())
            .unwrap_or([0; 32])
    });
    let first = &inputs[0];
    let (outputs, atoms) = match action {
        Action::Split => (
            checked(dpos::split_metadata(
                &first.metadata,
                dpos::Shares::new(units.ok_or(WalletError::Request)?),
            ))?,
            0,
        ),
        Action::RequestExit => {
            let nf = checked(first.nullifier(
                state.binding(),
                dpos::Artifacts::profile(),
                secret.field(),
            ))?;
            (
                checked(state.requested_metadata(
                    &first.metadata,
                    dpos::Shares::new(units.ok_or(WalletError::Request)?),
                    nf.bytes(),
                ))?,
                0,
            )
        }
        Action::RequestReserve => {
            if units.is_some() {
                return Err(WalletError::Request);
            }
            let nf = checked(first.nullifier(
                state.binding(),
                dpos::Artifacts::profile(),
                secret.field(),
            ))?;
            (
                vec![checked(
                    state.requested_reserve_metadata(&first.metadata, nf.bytes()),
                )?],
                0,
            )
        }
        Action::RequestTarget => {
            let nf = checked(first.nullifier(
                state.binding(),
                dpos::Artifacts::profile(),
                secret.field(),
            ))?;
            (
                checked(
                    state.requested_target_metadata(
                        &first.metadata,
                        u64::try_from(units.ok_or(WalletError::Request)?)
                            .map_err(|_| WalletError::Request)?,
                        nf.bytes(),
                    ),
                )?,
                0,
            )
        }
        Action::RealizeEntry => (checked(state.realized_entry_metadata(&first.metadata))?, 0),
        Action::RefundEntry => {
            let (out, atoms) = checked(state.entry_refund_metadata(&first.metadata))?;
            (vec![out], atoms)
        }
        Action::RealizeTarget => (checked(state.realized_target_metadata(&first.metadata))?, 0),
        Action::RealizeExit => (vec![checked(state.realized_metadata(&first.metadata))?], 0),
        Action::Settle => (vec![checked(state.closure_metadata(&first.metadata))?], 0),
        Action::Redeem => {
            let (out, atoms) = checked(state.redeemed_metadata(&first.metadata))?;
            (vec![out], atoms)
        }
        Action::Merge => {
            let (out, atoms) =
                checked(state.merged_metadata(&first.metadata, &inputs[1].metadata))?;
            (vec![out], atoms)
        }
        _ => return Err(WalletError::Request),
    };
    let commitments = state.commitments();
    let tree = cec_nam::proof::NoteTree::new(commitments).map_err(|_| WalletError::History)?;
    let memberships = inputs
        .iter()
        .map(|claim| {
            let cm = checked(claim.commitment(state.binding(), dpos::Artifacts::profile()))?;
            let index = commitments
                .iter()
                .position(|c| *c == cm)
                .ok_or(WalletError::History)?;
            tree.membership(index as u32)
                .map_err(|_| WalletError::History)
        })
        .collect::<Result<Vec<_>>>()?;
    let payout = if atoms > 0 {
        Some(
            Opening::new(
                note::NATIVE,
                atoms,
                FieldBytes::from_field(
                    note::owner(secret.field()).map_err(|_| WalletError::Crypto)?,
                ),
            )
            .map_err(|_| WalletError::Note)?,
        )
    } else {
        None
    };
    let native_root = FieldBytes::new(native_root).map_err(|_| WalletError::History)?;
    if action == Action::RequestTarget {
        return checked(Witness::target_request(
            state.binding(),
            state.checkpoint(),
            checked(state.root())?,
            &inputs,
            memberships,
            secret.field(),
            outputs.into_iter().next().ok_or(WalletError::Request)?,
            u64::try_from(units.ok_or(WalletError::Request)?).map_err(|_| WalletError::Request)?,
            context,
            native_root,
        ));
    }
    checked(Witness::continuation(
        state.binding(),
        state.checkpoint(),
        checked(state.root())?,
        &inputs,
        memberships,
        secret.field(),
        outputs,
        action,
        payout,
        context,
        native_root,
    ))
}

/// Associate only the proof-derived payout with its actual accepted public note.
/// Shared by owner confirmation and closed component checks; grants no replay,
/// import, delivery, or live writer authority.
pub(crate) fn confirmed_payout_note(
    view: &mut impl crate::wallet_store::pndr_recovery::DposRecoveryView,
    secret: FieldBytes,
    network: Id,
    genesis: Id,
    witness: &Witness,
    verified: &cec_nam::proof::VerifiedOperation,
    inclusion: (u64, u32),
) -> Result<Option<(NamNoteData, ImportAssociation)>> {
    if verified
        .dpos_claim()
        .is_none_or(|c| c.statement() != &witness.statement)
        || view.applied(&verified.identity())? != Some(inclusion)
    {
        return Err(WalletError::History);
    }
    let Some(opening) = witness.payout_opening() else {
        return Ok(None);
    };
    confirmed_liquid_note(
        view, secret, network, genesis, opening, 0, verified, inclusion,
    )
    .map(Some)
}

pub(crate) fn confirmed_liquid_note(
    view: &mut impl crate::wallet_store::pndr_recovery::DposRecoveryView,
    secret: FieldBytes,
    network: Id,
    genesis: Id,
    opening: &Opening,
    output_index: u16,
    verified: &cec_nam::proof::VerifiedOperation,
    inclusion: (u64, u32),
) -> Result<(NamNoteData, ImportAssociation)> {
    let tx = verified.identity();
    if view.applied(&tx)? != Some(inclusion) {
        return Err(WalletError::History);
    }
    let mut found = None;
    for index in 0..view.payment_count()? {
        let row = view.payment(index)?;
        if row.tx == tx {
            if found.is_some() {
                return Err(WalletError::History);
            }
            found = Some(row);
        }
    }
    let row = found.ok_or(WalletError::History)?;
    let cm = opening.commitment().map_err(|_| WalletError::Note)?.bytes();
    let position = *row
        .output_positions
        .get(usize::from(output_index))
        .ok_or(WalletError::History)?;
    if row.height != inclusion.0
        || row.index != inclusion.1
        || row.payment != verified.bytes()
        || row.output_positions.len() != verified.body().outputs.len()
        || verified
            .body()
            .outputs
            .get(usize::from(output_index))
            .map(|c| c.bytes())
            != Some(cm)
        || opening.asset != note::NATIVE
        || view.commitment(position)? != cm
    {
        return Err(WalletError::History);
    }
    let nf = opening
        .nullifier(secret.field())
        .map_err(|_| WalletError::Note)?
        .bytes();
    let note = NamNoteData {
        origin: tx,
        output_index,
        nullifier: nf,
        commitment: cm,
        opening: opening.encode().map_err(|_| WalletError::Note)?.to_vec(),
        internal: true,
        position,
    };
    let association = ImportAssociation {
        network,
        genesis,
        profile: verified.body().context.proof,
        tid: tx,
        output_index,
        commitment: cm,
        nullifier: nf,
        position,
        accepted_height: inclusion.0,
        accepted_state: view.state_hash_at(inclusion.0)?,
    };
    Ok((note, association))
}

impl DposOwnerContext<'_> {
    fn dpos_gate(&mut self) -> Result<()> {
        let descriptor = self.genesis.ledger().descriptor();
        let raw: Value =
            serde_json::from_slice(descriptor.bytes()).map_err(|_| WalletError::Artifact)?;
        let root = if matches!(
            raw["schema_version"].as_str(),
            Some(
                "cec-network-dpos-s06-local-v3"
                    | "cec-network-dpos-s05-p7-local-v1"
                    | "cec-network-dpos-s05-p9-local-v1"
                    | "cec-network-dpos-s05-p10-local-v1"
                    | "cec-network-dpos-s05-p11-local-v1"
                    | "cec-network-nam-s10-local-v1"
            )
        ) {
            let permit = descriptor
                .local_pndr_authorization()
                .ok_or(WalletError::Network)?;
            let s06 = raw["schema_version"] == "cec-network-dpos-s06-local-v3";
            let p10 = raw["schema_version"] == "cec-network-dpos-s05-p10-local-v1";
            let p11 = raw["schema_version"] == "cec-network-dpos-s05-p11-local-v1";
            let s10 = raw["schema_version"] == "cec-network-nam-s10-local-v1";
            let binding = if s06 {
                cec_core::pndr_dpos_s06_binding::verify(&permit.manifest()["pndr_binding"])
            } else if s10 {
                cec_core::pndr_nam_s10_binding::verify(&permit.manifest()["pndr_binding"])
            } else if p11 {
                cec_core::pndr_p11_binding::verify(&permit.manifest()["pndr_binding"])
            } else if p10 {
                cec_core::pndr_p10_binding::verify(&permit.manifest()["pndr_binding"])
            } else if raw["schema_version"] == "cec-network-dpos-s05-p9-local-v1" {
                cec_core::pndr_p9_binding::verify(&permit.manifest()["pndr_binding"])
            } else {
                cec_core::pndr_p7_binding::verify(&permit.manifest()["pndr_binding"])
            }
            .map_err(|_| WalletError::Network)?;
            let owner_key = self.wallet.nam_owner()?.bytes();
            let owner = binding
                .owners
                .iter()
                .find(|o| o.owner_key == owner_key)
                .ok_or(WalletError::Network)?;
            if owner.owner_key != owner_key {
                return Err(WalletError::Network);
            }
            let restored = if s06 {
                let selected = permit.manifest()["pndr_binding"]["restored_owner_root"]
                    .as_str()
                    .ok_or(WalletError::Network)?;
                if ![
                    cec_core::pndr_dpos_s06_binding::RESTORED_OWNER_ROOT,
                    cec_core::pndr_dpos_s06_binding::PREFLIGHT_RESTORED_OWNER_ROOT,
                ]
                .contains(&selected)
                {
                    return Err(WalletError::Network);
                }
                selected
            } else if p11 {
                cec_core::pndr_p11_binding::RESTORED_OWNER_ROOT
            } else {
                cec_core::pndr_p10_binding::RESTORED_OWNER_ROOT
            };
            let wallet_root = if (p10 || p11 || s06) && self.config.wallet_dir.starts_with(restored)
            {
                let head = self.wallet.store.joint_head()?;
                let authority = head
                    .publication_authority()
                    .ok_or(WalletError::RecoveryGuarded)?;
                // The exact restored namespace alone never appoints a writer.
                // Its ordinary opener must have verified the same-pair FENCE.
                // Same-provider takeover retains the original pair. A
                // successor_anchor is specific to provider replacement and
                // would incorrectly require a different recovery operation.
                if authority.generation() == 0 {
                    return Err(WalletError::RecoveryGuarded);
                }
                std::path::PathBuf::from(restored)
            } else {
                owner.owner_root.clone()
            };
            wallet_root
                .canonicalize()
                .map_err(|_| WalletError::Network)?
        } else {
            std::path::Path::new(RUN_ROOT)
                .canonicalize()
                .map_err(|_| WalletError::Network)?
        };
        let wallet = self
            .config
            .wallet_dir
            .canonicalize()
            .map_err(|_| WalletError::Network)?;
        if wallet == root || !wallet.starts_with(&root) {
            return Err(WalletError::Network);
        }
        check_admitted_history(
            &self.genesis,
            self.view.network_descriptor(),
            self.view.context(),
            self.view.genesis_hash(),
        )?;
        self.wallet
            .store
            .check_joint_selection(self.view.selection_hash())?;
        self.wallet.store.check_native_writable()?;
        let head = self.wallet.store.joint_head()?;
        if !head.requires_publication_archive()
            || head
                .publication_capacity()
                .map_err(|_| WalletError::History)?
                != cec_core::pndr_publication::Capacity::DposI5LocalV1
        {
            return Err(WalletError::RecoveryGuarded);
        }
        self.wallet.store.audit_dpos_owner()
    }
    fn check_selected_claim_actions(&self, statement: &dpos::Statement) -> Result<()> {
        if self.genesis.ledger().descriptor().dpos_s06_local() {
            let descriptor = self.genesis.ledger().descriptor();
            if !descriptor.network_admission_allowed() {
                return Err(WalletError::Network);
            }
            let permit = descriptor
                .local_pndr_authorization()
                .ok_or(WalletError::Network)?;
            cec_core::pndr_dpos_s06_binding::verify(&permit.manifest()["pndr_binding"])
                .map_err(|_| WalletError::Network)?;
            Ok(())
        } else {
            check_live_claim_actions(statement)
        }
    }
    pub(crate) fn command(
        &mut self,
        command: Command,
        services: &crate::pndr_owner_services::PndrOwnerServices,
    ) -> Result<Value> {
        self.dpos_command_inner(command, Some(services))
    }
    fn dpos_command_inner(
        &mut self,
        command: Command,
        services: Option<&crate::pndr_owner_services::PndrOwnerServices>,
    ) -> Result<Value> {
        if !command.valid() {
            return Err(WalletError::Request);
        }
        self.dpos_gate()?;
        let s10 = self
            .genesis
            .ledger()
            .descriptor()
            .staking_config()
            .is_some_and(|c| {
                c.local_profile == cec_core::pndr_s28_capacity::NamS10Local::identity()
            });
        let s06 = self.genesis.ledger().descriptor().dpos_s06_local();
        if !s10
            && !s06
            && self.genesis.ledger().descriptor().dpos_reserve_capture()
            && !matches!(
                &command,
                Command::CaptureReserve { .. }
                    | Command::RealizeReserve { .. }
                    | Command::Status
                    | Command::Sync { .. }
                    | Command::Prove { .. }
                    | Command::Check { .. }
                    | Command::Submit { .. }
                    | Command::Confirm { .. }
                    | Command::LookupConfirmation { .. }
            )
        {
            return Err(WalletError::Network);
        }
        if !s10
            && !s06
            && self.genesis.ledger().descriptor().dpos_commission_share()
            && !matches!(
                &command,
                Command::Commission { .. }
                    | Command::Status
                    | Command::Sync { .. }
                    | Command::Prove { .. }
                    | Command::Check { .. }
                    | Command::Submit { .. }
                    | Command::Confirm { .. }
                    | Command::LookupConfirmation { .. }
            )
        {
            return Err(WalletError::Network);
        }
        match command {
            Command::Status => self.dpos_status(),
            Command::LookupDeposit {
                fee,
                pool,
                role,
                principal_atoms,
                source,
            } => self.lookup_deposit(fee, id(&pool)?, role, principal_atoms, id(&source)?),
            Command::LookupAdopt { fee, entitlement } => self.lookup_adopt(fee, id(&entitlement)?),
            Command::LookupPreparation { original } => self.lookup_preparation(&original),
            Command::Sync { height } => {
                if height < self.view.height() {
                    return Err(WalletError::History);
                }
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(1800);
                services
                    .ok_or(WalletError::RecoveryGuarded)?
                    .advance_history(self.wallet, self.view, height, deadline)?;
                Ok(json!({"height":self.view.height()}))
            }
            Command::Prove { plan } => {
                let tx = self.dpos_prove(id(&plan)?, services)?;
                Ok(json!({"plan":plan,"transaction":hex::encode(tx)}))
            }
            Command::Check { plan } => {
                let (tx, bytes) = self.dpos_checked_candidate(id(&plan)?)?;
                let candidate = Candidate::decode(&bytes).map_err(|_| WalletError::Artifact)?;
                let Kind::DposClaim { statement } = &candidate.body.kind else {
                    return Err(WalletError::Artifact);
                };
                Ok(json!({"plan":plan,"transaction":hex::encode(tx),
                    "candidate_sha256":hex::encode(Sha256::digest(&bytes)),
                    "proof_sha256":hex::encode(Sha256::digest(&candidate.proof)),
                    "statement_sha256":hex::encode(Sha256::digest(statement)),
                    "height":self.view.height(),"eligible":true}))
            }
            Command::Submit { plan } => self
                .prepare_submit(
                    id(&plan)?,
                    services.ok_or(WalletError::RecoveryGuarded)?,
                    None,
                    None,
                )?
                .run()
                .map(|r| r.response),
            Command::Confirm { plan } => self.dpos_confirm(id(&plan)?, false),
            Command::LookupConfirmation { plan } => self.lookup_confirmation(id(&plan)?),
            action => Ok(serde_json::to_value(self.dpos_prepare(action)?)
                .map_err(|_| WalletError::Artifact)?),
        }
    }
    fn lookup_preparation(&mut self, original: &Command) -> Result<Value> {
        if !self.genesis.ledger().descriptor().dpos_s06_local() {
            return Err(WalletError::Network);
        }
        // dpos_gate audited every protected plan/candidate/source/lock. Select
        // only the original exact claim opening; no plan is inferred or created.
        let terms = ClaimPreparationTerms::original(original)?;
        let secret = self.wallet.nam_secret()?;
        let plan = retained_claim_preparation(self.wallet.store.dpos_plans()?, &terms, secret)?;
        let witness = plan.witness(secret)?;
        let statement = &witness.statement;
        let state = self
            .view
            .staking()
            .map_err(|_| WalletError::History)?
            .ok_or(WalletError::Network)?;
        let context = self.view.network_descriptor().nam_context().clone();
        if statement.binding != state.binding()
            || statement.profile != dpos::Artifacts::profile()
            || statement.nam_context != context.identity()
            || statement.nullifiers.len() != 1
            || !state
                .commitments()
                .iter()
                .any(|cm| cm.bytes() == terms.claim)
        {
            return Err(WalletError::RecoveryGuarded);
        }
        self.check_selected_claim_actions(statement)?;
        let nf = statement.nullifiers[0].bytes();
        if !self.wallet.store.dpos_claim_locked(&nf)? {
            return Err(WalletError::RecoveryGuarded);
        }
        let status = self.wallet.store.dpos_status(&plan.id)?;
        let inclusion = match status.tx {
            Some(tx) => self.view.applied(&tx).map_err(|_| WalletError::History)?,
            None => None,
        };
        check_retained_adopt_inclusion(state.claim_spent(nf), status.confirmed, inclusion)?;
        if inclusion.is_some()
            && statement
                .outputs
                .iter()
                .any(|(cm, _)| !state.commitments().contains(cm))
        {
            return Err(WalletError::History);
        }
        for nf in &plan.funding {
            if self.view.spend(nf).map_err(|_| WalletError::History)? != inclusion.and(status.tx) {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        Ok(
            json!({"schema":"cec-dpos-retained-preparation-v1","freshness":"current","audited":true,"retained":true,
            "plan":hex::encode(plan.id),"action":statement.action as u8,"original":original,
            "inputs":statement.nullifiers.iter().map(|nf|hex::encode(nf.bytes())).collect::<Vec<_>>(),
            "input_claims":[hex::encode(terms.claim)],
            "outputs":statement.outputs.iter().map(|(cm,_)|hex::encode(cm.bytes())).collect::<Vec<_>>(),
            "fee":plan.fee,"payout_atoms":statement.payout_atoms,
            "funding_inputs":plan.funding.iter().map(hex::encode).collect::<Vec<_>>(),
            "owner":hex::encode(self.wallet.nam_owner()?.bytes()),"binding":hex::encode(state.binding()),
            "profile":hex::encode(statement.profile),"nam_context":hex::encode(context.identity()),
            "policy":hex::encode(context.policy),"transaction":status.tx.map(hex::encode),
            "proof_started":status.proof_started,"confirmed":status.confirmed,"included":inclusion,"original_advice_available":false}),
        )
    }
    fn lookup_adopt(&mut self, fee: u64, entitlement: Id) -> Result<Value> {
        if !self.genesis.ledger().descriptor().dpos_s06_local() {
            return Err(WalletError::Network);
        }
        // dpos_gate has audited the entire selected graph, including every
        // retained source, funding lock and candidate. Absence is never inferred
        // from a failed decode or a different plan using the same source.
        let selected =
            retained_adopt_for_entitlement(self.wallet.store.dpos_plans()?, entitlement)?;
        let state = self
            .view
            .staking()
            .map_err(|_| WalletError::History)?
            .ok_or(WalletError::Network)?;
        let owner = self.wallet.nam_owner()?;
        check_adopt_lookup_source(checked(state.entitlement(entitlement))?, entitlement, owner)?;
        let metadata = checked(state.initial_metadata(entitlement))?;
        let context = self.view.network_descriptor().nam_context().clone();
        let Some(plan) = selected else {
            if self.wallet.store.dpos_source_locked(&entitlement)?
                || state.source_consumed(entitlement)
            {
                return Err(WalletError::RecoveryGuarded);
            }
            return Ok(absent_adopt_lookup(
                fee,
                entitlement,
                owner,
                state.binding(),
                context.identity(),
                context.policy,
            ));
        };
        let witness = plan.witness(self.wallet.nam_secret()?)?;
        let statement = &witness.statement;
        if statement.binding != state.binding()
            || statement.profile != dpos::Artifacts::profile()
            || statement.nam_context != context.identity()
            || !adopt_terms_match(statement, plan.fee, fee, entitlement, owner, &metadata)
        {
            return Err(WalletError::RecoveryGuarded);
        }
        self.check_selected_claim_actions(statement)?;
        // A historical source may be consumed by this exact retained candidate.
        // The signed view, retained graph audit and source output/funding checks
        // distinguish that case from another adoption or unknown consumption.
        let status = self.wallet.store.dpos_status(&plan.id)?;
        let inclusion = match status.tx {
            Some(tx) => self.view.applied(&tx).map_err(|_| WalletError::History)?,
            None => None,
        };
        check_retained_adopt_inclusion(
            state.source_consumed(entitlement),
            status.confirmed,
            inclusion,
        )?;
        if inclusion.is_some()
            && statement
                .outputs
                .iter()
                .any(|(cm, _)| !state.commitments().contains(cm))
        {
            return Err(WalletError::History);
        }
        for nf in &plan.funding {
            let spent = self.view.spend(nf).map_err(|_| WalletError::History)?;
            if spent != inclusion.and(status.tx) {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        Ok(
            json!({"plan":hex::encode(plan.id),"action":statement.action as u8,
            "inputs":statement.nullifiers.iter().map(|nf|hex::encode(nf.bytes())).collect::<Vec<_>>(),
            "outputs":statement.outputs.iter().map(|(cm,_)|hex::encode(cm.bytes())).collect::<Vec<_>>(),
            "fee":plan.fee,"payout_atoms":statement.payout_atoms,
            "funding_inputs":plan.funding.iter().map(hex::encode).collect::<Vec<_>>(),
            "owner":hex::encode(owner.bytes()),"binding":hex::encode(state.binding()),
            "profile":hex::encode(statement.profile),"nam_context":hex::encode(context.identity()),
            "policy":hex::encode(context.policy),"entitlement":hex::encode(entitlement),
            "transaction":status.tx.map(hex::encode),"confirmed":status.confirmed,"included":inclusion,
            "retained":true,"audited":true,"original_advice_available":false}),
        )
    }
    fn lookup_deposit(
        &mut self,
        fee: u64,
        pool: Id,
        role: DepositRole,
        principal_atoms: u64,
        source: Id,
    ) -> Result<Value> {
        if !self.genesis.ledger().descriptor().dpos_s06_local() {
            return Err(WalletError::Network);
        }
        // dpos_command_inner already checked original admission, current writer,
        // protected selection and the complete private plan/source/lock audit.
        let selected = retained_deposit_for_source(self.wallet.store.dpos_plans()?, source)?;
        let state = self
            .view
            .staking()
            .map_err(|_| WalletError::History)?
            .ok_or(WalletError::Network)?;
        let Some(plan) = selected else {
            if self.wallet.store.dpos_source_locked(&source)?
                || state.source_consumed(source)
                || state.entry_record(source).is_some()
            {
                return Err(WalletError::RecoveryGuarded);
            }
            return absent_deposit_lookup(
                Command::LookupDeposit {
                    fee,
                    pool: hex::encode(pool),
                    role,
                    principal_atoms,
                    source: hex::encode(source),
                },
                self.wallet.nam_owner()?,
                state.binding(),
                self.view.network_descriptor().nam_context().identity(),
                self.view.network_descriptor().nam_context().policy,
            );
        };
        // Reconstruct only the retained witness/openings; no randomness, debit
        // selection, reservation, advice, proof or submission is performed here.
        let witness = plan.witness(self.wallet.nam_secret()?)?;
        let statement = &witness.statement;
        if statement.binding != state.binding()
            || statement.profile != dpos::Artifacts::profile()
            || statement.nam_context != self.view.network_descriptor().nam_context().identity()
            || !deposit_terms_match(
                statement,
                plan.fee,
                fee,
                pool,
                role,
                principal_atoms,
                source,
            )
        {
            return Err(WalletError::RecoveryGuarded);
        }
        self.check_selected_claim_actions(statement)?;
        Ok(
            json!({"plan":hex::encode(plan.id),"action":statement.action as u8,
            "inputs":statement.nullifiers.iter().map(|nf|hex::encode(nf.bytes())).collect::<Vec<_>>(),
            "outputs":statement.outputs.iter().map(|(cm,_)|hex::encode(cm.bytes())).collect::<Vec<_>>(),
            "fee":plan.fee,"payout_atoms":statement.payout_atoms,
            "funding_inputs":plan.funding.iter().map(hex::encode).collect::<Vec<_>>(),
            "policy":hex::encode(self.view.network_descriptor().nam_context().policy),
            "source":hex::encode(source),"pool":hex::encode(pool),"role":role,
            "principal_atoms":principal_atoms,"retained":true,"original_advice_available":false}),
        )
    }
    fn dpos_status(&mut self) -> Result<Value> {
        let secret = self.wallet.nam_secret()?;
        let state = self
            .view
            .staking()
            .map_err(|_| WalletError::History)?
            .ok_or(WalletError::Network)?;
        let mut claims = Vec::new();
        for row in self.wallet.store.dpos_claims()? {
            let c = row.opening()?;
            let cm = checked(c.commitment(row.binding, row.profile))?;
            let nf = checked(c.nullifier(row.binding, row.profile, secret.field()))?;
            if row.binding != state.binding()
                || row.profile != dpos::Artifacts::profile()
                || !state.commitments().contains(&cm)
            {
                return Err(WalletError::History);
            }
            claims.push(json!({"claim":hex::encode(cm.bytes()),"class":c.metadata.class as u8,"units":lifetime_value(c.metadata.units.get()),"pool":hex::encode(c.metadata.pool),"effective_height":c.metadata.effective_height,"exposures":c.metadata.exposures.iter().map(|e|json!({"history":hex::encode(e.history),"basis":lifetime_value(e.basis.get()),"accounted":e.accounted.get(),"paid":e.paid.get(),"debt":e.debt.get()})).collect::<Vec<_>>(),"locked":self.wallet.store.dpos_claim_locked(&nf.bytes())?}));
        }
        let mut plans = Vec::new();
        for plan in self.wallet.store.dpos_plans()? {
            let status = self.wallet.store.dpos_status(&plan.id)?;
            let statement = plan.public()?;
            let input_claims = plan
                .inputs
                .iter()
                .map(|encoded| {
                    let raw = cec_api::decode(encoded, dpos::MAX_CLAIM_BYTES)
                        .map_err(|_| WalletError::Artifact)?;
                    let claim = checked(dpos::Claim::decode(&raw))?;
                    Ok(hex::encode(
                        checked(claim.commitment(statement.binding, statement.profile))?.bytes(),
                    ))
                })
                .collect::<Result<Vec<_>>>()?;
            let submission = self
                .wallet
                .store
                .runtime_job_record(submission_record(plan.id))?
                .map(|raw| serde_json::from_slice::<Value>(&raw).map_err(|_| WalletError::Artifact))
                .transpose()?;
            plans.push(json!({"submission_reply":submission,"plan":hex::encode(plan.id),"tx":status.tx.map(hex::encode),"confirmed":status.confirmed,"proof_started":status.proof_started,"action":statement.action as u8,"source":hex::encode(statement.entitlement),"inputs":input_claims,"nullifiers":statement.nullifiers.iter().map(|n|hex::encode(n.bytes())).collect::<Vec<_>>(),"outputs":statement.outputs.iter().map(|(cm,_)|hex::encode(cm.bytes())).collect::<Vec<_>>()}));
        }
        let mut results = Vec::new();
        for row in self.wallet.store.dpos_results()? {
            let result = checked(state.reserve_result_by_identity(row.identity))?;
            if !row.matches(result)
                || row.binding != state.binding()
                || row.profile != dpos::Artifacts::profile()
                || row.nam_context != self.view.network_descriptor().nam_context().identity()
                || self
                    .view
                    .applied(&row.transaction)
                    .map_err(|_| WalletError::History)?
                    != Some((row.applied_height, row.index))
            {
                return Err(WalletError::History);
            }
            results.push(result_summary(&row, result.realized_height));
        }
        Ok(
            json!({"schema":"cec-dpos-owner-status-v1","freshness":"current","height":self.view.height(),"claims":claims,"plans":plans,"reserve_results":results}),
        )
    }
    fn dpos_prepare(&mut self, command: Command) -> Result<PlanSummary> {
        let s10 = self
            .genesis
            .ledger()
            .descriptor()
            .staking_config()
            .is_some_and(|c| {
                c.local_profile == cec_core::pndr_s28_capacity::NamS10Local::identity()
            });
        let s06 = self.genesis.ledger().descriptor().dpos_s06_local();
        let state = s06_prepare_stage(
            s06,
            PrepareStage::Witness,
            self.view
                .staking()
                .map_err(|_| WalletError::History)
                .and_then(|s| s.ok_or(WalletError::Network)),
        )?;
        let secret = s06_prepare_stage(s06, PrepareStage::Witness, self.wallet.nam_secret())?;
        let context = self.view.network_descriptor().nam_context().identity();
        let fee = match &command {
            Command::Deposit { fee, .. }
            | Command::RealizeEntry { fee, .. }
            | Command::RefundEntry { fee, .. }
            | Command::Move { fee, .. }
            | Command::RealizeMove { fee, .. }
            | Command::Adopt { fee, .. }
            | Command::Commission { fee, .. }
            | Command::CaptureReserve { fee, .. }
            | Command::RealizeReserve { fee, .. }
            | Command::Split { fee, .. }
            | Command::Request { fee, .. }
            | Command::WithdrawReserve { fee, .. }
            | Command::WithdrawAboveTarget { fee, .. }
            | Command::RealizeTarget { fee, .. }
            | Command::Realize { fee, .. }
            | Command::Close { fee, .. }
            | Command::Redeem { fee, .. }
            | Command::Merge { fee, .. } => *fee,
            _ => return Err(WalletError::Request),
        };
        if matches!(
            &command,
            Command::Deposit { .. }
                | Command::RealizeEntry { .. }
                | Command::RefundEntry { .. }
                | Command::Move { .. }
                | Command::RealizeMove { .. }
        ) && !self.genesis.ledger().descriptor().dpos_s06_local()
        {
            return Err(WalletError::Network);
        }
        let witness = match command {
            Command::Deposit {
                pool,
                role,
                principal_atoms,
                source,
                ..
            } => {
                let pool = id(&pool)?;
                let source = id(&source)?;
                let principal = s06_prepare_checked(
                    s06,
                    PrepareStage::Funding,
                    Units::new(
                        principal_atoms
                            .checked_mul(dpos::Q)
                            .ok_or(WalletError::Arithmetic)?,
                    ),
                )?;
                s06_prepare_checked(
                    s06,
                    PrepareStage::Witness,
                    Witness::deposit(
                        state.binding(),
                        state.checkpoint(),
                        source,
                        secret.field(),
                        s06_prepare_checked(
                            s06,
                            PrepareStage::Witness,
                            state.pending_entry_metadata(pool, role.native(), principal, source),
                        )?,
                        context,
                        FieldBytes::new(self.view.root()).map_err(|_| WalletError::History)?,
                    ),
                )?
            }
            Command::Move {
                claim,
                units,
                destination,
                ..
            } => {
                let input = self.wallet.store.dpos_claim(&id(&claim)?)?;
                if input.binding != state.binding() || input.profile != dpos::Artifacts::profile() {
                    return Err(WalletError::Network);
                }
                crate::dpos_move::prepare_dpos_move_request(
                    &state,
                    secret,
                    input.opening()?,
                    checked(Units::new(units))?,
                    id(&destination)?,
                    context,
                    self.view.root(),
                )?
            }
            Command::RealizeMove { claim, .. } => {
                let input = self.wallet.store.dpos_claim(&id(&claim)?)?;
                if input.binding != state.binding() || input.profile != dpos::Artifacts::profile() {
                    return Err(WalletError::Network);
                }
                crate::dpos_move::prepare_dpos_move_realization(
                    &state,
                    secret,
                    input.opening()?,
                    context,
                    self.view.root(),
                )?
            }
            Command::CaptureReserve { pool, .. } => {
                if !s10 && !self.genesis.ledger().descriptor().dpos_reserve_capture() {
                    return Err(WalletError::Network);
                }
                let pool = id(&pool)?;
                if checked(state.financial_owner(pool))? != self.wallet.nam_owner()? {
                    return Err(WalletError::Network);
                }
                if !s06
                    && self
                        .wallet
                        .store
                        .dpos_results()?
                        .iter()
                        .any(|r| r.amount != 0)
                {
                    return Err(WalletError::RecoveryGuarded);
                }
                checked(Witness::reserve_capture(
                    state.binding(),
                    state.checkpoint(),
                    checked(state.reserve_selection(pool))?,
                    secret.field(),
                    context,
                    FieldBytes::new(self.view.root()).map_err(|_| WalletError::History)?,
                ))?
            }
            Command::RealizeReserve { result, .. } => {
                if !s10 && !self.genesis.ledger().descriptor().dpos_reserve_capture() {
                    return Err(WalletError::Network);
                }
                // Live P9/P10 retain their original single-realization scope.
                // The core store separately locks each immutable result, so
                // archived R1 does not prohibit component continuation of R2.
                if !s06
                    && self
                        .wallet
                        .store
                        .dpos_plans()?
                        .iter()
                        .any(|p| p.public().is_ok_and(|s| s.action == Action::RealizeReserve))
                {
                    return Err(WalletError::Limit);
                }
                let identity = id(&result)?;
                let protected = self.wallet.store.dpos_result(&identity)?;
                let result = checked(state.reserve_result_by_identity(identity))?;
                if !protected.matches(result)
                    || protected.binding != state.binding()
                    || protected.profile != dpos::Artifacts::profile()
                    || protected.nam_context != context
                    || checked(state.financial_owner(result.pool))? != self.wallet.nam_owner()?
                    || self
                        .view
                        .applied(&protected.transaction)
                        .map_err(|_| WalletError::History)?
                        != Some((protected.applied_height, protected.index))
                {
                    return Err(WalletError::History);
                }
                checked(Witness::reserve_realization(
                    state.binding(),
                    state.checkpoint(),
                    identity,
                    secret.field(),
                    checked(state.reserve_realization_metadata(identity))?,
                    context,
                    FieldBytes::new(self.view.root()).map_err(|_| WalletError::History)?,
                ))?
            }
            Command::Commission {
                pool,
                through_height,
                ..
            } => {
                if !s10 && !self.genesis.ledger().descriptor().dpos_commission_share() {
                    return Err(WalletError::Network);
                }
                let pool = id(&pool)?;
                if checked(state.financial_owner(pool))? != self.wallet.nam_owner()? {
                    return Err(WalletError::Network);
                }
                let credit = checked(state.commission_credit_through(pool, through_height))?;
                let selection = credit.selection();
                checked(
                    checked(Witness::adoption(
                        state.binding(),
                        state.checkpoint(),
                        credit.identity,
                        secret.field(),
                        credit.metadata,
                        context,
                        FieldBytes::new(self.view.root()).map_err(|_| WalletError::History)?,
                    ))?
                    .with_commission_selection(selection),
                )?
            }
            Command::Adopt { entitlement, .. } => {
                let entitlement = id(&entitlement)?;
                checked(Witness::adoption(
                    state.binding(),
                    state.checkpoint(),
                    entitlement,
                    secret.field(),
                    checked(state.initial_metadata(entitlement))?,
                    context,
                    FieldBytes::new(self.view.root()).map_err(|_| WalletError::History)?,
                ))?
            }
            command => {
                let (ids, action) = match &command {
                    Command::RealizeEntry { claim, .. } => (vec![id(claim)?], Action::RealizeEntry),
                    Command::RefundEntry { claim, .. } => (vec![id(claim)?], Action::RefundEntry),
                    Command::Split { claim, .. } => (vec![id(claim)?], Action::Split),
                    Command::Request { claim, .. } => (vec![id(claim)?], Action::RequestExit),
                    Command::WithdrawReserve { claim, .. } => {
                        (vec![id(claim)?], Action::RequestReserve)
                    }
                    Command::WithdrawAboveTarget { claim, .. } => {
                        (vec![id(claim)?], Action::RequestTarget)
                    }
                    Command::RealizeTarget { claim, .. } => {
                        (vec![id(claim)?], Action::RealizeTarget)
                    }
                    Command::Realize { claim, .. } => (vec![id(claim)?], Action::RealizeExit),
                    Command::Close { claim, .. } => (vec![id(claim)?], Action::Settle),
                    Command::Redeem { claim, .. } => (vec![id(claim)?], Action::Redeem),
                    Command::Merge { left, right, .. } => {
                        (vec![id(left)?, id(right)?], Action::Merge)
                    }
                    _ => return Err(WalletError::Request),
                };
                let mut inputs = Vec::new();
                for cm in ids {
                    let row = self.wallet.store.dpos_claim(&cm)?;
                    if row.binding != state.binding() || row.profile != dpos::Artifacts::profile() {
                        return Err(WalletError::Network);
                    }
                    inputs.push(row.opening()?);
                }
                let units = match command {
                    Command::Split { units, .. } | Command::Request { units, .. } => Some(units),
                    Command::WithdrawAboveTarget { target_atoms, .. } => {
                        Some(u128::from(target_atoms))
                    }
                    _ => None,
                };
                continuation_witness(
                    &state,
                    secret,
                    inputs,
                    action,
                    units,
                    context,
                    self.view.root(),
                )?
            }
        };
        self.check_selected_claim_actions(&witness.statement)?;
        if matches!(
            witness.statement.action,
            Action::CaptureReserve | Action::RealizeReserve
        ) {
            checked(state.check(&witness.statement))?;
        }
        let display = witness
            .statement
            .reserve_selection
            .filter(|_| witness.statement.action == Action::CaptureReserve)
            .map(|selection| -> Result<ReserveDisplay> {
                Ok(ReserveDisplay {
                    height: self.view.height(),
                    units: s06_prepare_checked(
                        s06,
                        PrepareStage::Witness,
                        state.diagnostics_for(selection.pool),
                    )?
                    .commission_reserve
                    .get(),
                    nonbinding: true,
                })
            })
            .transpose()?;
        let mut plan = s06_prepare_stage(
            s06,
            PrepareStage::Funding,
            PlanData::from_witness(&witness, self.view.root()),
        )?;
        let principal = s06_prepare_checked(
            s06,
            PrepareStage::Funding,
            witness.statement.principal_atoms(),
        )?;
        if fee > 0 || principal > 0 {
            plan = s06_prepare_stage(
                s06,
                PrepareStage::Funding,
                (|| {
                    let request = crate::NamPaymentRequest {
                        network: self.view.context().network,
                        legs: vec![],
                        fee,
                    };
                    let (intent, _inputs, changes) = if principal > 0 {
                        self.wallet
                            .pndr_select_nam_stake(self.view, plan.id, &request, principal)?
                    } else {
                        self.wallet
                            .pndr_select_nam_debit(self.view, plan.id, &request, None)?
                    };
                    if changes.len() > 1 || changes.iter().any(|(asset, _)| *asset != note::NATIVE)
                    {
                        return Err(WalletError::Note);
                    }
                    let change = changes
                        .first()
                        .map(|(_, amount)| {
                            Opening::new(note::NATIVE, *amount, self.wallet.nam_owner()?)
                                .map_err(|_| WalletError::Note)
                        })
                        .transpose()?;
                    plan.with_funding(fee, &intent, change.as_ref())
                })(),
            )?;
        }
        let estimate = s06_prepare_stage(
            s06,
            PrepareStage::Advice,
            (|| {
                let bound = plan.resource_bound(self.view.network_descriptor())?;
                crate::fee_estimator::estimate_current_for_usage(
                    self.view,
                    &self.genesis,
                    bound,
                    vec![],
                    crate::fee_estimator::MAX_AGE_SECONDS,
                    true,
                    cec_abci::pndr_transport::current_request_deadline(),
                )
            })(),
        )?;
        s06_prepare_stage(
            s06,
            PrepareStage::Reserve,
            self.wallet.store.dpos_reserve(&plan),
        )?;
        s06_prepare_stage(
            s06,
            PrepareStage::Refresh,
            self.wallet.refresh_view(self.view),
        )?;
        let mut summary = summary(
            &plan,
            self.view.network_descriptor().nam_context().policy,
            estimate,
        )?;
        summary.reserve_display = display;
        Ok(summary)
    }
    fn dpos_prove(
        &mut self,
        id: Id,
        services: Option<&crate::pndr_owner_services::PndrOwnerServices>,
    ) -> Result<Id> {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(1800);
        if let Some(job) = self.prepare_proof(id, deadline, services)? {
            self.commit_proof(job.run()?)?;
        }
        Ok(self
            .wallet
            .store
            .dpos_candidate(&id)?
            .ok_or(WalletError::RecoveryGuarded)?
            .id)
    }
    fn dpos_checked_candidate(&mut self, id: Id) -> Result<(Id, Vec<u8>)> {
        let plan = self.wallet.store.dpos_plan(&id)?;
        self.check_selected_claim_actions(&plan.public()?)?;
        let retained = self
            .wallet
            .store
            .dpos_candidate(&id)?
            .ok_or(WalletError::RecoveryGuarded)?;
        let bytes = cec_api::decode(&retained.bytes, cec_nam::operation::MAX_CANDIDATE)
            .map_err(|_| WalletError::Artifact)?;
        let candidate = Candidate::decode(&bytes).map_err(|_| WalletError::Artifact)?;
        let statement = checked(plan.public()?.encode())?;
        plan.check_candidate(&candidate)?;
        if candidate.identity().map_err(|_| WalletError::Artifact)? != retained.id
            || candidate.body.root.bytes() != plan.native_root
            || !matches!(&candidate.body.kind, Kind::DposClaim { statement: bytes } if *bytes == statement)
            || self
                .view
                .validate_retained_payment(&bytes)
                .map_err(|_| WalletError::History)?
                != retained.id
        {
            return Err(WalletError::History);
        }
        Ok((retained.id, bytes))
    }
    pub(crate) fn prepare_submit(
        &mut self,
        id: Id,
        services: &crate::pndr_owner_services::PndrOwnerServices,
        parent: Option<std::time::Instant>,
        native_ready: Option<crate::pndr_owner_runtime::NativeReadyHook>,
    ) -> Result<DposSubmitJob> {
        self.dpos_gate()?;
        let (tx, bytes) = self.dpos_checked_candidate(id)?;
        let s06 = self.genesis.ledger().descriptor().dpos_s06_local();
        if s06 || self.wallet.store.dpos_plan(&id)?.fee > 0 {
            services.dpos_claim_release_preflight(self.wallet, self.view, id)?;
        }
        if s06
            || (self.genesis.ledger().descriptor().dpos_reserve_capture()
                && self.wallet.store.dpos_plan(&id)?.public()?.action == Action::CaptureReserve)
        {
            services.dpos_completion_preflight(self.wallet, id)?;
            self.wallet.refresh_view(self.view)?;
        }
        let head = self.wallet.store.joint_head()?;
        let authority = head
            .publication_authority()
            .ok_or(WalletError::RecoveryGuarded)?;
        let selected = head.selection_hash().map_err(|_| WalletError::History)?;
        Ok(DposSubmitJob {
            plan: id,
            tx,
            bytes,
            address: self.config.api_address,
            authority,
            selected,
            parent,
            native_ready,
            chain_dispatch: None,
        })
    }
    pub(crate) fn record_submission(&mut self, result: DposSubmitResult) -> Result<()> {
        self.dpos_gate()?;
        let (tx, _) = self.dpos_checked_candidate(result.plan)?;
        if tx != result.tx {
            return Err(WalletError::RecoveryGuarded);
        }
        let data = serde_json::to_vec(&result.response).map_err(|_| WalletError::Artifact)?;
        if data.len() > 64 * 1024 {
            return Err(WalletError::Limit);
        }
        // This is a retained transport reply, never inclusion or refusal authority.
        self.wallet
            .store
            .runtime_job_write(submission_record(result.plan), &data, false)?;
        self.wallet.refresh_view(self.view)
    }
    fn lookup_confirmation(&mut self, id: Id) -> Result<Value> {
        let mut value = if self.wallet.store.dpos_status(&id)?.confirmed.is_some() {
            // This shares every proof, inclusion, ownership and private-row
            // validation with Confirm, but cannot enter its durable write path.
            let mut value = self.dpos_confirm(id, true)?;
            value["completed"] = json!(true);
            value
        } else {
            json!({"plan":hex::encode(id),"completed":false})
        };
        value["schema"] = json!("cec-dpos-confirmation-observation-v1");
        value["freshness"] = json!("current");
        Ok(value)
    }
    fn dpos_confirm(&mut self, id: Id, completed_only: bool) -> Result<Value> {
        let plan = self.wallet.store.dpos_plan(&id)?;
        self.check_selected_claim_actions(&plan.public()?)?;
        let retained = self
            .wallet
            .store
            .dpos_candidate(&id)?
            .ok_or(WalletError::RecoveryGuarded)?;
        let inclusion = self
            .view
            .applied(&retained.id)
            .map_err(|_| WalletError::History)?
            .ok_or(WalletError::History)?;
        let witness = plan.witness(self.wallet.nam_secret()?)?;
        let statement = &witness.statement;
        let bytes = cec_api::decode(&retained.bytes, cec_nam::operation::MAX_CANDIDATE)
            .map_err(|_| WalletError::Artifact)?;
        let verified = cec_nam::proof::Verifier::new(
            self.view.network_descriptor().nam_context().clone(),
            self.view.network_descriptor().nam_artifacts(),
        )
        .map_err(|_| WalletError::Artifact)?
        .verify(&bytes)
        .map_err(|_| WalletError::Crypto)?;
        if verified.identity() != retained.id
            || verified
                .dpos_claim()
                .is_none_or(|c| c.statement() != statement)
        {
            return Err(WalletError::History);
        }
        let decoded = Candidate::decode(&bytes).map_err(|_| WalletError::Artifact)?;
        plan.check_candidate(&decoded)?;
        for nf in &plan.funding {
            if self.view.spend(nf).map_err(|_| WalletError::History)? != Some(retained.id) {
                return Err(WalletError::History);
            }
        }
        let state = self
            .view
            .staking()
            .map_err(|_| WalletError::History)?
            .ok_or(WalletError::Network)?;
        for (cm, _) in &statement.outputs {
            if !state.commitments().contains(cm) {
                return Err(WalletError::History);
            }
        }
        let mut captured_realized_height = None;
        let reserve_result = if statement.action == Action::CaptureReserve {
            let selection = statement.reserve_selection.ok_or(WalletError::History)?;
            let result = checked(state.reserve_result(selection.pool, statement.entitlement))?;
            captured_realized_height = result.realized_height;
            Some(ResultData::authenticated(
                &plan,
                retained.id,
                inclusion,
                result,
            )?)
        } else {
            None
        };
        let realized = if statement.action == Action::RealizeReserve {
            let row = self.wallet.store.dpos_result(&statement.entitlement)?;
            let result = checked(state.reserve_result_by_identity(statement.entitlement))?;
            if !row.matches(result)
                || result.realized_height != Some(inclusion.0)
                || statement
                    .outputs
                    .iter()
                    .map(|(_, m)| m.clone())
                    .collect::<Vec<_>>()
                    != vec![checked(result.metadata())?]
            {
                return Err(WalletError::History);
            }
            Some(result_summary(&row, result.realized_height))
        } else {
            None
        };
        let network = self.view.context().network;
        let note = confirmed_payout_note(
            self.view,
            self.wallet.nam_secret()?,
            network,
            self.wallet
                .store
                .metadata()?
                .binding
                .as_ref()
                .ok_or(WalletError::Network)?
                .genesis,
            &witness,
            &verified,
            inclusion,
        )?;
        let fee_note = plan
            .fee_change_opening()?
            .as_ref()
            .map(|opening| {
                confirmed_liquid_note(
                    self.view,
                    self.wallet.nam_secret()?,
                    network,
                    self.wallet
                        .store
                        .metadata()?
                        .binding
                        .as_ref()
                        .ok_or(WalletError::Network)?
                        .genesis,
                    opening,
                    u16::from(witness.payout_opening().is_some()),
                    &verified,
                    inclusion,
                )
            })
            .transpose()?;
        if completed_only {
            self.wallet.store.dpos_check_confirmed_funded_rows(
                &plan,
                retained.id,
                inclusion,
                note.as_ref().map(|(n, a)| (n, a)),
                fee_note.as_ref().map(|(n, a)| (n, a)),
                reserve_result.as_ref(),
            )?;
        } else {
            self.wallet.store.dpos_confirm_funded_rows(
                &plan,
                retained.id,
                inclusion,
                note.as_ref().map(|(n, a)| (n, a)),
                fee_note.as_ref().map(|(n, a)| (n, a)),
                reserve_result.as_ref(),
            )?;
        }
        if !completed_only {
            self.wallet.refresh_view(self.view)?;
        }
        Ok(
            json!({"plan":hex::encode(id),"transaction":hex::encode(retained.id),"height":inclusion.0,"action":statement.action as u8,"outputs":statement.outputs.len(),"payout_atoms":statement.payout_atoms,"payout_nullifier":note.as_ref().map(|(n,_)|hex::encode(n.nullifier)),"reserve_result":reserve_result.as_ref().map(|r|result_summary(r,captured_realized_height)).or(realized)}),
        )
    }
}

fn submission_record(plan: Id) -> Id {
    let mut hash = Sha256::new();
    hash.update(b"CEC-DPOS-OWNER-SUBMISSION-REPLY-v1\0");
    hash.update(plan);
    hash.finalize().into()
}
pub(crate) struct DposSubmitJob {
    plan: Id,
    tx: Id,
    bytes: Vec<u8>,
    address: std::net::SocketAddr,
    authority: std::sync::Arc<cec_abci::pndr_publication::Authority>,
    selected: Id,
    parent: Option<std::time::Instant>,
    native_ready: Option<crate::pndr_owner_runtime::NativeReadyHook>,
    chain_dispatch: Option<crate::pndr_owner_backend::ChainDispatch>,
}
pub(crate) struct DposSubmitResult {
    pub(crate) plan: Id,
    tx: Id,
    response: Value,
}
impl DposSubmitJob {
    pub(crate) fn with_chain_dispatch(
        mut self,
        chain: crate::pndr_owner_backend::ChainDispatch,
    ) -> Self {
        self.chain_dispatch = Some(chain);
        self
    }
    pub(crate) fn run(self) -> Result<DposSubmitResult> {
        let guard = || {
            if self
                .authority
                .verified_current_head()
                .map_err(|_| cec_api::Code::Unavailable)?
                != self.selected
            {
                return Err(cec_api::Code::Unavailable);
            }
            // Provider readiness/head authentication can wait. Recheck the
            // native chain generation and freshness at the actual write edge.
            if let Some(chain) = &self.chain_dispatch {
                chain.check().map_err(|_| cec_api::Code::Unavailable)?;
            }
            // The full head check already challenged both providers after Ready.
            // Do not repeat that observation before opening the same request.
            Ok(())
        };
        let response = submit_with_readiness_retry(
            self.address,
            &cec_api::Request::SubmitPayment {
                payment_b64: cec_api::encode(&self.bytes),
            },
            self.parent,
            guard,
            self.native_ready.as_deref(),
        );
        Ok(DposSubmitResult {
            plan: self.plan,
            tx: self.tx,
            response: json!({"plan":hex::encode(self.plan),"transaction":hex::encode(self.tx),"candidate_sha256":hex::encode(Sha256::digest(&self.bytes)),"submission":response}),
        })
    }
}

/// Retry only an observed native readiness refusal. Every attempt sends the
/// same request through fresh write guards within the unchanged original parent.
/// At most three 30s I/O allowances retain the original 90s aggregate ceiling;
/// synchronous authorization keeps its existing separate transport allowance.
/// A timeout, failed guard or malformed reply remains UNKNOWN. Failure
/// observations retain candidate identity; none releases inputs or proves finality.
fn submit_with_readiness_retry(
    address: std::net::SocketAddr,
    request: &cec_api::Request,
    parent: Option<std::time::Instant>,
    mut guard: impl FnMut() -> cec_api::Result<()>,
    native_ready: Option<&(dyn Fn() -> cec_api::Result<()> + Send + Sync)>,
) -> Value {
    use std::time::{Duration, Instant};
    for attempt in 0..3 {
        let timeout = match parent {
            Some(end) => {
                let remaining = end.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return json!({"status":"UNKNOWN","observation":"JOB_DEADLINE"});
                }
                (remaining / 2).min(Duration::from_secs(30))
            }
            None => Duration::from_secs(30),
        };
        let response = match (parent, native_ready) {
            (Some(end), Some(ready)) => cec_api::http::post_blocking_guarded_local_until_ready(
                address,
                request,
                64 * 1024,
                timeout,
                end,
                &mut guard,
                ready,
            ),
            (Some(end), None) => cec_api::http::post_blocking_guarded_local_until(
                address,
                request,
                64 * 1024,
                timeout,
                end,
                &mut guard,
            ),
            (None, None) => cec_api::http::post_blocking_guarded(
                address,
                request,
                64 * 1024,
                timeout,
                &mut guard,
            ),
            (None, Some(_)) => {
                return json!({"status":"UNKNOWN","observation":"READY_WITHOUT_PARENT"});
            }
        };
        match response {
            Ok(reply) => match (reply.ok, reply.code, reply.data) {
                (true, None, Some(value)) => return value,
                (false, Some(cec_api::Code::NotReady), None) if attempt < 2 => {
                    std::thread::sleep(parent.map_or(Duration::from_millis(100), |end| {
                        Duration::from_millis(100)
                            .min(end.saturating_duration_since(Instant::now()))
                    }));
                }
                (false, Some(code), None) => {
                    return json!({"status":"DEFERRED","observation":"NATIVE_ERROR_REPLY","api_code":code});
                }
                _ => return json!({"status":"UNKNOWN","observation":"MALFORMED_REPLY"}),
            },
            Err(code) => {
                return json!({"status":"UNKNOWN","observation":"TRANSPORT_UNCERTAIN","api_code":code});
            }
        }
    }
    unreachable!("bounded readiness retry returns its last observation")
}

#[cfg(test)]
mod submission_transport_tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::time::{Duration, Instant};

    fn exchange(replies: Vec<Value>) -> (Value, Vec<Vec<u8>>, usize) {
        exchange_with_parent(replies, Some(Instant::now() + Duration::from_secs(5)))
    }

    fn exchange_with_parent(
        replies: Vec<Value>,
        parent: Option<Instant>,
    ) -> (Value, Vec<Vec<u8>>, usize) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let mut bodies = Vec::new();
            for reply in replies {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut raw = Vec::new();
                let header_end = loop {
                    let mut byte = [0];
                    stream.read_exact(&mut byte).unwrap();
                    raw.push(byte[0]);
                    if raw.ends_with(b"\r\n\r\n") {
                        break raw.len();
                    }
                };
                let length: usize = std::str::from_utf8(&raw)
                    .unwrap()
                    .lines()
                    .find_map(|line| {
                        line.to_ascii_lowercase()
                            .strip_prefix("content-length:")
                            .map(|n| n.trim().parse().unwrap())
                    })
                    .unwrap();
                raw.resize(header_end + length, 0);
                stream.read_exact(&mut raw[header_end..]).unwrap();
                bodies.push(raw[header_end..].to_vec());
                let reply = serde_json::to_vec(&reply).unwrap();
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    reply.len()
                )
                .unwrap();
                stream.write_all(&reply).unwrap();
            }
            bodies
        });
        let request = cec_api::Request::SubmitPayment {
            payment_b64: "AQID".into(),
        };
        use std::sync::atomic::{AtomicUsize, Ordering};
        let guards = AtomicUsize::new(0);
        let handoffs = AtomicUsize::new(0);
        let ready = || {
            assert!(guards.load(Ordering::SeqCst) > handoffs.load(Ordering::SeqCst));
            handoffs.fetch_add(1, Ordering::SeqCst);
            Ok(())
        };
        let result = submit_with_readiness_retry(
            address,
            &request,
            parent,
            || {
                guards.fetch_add(1, Ordering::SeqCst);
                Ok(())
            },
            parent.map(|_| &ready as &(dyn Fn() -> cec_api::Result<()> + Send + Sync)),
        );
        let bodies = server.join().unwrap();
        assert_eq!(
            handoffs.load(Ordering::SeqCst),
            if parent.is_some() { bodies.len() } else { 0 }
        );
        (result, bodies, guards.load(Ordering::SeqCst))
    }

    #[test]
    fn not_ready_retries_exact_bytes_with_fresh_guards() {
        let (result, bodies, guards) = exchange(vec![
            json!({"ok":false,"code":"NOT_READY","data":null}),
            json!({"ok":true,"code":null,"data":{"status":"PENDING_UNKNOWN"}}),
        ]);
        assert_eq!(result["status"], "PENDING_UNKNOWN");
        assert_eq!(bodies.len(), 2);
        assert_eq!(bodies[0], bodies[1]);
        assert!(guards >= 4);
    }

    #[test]
    fn known_readiness_refusal_stays_bounded_and_visible() {
        let (result, bodies, _) =
            exchange(vec![json!({"ok":false,"code":"NOT_READY","data":null}); 3]);
        assert_eq!(bodies.len(), 3);
        assert_eq!(result["status"], "DEFERRED");
        assert_eq!(result["api_code"], "NOT_READY");
    }

    #[test]
    fn daemon_without_parent_keeps_bounded_retries_and_fresh_guards() {
        let (result, bodies, guards) = exchange_with_parent(
            vec![json!({"ok":false,"code":"NOT_READY","data":null}); 3],
            None,
        );
        assert_eq!(bodies.len(), 3);
        assert!(guards >= 6);
        assert_eq!(result["status"], "DEFERRED");
    }

    #[test]
    fn malformed_envelope_and_other_native_errors_do_not_retry() {
        for (reply, status, observation) in [
            (
                json!({"ok":true,"code":"NOT_READY","data":null}),
                "UNKNOWN",
                "MALFORMED_REPLY",
            ),
            (
                json!({"ok":false,"code":"MALFORMED","data":null}),
                "DEFERRED",
                "NATIVE_ERROR_REPLY",
            ),
            (
                json!("invalid response data"),
                "UNKNOWN",
                "TRANSPORT_UNCERTAIN",
            ),
        ] {
            let (result, bodies, _) = exchange(vec![reply]);
            assert_eq!(bodies.len(), 1);
            assert_eq!(result["status"], status);
            assert_eq!(result["observation"], observation);
        }
    }

    #[test]
    fn failed_guard_and_expired_parent_never_dispatch() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let request = cec_api::Request::SubmitPayment {
            payment_b64: "AQID".into(),
        };
        let mut guards = 0;
        let result = submit_with_readiness_retry(
            address,
            &request,
            Some(Instant::now() + Duration::from_secs(1)),
            || {
                guards += 1;
                Err(cec_api::Code::Unavailable)
            },
            None,
        );
        assert_eq!(result["status"], "UNKNOWN");
        assert_eq!(guards, 1);
        let result = submit_with_readiness_retry(
            address,
            &request,
            Some(Instant::now()),
            || panic!("expired guard"),
            None,
        );
        assert_eq!(result["observation"], "JOB_DEADLINE");
        assert!(listener.accept().is_err());
    }

    #[test]
    fn native_ready_refusal_or_missing_parent_never_connects() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let request = cec_api::Request::SubmitPayment {
            payment_b64: "AQID".into(),
        };
        let refuse = || Err(cec_api::Code::Unavailable);
        for parent in [None, Some(Instant::now() + Duration::from_secs(1))] {
            let result = submit_with_readiness_retry(
                listener.local_addr().unwrap(),
                &request,
                parent,
                || Ok(()),
                Some(&refuse),
            );
            assert_eq!(result["status"], "UNKNOWN");
            assert!(listener.accept().is_err());
        }
    }

    #[test]
    fn slow_guard_cannot_renew_original_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let request = cec_api::Request::SubmitPayment {
            payment_b64: "AQID".into(),
        };
        let end = Instant::now() + Duration::from_millis(40);
        let result = submit_with_readiness_retry(
            listener.local_addr().unwrap(),
            &request,
            Some(end),
            || {
                std::thread::sleep(Duration::from_millis(60));
                Ok(())
            },
            None,
        );
        assert_eq!(result["status"], "UNKNOWN");
        assert!(listener.accept().is_err());
    }
}

/// Detached proof material; it contains no wallet/store or service authority.
pub(crate) struct DposProofJob {
    plan: Id,
    witness: Witness,
    inputs: Vec<cec_nam::proof::SpendWitness>,
    change: Vec<Opening>,
    fee: u64,
    context: cec_nam::operation::Context,
    artifacts: std::sync::Arc<cec_nam::proof::Artifacts>,
    deadline: std::time::Instant,
}
pub(crate) struct DposProofResult {
    pub(crate) plan: Id,
    candidate: Candidate,
}
impl DposProofJob {
    pub(crate) fn run(self) -> Result<DposProofResult> {
        #[cfg(test)]
        let proving_started = std::time::Instant::now();
        if std::time::Instant::now() >= self.deadline {
            return Err(WalletError::RecoveryGuarded);
        }
        let claim = dpos::Artifacts::shared().map_err(|_| WalletError::Crypto)?;
        let candidate = cec_nam::proof::Prover::new(self.artifacts.clone())
            .map_err(|_| WalletError::Crypto)?
            .fund_claim(
                &self.context,
                &claim,
                &self.witness,
                self.inputs,
                &self.change,
                self.fee,
            )
            .map_err(|_| WalletError::Crypto)?;
        // Preserve completed bytes even if observation elapsed during proving.
        // Current writer/admission checks still own any later publication/release.
        #[cfg(test)]
        eprintln!(
            "DPOS_PROOF_COST stage=PROVE elapsed_ms={}",
            proving_started.elapsed().as_millis()
        );
        Ok(DposProofResult {
            plan: self.plan,
            candidate,
        })
    }
}
impl DposOwnerContext<'_> {
    pub(crate) fn prepare_proof(
        &mut self,
        plan: Id,
        deadline: std::time::Instant,
        services: Option<&crate::pndr_owner_services::PndrOwnerServices>,
    ) -> Result<Option<DposProofJob>> {
        self.dpos_gate()?;
        let row = self.wallet.store.dpos_plan(&plan)?;
        self.check_selected_claim_actions(&row.public()?)?;
        if self.wallet.store.dpos_candidate(&plan)?.is_some() {
            return Ok(None);
        }
        if self.wallet.store.dpos_status(&plan)?.proof_started {
            // A missing worker result never authorizes another randomized proof.
            return Err(WalletError::RecoveryGuarded);
        }
        if self.genesis.ledger().descriptor().dpos_s06_local() {
            services
                .ok_or(WalletError::RecoveryGuarded)?
                .dpos_completion_preflight(self.wallet, plan)?;
            self.wallet.refresh_view(self.view)?;
        }
        let witness = row.witness(self.wallet.nam_secret()?)?;
        let inputs = self.wallet.store.dpos_funding_witnesses(&row)?;
        for nf in &row.funding {
            if self
                .view
                .spend(nf)
                .map_err(|_| WalletError::History)?
                .is_some()
                || self
                    .wallet
                    .store
                    .lock_data(nf)?
                    .is_none_or(|l| l.original != plan)
            {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        let change = row.fee_change_opening()?.into_iter().collect();
        let context = self.view.network_descriptor().nam_context().clone();
        let artifacts = self.view.network_descriptor().nam_artifacts();
        self.wallet.store.dpos_begin_proof(plan)?;
        self.wallet.refresh_view(self.view)?;
        Ok(Some(DposProofJob {
            plan,
            witness,
            inputs,
            change,
            fee: row.fee,
            context,
            artifacts,
            deadline,
        }))
    }
    pub(crate) fn commit_proof(&mut self, result: DposProofResult) -> Result<()> {
        self.dpos_gate()?;
        let plan = self.wallet.store.dpos_plan(&result.plan)?;
        self.check_selected_claim_actions(&plan.public()?)?;
        plan.check_candidate(&result.candidate)?;
        let bytes = result
            .candidate
            .encode()
            .map_err(|_| WalletError::Artifact)?;
        cec_nam::proof::Verifier::new(
            self.view.network_descriptor().nam_context().clone(),
            self.view.network_descriptor().nam_artifacts(),
        )
        .map_err(|_| WalletError::Artifact)?
        .verify(&bytes)
        .map_err(|_| WalletError::Crypto)?;
        self.wallet
            .store
            .dpos_retain_candidate(&plan, &result.candidate)?;
        self.wallet.refresh_view(self.view)
    }
}

impl CurrentWallet {
    pub fn dpos_command(&mut self, command: Command) -> Result<Value> {
        DposOwnerContext {
            wallet: &mut self.wallet,
            view: &mut self.view,
            config: &self.config,
            genesis: &self.genesis,
        }
        .dpos_command_inner(command, None)
    }
    pub(crate) fn dpos_command_with_services(
        &mut self,
        command: Command,
        services: &crate::pndr_owner_services::PndrOwnerServices,
    ) -> Result<Value> {
        DposOwnerContext {
            wallet: &mut self.wallet,
            view: &mut self.view,
            config: &self.config,
            genesis: &self.genesis,
        }
        .command(command, services)
    }
}

/// Reproduce the actual original-context admission/replay distinction without
/// opening a working wallet, provider, native engine or signing history.
#[cfg(all(test, feature = "pndr-local-network-candidate"))]
#[test]
#[ignore = "requires original I5 owner configuration; read-only genesis inspection"]
fn dpos_i5_reopened_history_requires_original_admission_and_exact_context() {
    use cec_abci::{cli::NamProfileFiles, genesis::ApplicationGenesis};
    use cec_ledger::descriptor::NetworkDescriptor;
    let path = std::path::PathBuf::from(
        std::env::var_os("CEC_DPOS_I5_OWNER_CONFIG").expect("I5_OWNER_CONFIG"),
    );
    let config: crate::pndr_owner_runtime::OwnerRuntimeConfig =
        serde_json::from_slice(&crate::secret_store::read_private(&path, 128 * 1024).unwrap())
            .unwrap();
    let profile = NamProfileFiles::load(&config.profile_directory).unwrap();
    let helper = config.history_helper.worker().unwrap();
    let engine = id(&config.engine_genesis.sha256_hex).unwrap();
    let configuration = id(&config.expected.config_hex).unwrap();
    let crate::pndr_owner_runtime::ReleaseSettings::Local { authorization, .. } = config.release
    else {
        panic!("I5_ORIGINAL_LOCAL_PERMIT");
    };
    let permit = authorization.private_bytes(262144).unwrap();
    let genesis = ApplicationGenesis::load_dpos_i5_local(
        &helper.path,
        &config.engine_genesis.path,
        engine,
        configuration,
        profile.artifacts(),
        profile.trust(),
        &permit,
    )
    .unwrap();
    let admitted = genesis.ledger().descriptor();
    let replayed = NetworkDescriptor::parse_nam(
        admitted.bytes(),
        admitted.nam_genesis(),
        admitted.nam_artifacts(),
        genesis.initialization_trust().descriptor,
    )
    .unwrap();
    assert!(admitted.network_admission_allowed());
    assert!(!replayed.network_admission_allowed());
    let context = genesis.ledger().context();
    let original = genesis.ledger().genesis_hash();
    assert!(check_admitted_history(&genesis, &replayed, context, original).is_ok());
    let mut wrong_context = context;
    wrong_context.config[0] ^= 1;
    assert!(check_admitted_history(&genesis, &replayed, wrong_context, original).is_err());
    let mut wrong_genesis = original;
    wrong_genesis[0] ^= 1;
    assert!(check_admitted_history(&genesis, &replayed, context, wrong_genesis).is_err());
    let mut changed_value: Value = serde_json::from_slice(admitted.bytes()).unwrap();
    let count = changed_value["consensus_limits"]["max_checkpoint_transactions"]
        .as_u64()
        .unwrap();
    changed_value["consensus_limits"]["max_checkpoint_transactions"] =
        json!(if count == 1 { 2 } else { 1 });
    let changed_bytes = cec_core::cj::encode(&changed_value).unwrap();
    let changed = NetworkDescriptor::parse_nam(
        &changed_bytes,
        admitted.nam_genesis(),
        admitted.nam_artifacts(),
        cec_ledger::descriptor_digest(&changed_bytes),
    )
    .unwrap();
    assert!(check_admitted_history(&genesis, &changed, context, original).is_err());
    // The same real genesis loaded only for inspection carries no local permit
    // and cannot become owner authority merely because its bytes match.
    let unadmitted = ApplicationGenesis::load_nam(
        &helper.path,
        &config.engine_genesis.path,
        engine,
        configuration,
        profile.artifacts(),
        profile.trust(),
    )
    .unwrap();
    assert!(check_admitted_history(&unadmitted, &replayed, context, original).is_err());
}

#[cfg(test)]
mod s06_command_tests {
    use super::*;
    fn retained_claim_fixture(entry: bool) -> (FieldBytes, PlanData, Command) {
        use cec_nam::dpos::{Claim, Class, Exposure, Metadata};
        let secret = crate::nam_spending_secret(&[7; 32]).unwrap();
        let units = Units::from_atoms(8).unwrap();
        let source = [6; 32];
        let metadata = Metadata {
            pool: [1; 32],
            role: cec_nam::genesis_partition::Role::Delegation,
            class: if entry {
                Class::PendingEntry
            } else {
                Class::Active
            },
            units: units.into(),
            effective_height: 1,
            maturity_seconds: 0,
            reservation: if entry { source } else { [0; 32] },
            target_lineage: [0; 32],
            move_lineage: [0; 32],
            exposures: vec![Exposure::new(if entry { source } else { [2; 32] }, units)],
        };
        let input = Claim::new(secret.field(), source, metadata.clone()).unwrap();
        let cm = input
            .commitment([3; 32], dpos::Artifacts::profile())
            .unwrap();
        let tree = cec_nam::proof::NoteTree::new(&[cm]).unwrap();
        let (action, outputs, command) = if entry {
            let active = Metadata {
                class: Class::Active,
                reservation: [0; 32],
                effective_height: 2,
                exposures: vec![Exposure::new([2; 32], units)],
                ..metadata
            };
            (
                Action::RealizeEntry,
                vec![active],
                Command::RealizeEntry {
                    fee: 0,
                    claim: hex::encode(cm.bytes()),
                },
            )
        } else {
            let requested = Units::from_atoms(4).unwrap();
            let mut outputs = dpos::split_metadata(&metadata, requested).unwrap();
            let pending = outputs.last_mut().unwrap();
            pending.class = Class::Reserved;
            pending.reservation = input
                .nullifier([3; 32], dpos::Artifacts::profile(), secret.field())
                .unwrap()
                .bytes();
            (
                Action::RequestExit,
                outputs,
                Command::Request {
                    fee: 0,
                    claim: hex::encode(cm.bytes()),
                    units: u128::from(requested.get()),
                },
            )
        };
        let root = FieldBytes::from_field(secret.field());
        let witness = Witness::continuation(
            [3; 32],
            [8; 32],
            tree.root(),
            &[input],
            vec![tree.membership(0).unwrap()],
            secret.field(),
            outputs,
            action,
            None,
            [9; 32],
            root,
        )
        .unwrap();
        (
            secret,
            PlanData::from_witness(&witness, root.bytes()).unwrap(),
            command,
        )
    }

    #[test]
    fn retained_preparation_lookup_selects_exact_original_and_refuses_conflicts() {
        for entry in [false, true] {
            let (secret, plan, original) = retained_claim_fixture(entry);
            let before = serde_json::to_vec(&plan).unwrap();
            let terms = ClaimPreparationTerms::original(&original).unwrap();
            assert_eq!(
                retained_claim_preparation(vec![plan.clone()], &terms, secret)
                    .unwrap()
                    .id,
                plan.id
            );
            assert!(retained_claim_preparation(vec![], &terms, secret).is_err());
            assert!(
                retained_claim_preparation(vec![plan.clone(), plan.clone()], &terms, secret)
                    .is_err()
            );
            let mut changed = ClaimPreparationTerms::original(&original).unwrap();
            changed.fee += 1;
            assert!(retained_claim_preparation(vec![plan.clone()], &changed, secret).is_err());
            changed = ClaimPreparationTerms::original(&original).unwrap();
            changed.claim = [5; 32];
            assert!(retained_claim_preparation(vec![plan.clone()], &changed, secret).is_err());
            changed = ClaimPreparationTerms::original(&original).unwrap();
            changed.action = Action::Settle;
            assert!(retained_claim_preparation(vec![plan.clone()], &changed, secret).is_err());
            changed = ClaimPreparationTerms::original(&original).unwrap();
            changed.destination = Some([4; 32]);
            assert!(retained_claim_preparation(vec![plan.clone()], &changed, secret).is_err());
            if !entry {
                changed = ClaimPreparationTerms::original(&original).unwrap();
                changed.units = Some(1);
                assert!(retained_claim_preparation(vec![plan.clone()], &changed, secret).is_err());
            }
            let mut corrupt = plan.clone();
            corrupt.statement = "invalid".into();
            assert!(
                retained_claim_preparation(vec![corrupt, plan.clone()], &terms, secret).is_err()
            );
            let wrong_owner = crate::nam_spending_secret(&[8; 32]).unwrap();
            assert!(retained_claim_preparation(vec![plan.clone()], &terms, wrong_owner).is_err());
            assert_eq!(serde_json::to_vec(&plan).unwrap(), before);
        }
    }

    #[test]
    fn qn01_private_quantity_json_remains_exact() {
        let amount = cec_nam::dpos::MAX_CLAIM_SHARES;
        for units in [1, u128::from(u64::MAX), amount] {
            let command = Command::Request {
                fee: 0,
                claim: hex::encode([6; 32]),
                units,
            };
            assert!(command.valid());
            let value = serde_json::to_value(&command).unwrap();
            assert_eq!(value["units"], lifetime_value(units));
            let decoded: Command = serde_json::from_value(value).unwrap();
            let Command::Request { units: actual, .. } = decoded else {
                panic!()
            };
            assert_eq!(actual, units);
        }
        for value in [
            "01".to_string(),
            "1".to_string(),
            "-1".to_string(),
            (amount + 1).to_string(),
        ] {
            assert!(
                serde_json::from_value::<Command>(
                    json!({"op":"request","fee":0,"claim":hex::encode([6;32]),"units":value})
                )
                .is_err()
            );
        }
    }

    #[test]
    fn preparation_lookup_is_typed_bounded_and_never_treats_status_as_a_plan() {
        let claim = hex::encode([6; 32]);
        let supported = [
            Command::RealizeEntry {
                fee: 7,
                claim: claim.clone(),
            },
            Command::RefundEntry {
                fee: 7,
                claim: claim.clone(),
            },
            Command::RealizeMove {
                fee: 7,
                claim: claim.clone(),
            },
            Command::Request {
                fee: 7,
                claim: claim.clone(),
                units: 3,
            },
            Command::Move {
                fee: 7,
                claim: claim.clone(),
                units: 3,
                destination: hex::encode([8; 32]),
            },
            Command::Realize {
                fee: 7,
                claim: claim.clone(),
            },
            Command::Close {
                fee: 7,
                claim: claim.clone(),
            },
            Command::Redeem {
                fee: 7,
                claim: claim.clone(),
            },
        ];
        for original in supported {
            assert!(original.prepares_plan());
            let lookup = original.preparation_lookup().unwrap();
            assert!(lookup.valid() && !lookup.prepares_plan());
            let Command::LookupPreparation { original: echoed } = &lookup else {
                panic!()
            };
            assert_eq!(
                serde_json::to_value(echoed).unwrap(),
                serde_json::to_value(&original).unwrap()
            );
            assert!(
                !Command::LookupPreparation {
                    original: Box::new(lookup)
                }
                .valid()
            );
        }
        for not_prepared in [
            Command::Status,
            Command::Sync { height: 1 },
            Command::Prove {
                plan: claim.clone(),
            },
            Command::Check {
                plan: claim.clone(),
            },
            Command::Submit {
                plan: claim.clone(),
            },
            Command::Confirm {
                plan: claim.clone(),
            },
            Command::LookupConfirmation {
                plan: claim.clone(),
            },
        ] {
            assert!(!not_prepared.prepares_plan());
        }
        let unsupported = Command::Split {
            fee: 7,
            claim,
            units: 3,
        };
        assert!(unsupported.prepares_plan() && unsupported.preparation_lookup().is_none());
        assert!(
            !Command::LookupPreparation {
                original: Box::new(unsupported)
            }
            .valid()
        );
        assert!(
            Command::RealizeEntry {
                fee: 7,
                claim: "00".repeat(32)
            }
            .preparation_lookup()
            .is_none()
        );
        assert!(
            serde_json::from_value::<Command>(
                json!({"op":"lookup_preparation","original":{"op":"status"},"plan":"invented"})
            )
            .is_err()
        );
    }

    #[test]
    fn retained_deposit_terms_reject_changed_approval_without_mutation() {
        use cec_nam::dpos::{Class, Exposure, Metadata};
        let secret = crate::nam_spending_secret(&[7; 32]).unwrap();
        let source = [6; 32];
        let principal = Units::from_atoms(6).unwrap();
        let mut root = [0; 32];
        root[0] = 9;
        let metadata = Metadata {
            pool: [1; 32],
            role: cec_nam::genesis_partition::Role::Delegation,
            class: Class::PendingEntry,
            units: principal.into(),
            effective_height: 1,
            maturity_seconds: 0,
            reservation: source,
            target_lineage: [0; 32],
            move_lineage: [0; 32],
            exposures: vec![Exposure::new(source, principal)],
        };
        let witness = Witness::deposit(
            [3; 32],
            [8; 32],
            source,
            secret.field(),
            metadata,
            [9; 32],
            FieldBytes::new(root).unwrap(),
        )
        .unwrap();
        let statement = &witness.statement;
        let before = statement.encode().unwrap();
        assert!(deposit_terms_match(
            statement,
            7,
            7,
            [1; 32],
            DepositRole::Delegation,
            6,
            source
        ));
        for (fee, pool, role, atoms, requested_source) in [
            (8, [1; 32], DepositRole::Delegation, 6, source),
            (7, [2; 32], DepositRole::Delegation, 6, source),
            (7, [1; 32], DepositRole::SelfBond, 6, source),
            (7, [1; 32], DepositRole::Delegation, 5, source),
            (7, [1; 32], DepositRole::Delegation, 6, [5; 32]),
        ] {
            assert!(!deposit_terms_match(
                statement,
                7,
                fee,
                pool,
                role,
                atoms,
                requested_source
            ));
        }
        assert_eq!(statement.encode().unwrap(), before);
        let plan = PlanData::from_witness(&witness, root).unwrap();
        let plan_before = serde_json::to_vec(&plan).unwrap();
        assert!(
            retained_deposit_for_source(vec![], source)
                .unwrap()
                .is_none()
        );
        assert!(
            retained_deposit_for_source(vec![plan.clone()], [5; 32])
                .unwrap()
                .is_none()
        );
        assert_eq!(
            retained_deposit_for_source(vec![plan.clone()], source)
                .unwrap()
                .unwrap()
                .id,
            plan.id
        );
        assert!(matches!(
            retained_deposit_for_source(vec![plan.clone(), plan.clone()], source),
            Err(WalletError::RecoveryGuarded)
        ));
        let mut malformed = plan.clone();
        malformed.statement = "invalid".into();
        assert!(retained_deposit_for_source(vec![malformed], source).is_err());
        assert_eq!(serde_json::to_vec(&plan).unwrap(), plan_before);
        let request = Command::LookupDeposit {
            fee: 7,
            pool: hex::encode([1; 32]),
            role: DepositRole::Delegation,
            principal_atoms: 6,
            source: hex::encode(source),
        };
        assert!(request.valid());
        assert!(matches!(
            serde_json::from_value::<Command>(serde_json::to_value(&request).unwrap()).unwrap(),
            Command::LookupDeposit { .. }
        ));
    }
    #[test]
    fn audited_absent_deposit_dto_echoes_exact_scope_without_preparing() {
        let request = Command::LookupDeposit {
            fee: 7,
            pool: hex::encode([1; 32]),
            role: DepositRole::Delegation,
            principal_atoms: 6,
            source: hex::encode([6; 32]),
        };
        let before = serde_json::to_vec(&request).unwrap();
        let mut owner = [0; 32];
        owner[0] = 9;
        let owner = FieldBytes::new(owner).unwrap();
        let absent =
            absent_deposit_lookup(request.clone(), owner, [2; 32], [3; 32], [4; 32]).unwrap();
        assert_eq!(
            absent,
            json!({"schema":"cec-dpos-retained-deposit-v1","audited":true,"retained":false,
            "owner":hex::encode(owner.bytes()),"binding":hex::encode([2;32]),
            "profile":hex::encode(dpos::Artifacts::profile()),"nam_context":hex::encode([3;32]),
            "policy":hex::encode([4;32]),"source":hex::encode([6;32]),"pool":hex::encode([1;32]),
            "role":"delegation","principal_atoms":6,"fee":7})
        );
        for key in ["plan", "outputs", "funding_inputs", "estimate"] {
            assert!(absent.get(key).is_none());
        }
        assert_eq!(serde_json::to_vec(&request).unwrap(), before);
        assert!(absent_deposit_lookup(Command::Status, owner, [2; 32], [3; 32], [4; 32]).is_err());
        let invalid = Command::LookupDeposit {
            fee: 7,
            pool: hex::encode([1; 32]),
            role: DepositRole::Delegation,
            principal_atoms: 0,
            source: hex::encode([6; 32]),
        };
        assert!(absent_deposit_lookup(invalid, owner, [2; 32], [3; 32], [4; 32]).is_err());
    }
    #[test]
    fn retained_adopt_matches_exact_terms_and_rejects_source_conflicts() {
        use cec_nam::dpos::{Class, Exposure, Metadata};
        let secret = crate::nam_spending_secret(&[7; 32]).unwrap();
        let entitlement = [6; 32];
        let units = Units::from_atoms(6).unwrap();
        let metadata = Metadata {
            pool: [1; 32],
            role: cec_nam::genesis_partition::Role::SelfBond,
            class: Class::Active,
            units: units.into(),
            effective_height: 1,
            maturity_seconds: 0,
            reservation: [0; 32],
            target_lineage: [0; 32],
            move_lineage: [0; 32],
            exposures: vec![Exposure::new([2; 32], units)],
        };
        let root = FieldBytes::from_field(secret.field());
        let witness = Witness::adoption(
            [3; 32],
            [8; 32],
            entitlement,
            secret.field(),
            metadata.clone(),
            [9; 32],
            root,
        )
        .unwrap();
        let statement = &witness.statement;
        let owner = statement.genesis_owner;
        let before = statement.encode().unwrap();
        assert!(adopt_terms_match(
            statement,
            7,
            7,
            entitlement,
            owner,
            &metadata
        ));
        assert!(!adopt_terms_match(
            statement,
            7,
            8,
            entitlement,
            owner,
            &metadata
        ));
        assert!(!adopt_terms_match(
            statement, 7, 7, [5; 32], owner, &metadata
        ));
        assert!(!adopt_terms_match(
            statement,
            7,
            7,
            entitlement,
            root,
            &metadata
        ));
        let mut changed = metadata.clone();
        changed.pool = [2; 32];
        assert!(!adopt_terms_match(
            statement,
            7,
            7,
            entitlement,
            owner,
            &changed
        ));
        changed = metadata.clone();
        changed.units = Units::from_atoms(5).unwrap().into();
        assert!(!adopt_terms_match(
            statement,
            7,
            7,
            entitlement,
            owner,
            &changed
        ));
        let plan = PlanData::from_witness(&witness, root.bytes()).unwrap();
        let plan_before = serde_json::to_vec(&plan).unwrap();
        assert!(
            retained_adopt_for_entitlement(vec![], entitlement)
                .unwrap()
                .is_none()
        );
        assert!(
            retained_adopt_for_entitlement(vec![plan.clone()], [5; 32])
                .unwrap()
                .is_none()
        );
        assert_eq!(
            retained_adopt_for_entitlement(vec![plan.clone()], entitlement)
                .unwrap()
                .unwrap()
                .id,
            plan.id
        );
        assert!(
            retained_adopt_for_entitlement(vec![plan.clone(), plan.clone()], entitlement).is_err()
        );
        let mut malformed = plan.clone();
        malformed.statement = "invalid".into();
        assert!(retained_adopt_for_entitlement(vec![malformed], entitlement).is_err());
        // A different financial action using the same source is never absence.
        let pending = Metadata {
            class: Class::PendingEntry,
            reservation: entitlement,
            exposures: vec![Exposure::new(entitlement, units)],
            ..metadata
        };
        let deposit = Witness::deposit(
            [3; 32],
            [8; 32],
            entitlement,
            secret.field(),
            pending,
            [9; 32],
            root,
        )
        .unwrap();
        let conflict = PlanData::from_witness(&deposit, root.bytes()).unwrap();
        assert!(retained_adopt_for_entitlement(vec![conflict], entitlement).is_err());
        assert_eq!(statement.encode().unwrap(), before);
        assert_eq!(serde_json::to_vec(&plan).unwrap(), plan_before);
    }

    #[test]
    fn audited_adopt_absence_requires_owned_unconsumed_entitlement() {
        use cec_nam::genesis_partition::{AllocationKey, Entitlement, Role};
        let owner = FieldBytes::from_field(crate::nam_spending_secret(&[7; 32]).unwrap().field());
        let entitlement = Entitlement {
            identity: [6; 32],
            allocation: AllocationKey {
                asset: note::NATIVE,
                ordinal: 0,
            },
            owner,
            pool: [1; 32],
            role: Role::SelfBond,
            amount: 6,
            consumed: false,
        };
        assert!(check_adopt_lookup_source(&entitlement, entitlement.identity, owner).is_ok());
        assert!(check_adopt_lookup_source(&entitlement, [5; 32], owner).is_err());
        assert!(
            check_adopt_lookup_source(
                &entitlement,
                entitlement.identity,
                FieldBytes::from_field(crate::nam_spending_secret(&[8; 32]).unwrap().field()),
            )
            .is_err()
        );
        let mut consumed = entitlement.clone();
        consumed.consumed = true;
        assert!(check_adopt_lookup_source(&consumed, entitlement.identity, owner).is_err());
        let request = Command::LookupAdopt {
            fee: 7,
            entitlement: hex::encode(entitlement.identity),
        };
        assert!(request.valid());
        assert!(matches!(
            serde_json::from_value::<Command>(serde_json::to_value(&request).unwrap()).unwrap(),
            Command::LookupAdopt { fee: 7, .. }
        ));
        assert!(
            !Command::LookupAdopt {
                fee: 7,
                entitlement: "00".repeat(32)
            }
            .valid()
        );
        let absent = absent_adopt_lookup(7, entitlement.identity, owner, [2; 32], [3; 32], [4; 32]);
        assert_eq!(
            absent,
            json!({"schema":"cec-dpos-retained-adopt-v1","audited":true,"retained":false,
            "owner":hex::encode(owner.bytes()),"binding":hex::encode([2;32]),
            "profile":hex::encode(dpos::Artifacts::profile()),"nam_context":hex::encode([3;32]),
            "policy":hex::encode([4;32]),"entitlement":hex::encode(entitlement.identity),"fee":7})
        );
        for key in ["plan", "outputs", "funding_inputs", "estimate"] {
            assert!(absent.get(key).is_none());
        }
    }

    #[test]
    fn retained_adopt_consumption_requires_its_own_authenticated_inclusion() {
        let at = (17, 2);
        assert!(check_retained_adopt_inclusion(false, None, None).is_ok());
        assert!(check_retained_adopt_inclusion(true, Some(at), Some(at)).is_ok());
        // Its included original may still await the ordinary private Confirm.
        assert!(check_retained_adopt_inclusion(true, None, Some(at)).is_ok());
        assert!(check_retained_adopt_inclusion(true, None, None).is_err());
        assert!(check_retained_adopt_inclusion(true, Some(at), None).is_err());
        assert!(check_retained_adopt_inclusion(true, Some((18, 2)), Some(at)).is_err());
        assert!(check_retained_adopt_inclusion(false, Some(at), Some(at)).is_err());
        assert!(check_retained_adopt_inclusion(false, Some(at), None).is_err());
        assert!(check_retained_adopt_inclusion(false, None, Some(at)).is_err());
    }

    #[test]
    fn preparation_stage_tags_preserve_original_error_mapping() {
        assert!(matches!(
            s06_prepare_checked::<()>(false, PrepareStage::Witness, Err(dpos::Reject::Context)),
            Err(WalletError::History)
        ));
        assert!(matches!(
            s06_prepare_stage::<()>(false, PrepareStage::Funding, Err(WalletError::Note)),
            Err(WalletError::Note)
        ));
        assert!(matches!(
            s06_prepare_stage::<()>(false, PrepareStage::Advice, Err(WalletError::History)),
            Err(WalletError::History)
        ));
        assert!(matches!(
            s06_prepare_stage::<()>(
                false,
                PrepareStage::Reserve,
                Err(WalletError::PersistenceUncertain)
            ),
            Err(WalletError::PersistenceUncertain)
        ));
        assert!(matches!(
            s06_prepare_stage::<()>(
                false,
                PrepareStage::Refresh,
                Err(WalletError::RecoveryGuarded)
            ),
            Err(WalletError::RecoveryGuarded)
        ));
        assert_eq!(
            s06_prepare_stage(false, PrepareStage::Witness, Ok(7)).unwrap(),
            7
        );
    }
    #[test]
    fn entry_command_binds_principal_role_pool_and_stable_source() {
        let value = json!({"op":"deposit","fee":7,"pool":hex::encode([1;32]),"role":"delegation","principal_atoms":100,"source":hex::encode([2;32])});
        let command: Command = serde_json::from_value(value.clone()).unwrap();
        assert!(command.valid());
        assert_eq!(serde_json::to_value(command.clone()).unwrap(), value);
        for (field, changed) in [
            ("principal_atoms", json!(0)),
            ("principal_atoms", json!(u64::MAX)),
            ("source", json!(hex::encode([0; 32]))),
            ("pool", json!("01")),
        ] {
            let mut invalid = value.clone();
            invalid[field] = changed;
            assert!(!serde_json::from_value::<Command>(invalid).unwrap().valid());
        }
        for field in ["shares", "effective_height", "maturity_seconds", "opening"] {
            let mut invalid = value.clone();
            invalid[field] = json!(1);
            assert!(serde_json::from_value::<Command>(invalid).is_err());
        }
        let mut operator = value;
        operator["role"] = json!("self_bond");
        let Command::Deposit { role, .. } = serde_json::from_value(operator).unwrap() else {
            panic!("deposit");
        };
        assert!(role.native() == cec_nam::genesis_partition::Role::SelfBond);
    }
}
