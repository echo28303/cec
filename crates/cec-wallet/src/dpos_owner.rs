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
#[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
#[path = "dpos_owner_action.rs"]
mod staking_action;
#[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
pub(crate) use crate::wallet_store::dpos_owner_store::{
    OwnerStakeAssociation, OwnerStakeGroupChild,
};
#[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
pub(crate) use staking_action::OwnerStakeQuote;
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

fn required_admission<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<crate::WalletAdmissionPolicy, D::Error> {
    let policy = crate::WalletAdmissionPolicy::deserialize(deserializer)?;
    if !policy.valid() {
        return Err(serde::de::Error::custom("invalid admission policy"));
    }
    Ok(policy)
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Command {
    Deposit {
        #[serde(deserialize_with = "required_admission")]
        admission: crate::WalletAdmissionPolicy,
        fee: u64,
        pool: String,
        role: DepositRole,
        principal_atoms: u64,
        source: String,
    },
    /// Read only the existing protected Deposit selected by these exact terms.
    LookupDeposit {
        #[serde(deserialize_with = "required_admission")]
        admission: crate::WalletAdmissionPolicy,
        fee: u64,
        pool: String,
        role: DepositRole,
        principal_atoms: u64,
        source: String,
    },
    RealizeEntry {
        #[serde(deserialize_with = "required_admission")]
        admission: crate::WalletAdmissionPolicy,
        fee: u64,
        claim: String,
    },
    RefundEntry {
        #[serde(deserialize_with = "required_admission")]
        admission: crate::WalletAdmissionPolicy,
        fee: u64,
        claim: String,
    },
    Move {
        #[serde(deserialize_with = "required_admission")]
        admission: crate::WalletAdmissionPolicy,
        fee: u64,
        claim: String,
        #[serde(with = "private_quantity")]
        units: u128,
        destination: String,
    },
    RealizeMove {
        #[serde(deserialize_with = "required_admission")]
        admission: crate::WalletAdmissionPolicy,
        fee: u64,
        claim: String,
    },
    Adopt {
        #[serde(deserialize_with = "required_admission")]
        admission: crate::WalletAdmissionPolicy,
        fee: u64,
        entitlement: String,
    },
    /// Audit only the original entitlement and any exact retained Adopt plan.
    LookupAdopt {
        #[serde(deserialize_with = "required_admission")]
        admission: crate::WalletAdmissionPolicy,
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
        #[serde(deserialize_with = "required_admission")]
        admission: crate::WalletAdmissionPolicy,
        fee: u64,
        pool: String,
        through_height: u64,
    },
    /// ALL_CURRENT_AT_EXECUTION; the pool alone selects the live source lane.
    CaptureReserve {
        #[serde(deserialize_with = "required_admission")]
        admission: crate::WalletAdmissionPolicy,
        fee: u64,
        pool: String,
    },
    /// Select one authenticated, already protected finalized capture result.
    RealizeReserve {
        #[serde(deserialize_with = "required_admission")]
        admission: crate::WalletAdmissionPolicy,
        fee: u64,
        result: String,
    },
    Split {
        #[serde(deserialize_with = "required_admission")]
        admission: crate::WalletAdmissionPolicy,
        fee: u64,
        claim: String,
        #[serde(with = "private_quantity")]
        units: u128,
    },
    Request {
        #[serde(deserialize_with = "required_admission")]
        admission: crate::WalletAdmissionPolicy,
        fee: u64,
        claim: String,
        #[serde(with = "private_quantity")]
        units: u128,
    },
    /// Full withdrawal of one realized captured asset claim; core/archive only.
    WithdrawReserve {
        #[serde(deserialize_with = "required_admission")]
        admission: crate::WalletAdmissionPolicy,
        fee: u64,
        claim: String,
    },
    WithdrawAboveTarget {
        #[serde(deserialize_with = "required_admission")]
        admission: crate::WalletAdmissionPolicy,
        fee: u64,
        claim: String,
        target_atoms: u64,
    },
    RealizeTarget {
        #[serde(deserialize_with = "required_admission")]
        admission: crate::WalletAdmissionPolicy,
        fee: u64,
        claim: String,
    },
    Realize {
        #[serde(deserialize_with = "required_admission")]
        admission: crate::WalletAdmissionPolicy,
        fee: u64,
        claim: String,
    },
    Close {
        #[serde(deserialize_with = "required_admission")]
        admission: crate::WalletAdmissionPolicy,
        fee: u64,
        claim: String,
    },
    Redeem {
        #[serde(deserialize_with = "required_admission")]
        admission: crate::WalletAdmissionPolicy,
        fee: u64,
        claim: String,
    },
    Merge {
        #[serde(deserialize_with = "required_admission")]
        admission: crate::WalletAdmissionPolicy,
        fee: u64,
        left: String,
        right: String,
    },
    /// One retained original only; carries no current spending authority.
    LookupPlan {
        plan: String,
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
    /// Leave the protected A8 Deposit reserved without starting publication.
    Reserve {
        plan: String,
    },
    /// Recover the original A8 Reserve after an explicit unavailable result.
    RecoverReservation {
        plan: String,
        original_request_sha256: String,
        transaction: String,
        candidate_sha256: String,
        correction_id: String,
    },
    /// Fresh native consent for one bounded continuation of the exact original.
    ContinueSubmission {
        plan: String,
        original_request_sha256: String,
        transaction: String,
        candidate_sha256: String,
        correction_id: String,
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
    /// Read one immutable private plan-history page in the selected v2 owner.
    History {
        cursor: Option<String>,
        limit: usize,
    },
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
                | Self::LookupPlan { .. }
                | Self::Prove { .. }
                | Self::Check { .. }
                | Self::Submit { .. }
                | Self::Reserve { .. }
                | Self::RecoverReservation { .. }
                | Self::ContinueSubmission { .. }
                | Self::Confirm { .. }
                | Self::LookupConfirmation { .. }
                | Self::Sync { .. }
                | Self::Status
                | Self::History { .. }
        )
    }

    pub(crate) fn admission(&self) -> Option<crate::WalletAdmissionPolicy> {
        match self {
            Self::Deposit { admission, .. }
            | Self::LookupDeposit { admission, .. }
            | Self::RealizeEntry { admission, .. }
            | Self::RefundEntry { admission, .. }
            | Self::Move { admission, .. }
            | Self::RealizeMove { admission, .. }
            | Self::Adopt { admission, .. }
            | Self::LookupAdopt { admission, .. }
            | Self::Commission { admission, .. }
            | Self::CaptureReserve { admission, .. }
            | Self::RealizeReserve { admission, .. }
            | Self::Split { admission, .. }
            | Self::Request { admission, .. }
            | Self::WithdrawReserve { admission, .. }
            | Self::WithdrawAboveTarget { admission, .. }
            | Self::RealizeTarget { admission, .. }
            | Self::Realize { admission, .. }
            | Self::Close { admission, .. }
            | Self::Redeem { admission, .. }
            | Self::Merge { admission, .. } => Some(*admission),
            _ => None,
        }
    }

    pub(crate) fn owner_action(&self) -> Option<Action> {
        Some(match self {
            Self::Deposit { .. } => Action::Deposit,
            Self::RealizeEntry { .. } => Action::RealizeEntry,
            Self::RefundEntry { .. } => Action::RefundEntry,
            Self::Move { .. } => Action::RequestMove,
            Self::RealizeMove { .. } => Action::RealizeMove,
            Self::Adopt { .. } => Action::Adopt,
            Self::Commission { .. } => Action::Adopt,
            Self::CaptureReserve { .. } => Action::CaptureReserve,
            Self::RealizeReserve { .. } => Action::RealizeReserve,
            Self::Split { .. } => Action::Split,
            Self::Request { .. } => Action::RequestExit,
            Self::WithdrawReserve { .. } => Action::RequestReserve,
            Self::WithdrawAboveTarget { .. } => Action::RequestTarget,
            Self::RealizeTarget { .. } => Action::RealizeTarget,
            Self::Realize { .. } => Action::RealizeExit,
            Self::Close { .. } => Action::Settle,
            Self::Redeem { .. } => Action::Redeem,
            Self::Merge { .. } => Action::Merge,
            _ => return None,
        })
    }
    pub(crate) fn owner_statement_matches(&self, statement: &dpos::Statement) -> bool {
        if self.owner_action() != Some(statement.action) {
            return false;
        }
        match self {
            Self::Commission {
                pool,
                through_height,
                ..
            } => {
                statement
                    .commission_selection
                    .is_some_and(|selection| selection.through_height == *through_height)
                    && statement.reserve_selection.is_none()
                    && statement
                        .outputs
                        .first()
                        .is_some_and(|(_, metadata)| id(pool).ok() == Some(metadata.pool))
            }
            Self::Adopt { entitlement, .. } => {
                statement.commission_selection.is_none()
                    && statement.reserve_selection.is_none()
                    && id(entitlement).ok() == Some(statement.entitlement)
            }
            Self::CaptureReserve { pool, .. } => statement
                .reserve_selection
                .is_some_and(|selection| id(pool).ok() == Some(selection.pool)),
            Self::RealizeReserve { result, .. } => id(result).ok() == Some(statement.entitlement),
            _ => true,
        }
    }
    pub(crate) fn owner_fee(&self) -> Option<u64> {
        match self {
            Self::Deposit { fee, .. }
            | Self::LookupDeposit { fee, .. }
            | Self::RealizeEntry { fee, .. }
            | Self::RefundEntry { fee, .. }
            | Self::Move { fee, .. }
            | Self::RealizeMove { fee, .. }
            | Self::Adopt { fee, .. }
            | Self::LookupAdopt { fee, .. }
            | Self::Commission { fee, .. }
            | Self::CaptureReserve { fee, .. }
            | Self::RealizeReserve { fee, .. }
            | Self::Split { fee, .. }
            | Self::Request { fee, .. }
            | Self::WithdrawReserve { fee, .. }
            | Self::WithdrawAboveTarget { fee, .. }
            | Self::RealizeTarget { fee, .. }
            | Self::Realize { fee, .. }
            | Self::Close { fee, .. }
            | Self::Redeem { fee, .. }
            | Self::Merge { fee, .. } => Some(*fee),
            _ => None,
        }
    }
    fn input_claims(&self) -> Vec<&str> {
        match self {
            Self::RealizeEntry { claim, .. }
            | Self::RefundEntry { claim, .. }
            | Self::Move { claim, .. }
            | Self::RealizeMove { claim, .. }
            | Self::Split { claim, .. }
            | Self::Request { claim, .. }
            | Self::WithdrawReserve { claim, .. }
            | Self::WithdrawAboveTarget { claim, .. }
            | Self::RealizeTarget { claim, .. }
            | Self::Realize { claim, .. }
            | Self::Close { claim, .. }
            | Self::Redeem { claim, .. } => vec![claim],
            Self::Merge { left, right, .. } => vec![left, right],
            _ => vec![],
        }
    }
    fn claim_preparation(&self) -> bool {
        self.owner_action().is_some() && !matches!(self, Self::Deposit { .. } | Self::Adopt { .. })
    }

    pub(crate) fn preparation_lookup(&self) -> Option<Self> {
        if !self.valid() {
            return None;
        }
        match self {
            Self::Deposit {
                admission,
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
                admission: *admission,
            }),
            Self::Adopt {
                admission,
                fee,
                entitlement,
            } => Some(Self::LookupAdopt {
                fee: *fee,
                entitlement: entitlement.clone(),
                admission: *admission,
            }),
            original if original.claim_preparation() => Some(Self::LookupPreparation {
                original: Box::new(original.clone()),
            }),
            _ => None,
        }
    }

    /// IPC shape checks carry no financial or replay authority.
    pub fn valid(&self) -> bool {
        if self.admission().is_some_and(|policy| !policy.valid()) {
            return false;
        }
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
            | Self::Reserve { plan }
            | Self::Confirm { plan }
            | Self::LookupConfirmation { plan }
            | Self::LookupPlan { plan } => identity(plan),
            Self::ContinueSubmission {
                plan,
                original_request_sha256,
                transaction,
                candidate_sha256,
                correction_id,
            }
            | Self::RecoverReservation {
                plan,
                original_request_sha256,
                transaction,
                candidate_sha256,
                correction_id,
            } => [
                plan,
                original_request_sha256,
                transaction,
                candidate_sha256,
                correction_id,
            ]
            .into_iter()
            .all(|v| identity(v)),
            Self::Sync { height } => *height > 0,
            Self::Status => true,
            Self::History { cursor, limit } => {
                (1..=32).contains(limit)
                    && cursor
                        .as_ref()
                        .is_none_or(|c| c.len() <= 16384 && decode_history_cursor(c).is_ok())
            }
            Self::LookupPreparation { original } => {
                original.claim_preparation() && original.valid()
            }
        }
    }
}

/// Opaque cursor DATA; the owning index still checks its complete selection.
pub(crate) fn encode_history_cursor(cursor: &crate::indexed_store::Cursor) -> Result<String> {
    serde_json::to_vec(cursor)
        .map(|bytes| cec_api::encode(&bytes))
        .map_err(|_| WalletError::Artifact)
}
pub(crate) fn decode_history_cursor(raw: &str) -> Result<crate::indexed_store::Cursor> {
    let bytes = cec_api::decode(raw, 8192).map_err(|_| WalletError::Request)?;
    serde_json::from_slice(&bytes).map_err(|_| WalletError::Request)
}

/// Exact bounded key for an informational lookup of original claim preparation.
/// The typed original includes every fee/source/units/destination selector.
pub(crate) fn preparation_observation_key(original: &Command) -> Option<Vec<u8>> {
    if !original.valid() || !original.claim_preparation() {
        return None;
    }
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
    let (Some(action), Some(fee)) = (command.owner_action(), command.owner_fee()) else {
        return false;
    };
    let expected_claims = command
        .input_claims()
        .iter()
        .map(|claim| json!(claim))
        .collect::<Vec<_>>();
    if preparation_observation_key(&command).as_deref() != Some(original) {
        return false;
    }
    let Ok(expected_original) = serde_json::to_value(&command) else {
        return false;
    };
    let (minimum_outputs, maximum_outputs) = match action {
        Action::CaptureReserve => (0, 0),
        Action::Split => (2, 2),
        Action::RequestExit
        | Action::RealizeEntry
        | Action::RequestMove
        | Action::RealizeMove
        | Action::RealizeTarget => (1, 2),
        _ => (1, 1),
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
        && value["action"].as_u64() == Some(action as u64)
        && value["fee"].as_u64() == Some(fee)
        && hashes(
            &value["input_claims"],
            expected_claims.len(),
            expected_claims.len(),
        )
        && value["input_claims"]
            .as_array()
            .is_some_and(|claims| expected_claims.iter().all(|claim| claims.contains(claim)))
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
        && hashes(
            &value["inputs"],
            expected_claims.len(),
            expected_claims.len(),
        )
        && hashes(&value["outputs"], minimum_outputs, maximum_outputs)
        && hashes(
            &value["funding_inputs"],
            usize::from(fee > 0),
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

fn retained_owner_preparation(
    plans: Vec<PlanData>,
    original: &Command,
    secret: FieldBytes,
) -> Result<PlanData> {
    if !original.valid() || !original.prepares_plan() {
        return Err(WalletError::Request);
    }
    let exact = serde_json::to_string(original).map_err(|_| WalletError::Artifact)?;
    let mut selected = None;
    for plan in plans {
        plan.witness(secret)?;
        if plan.owner_command == exact && selected.replace(plan).is_some() {
            return Err(WalletError::RecoveryGuarded);
        }
    }
    selected.ok_or(WalletError::RecoveryGuarded)
}

/// Current owner admission inherits the maintained full PR01-H/funded-entry
/// economics. Historical native profiles keep their narrow handler selection.
fn full_p2_owner_config(config: cec_ledger::staking::Config) -> bool {
    (config.admission_deadlines_p2()
        || config.admission_deadlines_integrated()
        || config.retained_history())
        && config.pr01_h()
        && config.funded_entry()
}
pub(crate) fn check_owner_preparation_profile(
    config: cec_ledger::staking::Config,
    command: &Command,
) -> Result<()> {
    let s10 = config.local_profile == cec_core::pndr_s28_capacity::NamS10Local::identity();
    let p2 = full_p2_owner_config(config);
    match command {
        Command::Commission { .. } if !s10 && !p2 && !config.native_commission_shares() => {
            Err(WalletError::Network)
        }
        Command::CaptureReserve { .. } | Command::RealizeReserve { .. }
            if !s10 && !p2 && !config.native_reserve_capture() =>
        {
            Err(WalletError::Network)
        }
        _ => Ok(()),
    }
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
        ..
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
    pub(crate) retained_lookup: bool,
    pub(crate) chain: Option<crate::pndr_owner_backend::ChainDispatch>,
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
    pub admission: crate::WalletAdmissionPolicy,
    pub policy: String,
    pub estimate: crate::fee_estimator::FeeEstimate,
    pub funding_inputs: Vec<String>,
    pub target_atoms: Option<u64>,
    pub commission_selection: Option<CommissionSummary>,
    pub reserve_selection: Option<ReserveSummary>,
    pub reserve_result: Option<String>,
    pub reserve_display: Option<ReserveDisplay>,
}
pub(crate) struct OwnerStakeConfirmation {
    pub(crate) height: u64,
    pub(crate) transaction: Id,
    pub(crate) outputs: Vec<Id>,
    pub(crate) fee_change: Option<Id>,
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
            (Some("NOT_SUBMITTED"), Some("PROOF_COMMITTED_NO_SUBMIT")) => {
                fields(reply, &["status", "observation"])
            }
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

/// Closed retained single-original DATA. It never certifies current authority.
pub(crate) fn retained_plan_observation(value: &Value, plan: &str) -> bool {
    fn hash(value: &Value) -> bool {
        value.as_str().is_some_and(|value| {
            value.len() == 64
                && value
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
    }
    let names = [
        "schema",
        "freshness",
        "audited",
        "plan",
        "admission",
        "proof_started",
        "transaction",
        "candidate_sha256",
        "submission_reply",
        "submission_continuation",
        "confirmed",
    ];
    if !value.as_object().is_some_and(|row| {
        (row.len() == names.len()
            || (row.len() == names.len() + 1 && row.contains_key("submission_storage")))
            && names.iter().all(|name| row.contains_key(*name))
    }) || value["schema"] != "cec-dpos-retained-plan-v2"
        || value["freshness"] != "retained"
        || value["audited"] != true
        || value["plan"].as_str() != Some(plan)
        || !hash(&value["plan"])
        || !serde_json::from_value::<crate::WalletAdmissionPolicy>(value["admission"].clone())
            .is_ok_and(|policy| policy.valid())
        || !value["proof_started"].is_boolean()
        || !(value["transaction"].is_null() || hash(&value["transaction"]))
        || !(value["candidate_sha256"].is_null() || hash(&value["candidate_sha256"]))
        || (!value["candidate_sha256"].is_null() && value["proof_started"] != true)
        || !serde_json::to_vec(value).is_ok_and(|raw| raw.len() <= 64 * 1024)
    {
        return false;
    }
    let reply = &value["submission_reply"];
    if !reply.is_null()
        && (!reply.as_object().is_some_and(|row| row.len() == 4)
            || reply["plan"] != value["plan"]
            || reply["transaction"] != value["transaction"]
            || reply["candidate_sha256"] != value["candidate_sha256"]
            || !reply["submission"].is_object())
    {
        return false;
    }
    let continuation = &value["submission_continuation"];
    if !continuation.is_null()
        && (!continuation.as_object().is_some_and(|v| v.len() == 2)
            || !continuation["binding"]
                .as_object()
                .is_some_and(|b| b.len() == 6)
            || ![
                "plan",
                "original_request_sha256",
                "transaction",
                "candidate_sha256",
                "correction_id",
                "original_intent_sha256",
            ]
            .into_iter()
            .all(|k| hash(&continuation["binding"][k]))
            || continuation["binding"]["plan"] != value["plan"]
            || continuation["binding"]["transaction"] != value["transaction"]
            || continuation["binding"]["candidate_sha256"] != value["candidate_sha256"]
            || (!continuation["result"].is_null()
                && (!continuation["result"]
                    .as_object()
                    .is_some_and(|r| r.len() == 4)
                    || !continuation["result"]["submission"].is_object()
                    || continuation["result"]["plan"] != value["plan"]
                    || continuation["result"]["transaction"] != value["transaction"]
                    || continuation["result"]["candidate_sha256"] != value["candidate_sha256"])))
    {
        return false;
    }
    let storage = &value["submission_storage"];
    if value.get("submission_storage").is_some()
        && (!storage.as_object().is_some_and(|v| v.len() == 2)
            || !(if value["submission_reply"].is_null() {
                storage["original"] == "absent"
            } else {
                matches!(
                    storage["original"].as_str(),
                    Some("archived" | "encrypted_local" | "retained_sidecar")
                )
            })
            || !(if continuation.is_null() {
                storage["continuation_result"] == "absent"
            } else if continuation["result"].is_null() {
                storage["continuation_result"] == "pending"
            } else {
                matches!(
                    storage["continuation_result"].as_str(),
                    Some("archived" | "encrypted_local" | "retained_sidecar")
                )
            }))
    {
        return false;
    }
    value["confirmed"].is_null()
        || value["confirmed"].as_array().is_some_and(|at| {
            at.len() == 2
                && at[0].as_u64().is_some_and(|height| height > 0)
                && at[1]
                    .as_u64()
                    .is_some_and(|index| u32::try_from(index).is_ok())
                && !value["transaction"].is_null()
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
        admission: plan.admission,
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
fn check_descriptor_claim_actions(
    descriptor: &cec_ledger::NetworkDescriptor,
    statement: &dpos::Statement,
) -> Result<()> {
    if descriptor.dpos_b10_owner_caller() {
        if !descriptor.network_admission_allowed()
            || descriptor
                .local_pndr_authorization()
                .and_then(|p| p.b10_owner())
                .is_none()
        {
            return Err(WalletError::Network);
        }
        Ok(())
    } else if descriptor.dpos_b04_local() {
        if !descriptor.network_admission_allowed() {
            return Err(WalletError::Network);
        }
        let permit = descriptor
            .local_pndr_authorization()
            .ok_or(WalletError::Network)?;
        cec_core::pndr_dpos_b04_binding::verify(&permit.manifest()["pndr_binding"])
            .map_err(|_| WalletError::Network)?;
        Ok(())
    } else if descriptor.dpos_b06_local() {
        if !descriptor.network_admission_allowed() {
            return Err(WalletError::Network);
        }
        let permit = descriptor
            .local_pndr_authorization()
            .ok_or(WalletError::Network)?;
        cec_core::pndr_dpos_b06_binding::verify(&permit.manifest()["pndr_binding"])
            .map_err(|_| WalletError::Network)?;
        Ok(())
    } else if descriptor.swaps_s18_local() {
        if !descriptor.network_admission_allowed()
            || !matches!(statement.action, Action::Adopt | Action::RequestExit)
        {
            return Err(WalletError::Network);
        }
        let permit = descriptor
            .local_pndr_authorization()
            .ok_or(WalletError::Network)?;
        cec_core::pndr_swaps_s18_binding::verify(&permit.manifest()["pndr_binding"])
            .map_err(|_| WalletError::Network)?;
        Ok(())
    } else if descriptor.dpos_s06_local() {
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
    if !(admitted.dpos_b10_retained_local()
        || matches!(
            raw.get("schema_version").and_then(Value::as_str),
            Some(
                "cec-network-dpos-i5-local-v1"
                    | cec_core::pndr_dpos_b10_p2_binding::DESCRIPTOR_SCHEMA
                    | cec_core::pndr_dpos_b10_p3_binding::DESCRIPTOR_SCHEMA
                    | cec_core::pndr_dpos_b10_p3_f1_binding::DESCRIPTOR_SCHEMA
                    | cec_core::pndr_dpos_b10_p6_binding::DESCRIPTOR_SCHEMA
                    | cec_core::pndr_dpos_b10_p7_binding::DESCRIPTOR_SCHEMA
                    | "cec-network-dpos-s06-local-v3"
                    | cec_core::pndr_dpos_b06_binding::DESCRIPTOR_SCHEMA
                    | cec_core::pndr_dpos_b04_binding::DESCRIPTOR_SCHEMA
                    | "cec-network-dpos-s05-p7-local-v1"
                    | "cec-network-dpos-s05-p9-local-v1"
                    | "cec-network-dpos-s05-p10-local-v1"
                    | "cec-network-dpos-s05-p11-local-v1"
                    | "cec-network-nam-s10-local-v1"
                    | "cec-network-nam-s12-local-v1"
                    | "cec-network-swaps-s18-local-v1"
            )
        ))
        || !admitted.dpos_enabled()
        || !admitted.network_admission_allowed()
        || replayed.bytes() != admitted.bytes()
        || context != genesis.ledger().context()
        || genesis_hash != genesis.ledger().genesis_hash()
    {
        return Err(WalletError::Network);
    }
    Ok(())
}
/// Genuine public-history regression shared by the selected no-effect audit.
/// The supplied genesis was admitted by the normal loader; replay alone carries
/// no local permit and cannot replace that original authority.
#[cfg(all(test, feature = "pndr-local-network-candidate"))]
pub(crate) fn test_retained_frontier_admitted_history(
    genesis: &cec_abci::genesis::ApplicationGenesis,
    replayed: &cec_ledger::descriptor::NetworkDescriptor,
) {
    let admitted = genesis.ledger().descriptor();
    assert!(admitted.dpos_b10_retained_frontier_local());
    assert!(admitted.network_admission_allowed());
    let decoded = cec_ledger::descriptor::NetworkDescriptor::parse_nam(
        replayed.bytes(),
        replayed.nam_genesis(),
        replayed.nam_artifacts(),
        cec_ledger::descriptor_digest(replayed.bytes()),
    )
    .unwrap();
    let replayed = &decoded;
    assert!(!replayed.network_admission_allowed());
    let context = genesis.ledger().context();
    let original = genesis.ledger().genesis_hash();
    check_admitted_history(genesis, replayed, context, original).unwrap();
    let mut wrong_context = context;
    wrong_context.config[0] ^= 1;
    assert!(check_admitted_history(genesis, replayed, wrong_context, original).is_err());
    let mut wrong_genesis = original;
    wrong_genesis[0] ^= 1;
    assert!(check_admitted_history(genesis, replayed, context, wrong_genesis).is_err());
    let mut changed: Value = serde_json::from_slice(replayed.bytes()).unwrap();
    let count = changed["consensus_limits"]["max_checkpoint_transactions"]
        .as_u64()
        .unwrap();
    changed["consensus_limits"]["max_checkpoint_transactions"] =
        json!(if count == 1 { 2 } else { 1 });
    let bytes = cec_core::cj::encode(&changed).unwrap();
    // The current integrated descriptor itself may reject altered resource
    // limits before an owner binding can be formed; that is also a refusal.
    if let Ok(crossed) = cec_ledger::descriptor::NetworkDescriptor::parse_nam(
        &bytes,
        replayed.nam_genesis(),
        replayed.nam_artifacts(),
        cec_ledger::descriptor_digest(&bytes),
    ) {
        assert!(check_admitted_history(genesis, &crossed, context, original).is_err());
    }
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
    let memberships = inputs
        .iter()
        .map(|claim| {
            let cm = checked(claim.commitment(state.binding(), dpos::Artifacts::profile()))?;
            let index = checked(state.claim_position(cm))?.ok_or(WalletError::History)?;
            checked(state.claim_membership(index))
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
        request: None,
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
    fn publication_submission_barriers(&self) -> bool {
        let descriptor = self.genesis.ledger().descriptor();
        descriptor.dpos_b06_local() || descriptor.dpos_b04_local()
    }
    fn durable_submission_barriers(&self) -> bool {
        self.publication_submission_barriers()
            || self.genesis.ledger().descriptor().dpos_b10_owner_caller()
    }
    fn check_chain(&self) -> Result<()> {
        if self.retained_lookup {
            return Ok(());
        }
        if (self.publication_submission_barriers()
            || self
                .genesis
                .ledger()
                .descriptor()
                .dpos_b10_retained_live_local())
            && self.chain.is_none()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        self.chain.as_ref().map_or(Ok(()), |chain| chain.check())
    }
    fn dpos_gate(&mut self) -> Result<()> {
        let descriptor = self.genesis.ledger().descriptor();
        if descriptor.dpos_b10_owner_caller() {
            let (owner, root) = descriptor
                .local_pndr_authorization()
                .and_then(|permit| permit.b10_owner())
                .ok_or(WalletError::Network)?;
            let expected = std::path::Path::new(root).join("wallet");
            if self.config.wallet_dir != expected
                || self
                    .config
                    .wallet_dir
                    .canonicalize()
                    .map_err(|_| WalletError::Network)?
                    != expected
                || self.wallet.nam_owner()?.bytes() != owner
                || self
                    .wallet
                    .store
                    .joint_head()?
                    .requires_publication_archive()
            {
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
            self.wallet.store.check_dpos_owner_format(&self.genesis)?;
            self.wallet.store.audit_dpos_owner()?;
            return self.check_chain();
        }
        let raw: Value =
            serde_json::from_slice(descriptor.bytes()).map_err(|_| WalletError::Artifact)?;
        let root = if descriptor.swaps_s18_local() {
            let permit = descriptor
                .local_pndr_authorization()
                .ok_or(WalletError::Network)?;
            let value = &permit.manifest()["pndr_binding"];
            let route = cec_core::pndr_swaps_s18_binding::route_for_binding(value)
                .map_err(|_| WalletError::Network)?;
            let binding = cec_core::pndr_swaps_s18_binding::verify(value)
                .map_err(|_| WalletError::Network)?;
            let owner_key = self.wallet.nam_owner()?.bytes();
            let selected = binding
                .owners
                .iter()
                .find(|owner| owner.owner == "validator3" && owner.owner_key == owner_key)
                .ok_or(WalletError::Network)?;
            s18_validator3_source_root(route, &selected.owner_root)?;
            selected
                .owner_root
                .canonicalize()
                .map_err(|_| WalletError::Network)?
        } else if matches!(
            raw["schema_version"].as_str(),
            Some(
                "cec-network-dpos-s06-local-v3"
                    | cec_core::pndr_dpos_b06_binding::DESCRIPTOR_SCHEMA
                    | cec_core::pndr_dpos_b04_binding::DESCRIPTOR_SCHEMA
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
            let b06 = descriptor.dpos_b06_local();
            let b04 = descriptor.dpos_b04_local();
            let p10 = raw["schema_version"] == "cec-network-dpos-s05-p10-local-v1";
            let p11 = raw["schema_version"] == "cec-network-dpos-s05-p11-local-v1";
            let s10 = raw["schema_version"] == "cec-network-nam-s10-local-v1";
            let binding = if b04 {
                cec_core::pndr_dpos_b04_binding::verify(&permit.manifest()["pndr_binding"])
            } else if b06 {
                cec_core::pndr_dpos_b06_binding::verify(&permit.manifest()["pndr_binding"])
            } else if s06 {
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
            let restored = if b04 {
                cec_core::pndr_dpos_b04_binding::RESTORED_OWNER_ROOT
            } else if b06 {
                cec_core::pndr_dpos_b06_binding::RESTORED_OWNER_ROOT
            } else if s06 {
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
            let wallet_root = if (p10 || p11 || s06 || b06 || b04)
                && self.config.wallet_dir.starts_with(restored)
            {
                if b04
                    && owner.owner_root
                        != std::path::Path::new(cec_core::pndr_dpos_b04_binding::OWNER_ROOT)
                {
                    return Err(WalletError::Network);
                }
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
        self.wallet.store.audit_dpos_owner()?;
        self.check_chain()
    }
    fn check_selected_claim_actions(&self, statement: &dpos::Statement) -> Result<()> {
        check_descriptor_claim_actions(self.genesis.ledger().descriptor(), statement)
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
        if self.retained_lookup
            && !matches!(
                &command,
                Command::LookupDeposit { .. }
                    | Command::LookupAdopt { .. }
                    | Command::LookupPreparation { .. }
                    | Command::LookupConfirmation { .. }
                    | Command::LookupPlan { .. }
            )
        {
            return Err(WalletError::RecoveryGuarded);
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
            && !self.durable_submission_barriers()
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
                    | Command::LookupPlan { .. }
            )
        {
            return Err(WalletError::Network);
        }
        if !s10
            && !s06
            && !self.durable_submission_barriers()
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
                    | Command::LookupPlan { .. }
            )
        {
            return Err(WalletError::Network);
        }
        match command {
            Command::Status => self.dpos_status(),
            Command::History { cursor, limit } => self.dpos_history(cursor.as_deref(), limit),
            Command::LookupDeposit {
                admission,
                fee,
                pool,
                role,
                principal_atoms,
                source,
            } => self.lookup_deposit(
                admission,
                fee,
                id(&pool)?,
                role,
                principal_atoms,
                id(&source)?,
            ),
            Command::LookupAdopt {
                admission,
                fee,
                entitlement,
            } => self.lookup_adopt(admission, fee, id(&entitlement)?),
            Command::LookupPreparation { original } => self.lookup_preparation(&original),
            Command::LookupPlan { plan } => self.lookup_plan(id(&plan)?),
            Command::Sync { height } => {
                if height < self.view.height() {
                    return Err(WalletError::History);
                }
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(1800);
                if self
                    .genesis
                    .ledger()
                    .descriptor()
                    .dpos_b10_retained_live_local()
                {
                    let chain = self.chain.as_ref().ok_or(WalletError::RecoveryGuarded)?;
                    if height != chain.height() {
                        return Err(WalletError::History);
                    }
                    let parent = cec_abci::pndr_transport::current_request_deadline()
                        .ok_or(WalletError::RecoveryGuarded)?;
                    if height > self.view.height() {
                        *self.view = crate::pndr_import_history::advance_until_checked(
                            self.wallet,
                            self.genesis,
                            &crate::pndr_import_history::HistoryPaths {
                                helper: &self.config.native_observer,
                                engine_genesis: &self.config.engine_genesis_file,
                                blocks: &self.config.history_cache,
                                pages: self
                                    .config
                                    .public_pages_v2
                                    .as_deref()
                                    .ok_or(WalletError::History)?,
                            },
                            height,
                            parent.min(deadline),
                            &|completed| chain.check_completed(completed),
                        )?;
                    }
                    chain.check_selected_view(self.view)?;
                } else {
                    services
                        .ok_or(WalletError::RecoveryGuarded)?
                        .advance_history(self.wallet, self.view, height, deadline)?;
                }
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
            Command::Submit { ref plan } | Command::Reserve { ref plan } => {
                let reserve = matches!(command, Command::Reserve { .. });
                let result = self
                    .prepare_submit_inner(
                        id(plan)?,
                        services,
                        cec_abci::pndr_transport::current_request_deadline(),
                        None,
                        reserve,
                    )?
                    .run()?;
                let response = result.response.clone();
                self.record_submission_observation(result)?;
                Ok(response)
            }
            recovery @ Command::RecoverReservation { .. } => {
                self.recover_reservation(&recovery, services)
            }
            continuation @ Command::ContinueSubmission { .. }
                if self.genesis.ledger().descriptor().dpos_b10_owner_caller() =>
            {
                match self.prepare_submission_continuation_inner(
                    &continuation,
                    services,
                    cec_abci::pndr_transport::current_request_deadline(),
                    None,
                )? {
                    Some(job) => {
                        let result = job.run()?;
                        let response = result.response.clone();
                        self.record_submission_observation(result)?;
                        Ok(response)
                    }
                    None => {
                        let Command::ContinueSubmission { plan, .. } = continuation else {
                            unreachable!()
                        };
                        self.lookup_plan(id(&plan)?)
                    }
                }
            }
            Command::ContinueSubmission { .. } => Err(WalletError::RecoveryGuarded),
            Command::Confirm { plan } => self.dpos_confirm(id(&plan)?, false),
            Command::LookupConfirmation { plan } => self.lookup_confirmation(id(&plan)?),
            action => Ok(serde_json::to_value(self.dpos_prepare(action)?)
                .map_err(|_| WalletError::Artifact)?),
        }
    }
    fn lookup_preparation(&mut self, original: &Command) -> Result<Value> {
        if !(self.genesis.ledger().descriptor().dpos_s06_local()
            || self.genesis.ledger().descriptor().swaps_s18_local()
            || self.durable_submission_barriers())
        {
            return Err(WalletError::Network);
        }
        // dpos_gate audited every protected plan/candidate/source/lock. Select
        // only the original exact claim opening; no plan is inferred or created.
        let secret = self.wallet.nam_secret()?;
        let exact = serde_json::to_string(original).map_err(|_| WalletError::Artifact)?;
        let plan = retained_owner_preparation(
            self.wallet.store.dpos_original_plans(&exact)?,
            original,
            secret,
        )?;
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
        {
            return Err(WalletError::RecoveryGuarded);
        }
        self.check_selected_claim_actions(statement)?;
        let status = self.wallet.store.dpos_status(&plan.id)?;
        let inclusion = match status.tx {
            Some(tx) => self.view.applied(&tx).map_err(|_| WalletError::History)?,
            None => None,
        };
        for nf in &statement.nullifiers {
            if !self.wallet.store.dpos_claim_locked(&nf.bytes())? {
                return Err(WalletError::RecoveryGuarded);
            }
            check_retained_adopt_inclusion(
                checked(state.claim_spent_checked(nf.bytes()))?,
                status.confirmed,
                inclusion,
            )?;
        }
        let input_claims = witness
            .input_claims()
            .iter()
            .map(|claim| {
                checked(claim.commitment(statement.binding, statement.profile))
                    .map(|cm| hex::encode(cm.bytes()))
            })
            .collect::<Result<Vec<_>>>()?;
        if inclusion.is_some() {
            for (cm, _) in &statement.outputs {
                if checked(state.claim_position(*cm))?.is_none() {
                    return Err(WalletError::History);
                }
            }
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
            "input_claims":input_claims,
            "outputs":statement.outputs.iter().map(|(cm,_)|hex::encode(cm.bytes())).collect::<Vec<_>>(),
            "fee":plan.fee,"payout_atoms":statement.payout_atoms,
            "funding_inputs":plan.funding.iter().map(hex::encode).collect::<Vec<_>>(),
            "owner":hex::encode(self.wallet.nam_owner()?.bytes()),"binding":hex::encode(state.binding()),
            "profile":hex::encode(statement.profile),"nam_context":hex::encode(context.identity()),
            "policy":hex::encode(context.policy),"transaction":status.tx.map(hex::encode),
            "proof_started":status.proof_started,"confirmed":status.confirmed,"included":inclusion,"original_advice_available":false}),
        )
    }
    fn lookup_adopt(
        &mut self,
        admission: crate::WalletAdmissionPolicy,
        fee: u64,
        entitlement: Id,
    ) -> Result<Value> {
        if !(self.genesis.ledger().descriptor().dpos_s06_local()
            || self.genesis.ledger().descriptor().swaps_s18_local()
            || self.durable_submission_barriers())
        {
            return Err(WalletError::Network);
        }
        // dpos_gate has audited the entire selected graph, including every
        // retained source, funding lock and candidate. Absence is never inferred
        // from a failed decode or a different plan using the same source.
        let selected = retained_adopt_for_entitlement(
            self.wallet.store.dpos_source_plans(entitlement)?,
            entitlement,
        )?;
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
                || checked(state.source_consumed_checked(entitlement))?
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
        if plan.admission != admission
            || statement.binding != state.binding()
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
            checked(state.source_consumed_checked(entitlement))?,
            status.confirmed,
            inclusion,
        )?;
        if inclusion.is_some() {
            for (cm, _) in &statement.outputs {
                if checked(state.claim_position(*cm))?.is_none() {
                    return Err(WalletError::History);
                }
            }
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
        admission: crate::WalletAdmissionPolicy,
        fee: u64,
        pool: Id,
        role: DepositRole,
        principal_atoms: u64,
        source: Id,
    ) -> Result<Value> {
        if !(self.genesis.ledger().descriptor().dpos_s06_local()
            || self.genesis.ledger().descriptor().swaps_s18_local()
            || self.durable_submission_barriers())
        {
            return Err(WalletError::Network);
        }
        // dpos_command_inner already checked original admission, current writer,
        // protected selection and the complete private plan/source/lock audit.
        let selected =
            retained_deposit_for_source(self.wallet.store.dpos_source_plans(source)?, source)?;
        let state = self
            .view
            .staking()
            .map_err(|_| WalletError::History)?
            .ok_or(WalletError::Network)?;
        let Some(plan) = selected else {
            if self.wallet.store.dpos_source_locked(&source)?
                || checked(state.source_consumed_checked(source))?
                || checked(state.entry_record_checked(source))?.is_some()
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
                    admission,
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
        if plan.admission != admission
            || statement.binding != state.binding()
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
        for row in self.wallet.store.dpos_current_claims()? {
            let c = row.opening()?;
            let cm = checked(c.commitment(row.binding, row.profile))?;
            let nf = checked(c.nullifier(row.binding, row.profile, secret.field()))?;
            if row.binding != state.binding()
                || row.profile != dpos::Artifacts::profile()
                || checked(state.claim_position(cm))?.is_none()
            {
                return Err(WalletError::History);
            }
            claims.push(json!({"claim":hex::encode(cm.bytes()),"class":c.metadata.class as u8,"units":lifetime_value(c.metadata.units.get()),"pool":hex::encode(c.metadata.pool),"effective_height":c.metadata.effective_height,"exposures":c.metadata.exposures.iter().map(|e|json!({"history":hex::encode(e.history),"basis":lifetime_value(e.basis.get()),"accounted":e.accounted.get(),"paid":e.paid.get(),"debt":e.debt.get()})).collect::<Vec<_>>(),"locked":self.wallet.store.dpos_claim_locked(&nf.bytes())?}));
        }
        let mut plans = Vec::new();
        for plan in self.wallet.store.dpos_current_plans()? {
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
                .submission_observation(plan.id)?
                .map(|raw| serde_json::from_slice::<Value>(&raw).map_err(|_| WalletError::Artifact))
                .transpose()?;
            if self.durable_submission_barriers() && status.tx.is_some() && submission.is_none() {
                return Err(WalletError::RecoveryGuarded);
            }
            plans.push(json!({"submission_reply":submission,"plan":hex::encode(plan.id),"tx":status.tx.map(hex::encode),"confirmed":status.confirmed,"proof_started":status.proof_started,"action":statement.action as u8,"source":hex::encode(statement.entitlement),"inputs":input_claims,"nullifiers":statement.nullifiers.iter().map(|n|hex::encode(n.bytes())).collect::<Vec<_>>(),"outputs":statement.outputs.iter().map(|(cm,_)|hex::encode(cm.bytes())).collect::<Vec<_>>()}));
        }
        let mut results = Vec::new();
        for row in self.wallet.store.dpos_current_results()? {
            let result = checked(state.reserve_result_by_identity(row.identity))?;
            if !row.matches(&result)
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
        let mut value = json!({"schema":"cec-dpos-owner-status-v1","freshness":"current","height":self.view.height(),"claims":claims,"plans":plans,"reserve_results":results});
        if self.wallet.store.dpos_owner_frontier_enabled()? {
            value["scope"] = json!("current_work");
            value["retained_history"] = json!({"op":"history","limit":32});
        }
        Ok(value)
    }
    fn dpos_history(&mut self, cursor: Option<&str>, limit: usize) -> Result<Value> {
        if !self.wallet.store.dpos_owner_frontier_enabled()? {
            return Err(WalletError::Network);
        }
        let cursor = cursor.map(decode_history_cursor).transpose()?;
        let page = self
            .wallet
            .store
            .dpos_history_page(cursor.as_ref(), limit)?;
        let mut plans = Vec::new();
        for plan in page.plans {
            let status = self.wallet.store.dpos_status(&plan.id)?;
            plans.push(json!({"plan":hex::encode(plan.id),"action":plan.public()?.action as u8,
                "transaction":status.tx.map(hex::encode),"confirmed":status.confirmed,"proof_started":status.proof_started}));
        }
        let next = page.next.as_ref().map(encode_history_cursor).transpose()?;
        Ok(json!({"schema":"cec-dpos-owner-history-page-v2","plans":plans,"next":next}))
    }
    fn dpos_prepare(&mut self, command: Command) -> Result<PlanSummary> {
        let (plan, estimate, display) = self.build_dpos_plan(command)?;
        self.check_chain()?;
        let s06 = self.genesis.ledger().descriptor().dpos_s06_local();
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
    fn build_dpos_plan(
        &mut self,
        command: Command,
    ) -> Result<(
        PlanData,
        crate::fee_estimator::FeeEstimate,
        Option<ReserveDisplay>,
    )> {
        let admission = command
            .admission()
            .filter(|policy| policy.valid())
            .ok_or(WalletError::Request)?;
        if !self
            .genesis
            .ledger()
            .descriptor()
            .admission_deadlines_enabled()
            && admission != crate::WalletAdmissionPolicy::NoExpiration
        {
            return Err(WalletError::Request);
        }
        let config = self
            .genesis
            .ledger()
            .descriptor()
            .staking_config()
            .ok_or(WalletError::Network)?;
        check_owner_preparation_profile(config, &command)?;
        let p2 = full_p2_owner_config(config);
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
        ) && !(self.genesis.ledger().descriptor().dpos_s06_local()
            || self.durable_submission_barriers())
        {
            return Err(WalletError::Network);
        }
        let witness = match command.clone() {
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
                let pool = id(&pool)?;
                if checked(state.financial_owner(pool))? != self.wallet.nam_owner()? {
                    return Err(WalletError::Network);
                }
                if !s06
                    && !p2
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
                // Live P9/P10 retain their original single-realization scope.
                // P2 uses the existing per-result/source locks and bounded store
                // capacity, so retained R1 does not prohibit realization of R2.
                if !s06
                    && !p2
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
                if !protected.matches(&result)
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
            PlanData::from_witness_with_admission(
                &witness,
                self.view.root(),
                admission,
                self.genesis
                    .ledger()
                    .descriptor()
                    .admission_deadlines_enabled(),
            )
            .and_then(|plan| plan.with_owner_command(&command)),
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
                        admission: None,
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
                if self.genesis.ledger().descriptor().dpos_b10_owner_caller() {
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map_err(|_| WalletError::History)?
                        .as_secs();
                    return crate::fee_estimator::manual_current_for_usage(
                        self.view.network_descriptor().nam_context().identity(),
                        &self.view.network_descriptor().resource_policy(),
                        bound,
                        vec![],
                        now,
                        crate::fee_estimator::MAX_AGE_SECONDS,
                    );
                }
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
        Ok((plan, estimate, display))
    }
    fn dpos_prove(
        &mut self,
        id: Id,
        services: Option<&crate::pndr_owner_services::PndrOwnerServices>,
    ) -> Result<Id> {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(1800);
        let deadline = cec_abci::pndr_transport::current_request_deadline()
            .map_or(deadline, |parent| parent.min(deadline));
        if let Some(job) = self.prepare_proof(id, deadline, services)? {
            let result = job.run()?;
            if self
                .genesis
                .ledger()
                .descriptor()
                .dpos_b10_retained_live_local()
            {
                self.retain_proof_observation(&result)?;
            }
            self.commit_proof(result)?;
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
    fn submission_observation(&mut self, plan: Id) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>> {
        self.submission_observation_with_storage(plan)
            .map(|(value, _)| value)
    }
    /// Projection only. Local authenticated late DATA is not an archived backup
    /// promise and never changes the original intent or any consumed barrier.
    fn submission_observation_with_storage(
        &mut self,
        plan: Id,
    ) -> Result<(Option<zeroize::Zeroizing<Vec<u8>>>, &'static str)> {
        if !self.durable_submission_barriers() {
            let raw = self
                .wallet
                .store
                .runtime_job_record(submission_record(plan))?;
            let storage = if raw.is_some() {
                "retained_sidecar"
            } else {
                "absent"
            };
            return Ok((raw, storage));
        }
        let fence = self
            .wallet
            .store
            .b06_submission_record(submission_record(plan))?;
        if let Some(fence) = fence {
            let original = decode_b06_submission_fence(&self.wallet.store, &fence)?;
            let candidate = self
                .wallet
                .store
                .dpos_candidate(&plan)?
                .ok_or(WalletError::RecoveryGuarded)?;
            let bytes = cec_api::decode(&candidate.bytes, cec_nam::operation::MAX_CANDIDATE)
                .map_err(|_| WalletError::Artifact)?;
            check_b06_original_submission(&original, plan, candidate.id, &bytes)?;
            if let Some(raw) = self
                .wallet
                .store
                .b06_submission_record(submission_observation_record(plan))?
            {
                check_b06_original_submission(&raw, plan, candidate.id, &bytes)?;
                return Ok((Some(raw), "archived"));
            }
            if let Some(raw) = self
                .wallet
                .store
                .runtime_job_record(submission_observation_record(plan))?
            {
                check_b06_original_submission(&raw, plan, candidate.id, &bytes)?;
                return Ok((Some(raw), "retained_sidecar"));
            }
            return Ok((Some(zeroize::Zeroizing::new(original)), "archived"));
        }
        if self.genesis.ledger().descriptor().dpos_b04_local()
            || self.config.wallet_dir
                != std::path::Path::new(cec_core::pndr_dpos_b06_binding::OWNER_ROOT).join("wallet")
        {
            return Ok((None, "absent"));
        }
        let raw = self
            .wallet
            .store
            .runtime_job_record(submission_record(plan))?;
        if let Some(raw) = &raw {
            let candidate = self
                .wallet
                .store
                .dpos_candidate(&plan)?
                .ok_or(WalletError::RecoveryGuarded)?;
            let bytes = cec_api::decode(&candidate.bytes, cec_nam::operation::MAX_CANDIDATE)
                .map_err(|_| WalletError::Artifact)?;
            check_b06_original_submission(raw, plan, candidate.id, &bytes)?;
        }
        let storage = if raw.is_some() {
            "retained_sidecar"
        } else {
            "absent"
        };
        Ok((raw, storage))
    }
    fn submission_continuation_observation(
        &mut self,
        plan: Id,
    ) -> Result<(Option<Value>, &'static str)> {
        if !self.durable_submission_barriers() {
            return Ok((None, "absent"));
        }
        let slot = submission_continuation_record(plan);
        let Some(raw) = self.wallet.store.b06_submission_record(slot)? else {
            return Ok((None, "absent"));
        };
        let archived: Value = serde_json::from_slice(&raw).map_err(|_| WalletError::Artifact)?;
        let fence = self
            .wallet
            .store
            .b06_submission_record(submission_record(plan))?
            .ok_or(WalletError::RecoveryGuarded)?;
        let original = decode_b06_submission_fence(&self.wallet.store, &fence)?;
        let candidate = self
            .wallet
            .store
            .dpos_candidate(&plan)?
            .ok_or(WalletError::RecoveryGuarded)?;
        let bytes = cec_api::decode(&candidate.bytes, cec_nam::operation::MAX_CANDIDATE)
            .map_err(|_| WalletError::Artifact)?;
        let sidecar = if archived["result"].is_null() {
            self.wallet
                .store
                .runtime_job_record(slot)?
                .map(|raw| serde_json::from_slice::<Value>(&raw).map_err(|_| WalletError::Artifact))
                .transpose()?
        } else {
            None
        };
        let (projected, storage) = project_b06_submission_continuation(
            archived,
            sidecar,
            &original,
            plan,
            candidate.id,
            &bytes,
        )?;
        Ok((Some(projected), storage))
    }
    pub(crate) fn prepare_submit(
        &mut self,
        id: Id,
        services: &crate::pndr_owner_services::PndrOwnerServices,
        parent: Option<std::time::Instant>,
        native_ready: Option<crate::pndr_owner_runtime::NativeReadyHook>,
    ) -> Result<DposSubmitJob> {
        self.prepare_submit_inner(id, Some(services), parent, native_ready, false)
    }
    fn prepare_submit_inner(
        &mut self,
        id: Id,
        services: Option<&crate::pndr_owner_services::PndrOwnerServices>,
        parent: Option<std::time::Instant>,
        native_ready: Option<crate::pndr_owner_runtime::NativeReadyHook>,
        reserve: bool,
    ) -> Result<DposSubmitJob> {
        self.dpos_gate()?;
        let archived_barriers = self.durable_submission_barriers();
        if reserve
            && (!archived_barriers
                || !self
                    .genesis
                    .ledger()
                    .descriptor()
                    .dpos_b10_live_membership_local()
                || self.wallet.store.dpos_plan(&id)?.public()?.action != Action::Deposit)
        {
            return Err(WalletError::Network);
        }
        if archived_barriers {
            if self
                .wallet
                .store
                .b06_submission_record(submission_continuation_record(id))?
                .is_some()
                || self
                    .wallet
                    .store
                    .b06_submission_record(submission_observation_record(id))?
                    .is_some()
                || self
                    .wallet
                    .store
                    .runtime_job_record(submission_record(id))?
                    .is_some()
            {
                return Err(WalletError::TerminalOperation);
            }
            let fence = self
                .wallet
                .store
                .b06_submission_record(submission_record(id))?
                .ok_or(WalletError::RecoveryGuarded)?;
            let raw = decode_b06_submission_fence(&self.wallet.store, &fence)?;
            let retained = self
                .wallet
                .store
                .dpos_candidate(&id)?
                .ok_or(WalletError::RecoveryGuarded)?;
            let bytes = cec_api::decode(&retained.bytes, cec_nam::operation::MAX_CANDIDATE)
                .map_err(|_| WalletError::Artifact)?;
            let state = check_b06_original_submission(&raw, id, retained.id, &bytes)?;
            if state["submission"]
                != json!({"status":"NOT_SUBMITTED","observation":"PROOF_COMMITTED_NO_SUBMIT"})
            {
                return Err(WalletError::TerminalOperation);
            }
        }
        let mut job = self.checked_submit_job(id, services, parent, native_ready)?;
        job.reserve = reserve;
        // The exact original intent is durable before queueing or transport.
        // A crash/lost reply leaves UNKNOWN and forbids another Submit.
        if archived_barriers {
            let intent = if reserve {
                "RESERVE_INTENT_RETAINED"
            } else {
                "SUBMIT_INTENT_RETAINED"
            };
            let original = serde_json::to_vec(
                &json!({"plan":hex::encode(id),"transaction":hex::encode(job.tx),
                "candidate_sha256":hex::encode(Sha256::digest(&job.bytes)),
                "submission":{"status":"UNKNOWN","observation":intent}}),
            )
            .map_err(|_| WalletError::Artifact)?;
            let fence = encode_b06_submission_fence(&self.wallet.store, &original)?;
            self.wallet
                .store
                .b06_submission_records_write(&[(submission_record(id), &fence)])?;
            self.wallet.refresh_view(self.view)?;
            job.selected = self
                .wallet
                .store
                .joint_head()?
                .selection_hash()
                .map_err(|_| WalletError::History)?;
        }
        job.continuation = None;
        Ok(job)
    }

    fn checked_submit_job(
        &mut self,
        id: Id,
        services: Option<&crate::pndr_owner_services::PndrOwnerServices>,
        parent: Option<std::time::Instant>,
        native_ready: Option<crate::pndr_owner_runtime::NativeReadyHook>,
    ) -> Result<DposSubmitJob> {
        let (tx, bytes) = self.dpos_checked_candidate(id)?;
        let local_owner = self.genesis.ledger().descriptor().dpos_b10_owner_caller();
        let s06 = self.genesis.ledger().descriptor().dpos_s06_local();
        if !local_owner
            && (s06
                || self.publication_submission_barriers()
                || self.wallet.store.dpos_plan(&id)?.fee > 0)
        {
            services
                .ok_or(WalletError::RecoveryGuarded)?
                .dpos_claim_release_preflight(self.wallet, self.view, id)?;
        }
        if !local_owner
            && (s06
                || self.publication_submission_barriers()
                || (self.genesis.ledger().descriptor().dpos_reserve_capture()
                    && self.wallet.store.dpos_plan(&id)?.public()?.action
                        == Action::CaptureReserve))
        {
            services
                .ok_or(WalletError::RecoveryGuarded)?
                .dpos_completion_preflight(self.wallet, id)?;
            self.wallet.refresh_view(self.view)?;
        }
        let head = self.wallet.store.joint_head()?;
        let authority = head.publication_authority();
        if !local_owner && authority.is_none() {
            return Err(WalletError::RecoveryGuarded);
        }
        let selected = head.selection_hash().map_err(|_| WalletError::History)?;
        self.check_chain()?;
        Ok(DposSubmitJob {
            plan: id,
            tx,
            bytes,
            address: self.config.api_address,
            authority,
            selected,
            parent,
            native_ready,
            chain_dispatch: self.chain.clone(),
            continuation: None,
            reserve: false,
            carried_reserve: None,
        })
    }
    fn recover_reservation(
        &mut self,
        command: &Command,
        services: Option<&crate::pndr_owner_services::PndrOwnerServices>,
    ) -> Result<Value> {
        let Command::RecoverReservation {
            plan,
            original_request_sha256,
            transaction,
            candidate_sha256,
            correction_id,
        } = command
        else {
            return Err(WalletError::Request);
        };
        if !command.valid()
            || !self.durable_submission_barriers()
            || !self
                .genesis
                .ledger()
                .descriptor()
                .dpos_b10_live_membership_local()
        {
            return Err(WalletError::Network);
        }
        self.dpos_gate()?;
        let plan_id = id(plan)?;
        let fence = self
            .wallet
            .store
            .b06_submission_record(submission_record(plan_id))?
            .ok_or(WalletError::RecoveryGuarded)?;
        let raw = decode_b06_submission_fence(&self.wallet.store, &fence)?;
        let observed = self
            .submission_observation(plan_id)?
            .ok_or(WalletError::RecoveryGuarded)?;
        let deadline = cec_abci::pndr_transport::current_request_deadline();
        let mut job = self.checked_submit_job(plan_id, services, deadline, None)?;
        let original = check_b06_original_submission(&raw, plan_id, job.tx, &job.bytes)?;
        let observed = check_b06_original_submission(&observed, plan_id, job.tx, &job.bytes)?;
        if original["submission"]
            != json!({"status":"UNKNOWN","observation":"RESERVE_INTENT_RETAINED"})
            || observed["submission"]
                != json!({"status":"DEFERRED","observation":"NATIVE_ERROR_REPLY","api_code":"UNAVAILABLE"})
            || job.tx != id(transaction)?
            || hex::encode(Sha256::digest(&job.bytes)) != *candidate_sha256
            || original_reserve_request_sha256(plan)? != *original_request_sha256
            || self.wallet.store.dpos_status(&plan_id)?.confirmed.is_some()
            || self
                .view
                .applied(&job.tx)
                .map_err(|_| WalletError::History)?
                .is_some()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let binding = json!({"plan":plan,"original_request_sha256":original_request_sha256,
            "transaction":transaction,"candidate_sha256":candidate_sha256,"correction_id":correction_id,
            "original_intent_sha256":hex::encode(Sha256::digest(&raw))});
        let slot = reservation_recovery_record(plan_id);
        if let Some(prior) = self.wallet.store.b06_submission_record(slot)? {
            let record: Value =
                serde_json::from_slice(&prior).map_err(|_| WalletError::Artifact)?;
            check_b06_submission_continuation(&record, &raw, plan_id, job.tx, &job.bytes)?;
            if record["binding"] != binding || record["result"].is_null() {
                return Err(WalletError::TerminalOperation);
            }
            return Ok(record["result"].clone());
        }
        if !read_original_submission_status(job.address, job.tx, deadline)
            .is_ok_and(|status| status.is_none())
        {
            return Err(WalletError::RecoveryGuarded);
        }
        self.check_chain()?;
        let pending = serde_json::to_vec(&json!({"binding":binding,"result":null}))
            .map_err(|_| WalletError::Artifact)?;
        self.wallet
            .store
            .b06_submission_records_write(&[(slot, &pending)])?;
        self.wallet.refresh_view(self.view)?;
        job.selected = self
            .wallet
            .store
            .joint_head()?
            .selection_hash()
            .map_err(|_| WalletError::History)?;
        job.reserve = true;
        job.continuation = Some(binding);
        // The status read happened before taking the latch. The existing job
        // checks fresh chain authority at the actual ReservePayment write.
        let result = job.run()?;
        let response = result.response.clone();
        self.record_submission_observation(result)?;
        Ok(response)
    }

    /// Same original only. UNKNOWN is retained uncertainty, not permission: this
    /// entry is reachable only through exact fresh native consent after the host's
    /// authoritative original audit. The ordinary Submit barrier remains intact.
    pub(crate) fn prepare_submission_continuation(
        &mut self,
        command: &Command,
        services: &crate::pndr_owner_services::PndrOwnerServices,
        parent: Option<std::time::Instant>,
        native_ready: Option<crate::pndr_owner_runtime::NativeReadyHook>,
    ) -> Result<Option<DposSubmitJob>> {
        self.prepare_submission_continuation_inner(command, Some(services), parent, native_ready)
    }
    fn prepare_submission_continuation_inner(
        &mut self,
        command: &Command,
        services: Option<&crate::pndr_owner_services::PndrOwnerServices>,
        parent: Option<std::time::Instant>,
        native_ready: Option<crate::pndr_owner_runtime::NativeReadyHook>,
    ) -> Result<Option<DposSubmitJob>> {
        let Command::ContinueSubmission {
            plan,
            original_request_sha256,
            transaction,
            candidate_sha256,
            correction_id,
        } = command
        else {
            return Err(WalletError::Request);
        };
        if !command.valid() || !self.durable_submission_barriers() {
            return Err(WalletError::Network);
        }
        self.dpos_gate()?;
        let plan_id = id(plan)?;
        if self
            .wallet
            .store
            .b06_submission_record(submission_continuation_record(plan_id))?
            .is_some()
            || self
                .wallet
                .store
                .runtime_job_record(submission_continuation_record(plan_id))?
                .is_some()
        {
            return Ok(None);
        }
        let archived = self
            .wallet
            .store
            .b06_submission_record(submission_record(plan_id))?;
        let raw = match &archived {
            Some(raw) => decode_b06_submission_fence(&self.wallet.store, raw)?,
            None => {
                // Explicit exact freshly approved adoption of original09 DATA.
                // A restored owner never substitutes missing archived uncertainty.
                if self.genesis.ledger().descriptor().dpos_b04_local()
                    || self.config.wallet_dir
                        != std::path::Path::new(cec_core::pndr_dpos_b06_binding::OWNER_ROOT)
                            .join("wallet")
                {
                    return Err(WalletError::RecoveryGuarded);
                }
                self.wallet
                    .store
                    .runtime_job_record(submission_record(plan_id))?
                    .ok_or(WalletError::RecoveryGuarded)?
                    .to_vec()
            }
        };
        let original: Value = serde_json::from_slice(&raw).map_err(|_| WalletError::Artifact)?;
        if original["plan"] != *plan
            || original["transaction"] != *transaction
            || original["candidate_sha256"] != *candidate_sha256
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let observed = self
            .submission_observation(plan_id)?
            .ok_or(WalletError::RecoveryGuarded)?;
        let observed: Value =
            serde_json::from_slice(&observed).map_err(|_| WalletError::Artifact)?;
        if observed["plan"] != *plan
            || observed["transaction"] != *transaction
            || observed["candidate_sha256"] != *candidate_sha256
        {
            return Err(WalletError::RecoveryGuarded);
        }
        if self.wallet.store.dpos_status(&plan_id)?.confirmed.is_some()
            || self
                .view
                .applied(&id(transaction)?)
                .map_err(|_| WalletError::History)?
                .is_some()
            || matches!(
                observed["submission"]["status"].as_str(),
                Some("PENDING_UNKNOWN" | "CHECKPOINTED" | "FINAL_NOT_YET_SPENDABLE")
            )
        {
            return Ok(None);
        }
        let reserve_original = original["submission"]["observation"] == "RESERVE_INTENT_RETAINED";
        let carried_reserve = if reserve_original {
            if !self
                .genesis
                .ledger()
                .descriptor()
                .dpos_b10_live_membership_local()
                || original_reserve_request_sha256(plan)? != *original_request_sha256
            {
                return Err(WalletError::RecoveryGuarded);
            }
            let observed = if observed["submission"]["status"] == "RESERVED_NOT_PUBLISHED" {
                observed
            } else {
                let resumed = self
                    .wallet
                    .store
                    .b06_submission_record(reservation_recovery_record(plan_id))?
                    .ok_or(WalletError::RecoveryGuarded)?;
                let retained: Value =
                    serde_json::from_slice(&resumed).map_err(|_| WalletError::Artifact)?;
                let candidate = self
                    .wallet
                    .store
                    .dpos_candidate(&plan_id)?
                    .ok_or(WalletError::RecoveryGuarded)?;
                let bytes = cec_api::decode(&candidate.bytes, cec_nam::operation::MAX_CANDIDATE)
                    .map_err(|_| WalletError::Artifact)?;
                check_b06_submission_continuation(&retained, &raw, plan_id, candidate.id, &bytes)?;
                retained["result"].clone()
            };
            if observed["submission"]["status"] != "RESERVED_NOT_PUBLISHED"
                || observed["submission"]["tx_id_hex"] != *transaction
            {
                return Err(WalletError::RecoveryGuarded);
            }
            let reserve = observed["submission"]["reserve_b64"]
                .as_str()
                .ok_or(WalletError::Artifact)?;
            if cec_api::decode(reserve, 64 * 1024)
                .map_err(|_| WalletError::Artifact)?
                .is_empty()
            {
                return Err(WalletError::Artifact);
            }
            Some(reserve.to_owned())
        } else {
            if !(observed["submission"]["status"] == "UNKNOWN"
                || (observed["submission"]["status"] == "DEFERRED"
                    && observed["submission"]["observation"] == "NATIVE_ERROR_REPLY"
                    && observed["submission"]["api_code"]
                        == serde_json::to_value(cec_api::Code::NotReady)
                            .map_err(|_| WalletError::Artifact)?))
            {
                return Err(WalletError::RecoveryGuarded);
            }
            None
        };
        if original["submission"]["status"] != "UNKNOWN" {
            return Err(WalletError::RecoveryGuarded);
        }
        let mut job = self.checked_submit_job(plan_id, services, parent, native_ready)?;
        if job.tx != id(transaction)?
            || hex::encode(Sha256::digest(&job.bytes)) != *candidate_sha256
        {
            return Err(WalletError::RecoveryGuarded);
        }
        if let Some(reserve) = &carried_reserve {
            // Repairable availability checks occur before the one-shot
            // continuation slot is consumed. The writer checks this same
            // exact candidate and certificate again at its dispatch edge.
            let timeout = parent.map_or(std::time::Duration::from_secs(5), |end| {
                end.saturating_duration_since(std::time::Instant::now())
                    .min(std::time::Duration::from_secs(5))
            });
            if timeout.is_zero() {
                return Err(WalletError::RecoveryGuarded);
            }
            let readiness = cec_api::http::post_blocking(
                job.address,
                &cec_api::Request::ContinueReservedPayment {
                    payment_b64: cec_api::encode(&job.bytes),
                    reserve_b64: reserve.clone(),
                    check_only: true,
                },
                64 * 1024,
                timeout,
            )
            .and_then(cec_api::Response::into_result)
            .map_err(|_| WalletError::RecoveryGuarded)?;
            if readiness != json!({"tx_id_hex":transaction,"status":"IMPORTED_RESERVATION_READY"}) {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        job.carried_reserve = carried_reserve;
        let binding = json!({"plan":plan,"original_request_sha256":original_request_sha256,
            "transaction":transaction,"candidate_sha256":candidate_sha256,"correction_id":correction_id,
            "original_intent_sha256":hex::encode(Sha256::digest(&raw))});
        // One slot per original Plan, independent of caller-selected correction IDs.
        // It is durable before queueing; interruption cannot silently re-arm it.
        self.check_chain()?;
        let slot = serde_json::to_vec(&json!({"binding":binding,"result":null}))
            .map_err(|_| WalletError::Artifact)?;
        let fence = encode_b06_submission_fence(&self.wallet.store, &raw)?;
        // The migration fence and one-shot slot select together in one ordinary
        // native archive publication. Source sidecar bytes remain untouched.
        self.wallet.store.b06_submission_records_write(&[
            (submission_record(plan_id), &fence),
            (submission_continuation_record(plan_id), &slot),
        ])?;
        self.wallet.refresh_view(self.view)?;
        job.selected = self
            .wallet
            .store
            .joint_head()?
            .selection_hash()
            .map_err(|_| WalletError::History)?;
        job.continuation = Some(binding);
        Ok(Some(job))
    }

    pub(crate) fn record_submission_observation(&mut self, result: DposSubmitResult) -> Result<()> {
        self.wallet.store.audit_dpos_owner()?;
        let (tx, bytes) = self.dpos_checked_candidate(result.plan)?;
        if tx != result.tx
            || result.response["plan"] != hex::encode(result.plan)
            || result.response["transaction"] != hex::encode(tx)
            || result.response["candidate_sha256"] != hex::encode(Sha256::digest(&bytes))
            || result.response.as_object().is_none_or(|row| row.len() != 4)
            || !result.response["submission"].is_object()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        if let Some(binding) = result.continuation {
            let slot = if result.reserve {
                reservation_recovery_record(result.plan)
            } else {
                submission_continuation_record(result.plan)
            };
            let raw = self
                .wallet
                .store
                .b06_submission_record(slot)?
                .ok_or(WalletError::RecoveryGuarded)?;
            let mut saved: Value =
                serde_json::from_slice(&raw).map_err(|_| WalletError::Artifact)?;
            if saved["binding"] != binding || !saved["result"].is_null() {
                return if saved["binding"] == binding && saved["result"] == result.response {
                    Ok(())
                } else {
                    Err(WalletError::RecoveryGuarded)
                };
            }
            let original = self
                .wallet
                .store
                .b06_submission_record(submission_record(result.plan))?
                .ok_or(WalletError::RecoveryGuarded)?;
            let original = decode_b06_submission_fence(&self.wallet.store, &original)?;
            check_b06_submission_continuation(&saved, &original, result.plan, tx, &bytes)?;
            saved["result"] = result.response;
            let encoded = serde_json::to_vec(&saved).map_err(|_| WalletError::Artifact)?;
            if !result.reserve {
                self.wallet.store.runtime_job_write(slot, &encoded, false)?;
            }
            // The local Reserve recovery has one owning encrypted record.
            // A completed archive write is the durable result read on reopen.
            self.wallet
                .store
                .b06_submission_records_write(&[(slot, &encoded)])?;
            return self.wallet.refresh_view(self.view);
        }
        if self.durable_submission_barriers() {
            let raw = self
                .wallet
                .store
                .b06_submission_record(submission_record(result.plan))?
                .ok_or(WalletError::RecoveryGuarded)?;
            let original = decode_b06_submission_fence(&self.wallet.store, &raw)?;
            check_b06_original_submission(&original, result.plan, tx, &bytes)?;
            let encoded =
                serde_json::to_vec(&result.response).map_err(|_| WalletError::Artifact)?;
            let id = submission_observation_record(result.plan);
            if let Some(prior) = self.wallet.store.b06_submission_record(id)? {
                return if prior.as_slice() == encoded {
                    Ok(())
                } else {
                    Err(WalletError::RecoveryGuarded)
                };
            }
            self.wallet.store.runtime_job_write(id, &encoded, false)?;
            self.wallet
                .store
                .b06_submission_records_write(&[(id, &encoded)])?;
            return self.wallet.refresh_view(self.view);
        }
        if let Some(prior) = self
            .wallet
            .store
            .runtime_job_record(submission_record(result.plan))?
        {
            let prior: Value = serde_json::from_slice(&prior).map_err(|_| WalletError::Artifact)?;
            if prior["plan"] != result.response["plan"]
                || prior["transaction"] != result.response["transaction"]
                || prior["candidate_sha256"] != result.response["candidate_sha256"]
                || (self.durable_submission_barriers()
                    && prior != result.response
                    && prior["submission"]["observation"] != "SUBMIT_INTENT_RETAINED")
            {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        let data = serde_json::to_vec(&result.response).map_err(|_| WalletError::Artifact)?;
        if data.len() > 64 * 1024 {
            return Err(WalletError::Limit);
        }
        // This is a retained transport reply, never inclusion or refusal authority.
        self.wallet
            .store
            .runtime_job_write(submission_record(result.plan), &data, false)
    }
    fn lookup_plan(&mut self, id: Id) -> Result<Value> {
        // dpos_gate authenticated the selected admission, current writer and
        // complete private graph. This result is retained DATA about one ID;
        // neither chain freshness nor permission to send is asserted.
        let plan = self.wallet.store.dpos_plan(&id)?;
        let status = self.wallet.store.dpos_status(&id)?;
        let candidate = self.wallet.store.dpos_candidate(&id)?;
        let completed = self
            .wallet
            .store
            .runtime_job_record(proof_result_record(id))?;
        let bytes = match &candidate {
            Some(candidate) => Some(
                cec_api::decode(&candidate.bytes, cec_nam::operation::MAX_CANDIDATE)
                    .map_err(|_| WalletError::Artifact)?,
            ),
            None => completed.as_ref().map(|bytes| bytes.to_vec()),
        };
        let (submission, original_storage) = self.submission_observation_with_storage(id)?;
        let original_storage = if self.genesis.ledger().descriptor().dpos_b10_owner_caller()
            && original_storage == "archived"
        {
            "encrypted_local"
        } else {
            original_storage
        };
        let submission = submission
            .map(|raw| serde_json::from_slice::<Value>(&raw).map_err(|_| WalletError::Artifact))
            .transpose()?;
        if self.durable_submission_barriers() && candidate.is_some() && submission.is_none() {
            // Missing financial uncertainty is incomplete recovery DATA, never a
            // clean or never-submitted candidate that can be dispatched anew.
            return Err(WalletError::RecoveryGuarded);
        }
        let (continuation, continuation_storage) = self.submission_continuation_observation(id)?;
        let continuation_storage = if self.genesis.ledger().descriptor().dpos_b10_owner_caller()
            && continuation_storage == "archived"
        {
            "encrypted_local"
        } else {
            continuation_storage
        };
        let mut value = json!({
            "schema":"cec-dpos-retained-plan-v2", "freshness":"retained", "audited":true,
            "plan":hex::encode(id), "admission":plan.admission, "proof_started":status.proof_started,
            "transaction":status.tx.map(hex::encode),
            "candidate_sha256":bytes.as_ref().map(|bytes| hex::encode(Sha256::digest(bytes))),
            "submission_reply":submission, "submission_continuation":continuation, "confirmed":status.confirmed,
        });
        if self.durable_submission_barriers() {
            value["submission_storage"] =
                json!({"original":original_storage,"continuation_result":continuation_storage});
        }
        Ok(value)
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
        self.dpos_confirm_checked(id, completed_only)
            .map(|(response, _)| response)
    }
    fn dpos_confirm_checked(
        &mut self,
        id: Id,
        completed_only: bool,
    ) -> Result<(Value, OwnerStakeConfirmation)> {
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
            if checked(state.claim_position(*cm))?.is_none() {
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
                &result,
            )?)
        } else {
            None
        };
        let realized = if statement.action == Action::RealizeReserve {
            let row = self.wallet.store.dpos_result(&statement.entitlement)?;
            let result = checked(state.reserve_result_by_identity(statement.entitlement))?;
            if !row.matches(&result)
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
            self.check_chain()?;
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
        Ok((
            json!({"plan":hex::encode(id),"transaction":hex::encode(retained.id),"height":inclusion.0,"action":statement.action as u8,"outputs":statement.outputs.len(),"payout_atoms":statement.payout_atoms,"payout_nullifier":note.as_ref().map(|(n,_)|hex::encode(n.nullifier)),"reserve_result":reserve_result.as_ref().map(|r|result_summary(r,captured_realized_height)).or(realized)}),
            OwnerStakeConfirmation {
                height: inclusion.0,
                transaction: retained.id,
                outputs: statement.outputs.iter().map(|(cm, _)| cm.bytes()).collect(),
                fee_change: fee_note.as_ref().map(|(note, _)| note.commitment),
            },
        ))
    }
}

fn proof_result_record(plan: Id) -> Id {
    let mut hash = Sha256::new();
    hash.update(b"CEC-DPOS-OWNER-PROOF-RESULT-v1\0");
    hash.update(plan);
    hash.finalize().into()
}
fn b06_submission_context(store: &crate::wallet_store::WalletStore) -> Result<Value> {
    let head = store.joint_head()?;
    let c = head.expected_context();
    Ok(
        json!({"network":hex::encode(c.network),"config":hex::encode(c.config),
        "profile":hex::encode(c.profile),"genesis":hex::encode(c.genesis),
        "wallet":hex::encode(head.wallet_identity().map_err(|_| WalletError::History)?)}),
    )
}
fn encode_b06_submission_fence(
    store: &crate::wallet_store::WalletStore,
    original: &[u8],
) -> Result<Vec<u8>> {
    serde_json::to_vec(&json!({"context":b06_submission_context(store)?,
        "original_intent_sha256":hex::encode(Sha256::digest(original)),
        "original":cec_api::encode(original)}))
    .map_err(|_| WalletError::Artifact)
}
fn decode_b06_submission_fence(
    store: &crate::wallet_store::WalletStore,
    raw: &[u8],
) -> Result<Vec<u8>> {
    decode_b06_submission_fence_context(raw, &b06_submission_context(store)?)
}
fn decode_b06_submission_fence_context(raw: &[u8], context: &Value) -> Result<Vec<u8>> {
    let fence: Value = serde_json::from_slice(raw).map_err(|_| WalletError::Artifact)?;
    if !fence.as_object().is_some_and(|v| v.len() == 3) || &fence["context"] != context {
        return Err(WalletError::RecoveryGuarded);
    }
    let original = cec_api::decode(
        fence["original"].as_str().ok_or(WalletError::Artifact)?,
        64 * 1024,
    )
    .map_err(|_| WalletError::Artifact)?;
    if fence["original_intent_sha256"] != hex::encode(Sha256::digest(&original)) {
        return Err(WalletError::RecoveryGuarded);
    }
    Ok(original)
}
fn check_b06_original_submission(
    raw: &[u8],
    plan: Id,
    transaction: Id,
    candidate: &[u8],
) -> Result<Value> {
    let original: Value = serde_json::from_slice(raw).map_err(|_| WalletError::Artifact)?;
    if !original.as_object().is_some_and(|v| v.len() == 4)
        || original["plan"] != hex::encode(plan)
        || original["transaction"] != hex::encode(transaction)
        || original["candidate_sha256"] != hex::encode(Sha256::digest(candidate))
        || !original["submission"].is_object()
    {
        return Err(WalletError::RecoveryGuarded);
    }
    Ok(original)
}
/// Recovered admission must not treat a missing sidecar as never-submitted.
/// Candidate-bearing old snapshots without this authenticated fence stay guarded.
pub(crate) fn audit_b06_submission_recovery(
    store: &mut crate::wallet_store::WalletStore,
) -> Result<()> {
    let mut cursor = None;
    loop {
        let page = store.dpos_history_page(cursor.as_ref(), 32)?;
        for plan in page.plans {
            let Some(candidate) = store.dpos_candidate(&plan.id)? else {
                continue;
            };
            let bytes = cec_api::decode(&candidate.bytes, cec_nam::operation::MAX_CANDIDATE)
                .map_err(|_| WalletError::Artifact)?;
            let raw = store
                .b06_submission_record(submission_record(plan.id))?
                .ok_or(WalletError::RecoveryGuarded)?;
            let original = decode_b06_submission_fence(store, &raw)?;
            let intent = check_b06_original_submission(&original, plan.id, candidate.id, &bytes)?;
            if let Some(raw) =
                store.b06_submission_record(submission_observation_record(plan.id))?
            {
                check_b06_original_submission(&raw, plan.id, candidate.id, &bytes)?;
            }
            if let Some(raw) =
                store.b06_submission_record(submission_continuation_record(plan.id))?
            {
                let saved: Value =
                    serde_json::from_slice(&raw).map_err(|_| WalletError::Artifact)?;
                check_b06_submission_continuation(
                    &saved,
                    &original,
                    plan.id,
                    candidate.id,
                    &bytes,
                )?;
            }
            if intent["submission"]["observation"] == "RESERVE_INTENT_RETAINED"
                && let Some(raw) =
                    store.b06_submission_record(reservation_recovery_record(plan.id))?
            {
                let saved: Value =
                    serde_json::from_slice(&raw).map_err(|_| WalletError::Artifact)?;
                check_b06_submission_continuation(
                    &saved,
                    &original,
                    plan.id,
                    candidate.id,
                    &bytes,
                )?;
            }
        }
        cursor = page.next;
        if cursor.is_none() {
            break;
        }
    }
    Ok(())
}
/// B04 uses the same context-bound encrypted barriers, with exact namespace
/// closure: a missing original plan cannot hide an orphan submission record.
pub(crate) fn audit_b04_submission_recovery(
    store: &mut crate::wallet_store::WalletStore,
) -> Result<()> {
    audit_b06_submission_recovery(store)?;
    let mut keys = std::collections::BTreeSet::new();
    for plan in store.dpos_plans()? {
        if store.dpos_candidate(&plan.id)?.is_none() {
            continue;
        }
        keys.insert(submission_record(plan.id));
        for slot in [
            submission_observation_record(plan.id),
            submission_continuation_record(plan.id),
        ] {
            if store.b06_submission_record(slot)?.is_some() {
                keys.insert(slot);
            }
        }
    }
    store.audit_dpos_submission_keys(&keys)
}
/// Expected inactive DATA under one selected B04 head. Only the owning DPoS
/// reader can derive these fingerprints; they are neither jobs nor authority.
pub(crate) struct B04InactiveRuntimeCensus {
    selection: Id,
    records: std::collections::BTreeMap<Id, (usize, Id)>,
}
impl B04InactiveRuntimeCensus {
    pub(crate) fn selection(&self) -> Id {
        self.selection
    }
    pub(crate) fn len(&self) -> usize {
        self.records.len()
    }
    pub(crate) fn matches(&self, id: Id, raw: &[u8]) -> bool {
        self.records.get(&id) == Some(&(raw.len(), Sha256::digest(raw).into()))
    }
    fn retain(&mut self, id: Id, raw: &[u8]) -> Result<()> {
        if raw.is_empty()
            || raw.len() > cec_nam::operation::MAX_CANDIDATE
            || self.records.len() >= 3 * crate::wallet_store::dpos_owner_store::MAX_PLANS
            || self
                .records
                .insert(id, (raw.len(), Sha256::digest(raw).into()))
                .is_some()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(())
    }
    #[cfg(test)]
    pub(crate) fn test_records(records: &[(Id, &[u8])]) -> Self {
        let mut census = Self {
            selection: [0; 32],
            records: Default::default(),
        };
        for (id, raw) in records {
            census.retain(*id, raw).unwrap();
        }
        census
    }
}

fn check_b04_runtime_proof(
    proof_started: bool,
    status_tx: Option<Id>,
    transaction: Id,
    candidate: &[u8],
    sidecar: &[u8],
) -> Result<()> {
    if !proof_started || status_tx != Some(transaction) || sidecar != candidate {
        return Err(WalletError::RecoveryGuarded);
    }
    Ok(())
}
fn check_b04_runtime_observation(
    raw: &[u8],
    archived: Option<&[u8]>,
    original: &[u8],
    plan: Id,
    transaction: Id,
    candidate: &[u8],
) -> Result<()> {
    let original = check_b06_original_submission(original, plan, transaction, candidate)?;
    check_b06_original_submission(raw, plan, transaction, candidate)?;
    if raw.len() > 64 * 1024
        || original["submission"]["status"] != "UNKNOWN"
        || archived.is_some_and(|archived| archived != raw)
    {
        return Err(WalletError::RecoveryGuarded);
    }
    Ok(())
}
fn check_b04_runtime_continuation(
    raw: &[u8],
    archived: &[u8],
    original: &[u8],
    plan: Id,
    transaction: Id,
    candidate: &[u8],
) -> Result<()> {
    let intent = check_b06_original_submission(original, plan, transaction, candidate)?;
    if raw.len() > 64 * 1024 || intent["submission"]["status"] != "UNKNOWN" {
        return Err(WalletError::RecoveryGuarded);
    }
    let sidecar: Value = serde_json::from_slice(raw).map_err(|_| WalletError::Artifact)?;
    let saved: Value = serde_json::from_slice(archived).map_err(|_| WalletError::Artifact)?;
    check_b06_submission_continuation(&saved, original, plan, transaction, candidate)?;
    check_b06_submission_continuation(&sidecar, original, plan, transaction, candidate)?;
    if saved["binding"] != sidecar["binding"]
        || sidecar["result"].is_null()
        || (!saved["result"].is_null() && archived != raw)
    {
        return Err(WalletError::RecoveryGuarded);
    }
    Ok(())
}

/// Enumerate optional local annotations for actual archived originals only.
/// The caller must complete the genuine mixed-history/proof audit between its
/// two runtime censuses before publishing a Start checkpoint. This structural
/// comparison alone admits no proof, original continuation or scheduler work.
pub(crate) fn b04_inactive_runtime_census(
    store: &mut crate::wallet_store::WalletStore,
) -> Result<B04InactiveRuntimeCensus> {
    let mut census = B04InactiveRuntimeCensus {
        selection: store
            .joint_head()?
            .selection_hash()
            .map_err(|_| WalletError::History)?,
        records: Default::default(),
    };
    let plans = store.dpos_plans()?;
    let slots = plans
        .iter()
        .flat_map(|plan| {
            [
                proof_result_record(plan.id),
                submission_observation_record(plan.id),
                submission_continuation_record(plan.id),
            ]
        })
        .collect();
    // Probe bounded known slots once under this census's selected writer.
    // Complete directory closure and active-job refusal remain in both scans.
    let records = store.b04_inactive_runtime_records(census.selection, &slots)?;
    for plan in plans {
        let Some(candidate) = store.dpos_candidate(&plan.id)? else {
            continue;
        };
        let bytes = cec_api::decode(&candidate.bytes, cec_nam::operation::MAX_CANDIDATE)
            .map_err(|_| WalletError::Artifact)?;
        let decoded = Candidate::decode(&bytes).map_err(|_| WalletError::Artifact)?;
        plan.check_candidate(&decoded)?;
        if decoded.identity().map_err(|_| WalletError::Artifact)? != candidate.id {
            return Err(WalletError::RecoveryGuarded);
        }
        let status = store.dpos_status(&plan.id)?;
        let fence = store
            .b06_submission_record(submission_record(plan.id))?
            .ok_or(WalletError::RecoveryGuarded)?;
        let original = decode_b06_submission_fence(store, &fence)?;
        check_b06_original_submission(&original, plan.id, candidate.id, &bytes)?;
        let proof = proof_result_record(plan.id);
        if let Some(raw) = records.get(&proof) {
            check_b04_runtime_proof(status.proof_started, status.tx, candidate.id, &bytes, raw)?;
            census.retain(proof, raw)?;
        }
        let observation = submission_observation_record(plan.id);
        if let Some(raw) = records.get(&observation) {
            let archived = store.b06_submission_record(observation)?;
            check_b04_runtime_observation(
                raw,
                archived.as_ref().map(|raw| raw.as_slice()),
                &original,
                plan.id,
                candidate.id,
                &bytes,
            )?;
            census.retain(observation, raw)?;
        }
        let continuation = submission_continuation_record(plan.id);
        if let Some(raw) = records.get(&continuation) {
            let archived = store
                .b06_submission_record(continuation)?
                .ok_or(WalletError::RecoveryGuarded)?;
            check_b04_runtime_continuation(
                raw,
                &archived,
                &original,
                plan.id,
                candidate.id,
                &bytes,
            )?;
            census.retain(continuation, raw)?;
        }
    }
    store.check_joint_selection(census.selection)?;
    Ok(census)
}

fn check_b06_submission_continuation(
    saved: &Value,
    original: &[u8],
    plan: Id,
    transaction: Id,
    candidate: &[u8],
) -> Result<()> {
    let binding = &saved["binding"];
    if !saved.as_object().is_some_and(|v| v.len() == 2)
        || !binding.as_object().is_some_and(|v| v.len() == 6)
        || binding["plan"] != hex::encode(plan)
        || binding["transaction"] != hex::encode(transaction)
        || binding["candidate_sha256"] != hex::encode(Sha256::digest(candidate))
        || binding["original_intent_sha256"] != hex::encode(Sha256::digest(original))
        || !["original_request_sha256", "correction_id"]
            .into_iter()
            .all(|k| {
                binding[k]
                    .as_str()
                    .is_some_and(|s| cec_api::id(s).is_ok_and(|v| v != [0; 32]))
            })
    {
        return Err(WalletError::RecoveryGuarded);
    }
    if !saved["result"].is_null() {
        check_b06_original_submission(
            &serde_json::to_vec(&saved["result"]).map_err(|_| WalletError::Artifact)?,
            plan,
            transaction,
            candidate,
        )?;
    }
    Ok(())
}
fn project_b06_submission_continuation(
    mut archived: Value,
    sidecar: Option<Value>,
    original: &[u8],
    plan: Id,
    transaction: Id,
    candidate: &[u8],
) -> Result<(Value, &'static str)> {
    check_b06_submission_continuation(&archived, original, plan, transaction, candidate)?;
    if !archived["result"].is_null() {
        return Ok((archived, "archived"));
    }
    let Some(sidecar) = sidecar else {
        return Ok((archived, "pending"));
    };
    check_b06_submission_continuation(&sidecar, original, plan, transaction, candidate)?;
    if sidecar["binding"] != archived["binding"] {
        return Err(WalletError::RecoveryGuarded);
    }
    if sidecar["result"].is_null() {
        return Ok((archived, "pending"));
    }
    archived["result"] = sidecar["result"].clone();
    Ok((archived, "retained_sidecar"))
}
fn original_reserve_request_sha256(plan: &str) -> Result<String> {
    let request = serde_json::to_vec(&crate::runtime_ipc::RuntimeRequest {
        schema: crate::runtime_ipc::SCHEMA.into(),
        command: crate::runtime_ipc::TypedRuntimeCommand::Staking {
            operation: Command::Reserve {
                plan: plan.to_owned(),
            },
        },
    })
    .map_err(|_| WalletError::Artifact)?;
    Ok(hex::encode(Sha256::digest(request)))
}
fn reservation_recovery_record(plan: Id) -> Id {
    let mut hash = Sha256::new();
    hash.update(b"CEC-DPOS-B10-A8-RESERVATION-RECOVERY-v1\0");
    hash.update(plan);
    hash.finalize().into()
}
fn submission_observation_record(plan: Id) -> Id {
    let mut hash = Sha256::new();
    hash.update(b"CEC-DPOS-B06-ORIGINAL-SUBMISSION-OBSERVATION-v1\0");
    hash.update(plan);
    hash.finalize().into()
}
fn submission_continuation_record(plan: Id) -> Id {
    let mut hash = Sha256::new();
    hash.update(b"CEC-DPOS-OWNER-ORIGINAL-SUBMISSION-CONTINUATION-v1\0");
    hash.update(plan);
    hash.finalize().into()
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
    authority: Option<std::sync::Arc<cec_abci::pndr_publication::Authority>>,
    selected: Id,
    parent: Option<std::time::Instant>,
    native_ready: Option<crate::pndr_owner_runtime::NativeReadyHook>,
    chain_dispatch: Option<crate::pndr_owner_backend::ChainDispatch>,
    continuation: Option<Value>,
    reserve: bool,
    carried_reserve: Option<String>,
}
pub(crate) struct DposSubmitResult {
    pub(crate) plan: Id,
    continuation: Option<Value>,
    reserve: bool,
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
            if let Some(authority) = &self.authority {
                if authority
                    .verified_current_head()
                    .map_err(|_| cec_api::Code::Unavailable)?
                    != self.selected
                {
                    return Err(cec_api::Code::Unavailable);
                }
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
        let payment_b64 = cec_api::encode(&self.bytes);
        let request = if self.reserve {
            cec_api::Request::ReservePayment { payment_b64 }
        } else if let Some(reserve_b64) = &self.carried_reserve {
            cec_api::Request::ContinueReservedPayment {
                payment_b64,
                reserve_b64: reserve_b64.clone(),
                check_only: false,
            }
        } else {
            cec_api::Request::SubmitPayment { payment_b64 }
        };
        let response =
            if self.continuation.is_some() && !self.reserve && self.carried_reserve.is_none() {
                continue_submission_lookup_first(
                    self.address,
                    self.tx,
                    &request,
                    self.parent,
                    guard,
                    self.native_ready.as_deref(),
                )
            } else {
                submit_with_readiness_retry(
                    self.address,
                    &request,
                    self.parent,
                    guard,
                    self.native_ready.as_deref(),
                )
            };
        Ok(DposSubmitResult {
            plan: self.plan,
            continuation: self.continuation,
            reserve: self.reserve,
            tx: self.tx,
            response: json!({"plan":hex::encode(self.plan),"transaction":hex::encode(self.tx),"candidate_sha256":hex::encode(Sha256::digest(&self.bytes)),"submission":response}),
        })
    }
}

/// A status response can withhold the already approved one-shot continuation;
/// it cannot create authority, reset uncertainty or release any reservation.
/// Only an exact empty UNKNOWN observation reaches the existing freshly guarded
/// same-byte submission path. Ordinary/historical submission is unchanged.
fn continue_submission_lookup_first(
    address: std::net::SocketAddr,
    transaction: Id,
    request: &cec_api::Request,
    parent: Option<std::time::Instant>,
    guard: impl FnMut() -> cec_api::Result<()>,
    native_ready: Option<&(dyn Fn() -> cec_api::Result<()> + Send + Sync)>,
) -> Value {
    let observed = read_original_submission_status(address, transaction, parent);
    match observed {
        Ok(Some(value)) => value,
        Ok(None) => submit_with_readiness_retry(address, request, parent, guard, native_ready),
        Err(code) => {
            json!({"status":"UNKNOWN","observation":"ORIGINAL_STATUS_UNCERTAIN","api_code":code})
        }
    }
}

fn read_original_submission_status(
    address: std::net::SocketAddr,
    transaction: Id,
    parent: Option<std::time::Instant>,
) -> cec_api::Result<Option<Value>> {
    let timeout = parent.map_or(std::time::Duration::from_secs(5), |end| {
        end.saturating_duration_since(std::time::Instant::now())
            .min(std::time::Duration::from_secs(5))
    });
    let observed = if timeout.is_zero() {
        Err(cec_api::Code::Unavailable)
    } else {
        cec_api::http::post_blocking(
            address,
            &cec_api::Request::GetPaymentStatus {
                tx_id_hex: hex::encode(transaction),
            },
            64 * 1024,
            timeout,
        )
        .and_then(cec_api::Response::into_result)
    };
    observed.and_then(|value| validate_original_submission_status(value, transaction))
}

/// Exact existing Node::local_status DATA grammar, not a financial receipt
/// verifier. A known pending/completed original is observed without resending.
fn validate_original_submission_status(
    value: Value,
    transaction: Id,
) -> cec_api::Result<Option<Value>> {
    let fields = [
        "tx_id_hex",
        "status",
        "receipt_b64",
        "checkpoint_height",
        "last_error",
    ];
    if !value
        .as_object()
        .is_some_and(|v| v.len() == fields.len() && fields.into_iter().all(|k| v.contains_key(k)))
        || value["tx_id_hex"] != hex::encode(transaction)
        || !serde_json::to_vec(&value).is_ok_and(|raw| raw.len() <= 64 * 1024)
        || (!value["last_error"].is_null()
            && serde_json::from_value::<cec_api::Code>(value["last_error"].clone()).is_err())
    {
        return Err(cec_api::Code::Malformed);
    }
    let receipt = if value["receipt_b64"].is_null() {
        false
    } else {
        value["receipt_b64"]
            .as_str()
            .is_some_and(|raw| cec_api::decode(raw, 64 * 1024).is_ok_and(|bytes| !bytes.is_empty()))
    };
    if !value["receipt_b64"].is_null() && !receipt {
        return Err(cec_api::Code::Malformed);
    }
    match value["status"].as_str() {
        Some("UNKNOWN")
            if !receipt
                && value["checkpoint_height"].is_null()
                && value["last_error"].is_null() =>
        {
            Ok(None)
        }
        Some("PENDING_UNKNOWN") if !receipt && value["checkpoint_height"].is_null() => {
            Ok(Some(value))
        }
        Some("FINAL_NOT_YET_SPENDABLE") if receipt && value["checkpoint_height"].is_null() => {
            Ok(Some(value))
        }
        Some("CHECKPOINTED") if value["checkpoint_height"].as_u64().is_some_and(|h| h > 0) => {
            Ok(Some(value))
        }
        _ => Err(cec_api::Code::Malformed),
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

    #[test]
    fn b04_inactive_runtime_annotations_keep_original_identity_and_refuse_conflicts() {
        let plan = [1; 32];
        let tx = [2; 32];
        // Owning annotation checks only. Genuine proof verification remains in
        // the full mixed audit between censuses, exercised by native recovery.
        let candidate = b"selected original candidate bytes";
        assert!(check_b04_runtime_proof(true, Some(tx), tx, candidate, candidate).is_ok());
        assert!(check_b04_runtime_proof(false, Some(tx), tx, candidate, candidate).is_err());
        assert!(check_b04_runtime_proof(true, Some([3; 32]), tx, candidate, candidate).is_err());
        assert!(check_b04_runtime_proof(true, Some(tx), tx, candidate, b"altered").is_err());
        let original = serde_json::to_vec(
            &json!({"plan":hex::encode(plan),"transaction":hex::encode(tx),
            "candidate_sha256":hex::encode(Sha256::digest(candidate)),
            "submission":{"status":"UNKNOWN","observation":"SUBMIT_INTENT_RETAINED"}}),
        )
        .unwrap();
        let observation = serde_json::to_vec(&json!({"plan":hex::encode(plan),"transaction":hex::encode(tx),
            "candidate_sha256":hex::encode(Sha256::digest(candidate)),
            "submission":{"status":"UNKNOWN","observation":"TRANSPORT_UNCERTAIN","api_code":"UNAVAILABLE"}})).unwrap();
        assert!(
            check_b04_runtime_observation(&observation, None, &original, plan, tx, candidate)
                .is_ok()
        );
        assert!(
            check_b04_runtime_observation(
                &observation,
                Some(&observation),
                &original,
                plan,
                tx,
                candidate
            )
            .is_ok()
        );
        assert!(
            check_b04_runtime_observation(
                &observation,
                Some(&original),
                &original,
                plan,
                tx,
                candidate
            )
            .is_err()
        );
        assert!(
            check_b04_runtime_observation(&observation, None, &original, [3; 32], tx, candidate)
                .is_err()
        );
        let archived = json!({"binding":{"plan":hex::encode(plan),"transaction":hex::encode(tx),
            "candidate_sha256":hex::encode(Sha256::digest(candidate)),"original_request_sha256":hex::encode([3;32]),
            "correction_id":hex::encode([4;32]),"original_intent_sha256":hex::encode(Sha256::digest(&original))},"result":null});
        let pending = serde_json::to_vec(&archived).unwrap();
        let mut late = archived.clone();
        late["result"] = serde_json::from_slice(&observation).unwrap();
        let complete = serde_json::to_vec(&late).unwrap();
        assert!(
            check_b04_runtime_continuation(&complete, &pending, &original, plan, tx, candidate)
                .is_ok()
        );
        assert!(
            check_b04_runtime_continuation(&complete, &complete, &original, plan, tx, candidate)
                .is_ok()
        );
        assert!(
            check_b04_runtime_continuation(&pending, &pending, &original, plan, tx, candidate)
                .is_err()
        );
        late["binding"]["correction_id"] = hex::encode([5; 32]).into();
        assert!(
            check_b04_runtime_continuation(
                &serde_json::to_vec(&late).unwrap(),
                &pending,
                &original,
                plan,
                tx,
                candidate
            )
            .is_err()
        );
        let mut conflict = archived;
        conflict["result"] = serde_json::from_slice(&original).unwrap();
        assert!(
            check_b04_runtime_continuation(
                &complete,
                &serde_json::to_vec(&conflict).unwrap(),
                &original,
                plan,
                tx,
                candidate
            )
            .is_err()
        );
    }

    #[test]
    fn b06_archived_submission_fence_preserves_unknown_and_refuses_context_or_payload_changes() {
        let context = json!({"network":"a1".repeat(32),"config":"b2".repeat(32),
            "profile":"c3".repeat(32),"genesis":"d4".repeat(32),"wallet":"e5".repeat(32)});
        let original = serde_json::to_vec(&json!({"plan":hex::encode([1;32]),"transaction":hex::encode([2;32]),
            "candidate_sha256":hex::encode(Sha256::digest(b"retained candidate bytes")),
            "submission":{"status":"UNKNOWN","observation":"TRANSPORT_UNCERTAIN","api_code":"UNAVAILABLE"}})).unwrap();
        let fence = json!({"context":context,"original_intent_sha256":hex::encode(Sha256::digest(&original)),
            "original":cec_api::encode(&original)});
        let raw = serde_json::to_vec(&fence).unwrap();
        assert_eq!(
            decode_b06_submission_fence_context(&raw, &context).unwrap(),
            original
        );
        for name in ["network", "config", "profile", "genesis", "wallet"] {
            let mut crossed = context.clone();
            crossed[name] = json!("f6".repeat(32));
            assert!(decode_b06_submission_fence_context(&raw, &crossed).is_err());
        }
        let mut tampered = fence.clone();
        tampered["original"] = json!(cec_api::encode(b"replacement"));
        assert!(
            decode_b06_submission_fence_context(&serde_json::to_vec(&tampered).unwrap(), &context)
                .is_err()
        );
        let mut extra = fence;
        extra["reset_allowed"] = json!(true);
        assert!(
            decode_b06_submission_fence_context(&serde_json::to_vec(&extra).unwrap(), &context)
                .is_err()
        );
    }

    #[test]
    fn b06_archived_consumed_slot_is_bound_to_original_and_candidate() {
        let plan = [1; 32];
        let tx = [2; 32];
        let candidate = b"retained immutable candidate";
        let original = serde_json::to_vec(&json!({"plan":hex::encode(plan),"transaction":hex::encode(tx),
            "candidate_sha256":hex::encode(Sha256::digest(candidate)),"submission":{"status":"UNKNOWN"}})).unwrap();
        let saved = json!({"binding":{"plan":hex::encode(plan),"transaction":hex::encode(tx),
            "candidate_sha256":hex::encode(Sha256::digest(candidate)),"original_request_sha256":hex::encode([3;32]),
            "correction_id":hex::encode([4;32]),"original_intent_sha256":hex::encode(Sha256::digest(&original))},"result":null});
        assert!(check_b06_submission_continuation(&saved, &original, plan, tx, candidate).is_ok());
        assert!(
            check_b06_submission_continuation(&saved, b"other original", plan, tx, candidate)
                .is_err()
        );
        assert!(
            check_b06_submission_continuation(&saved, &original, [5; 32], tx, candidate).is_err()
        );
        assert!(
            check_b06_submission_continuation(&saved, &original, plan, [5; 32], candidate).is_err()
        );
        assert!(
            check_b06_submission_continuation(
                &saved,
                &original,
                plan,
                tx,
                b"replacement candidate"
            )
            .is_err()
        );
        let mut changed = saved;
        changed["result"] = json!({"plan":hex::encode(plan),"transaction":hex::encode([5;32]),
            "candidate_sha256":hex::encode(Sha256::digest(candidate)),"submission":{"status":"CHECKPOINTED"}});
        assert!(
            check_b06_submission_continuation(&changed, &original, plan, tx, candidate).is_err()
        );
    }

    #[test]
    fn b06_late_sidecar_projection_keeps_consumed_archive_and_never_overwrites_result() {
        let plan = [1; 32];
        let transaction = [2; 32];
        let candidate = b"exact original candidate";
        let original = serde_json::to_vec(&json!({"plan":hex::encode(plan),"transaction":hex::encode(transaction),
            "candidate_sha256":hex::encode(Sha256::digest(candidate)),"submission":{"status":"UNKNOWN"}})).unwrap();
        let archived = json!({"binding":{"plan":hex::encode(plan),"transaction":hex::encode(transaction),
            "candidate_sha256":hex::encode(Sha256::digest(candidate)),"original_request_sha256":hex::encode([3;32]),
            "correction_id":hex::encode([4;32]),"original_intent_sha256":hex::encode(Sha256::digest(&original))},"result":null});
        let mut late = archived.clone();
        late["result"] = json!({"plan":hex::encode(plan),"transaction":hex::encode(transaction),
            "candidate_sha256":hex::encode(Sha256::digest(candidate)),"submission":{"status":"UNKNOWN","observation":"TRANSPORT_UNCERTAIN"}});
        let (pending, storage) = project_b06_submission_continuation(
            archived.clone(),
            None,
            &original,
            plan,
            transaction,
            candidate,
        )
        .unwrap();
        assert_eq!(pending, archived);
        assert_eq!(storage, "pending");
        let (projected, storage) = project_b06_submission_continuation(
            archived.clone(),
            Some(late.clone()),
            &original,
            plan,
            transaction,
            candidate,
        )
        .unwrap();
        assert_eq!(projected, late);
        assert_eq!(storage, "retained_sidecar");
        assert!(archived["result"].is_null());
        let mut crossed = late.clone();
        crossed["binding"]["correction_id"] = json!(hex::encode([5; 32]));
        assert!(
            project_b06_submission_continuation(
                archived.clone(),
                Some(crossed),
                &original,
                plan,
                transaction,
                candidate
            )
            .is_err()
        );
        let mut crossed = late.clone();
        crossed["result"]["transaction"] = json!(hex::encode([5; 32]));
        assert!(
            project_b06_submission_continuation(
                archived.clone(),
                Some(crossed.clone()),
                &original,
                plan,
                transaction,
                candidate
            )
            .is_err()
        );
        let (same, storage) = project_b06_submission_continuation(
            late.clone(),
            Some(crossed),
            &original,
            plan,
            transaction,
            candidate,
        )
        .unwrap();
        assert_eq!(same, late);
        assert_eq!(storage, "archived");
    }

    fn exchange(replies: Vec<Value>) -> (Value, Vec<Vec<u8>>, usize) {
        exchange_with_parent(replies, Some(Instant::now() + Duration::from_secs(5)))
    }

    fn exchange_with_parent(
        replies: Vec<Value>,
        parent: Option<Instant>,
    ) -> (Value, Vec<Vec<u8>>, usize) {
        exchange_transport(replies, parent, false)
    }
    fn exchange_transport(
        replies: Vec<Value>,
        parent: Option<Instant>,
        lookup_first: bool,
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
            if lookup_first {
                listener.set_nonblocking(true).unwrap();
                std::thread::sleep(Duration::from_millis(100));
                assert!(
                    listener.accept().is_err(),
                    "lookup-only observation unexpectedly sent another request"
                );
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
        let guard = || {
            guards.fetch_add(1, Ordering::SeqCst);
            Ok(())
        };
        let handoff = parent.map(|_| &ready as &(dyn Fn() -> cec_api::Result<()> + Send + Sync));
        let result = if lookup_first {
            continue_submission_lookup_first(address, [7; 32], &request, parent, guard, handoff)
        } else {
            submit_with_readiness_retry(address, &request, parent, guard, handoff)
        };
        let bodies = server.join().unwrap();
        assert_eq!(
            handoffs.load(Ordering::SeqCst),
            if parent.is_some() {
                bodies.len().saturating_sub(usize::from(lookup_first))
            } else {
                0
            }
        );
        (result, bodies, guards.load(Ordering::SeqCst))
    }

    fn original_status_data(status: &str) -> Value {
        json!({"tx_id_hex":hex::encode([7;32]),"status":status,
            "receipt_b64":if status == "FINAL_NOT_YET_SPENDABLE" { Some(cec_api::encode(b"opaque receipt DATA")) } else { None },
            "checkpoint_height":if status == "CHECKPOINTED" { Some(9) } else { None },"last_error":null})
    }

    /// Actual HTTP framing/order only; fixture responses do not establish a
    /// real node receipt, accepted payment, finality or monetary effect.
    #[test]
    fn continuation_http_lookup_precedes_only_exact_unknown_submission() {
        let (result, bodies, guards) = exchange_transport(
            vec![
                json!({"ok":true,"code":null,"data":original_status_data("UNKNOWN")}),
                json!({"ok":true,"code":null,"data":{"tx_id_hex":hex::encode([7;32]),"status":"PENDING_UNKNOWN"}}),
            ],
            Some(Instant::now() + Duration::from_secs(5)),
            true,
        );
        assert_eq!(bodies.len(), 2);
        assert!(guards >= 2);
        assert!(
            matches!(serde_json::from_slice::<cec_api::Request>(&bodies[0]).unwrap(),
            cec_api::Request::GetPaymentStatus { tx_id_hex } if tx_id_hex == hex::encode([7;32]))
        );
        assert!(
            matches!(serde_json::from_slice::<cec_api::Request>(&bodies[1]).unwrap(),
            cec_api::Request::SubmitPayment { payment_b64 } if payment_b64 == "AQID")
        );
        assert_eq!(result["status"], "PENDING_UNKNOWN");
    }

    #[test]
    fn continuation_http_pending_final_checkpointed_only_observe() {
        for status in ["PENDING_UNKNOWN", "FINAL_NOT_YET_SPENDABLE", "CHECKPOINTED"] {
            let data = original_status_data(status);
            let (result, bodies, guards) = exchange_transport(
                vec![json!({"ok":true,"code":null,"data":data})],
                Some(Instant::now() + Duration::from_secs(5)),
                true,
            );
            assert_eq!(bodies.len(), 1);
            assert_eq!(guards, 0);
            assert_eq!(result, data);
        }
    }

    #[test]
    fn continuation_http_unavailable_crossed_or_uncertain_lookup_never_submits() {
        let mut crossed = original_status_data("UNKNOWN");
        crossed["tx_id_hex"] = json!(hex::encode([8; 32]));
        let mut previous_error = original_status_data("UNKNOWN");
        previous_error["last_error"] = json!("NOT_READY");
        let mut receipt = original_status_data("UNKNOWN");
        receipt["receipt_b64"] = json!(cec_api::encode(b"receipt DATA"));
        let mut missing = original_status_data("UNKNOWN");
        missing.as_object_mut().unwrap().remove("last_error");
        for response in [
            json!({"ok":false,"code":"UNAVAILABLE","data":null}),
            json!({"ok":true,"code":null,"data":crossed}),
            json!({"ok":true,"code":null,"data":previous_error}),
            json!({"ok":true,"code":null,"data":receipt}),
            json!({"ok":true,"code":null,"data":missing}),
        ] {
            let (result, bodies, guards) = exchange_transport(
                vec![response],
                Some(Instant::now() + Duration::from_secs(5)),
                true,
            );
            assert_eq!(bodies.len(), 1);
            assert_eq!(guards, 0);
            assert_eq!(result["status"], "UNKNOWN");
            assert_eq!(result["observation"], "ORIGINAL_STATUS_UNCERTAIN");
        }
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
    admission: cec_nam::operation::AdmissionPolicy,
    context: cec_nam::operation::Context,
    artifacts: std::sync::Arc<cec_nam::proof::Artifacts>,
    deadline: std::time::Instant,
}
pub(crate) struct DposProofResult {
    pub(crate) plan: Id,
    candidate: Candidate,
}
#[cfg(test)]
impl DposProofResult {
    pub(crate) fn candidate_sha256(&self) -> Result<Id> {
        Ok(Sha256::digest(self.candidate.encode().map_err(|_| WalletError::Artifact)?).into())
    }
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
            .fund_claim_with_admission(
                &self.context,
                &claim,
                &self.witness,
                self.inputs,
                &self.change,
                self.fee,
                self.admission,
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
        if let Some(bytes) = self
            .wallet
            .store
            .runtime_job_record(proof_result_record(plan))?
        {
            let candidate = Candidate::decode(&bytes).map_err(|_| WalletError::Artifact)?;
            self.commit_proof(DposProofResult { plan, candidate })?;
            return Ok(None);
        }
        if self.wallet.store.dpos_status(&plan)?.proof_started {
            // A missing worker result never authorizes another randomized proof.
            return Err(WalletError::RecoveryGuarded);
        }
        if self.genesis.ledger().descriptor().dpos_s06_local()
            || self.publication_submission_barriers()
        {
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
        self.check_chain()?;
        self.wallet.store.dpos_begin_proof(plan)?;
        self.wallet.refresh_view(self.view)?;
        Ok(Some(DposProofJob {
            plan,
            witness,
            inputs,
            change,
            fee: row.fee,
            admission: row.native_admission(),
            context,
            artifacts,
            deadline,
        }))
    }
    pub(crate) fn retain_proof_observation(&mut self, result: &DposProofResult) -> Result<()> {
        self.wallet.store.audit_dpos_owner()?;
        self.wallet
            .store
            .dpos_plan(&result.plan)?
            .check_candidate(&result.candidate)?;
        let bytes = result
            .candidate
            .encode()
            .map_err(|_| WalletError::Artifact)?;
        if let Some(prior) = self
            .wallet
            .store
            .runtime_job_record(proof_result_record(result.plan))?
        {
            if prior.as_slice() != bytes.as_slice() {
                return Err(WalletError::RecoveryGuarded);
            }
            return Ok(());
        }
        self.wallet
            .store
            .runtime_job_write(proof_result_record(result.plan), &bytes, false)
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
        self.check_chain()?;
        if self.durable_submission_barriers() {
            let transaction = result
                .candidate
                .identity()
                .map_err(|_| WalletError::Artifact)?;
            let original = serde_json::to_vec(
                &json!({"plan":hex::encode(plan.id),"transaction":hex::encode(transaction),
                "candidate_sha256":hex::encode(Sha256::digest(&bytes)),
                "submission":{"status":"NOT_SUBMITTED","observation":"PROOF_COMMITTED_NO_SUBMIT"}}),
            )
            .map_err(|_| WalletError::Artifact)?;
            let marker = encode_b06_submission_fence(&self.wallet.store, &original)?;
            self.wallet.store.dpos_retain_candidate_b06(
                &plan,
                &result.candidate,
                submission_record(plan.id),
                &marker,
            )?;
        } else {
            self.wallet
                .store
                .dpos_retain_candidate(&plan, &result.candidate)?;
        }
        self.check_chain()?;
        self.wallet.refresh_view(self.view)?;
        self.check_chain()
    }
}

impl CurrentWallet {
    /// The isolated P2/P3 caller consumes genuine native approval of the exact
    /// semantic owner command. A transport/session capability alone is not consent.
    pub(crate) fn dpos_b10_authorized_command(
        &mut self,
        command: Command,
        authority: &crate::interactive_authority::InteractiveAuthority,
        authorization: &crate::interactive_authority::WireAuthorization,
    ) -> Result<Value> {
        self.dpos_b10_authorized_command_with_chain(command, authority, authorization, None)
    }
    pub(crate) fn dpos_b10_authorized_command_with_chain(
        &mut self,
        command: Command,
        authority: &crate::interactive_authority::InteractiveAuthority,
        authorization: &crate::interactive_authority::WireAuthorization,
        chain: Option<crate::pndr_owner_backend::ChainDispatch>,
    ) -> Result<Value> {
        if !self.genesis.ledger().descriptor().dpos_b10_owner_caller() || !command.valid() {
            return Err(WalletError::Network);
        }
        if self
            .genesis
            .ledger()
            .descriptor()
            .dpos_b10_retained_live_local()
        {
            let chain = chain.as_ref().ok_or(WalletError::RecoveryGuarded)?;
            if !matches!(command, Command::Sync { .. }) {
                chain.check_selected_view(&self.view)?;
            }
        }
        let typed = crate::runtime_ipc::TypedRuntimeCommand::Staking {
            operation: command.clone(),
        };
        authority
            .admit_runtime(Some(authorization), &typed)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        self.dpos_command_owned(command, chain)
    }
    pub fn dpos_command(&mut self, command: Command) -> Result<Value> {
        if self.genesis.ledger().descriptor().dpos_b10_owner_caller() {
            return Err(WalletError::RecoveryGuarded);
        }
        self.dpos_command_owned(command, None)
    }
    fn dpos_command_owned(
        &mut self,
        command: Command,
        chain: Option<crate::pndr_owner_backend::ChainDispatch>,
    ) -> Result<Value> {
        DposOwnerContext {
            retained_lookup: false,
            chain,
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
            retained_lookup: false,
            chain: None,
            wallet: &mut self.wallet,
            view: &mut self.view,
            config: &self.config,
            genesis: &self.genesis,
        }
        .command(command, services)
    }
}

/// Test-only companion selection. The checked B04 descriptor supplies only
/// dispatch applicability; observed core proofs keep their original context.
#[cfg(test)]
fn load_b04_companion_genesis(path: &std::path::Path) -> cec_abci::genesis::ApplicationGenesis {
    let config: crate::pndr_owner_runtime::OwnerRuntimeConfig =
        serde_json::from_slice(&crate::secret_store::read_private(path, 128 * 1024).unwrap())
            .unwrap();
    let profile = cec_abci::cli::NamProfileFiles::load(&config.profile_directory).unwrap();
    let helper = config.history_helper.worker().unwrap();
    let crate::pndr_owner_runtime::ReleaseSettings::Local { authorization, .. } = config.release
    else {
        panic!("B04_ORIGINAL_LOCAL_PERMIT");
    };
    let permit = authorization.private_bytes(262144).unwrap();
    cec_abci::genesis::ApplicationGenesis::load_dpos_b04_local(
        &helper.path,
        &config.engine_genesis.path,
        id(&config.engine_genesis.sha256_hex).unwrap(),
        id(&config.expected.config_hex).unwrap(),
        profile.artifacts(),
        profile.trust(),
        &permit,
    )
    .unwrap()
}
#[cfg(test)]
pub(crate) fn b04_companion_descriptor() -> Option<&'static cec_ledger::NetworkDescriptor> {
    let path = std::env::var_os("CEC_DPOS_B04_OWNER_CONFIG")?;
    static CHECKED: std::sync::OnceLock<cec_ledger::NetworkDescriptor> = std::sync::OnceLock::new();
    Some(CHECKED.get_or_init(|| {
        let genesis = load_b04_companion_genesis(std::path::Path::new(&path));
        let descriptor = genesis.ledger().descriptor();
        assert!(descriptor.dpos_b04_local() && descriptor.network_admission_allowed());
        descriptor.clone()
    }))
}
#[cfg(test)]
pub(crate) fn check_b04_companion_statement(statement: &dpos::Statement) -> Result<()> {
    check_descriptor_claim_actions(
        b04_companion_descriptor().ok_or(WalletError::Network)?,
        statement,
    )
}

/// Actual B04 loader/action-policy join. This reads only reviewed configuration
/// and public genesis artifacts; action shapes here are policy DATA, not money.
#[cfg(all(test, feature = "pndr-local-network-candidate"))]
#[test]
#[ignore = "requires current B04 owner configuration; read-only admission inspection"]
fn dpos_b04_current_action_domain_requires_original_checked_admission() {
    use cec_ledger::descriptor::NetworkDescriptor;
    let path = std::path::PathBuf::from(
        std::env::var_os("CEC_DPOS_B04_OWNER_CONFIG").expect("B04_OWNER_CONFIG"),
    );
    let genesis = load_b04_companion_genesis(&path);
    let admitted = genesis.ledger().descriptor();
    assert!(admitted.dpos_b04_local() && admitted.network_admission_allowed());
    let replayed = NetworkDescriptor::parse_nam(
        admitted.bytes(),
        admitted.nam_genesis(),
        admitted.nam_artifacts(),
        genesis.initialization_trust().descriptor,
    )
    .unwrap();
    assert!(replayed.dpos_b04_local() && !replayed.network_admission_allowed());
    check_admitted_history(
        &genesis,
        &replayed,
        genesis.ledger().context(),
        genesis.ledger().genesis_hash(),
    )
    .unwrap();
    let mut statement = s06_command_tests::retained_claim_fixture(false)
        .1
        .public()
        .unwrap();
    for action in [
        Action::Deposit,
        Action::RealizeEntry,
        Action::RefundEntry,
        Action::Adopt,
        Action::Split,
        Action::RequestExit,
        Action::RealizeExit,
        Action::CaptureReserve,
        Action::RealizeReserve,
        Action::RequestReserve,
        Action::RequestTarget,
        Action::RealizeTarget,
        Action::RequestMove,
        Action::RealizeMove,
        Action::Settle,
        Action::Redeem,
        Action::Merge,
    ] {
        statement.action = action;
        check_descriptor_claim_actions(admitted, &statement).unwrap();
        assert!(check_descriptor_claim_actions(&replayed, &statement).is_err());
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
    pub(super) fn retained_claim_fixture(entry: bool) -> (FieldBytes, PlanData, Command) {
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
                    admission: crate::WalletAdmissionPolicy::NoExpiration,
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
                    admission: crate::WalletAdmissionPolicy::NoExpiration,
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
    fn b10_integrated_owner_uses_full_handlers_without_aliasing_historical_profiles() {
        let config = cec_ledger::staking::Config {
            initial_height: 1,
            protocol_minimum: 1,
            trust_seconds: cec_ledger::staking::TRUST_SECONDS,
            evidence_seconds: cec_ledger::staking::EVIDENCE_SECONDS,
            unbonding_seconds: cec_ledger::staking::UNBONDING_SECONDS,
            local_profile: cec_core::pndr_dpos_b10_p6_binding::profile(),
        };
        assert!(full_p2_owner_config(config));
        for local_profile in [
            cec_core::pndr_dpos_b10_p3_binding::profile(),
            cec_core::pndr_dpos_b10_p3_f1_binding::profile(),
            cec_core::pndr_dpos_b10_p4_binding::profile(),
            cec_core::pndr_dpos_b10_p5_binding::profile(),
        ] {
            assert!(!full_p2_owner_config(cec_ledger::staking::Config {
                local_profile,
                ..config
            }));
        }
        assert!(full_p2_owner_config(cec_ledger::staking::Config {
            local_profile: cec_core::pndr_dpos_b10_p2_binding::profile(),
            ..config
        }));
    }

    #[test]
    fn b10_exact_command_mapping_preserves_policy_and_refuses_changed_recovery() {
        for entry in [false, true] {
            let (secret, data, mut command) = retained_claim_fixture(entry);
            match &mut command {
                Command::Request { admission, .. } | Command::RealizeEntry { admission, .. } => {
                    *admission = crate::WalletAdmissionPolicy::ThroughHeight(7)
                }
                _ => unreachable!(),
            }
            let witness = data.witness(secret).unwrap();
            let plan = PlanData::from_witness_with_admission(
                &witness,
                data.native_root,
                crate::WalletAdmissionPolicy::ThroughHeight(7),
                true,
            )
            .unwrap()
            .with_owner_command(&command)
            .unwrap();
            let encoded = serde_json::to_vec(&plan).unwrap();
            let selected =
                retained_owner_preparation(vec![plan.clone()], &command, secret).unwrap();
            assert_eq!(selected.id, plan.id);
            let mut crossed = command.clone();
            match &mut crossed {
                Command::Request { admission, .. } | Command::RealizeEntry { admission, .. } => {
                    *admission = crate::WalletAdmissionPolicy::ThroughHeight(8)
                }
                _ => unreachable!(),
            }
            assert!(retained_owner_preparation(vec![plan.clone()], &crossed, secret).is_err());
            assert!(
                retained_owner_preparation(vec![plan.clone(), plan.clone()], &command, secret)
                    .is_err()
            );
            assert!(retained_owner_preparation(vec![], &command, secret).is_err());
            assert_eq!(serde_json::to_vec(&plan).unwrap(), encoded);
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
                admission: crate::WalletAdmissionPolicy::NoExpiration,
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
                    json!({"op":"request","admission":{"policy":"no_expiration"},"fee":0,"claim":hex::encode([6;32]),"units":value})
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
                admission: crate::WalletAdmissionPolicy::NoExpiration,
            },
            Command::RefundEntry {
                fee: 7,
                claim: claim.clone(),
                admission: crate::WalletAdmissionPolicy::NoExpiration,
            },
            Command::RealizeMove {
                fee: 7,
                claim: claim.clone(),
                admission: crate::WalletAdmissionPolicy::NoExpiration,
            },
            Command::Request {
                fee: 7,
                claim: claim.clone(),
                units: 3,
                admission: crate::WalletAdmissionPolicy::NoExpiration,
            },
            Command::Move {
                fee: 7,
                claim: claim.clone(),
                units: 3,
                destination: hex::encode([8; 32]),
                admission: crate::WalletAdmissionPolicy::NoExpiration,
            },
            Command::Realize {
                fee: 7,
                claim: claim.clone(),
                admission: crate::WalletAdmissionPolicy::NoExpiration,
            },
            Command::Close {
                fee: 7,
                claim: claim.clone(),
                admission: crate::WalletAdmissionPolicy::NoExpiration,
            },
            Command::Redeem {
                fee: 7,
                claim: claim.clone(),
                admission: crate::WalletAdmissionPolicy::NoExpiration,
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
        let split = Command::Split {
            fee: 7,
            claim,
            units: 3,
            admission: crate::WalletAdmissionPolicy::NoExpiration,
        };
        assert!(split.prepares_plan() && split.preparation_lookup().is_some());
        assert!(
            Command::LookupPreparation {
                original: Box::new(split)
            }
            .valid()
        );
        assert!(
            Command::RealizeEntry {
                fee: 7,
                claim: "00".repeat(32),
                admission: crate::WalletAdmissionPolicy::NoExpiration,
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
            admission: crate::WalletAdmissionPolicy::NoExpiration,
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
            admission: crate::WalletAdmissionPolicy::NoExpiration,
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
            admission: crate::WalletAdmissionPolicy::NoExpiration,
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
            admission: crate::WalletAdmissionPolicy::NoExpiration,
        };
        assert!(request.valid());
        assert!(matches!(
            serde_json::from_value::<Command>(serde_json::to_value(&request).unwrap()).unwrap(),
            Command::LookupAdopt { fee: 7, .. }
        ));
        assert!(
            !Command::LookupAdopt {
                fee: 7,
                entitlement: "00".repeat(32),
                admission: crate::WalletAdmissionPolicy::NoExpiration,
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
        let value = json!({"op":"deposit","admission":{"policy":"no_expiration"},"fee":7,"pool":hex::encode([1;32]),"role":"delegation","principal_atoms":100,"source":hex::encode([2;32])});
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

#[cfg(test)]
#[test]
fn retained_owner_preparation_selects_exact_a1_full_economic_path() {
    let selected = cec_ledger::staking::Config {
        initial_height: 1,
        protocol_minimum: 2,
        trust_seconds: cec_ledger::staking::TRUST_SECONDS,
        evidence_seconds: cec_ledger::staking::EVIDENCE_SECONDS,
        unbonding_seconds: cec_ledger::staking::UNBONDING_SECONDS,
        local_profile: cec_core::pndr_dpos_b10_a1_binding::profile(),
    };
    let commands = [
        Command::Commission {
            admission: crate::WalletAdmissionPolicy::NoExpiration,
            fee: 1,
            pool: hex::encode([1; 32]),
            through_height: 10,
        },
        Command::CaptureReserve {
            admission: crate::WalletAdmissionPolicy::NoExpiration,
            fee: 1,
            pool: hex::encode([1; 32]),
        },
        Command::RealizeReserve {
            admission: crate::WalletAdmissionPolicy::NoExpiration,
            fee: 1,
            result: hex::encode([2; 32]),
        },
        Command::Request {
            admission: crate::WalletAdmissionPolicy::NoExpiration,
            fee: 1,
            claim: hex::encode([2; 32]),
            units: 1,
        },
        Command::Close {
            admission: crate::WalletAdmissionPolicy::NoExpiration,
            fee: 1,
            claim: hex::encode([2; 32]),
        },
        Command::Redeem {
            admission: crate::WalletAdmissionPolicy::NoExpiration,
            fee: 1,
            claim: hex::encode([2; 32]),
        },
    ];
    assert!(full_p2_owner_config(selected));
    for command in &commands {
        assert!(check_owner_preparation_profile(selected, command).is_ok());
    }
    // An exact new-context join does not widen the used P7 or P1 handlers.
    for profile in [
        cec_core::pndr_dpos_b10_p7_binding::profile(),
        cec_core::pndr_dpos_b10_binding::profile(),
    ] {
        let old = cec_ledger::staking::Config {
            local_profile: profile,
            ..selected
        };
        assert!(!full_p2_owner_config(old));
        for command in commands.iter().take(3) {
            assert!(matches!(
                check_owner_preparation_profile(old, command),
                Err(WalletError::Network)
            ));
        }
    }
}

fn s18_validator3_source_root(
    route: cec_core::pndr_swaps_s18_binding::Route,
    owner: &std::path::Path,
) -> Result<()> {
    if cec_core::pndr_swaps_s18_binding::for_root(std::path::Path::new(route.root)) != Some(route)
        || owner.as_os_str()
            != std::path::Path::new(route.root)
                .join("w/validator3/account")
                .as_os_str()
    {
        return Err(WalletError::Network);
    }
    Ok(())
}

#[test]
fn s18_dpos_validator3_source_is_bound_to_authenticated_route() {
    use cec_core::pndr_swaps_s18_binding::ROUTES;
    for route in ROUTES {
        let selected = std::path::Path::new(route.root).join("w/validator3/account");
        s18_validator3_source_root(route, &selected).unwrap();
        for other in ROUTES.into_iter().filter(|other| *other != route) {
            assert!(s18_validator3_source_root(other, &selected).is_err());
        }
        for path in [
            std::path::PathBuf::from(format!("{}/w/validator3/account/", route.root)),
            std::path::Path::new(route.root).join("w/validator3/./account"),
            std::path::Path::new(route.root).join("w/p/account"),
        ] {
            assert!(s18_validator3_source_root(route, &path).is_err());
        }
    }
}
