//! S04 private trade state in the existing encrypted owner/archive. Plans live
//! only in the ordinary send request; proof, frames and financial history retain
//! their existing authoritative records.
use super::*;
use cec_nam::{
    note::{FieldBytes, NATIVE, Opening},
    swap::{Branch, EscrowOpening, NativeIntent, Statement},
};
use cec_swap_core::{
    nam_intent::ApprovedNativeIntent,
    nam_terms::{ExpectedTerms, NativeContext, Role, SignedTerms},
};
use std::collections::{BTreeMap, BTreeSet};

const APPROVAL: &[u8] = b"p/swap-approval/";
const FUNDING: &[u8] = b"p/swap-funding/";
const HANDOFF: &[u8] = b"p/swap-handoff/";
const TRADE: &[u8] = b"p/swap-trade/";
const RESERVATION: &[u8] = b"p/swap-consumption/";
const LOCK: &[u8] = b"swap-consumption-lock/";
const ADMISSION_EXPOSURE: &[u8] = b"p/swap-admission-exposure/";
const EXPOSURE: &[u8] = b"p/swap-exposure/";
const EXTERNAL_HISTORY: &[u8] = b"p/swap-external-history/";
const BITCOIN_APPROVAL: &[u8] = b"p/swap-bitcoin-approval/";
const BITCOIN_RESERVATION: &[u8] = b"p/swap-bitcoin-reservation/";
const MONITOR: &[u8] = b"p/swap-monitor/";
const MONITOR_STATE: &[u8] = b"swap-monitor-state/";
const MONITOR_SUCCESSOR: &[u8] = b"p/swap-monitor-successor/";
const MONITOR_SUCCESSOR_STATE: &[u8] = b"swap-monitor-successor-state/";
const MONITOR_COMPLETION: &[u8] = b"p/swap-monitor-completion/";
const MONITOR_COMPLETION_STATE: &[u8] = b"swap-monitor-completion-state/";
const PUBLIC_PREIMAGE: &[u8] = b"p/swap-public-preimage/";
const EXTERNAL_RECOVERY: &[u8] = b"p/swap-external-recovery/";
const MAX_TRADES: usize = 64;

fn bytes(s: &str, max: usize) -> Result<Zeroizing<Vec<u8>>> {
    cec_api::decode(s, max)
        .map(Zeroizing::new)
        .map_err(|_| WalletError::Artifact)
}
fn field(id: Id) -> Result<FieldBytes> {
    FieldBytes::new(id).map_err(|_| WalletError::Artifact)
}
fn opening(s: &Option<String>) -> Result<Option<Opening>> {
    s.as_deref()
        .map(|s| Opening::decode(&bytes(s, 104)?).map_err(|_| WalletError::Note))
        .transpose()
}

/// Original local approval is retained before any participant handoff/opening.
/// A late packet may satisfy this dependency, but may never create it.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct ApprovalData {
    pub schema: String,
    pub id: Id,
    pub owner: Id,
    pub role: Role,
    pub identity: Id,
    pub expected: String,
    pub agreement: String,
    pub native: NativeContext,
    pub intent: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s09_origin: Option<super::swap_offer_store::S09Origin>,
}
impl ApprovalData {
    pub(crate) fn approved(
        signed: &SignedTerms,
        expected: &ExpectedTerms,
        native: &NativeContext,
        owner: Id,
        now: u64,
    ) -> Result<Self> {
        let supplied = cec_swap_core::nam_intent::native_intent(&signed.offer.terms)
            .map_err(|_| WalletError::Request)?;
        ApprovedNativeIntent::approve(signed, expected, native, &supplied, now)
            .map_err(|_| WalletError::Request)?;
        let row = Self {
            schema: "cec-swap-owner-approval-v1".into(),
            s09_origin: None,
            id: supplied.digest().map_err(|_| WalletError::Artifact)?,
            owner,
            role: expected.role(),
            identity: expected.identity(),
            expected: cec_api::encode(&expected.encode_private()),
            agreement: cec_api::encode(&signed.canonical().map_err(|_| WalletError::Artifact)?),
            native: native.clone(),
            intent: cec_api::encode(&supplied.encode().map_err(|_| WalletError::Artifact)?),
        };
        row.restore(native, owner)?;
        Ok(row)
    }
    pub(crate) fn restore(
        &self,
        actual: &NativeContext,
        owner: Id,
    ) -> Result<ApprovedNativeIntent> {
        if !matches!(
            (self.schema.as_str(), self.s09_origin.is_some()),
            ("cec-swap-owner-approval-v1", false) | ("cec-swap-owner-approval-v2", true)
        ) || self.owner != owner
            || &self.native != actual
        {
            return Err(WalletError::History);
        }
        let context = cec_nam::operation::Context {
            bootstrap: actual.nam.bootstrap,
            genesis: actual.nam.genesis,
            proof: actual.nam.proof,
            policy: actual.nam.policy,
        };
        let bindings = cec_nam::swap::native_bindings(
            actual.network,
            actual.configuration,
            actual.suite,
            actual.profile,
            actual.engine_genesis,
        );
        let intent = NativeIntent::decode_checked(&bytes(&self.intent, 1024)?, &context, bindings)
            .map_err(|_| WalletError::History)?;
        if intent.digest().map_err(|_| WalletError::Artifact)? != self.id {
            return Err(WalletError::History);
        }
        let expected =
            ExpectedTerms::decode_private(&bytes(&self.expected, 256)?, self.role, self.identity)
                .map_err(|_| WalletError::History)?;
        let signed = SignedTerms::from_canonical(&bytes(
            &self.agreement,
            2 * cec_swap_core::nam_terms::MAX_ENVELOPE,
        )?)
        .map_err(|_| WalletError::History)?;
        if let Some(origin) = &self.s09_origin {
            let terms = &signed.offer.terms;
            let (issuer, peer) = match origin.issuer_role {
                Role::NativeContributor => (terms.native_identity, terms.external_identity),
                Role::ExternalContributor => (terms.external_identity, terms.native_identity),
            };
            let local = if self.role == origin.issuer_role {
                issuer
            } else {
                peer
            };
            if origin.terms != terms.digest().map_err(|_| WalletError::History)?
                || origin.issuer != issuer
                || origin.peer != peer
                || local != self.identity
                || [origin.offer, origin.ad_digest, origin.request]
                    .iter()
                    .any(|id| *id == [0; 32])
            {
                return Err(WalletError::History);
            }
        }
        let approval = ApprovedNativeIntent::restore(&signed, &expected, actual, &intent)
            .map_err(|_| WalletError::History)?;
        let beneficiary = match self.role {
            Role::NativeContributor => intent.refund_owner,
            Role::ExternalContributor => intent.claim_owner,
        };
        if beneficiary.bytes() != owner {
            return Err(WalletError::History);
        }
        Ok(approval)
    }
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct TradeData {
    pub schema: String,
    pub approval: Id,
    pub id: Id,
    /// NAM beneficiary, separate from the bilateral signing identity below.
    pub owner: Id,
    pub role: Role,
    pub identity: Id,
    pub expected: String,
    pub agreement: String,
    /// Independently selected at approval, never appointed by an incoming packet.
    pub native: NativeContext,
    pub intent: String,
    pub opening: String,
    pub escrow: Id,
    pub consumption: Id,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s09_origin: Option<super::swap_offer_store::S09Origin>,
}
impl TradeData {
    pub(crate) fn approved(
        signed: &SignedTerms,
        expected: &ExpectedTerms,
        native: &NativeContext,
        escrow: &EscrowOpening,
        owner: Id,
        now: u64,
    ) -> Result<Self> {
        let approval = ApprovalData::approved(signed, expected, native, owner, now)?;
        Self::from_approval(&approval, escrow, native, owner)
    }
    pub(crate) fn from_approval(
        approval: &ApprovalData,
        escrow: &EscrowOpening,
        actual: &NativeContext,
        owner: Id,
    ) -> Result<Self> {
        let approved = approval.restore(actual, owner)?;
        if approved.intent() != escrow.intent() {
            return Err(WalletError::History);
        }
        let commitment = escrow
            .commitment()
            .map_err(|_| WalletError::Artifact)?
            .bytes();
        let consumption = escrow
            .consumption()
            .map_err(|_| WalletError::Artifact)?
            .bytes();
        let intent = escrow
            .intent()
            .encode()
            .map_err(|_| WalletError::Artifact)?;
        let row = Self {
            schema: if approval.s09_origin.is_some() {
                "cec-swap-owner-trade-v2"
            } else {
                "cec-swap-owner-trade-v1"
            }
            .into(),
            s09_origin: approval.s09_origin.clone(),
            approval: approval.id,
            id: cec_nam::digest(
                b"CEC/SWAP/owner-trade/v1",
                &[&intent, &commitment, &consumption],
            ),
            owner,
            role: approval.role,
            identity: approval.identity,
            expected: approval.expected.clone(),
            agreement: approval.agreement.clone(),
            native: actual.clone(),
            intent: approval.intent.clone(),
            opening: cec_api::encode(&escrow.encode_private().map_err(|_| WalletError::Artifact)?),
            escrow: commitment,
            consumption,
        };
        row.restore(actual, owner)?;
        Ok(row)
    }
    pub(crate) fn approval_data(&self) -> ApprovalData {
        ApprovalData {
            schema: if self.s09_origin.is_some() {
                "cec-swap-owner-approval-v2"
            } else {
                "cec-swap-owner-approval-v1"
            }
            .into(),
            s09_origin: self.s09_origin.clone(),
            id: self.approval,
            owner: self.owner,
            role: self.role,
            identity: self.identity,
            expected: self.expected.clone(),
            agreement: self.agreement.clone(),
            native: self.native.clone(),
            intent: self.intent.clone(),
        }
    }
    /// No synthetic old clock: retained protective rights reauthenticate the
    /// original independent approval; funding separately checks its real time.
    pub(crate) fn restore(
        &self,
        actual: &NativeContext,
        owner: Id,
    ) -> Result<(ApprovedNativeIntent, EscrowOpening)> {
        if !matches!(
            (self.schema.as_str(), self.s09_origin.is_some()),
            ("cec-swap-owner-trade-v1", false) | ("cec-swap-owner-trade-v2", true)
        ) || self.owner != owner
            || &self.native != actual
        {
            return Err(WalletError::History);
        }
        let approval = self.approval_data().restore(actual, owner)?;
        let intent = approval.intent();
        if self.id
            != cec_nam::digest(
                b"CEC/SWAP/owner-trade/v1",
                &[
                    &intent.encode().map_err(|_| WalletError::Artifact)?,
                    &self.escrow,
                    &self.consumption,
                ],
            )
        {
            return Err(WalletError::History);
        }
        let escrow = EscrowOpening::decode_private(
            &bytes(&self.opening, 2048)?,
            intent,
            field(self.escrow)?,
            field(self.consumption)?,
        )
        .map_err(|_| WalletError::History)?;
        Ok((approval, escrow))
    }
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct PathData {
    pub position: u32,
    pub siblings: Vec<Id>,
}
impl PathData {
    pub(crate) fn membership(&self) -> Result<cec_nam::proof::Membership> {
        let siblings = self
            .siblings
            .iter()
            .copied()
            .map(field)
            .collect::<Result<Vec<_>>>()?
            .try_into()
            .map_err(|_| WalletError::Artifact)?;
        Ok(cec_nam::proof::Membership {
            position: self.position,
            siblings,
        })
    }
}
/// Exact pre-dispatch plan. Ordinary inputs and their membership witnesses are
/// references to IntentData, never another set of financial reservations.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct SwapPlanData {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admission: Option<crate::WalletAdmissionPolicy>,
    pub schema: String,
    pub trade: Id,
    pub branch: u8,
    pub fee: u64,
    /// Independently selected compiled swap proof profile.
    pub swap_profile: Id,
    pub statement: String,
    pub principal_input: Option<u8>,
    pub payout: Option<String>,
    pub principal_change: Option<String>,
    pub fee_change: Option<String>,
    pub escrow_membership: Option<PathData>,
    pub preimage: Option<Id>,
}
impl SwapPlanData {
    pub(crate) fn branch(&self) -> Result<Branch> {
        match self.branch {
            1 => Ok(Branch::Funding),
            2 => Ok(Branch::Claim),
            3 => Ok(Branch::Refund),
            _ => Err(WalletError::Artifact),
        }
    }
    pub(crate) fn allows_no_inputs(&self) -> bool {
        matches!(self.branch, 2 | 3) && self.fee == 0
    }
    pub(crate) fn payout_opening(&self) -> Result<Option<Opening>> {
        opening(&self.payout)
    }
    pub(crate) fn principal_change_opening(&self) -> Result<Option<Opening>> {
        opening(&self.principal_change)
    }
    pub(crate) fn fee_change_opening(&self) -> Result<Option<Opening>> {
        opening(&self.fee_change)
    }
    /// Native nonzero order, skipping the inactive principal-change circuit slot.
    pub(crate) fn ordinary_outputs(&self) -> Result<Vec<(u16, Opening)>> {
        let mut outputs = Vec::new();
        let mut index = u16::from(self.branch()? == Branch::Funding);
        for out in [
            self.payout_opening()?,
            self.principal_change_opening()?,
            self.fee_change_opening()?,
        ]
        .into_iter()
        .flatten()
        {
            outputs.push((index, out));
            index += 1;
        }
        Ok(outputs)
    }
    pub(crate) fn candidate_scope(&self, trade: &TradeData, inputs: &[Id]) -> Result<Vec<Id>> {
        let mut scope = inputs.to_vec();
        if self.branch()? != Branch::Funding {
            scope.push(trade.consumption);
        }
        scope.sort();
        if scope.is_empty() || scope.windows(2).any(|w| w[0] >= w[1]) {
            return Err(WalletError::Artifact);
        }
        Ok(scope)
    }
    pub(crate) fn build_statement(
        &self,
        trade: &TradeData,
        intent: &IntentData,
    ) -> Result<Statement> {
        let (approval, escrow) = trade.restore(&trade.native, trade.owner)?;
        let native = approval.intent();
        let branch = self.branch()?;
        let mut nullifiers = Vec::new();
        if branch == Branch::Funding {
            let principal = self.principal_input.ok_or(WalletError::Artifact)? as usize;
            nullifiers.push(field(
                *intent.inputs.get(principal).ok_or(WalletError::Artifact)?,
            )?);
            for (i, nf) in intent.inputs.iter().enumerate() {
                if i != principal {
                    nullifiers.push(field(*nf)?);
                }
            }
        } else {
            nullifiers.push(field(trade.consumption)?);
            nullifiers.extend(
                intent
                    .inputs
                    .iter()
                    .copied()
                    .map(field)
                    .collect::<Result<Vec<_>>>()?,
            );
        }
        let mut outputs = Vec::new();
        if branch == Branch::Funding {
            outputs.push(escrow.commitment().map_err(|_| WalletError::Artifact)?);
            if let Some(change) = self.principal_change_opening()? {
                outputs.push(change.commitment().map_err(|_| WalletError::Note)?);
            } else if self.fee_change.is_some() {
                outputs.push(field([0; 32])?);
            }
        } else {
            outputs.push(
                self.payout_opening()?
                    .ok_or(WalletError::Artifact)?
                    .commitment()
                    .map_err(|_| WalletError::Note)?,
            );
        }
        if let Some(change) = self.fee_change_opening()? {
            outputs.push(change.commitment().map_err(|_| WalletError::Note)?);
        }
        let statement = Statement {
            context: native.context.identity(),
            profile: self.swap_profile,
            native_bindings: native.native_bindings,
            refund_after: native.refund_after,
            intent: native.commitment().map_err(|_| WalletError::Artifact)?,
            branch,
            root: field(intent.anchor)?,
            escrow: field(trade.escrow)?,
            consumption: field(trade.consumption)?,
            fee: self.fee,
            nullifiers,
            outputs,
            preimage: self.preimage,
        };
        // The canonical codec validates both the proof-slot grammar and bounds.
        statement.encode().map_err(|_| WalletError::Artifact)?;
        Ok(statement)
    }
    pub(crate) fn public(&self) -> Result<Statement> {
        Statement::decode(&bytes(&self.statement, 4096)?).map_err(|_| WalletError::Artifact)
    }
    pub(crate) fn kind(&self) -> Result<cec_nam::operation::Kind> {
        Ok(cec_nam::operation::Kind::Swap {
            statement: self.public()?.encode().map_err(|_| WalletError::Artifact)?,
        })
    }
    pub(crate) fn fee_change_openings(&self) -> Result<Vec<Opening>> {
        Ok(self.fee_change_opening()?.into_iter().collect())
    }
    pub(crate) fn membership(&self) -> Result<cec_nam::proof::Membership> {
        self.escrow_membership
            .as_ref()
            .ok_or(WalletError::Artifact)?
            .membership()
    }
    pub(crate) fn check_candidate(
        &self,
        trade: &TradeData,
        intent: &IntentData,
        candidate: &cec_nam::operation::Candidate,
    ) -> Result<()> {
        let (_, escrow) = trade.restore(&trade.native, trade.owner)?;
        if self.public()? != self.build_statement(trade, intent)?
            || candidate.body
                != self
                    .public()?
                    .body(
                        escrow.intent().context.clone(),
                        crate::wallet_admission(self.admission),
                    )
                    .map_err(|_| WalletError::Artifact)?
        {
            return Err(WalletError::Artifact);
        }
        Ok(())
    }
}

/// Original participant ciphertext and its accepted public funding locator.
/// Audits verify the original contact signature and exact private package.
/// The runtime separately authenticates native history and the ciphertext's
/// original transport association; retained DATA does not confer native finality.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct HandoffData {
    pub schema: String,
    pub trade: Id,
    pub frame: String,
    pub package: String,
    pub signature: String,
    /// Independently selected owner-trusted contact, never packet appointed.
    pub funder_contact: Id,
    pub candidate: String,
    pub height: u64,
    pub index: u32,
    pub first_position: u64,
    pub tx: Id,
    pub nullifiers: Vec<Id>,
    pub output_positions: Vec<u64>,
}
impl HandoffData {
    pub(crate) fn frame_bytes(&self) -> Result<Zeroizing<Vec<u8>>> {
        bytes(&self.frame, cec_crypto::pndr_escrow::ENVELOPE_LEN)
    }
    pub(crate) fn funding(&self) -> Result<cec_ledger::paged_state::PublicPaymentRow> {
        Ok(cec_ledger::paged_state::PublicPaymentRow {
            height: self.height,
            index: self.index,
            first_position: self.first_position,
            tx: self.tx,
            nullifiers: self.nullifiers.clone(),
            output_positions: self.output_positions.clone(),
            payment: bytes(&self.candidate, cec_nam::operation::MAX_CANDIDATE)?.to_vec(),
        })
    }
    fn check(&self, trade: &TradeData) -> Result<()> {
        if self.schema != "cec-swap-participant-handoff-v1"
            || self.trade != trade.id
            || trade.role != Role::ExternalContributor
            || self.height == 0
            || !cec_crypto::pndr_escrow::valid_envelope(&self.frame_bytes()?)
        {
            return Err(WalletError::History);
        }
        let candidate = cec_nam::operation::Candidate::decode(&bytes(
            &self.candidate,
            cec_nam::operation::MAX_CANDIDATE,
        )?)
        .map_err(|_| WalletError::Artifact)?;
        let cec_nam::operation::Kind::Swap { statement } = &candidate.body.kind else {
            return Err(WalletError::History);
        };
        let statement = Statement::decode(statement).map_err(|_| WalletError::Artifact)?;
        let (approval, _) = trade.restore(&trade.native, trade.owner)?;
        let intent = approval.intent();
        let package_raw = bytes(&self.package, cec_crypto::pndr_escrow::PACKAGE_LEN)?;
        let package = cec_crypto::pndr_escrow::ParticipantPackage::decode(&package_raw)
            .map_err(|_| WalletError::Artifact)?;
        if package
            .encode()
            .map_err(|_| WalletError::Artifact)?
            .as_slice()
            != package_raw.as_slice()
            || package.candidate() != self.tx
            || package.output_index() != 0
            || package.commitment().bytes() != trade.escrow
            || package.consumption().bytes() != trade.consumption
            || package.opening().intent() != intent
            || package
                .opening()
                .encode_private()
                .map_err(|_| WalletError::Artifact)?
                .as_slice()
                != bytes(&trade.opening, 2048)?.as_slice()
            || package.association().recipient != trade.owner
        {
            return Err(WalletError::History);
        }
        let signature: [u8; 64] = bytes(&self.signature, 64)?
            .as_slice()
            .try_into()
            .map_err(|_| WalletError::Artifact)?;
        cec_crypto::pndr_contacts::ContactPublicKey::parse(self.funder_contact)
            .map_err(|_| WalletError::Artifact)?
            .verify_escrow_package(&package, &signature)
            .map_err(|_| WalletError::Artifact)?;
        let positions = (0..candidate.body.outputs.len())
            .map(|i| {
                self.first_position
                    .checked_add(i as u64)
                    .ok_or(WalletError::Limit)
            })
            .collect::<Result<Vec<_>>>()?;
        if candidate.identity().map_err(|_| WalletError::Artifact)? != self.tx
            || candidate.body.context != intent.context
            || statement.branch != Branch::Funding
            || statement
                .body(intent.context.clone(), candidate.body.admission)
                .map_err(|_| WalletError::Artifact)?
                != candidate.body
            || statement.context != intent.context.identity()
            || statement.native_bindings != intent.native_bindings
            || statement.intent != intent.commitment().map_err(|_| WalletError::Artifact)?
            || statement.refund_after != intent.refund_after
            || statement.escrow.bytes() != trade.escrow
            || statement.consumption.bytes() != trade.consumption
            || candidate.body.fee > intent.funding_fee_cap
            || candidate.body.outputs.first().map(|c| c.bytes()) != Some(trade.escrow)
            || candidate
                .body
                .nullifiers
                .iter()
                .map(|n| n.bytes())
                .collect::<Vec<_>>()
                != self.nullifiers
            || self.output_positions != positions
            || self.output_positions.first() != Some(&self.first_position)
        {
            return Err(WalletError::History);
        }
        Ok(())
    }
}

pub(crate) const LEGACY_EXTERNAL_HISTORY: &str = "cec-swap-external-history-dependency-v1";
pub(crate) const PROTECTED_EXTERNAL_HISTORY: &str = "cec-swap-external-history-dependency-v2";
pub(crate) const PROTECTED_EXTERNAL_SWAP_RECORD: &str = "external-swap-custody-v1";

/// Dependency on the original external journal, retained in the existing
/// encrypted wallet before any external signing/preparation can occur. It is
/// not another financial journal and contains no external keys or calldata.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct ExternalHistoryData {
    pub schema: String,
    pub trade: Id,
    pub approval: Id,
    pub owner: Id,
    pub role: Role,
    pub selection: Id,
    pub selection_path: std::path::PathBuf,
    /// V2 refers to the original account ciphertext pinned by protected CURRENT.
    pub signer_key_path: std::path::PathBuf,
    pub directory: std::path::PathBuf,
    pub keyring: std::path::PathBuf,
}
impl ExternalHistoryData {
    pub(crate) fn require_legacy_signer(&self) -> Result<()> {
        if self.schema != LEGACY_EXTERNAL_HISTORY {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(())
    }

    fn check(&self, trade: &TradeData) -> Result<()> {
        let parent = self.directory.parent().ok_or(WalletError::History)?;
        let owner = parent.parent().ok_or(WalletError::History)?;
        let valid_signer = match self.schema.as_str() {
            LEGACY_EXTERNAL_HISTORY => {
                self.selection_path == owner.join("swap-external-selection.json")
                    && self.signer_key_path == owner.join("swap-external-key")
            }
            PROTECTED_EXTERNAL_HISTORY => owner.parent().is_some_and(|vault| {
                self.signer_key_path == vault.join(PROTECTED_EXTERNAL_SWAP_RECORD)
                    && self.selection_path.is_absolute()
                    && self.selection_path != self.signer_key_path
                    && !self.selection_path.components().any(|part| {
                        matches!(
                            part,
                            std::path::Component::CurDir | std::path::Component::ParentDir
                        )
                    })
            }),
            _ => false,
        };
        if !valid_signer
            || self.trade != trade.id
            || self.approval != trade.approval
            || self.owner != trade.owner
            || self.role != trade.role
            || self.selection == [0; 32]
            || !owner.is_absolute()
            || owner.components().collect::<std::path::PathBuf>() != owner
            || owner.components().any(|c| {
                matches!(
                    c,
                    std::path::Component::CurDir | std::path::Component::ParentDir
                )
            })
            || parent != owner.join("swap-external")
            || self.directory != parent.join(hex::encode(trade.id))
            || self.keyring != parent.join(format!("{}-keyring", hex::encode(trade.id)))
        {
            return Err(WalletError::History);
        }
        Ok(())
    }
    fn require_original_directories(&self) -> Result<()> {
        use std::os::unix::fs::MetadataExt;
        for path in [&self.directory, &self.keyring] {
            let metadata =
                std::fs::symlink_metadata(path).map_err(|_| WalletError::RecoveryGuarded)?;
            if !metadata.is_dir()
                || metadata.mode() & 0o077 != 0
                || metadata.uid() != unsafe { libc::geteuid() }
                || path
                    .canonicalize()
                    .map_err(|_| WalletError::RecoveryGuarded)?
                    != *path
            {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        Ok(())
    }
}

/// Immutable original provenance and separately selected replacement runtime.
/// Neither the receipt nor this row grants external financial authority.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct ExternalRecoveryData {
    pub schema: String,
    pub trade: Id,
    pub original: ExternalHistoryData,
    pub current: ExternalHistoryData,
    pub receipt: crate::swap_recovery::Receipt,
    pub native_checkpoint: Id,
    pub external_checkpoint: cec_swap_core::store::JournalCheckpoint,
}
impl ExternalRecoveryData {
    fn check(&self, trade: &TradeData) -> Result<()> {
        self.original.check(trade)?;
        self.current.check(trade)?;
        self.original.require_legacy_signer()?;
        self.current.require_legacy_signer()?;
        if self.schema != "cec-swap-external-relocation-v1"
            || self.trade != trade.id
            || self.receipt.ciphertext_digest == [0; 32]
            || self.receipt.preview.content_digest == [0; 32]
            || self.receipt.preview.owner != trade.owner
            || self.receipt.preview.trade != trade.id
            || self.receipt.preview.role != trade.role
            || self.receipt.preview.native_checkpoint != self.native_checkpoint
            || self.receipt.preview.journal != self.external_checkpoint
            || self.native_checkpoint == [0; 32]
            || self.original == self.current
            || self.original.directory == self.current.directory
            || self.external_checkpoint.sequence == 0
            || self.external_checkpoint.head == [0; 32]
            || self.external_checkpoint.digest == [0; 32]
        {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(())
    }
}

/// Closed current native association. Serialized financial rows are exact
/// canonical typed records from the authoritative native store, never a second
/// wallet or permission to recreate missing financial history.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NativeRecoveryCommand {
    pub command: Id,
    pub request: String,
    pub intent: String,
    pub workflow: String,
    pub intent_state: String,
    pub outbox: String,
    pub reservation: Option<ConsumptionData>,
    pub exposure: Option<ExposureData>,
    pub input_locks: Vec<String>,
    pub proof_dispatched: bool,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NativeRecoveryState {
    pub schema: String,
    pub owner: Id,
    pub generation: u64,
    pub native_head: Id,
    pub observed_floor: Option<CursorData>,
    pub private_floor: Option<CursorData>,
    pub trade: TradeData,
    pub approval: ApprovalData,
    pub handoff: Option<HandoffData>,
    pub external: ExternalHistoryData,
    pub monitor_enrollment: Option<crate::swap_monitor::MonitorData>,
    pub monitor: Option<crate::swap_monitor::MonitorData>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub monitor_successor_enrollment: Option<crate::swap_monitor::MonitorData>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub monitor_successor: Option<crate::swap_monitor::MonitorData>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_preimage: Option<PublicPreimageData>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub monitor_completion_enrollment: Option<crate::swap_monitor::MonitorData>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub monitor_completion: Option<crate::swap_monitor::MonitorData>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim_recovery: Option<crate::wallet_store::pndr_workflow_store::SwapClaimRecoveryConsumed>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim_recovery_state:
        Option<crate::wallet_store::pndr_workflow_store::SwapClaimRecoveryState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim_recovery_reissue:
        Option<crate::wallet_store::pndr_workflow_store::SwapClaimRecoveryReissue>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim_recovery_reissue_state:
        Option<crate::wallet_store::pndr_workflow_store::SwapClaimRecoveryState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim_recovery_unknown_reissue:
        Option<crate::wallet_store::pndr_workflow_store::SwapClaimRecoveryUnknownReissue>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim_recovery_unknown_reissue_state:
        Option<crate::wallet_store::pndr_workflow_store::SwapClaimRecoveryState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim_recovery_unit4_reissue:
        Option<crate::wallet_store::pndr_workflow_store::SwapClaimRecoveryUnit4Reissue>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim_recovery_unit4_reissue_state:
        Option<crate::wallet_store::pndr_workflow_store::SwapClaimRecoveryState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retained_candidate_completion:
        Option<crate::wallet_store::pndr_workflow_store::RetainedCandidateCompletion>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protected_candidate_completion:
        Option<crate::wallet_store::pndr_workflow_store::ProtectedCandidateCompletion>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protected_readiness_completion:
        Option<crate::wallet_store::pndr_workflow_store::ProtectedReadinessCompletion>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protected_release_completion:
        Option<crate::wallet_store::pndr_workflow_store::ProtectedReleaseCompletion>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protected_handover_completion:
        Option<crate::wallet_store::pndr_workflow_store::ProtectedHandoverCompletion>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operational_completion:
        Option<crate::wallet_store::pndr_workflow_store::OperationalClaimCompletion>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operational_effect_lease:
        Option<crate::wallet_store::pndr_workflow_store::OperationalEffectLease>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operational_effect_lease_run3:
        Option<crate::wallet_store::pndr_workflow_store::OperationalEffectLease>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operational_effect_lease_run4:
        Option<crate::wallet_store::pndr_workflow_store::OperationalEffectLease>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operational_effect_lease_run5:
        Option<crate::wallet_store::pndr_workflow_store::OperationalEffectLease>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub operational_further_leases:
        Vec<crate::wallet_store::pndr_workflow_store::OperationalEffectLease>,
    pub bitcoin_approval: Option<BitcoinApprovalData>,
    pub bitcoin_reservations: Vec<BitcoinReservationData>,
    pub funding: Vec<FundingData>,
    pub commands: Vec<NativeRecoveryCommand>,
}
fn snapshot_encode<T: Serialize>(value: &T) -> Result<String> {
    Ok(cec_api::encode(
        &serde_json::to_vec(value).map_err(|_| WalletError::Artifact)?,
    ))
}
fn snapshot_decode<T: DeserializeOwned + Serialize>(raw: &str) -> Result<T> {
    let bytes = bytes(raw, 2 * 1024 * 1024)?;
    if cec_api::encode(&bytes) != raw {
        return Err(WalletError::Artifact);
    }
    let value: T = serde_json::from_slice(&bytes).map_err(|_| WalletError::Artifact)?;
    if serde_json::to_vec(&value)
        .map_err(|_| WalletError::Artifact)?
        .as_slice()
        != bytes.as_slice()
    {
        return Err(WalletError::Artifact);
    }
    Ok(value)
}
impl NativeRecoveryState {
    pub(crate) fn validate(&self) -> Result<()> {
        if self.schema != "cec-swap-native-recovery-state-v1"
            || self.owner != self.trade.owner
            || self.approval != self.trade.approval_data()
            || self.commands.len() > 256
            || self.bitcoin_reservations.len() > 1280
            || self.funding.len() > 1
        {
            return Err(WalletError::RecoveryGuarded);
        }
        if self.generation == 0
            || self.native_head == [0; 32]
            || self.private_floor.as_ref().is_some_and(|private| {
                self.observed_floor.as_ref().is_none_or(|public| {
                    private.height > public.height
                        || (private.height == public.height
                            && private.state_hash != public.state_hash)
                })
            })
        {
            return Err(WalletError::History);
        }
        self.trade.restore(&self.trade.native, self.owner)?;
        self.external.check(&self.trade)?;
        if self.trade.role == Role::ExternalContributor && self.handoff.is_none() {
            return Err(WalletError::RecoveryGuarded);
        }
        if let Some(h) = &self.handoff {
            h.check(&self.trade)?;
        }
        match (&self.monitor_enrollment, &self.monitor) {
            (None, None) => (),
            (Some(enrollment), Some(current)) => {
                enrollment.check(&self.trade)?;
                current.check(&self.trade)?;
                check_monitor_progress(enrollment, current)?;
            }
            _ => return Err(WalletError::History),
        }
        match (&self.monitor_successor_enrollment, &self.monitor_successor) {
            (None, None) => (),
            (Some(enrollment), Some(current)) => {
                let original = self.monitor.as_ref().ok_or(WalletError::History)?;
                enrollment
                    .successor
                    .as_ref()
                    .ok_or(WalletError::History)?
                    .check_original(original)?;
                enrollment.check(&self.trade)?;
                current.check(&self.trade)?;
                check_monitor_progress(enrollment, current)?;
            }
            _ => return Err(WalletError::History),
        }
        if let Some(fact) = &self.public_preimage {
            let monitor = self
                .monitor_successor
                .as_ref()
                .or(self.monitor.as_ref())
                .ok_or(WalletError::History)?;
            fact.check(&self.trade, monitor)?;
        }
        match (
            &self.monitor_completion_enrollment,
            &self.monitor_completion,
        ) {
            (None, None) => (),
            (Some(enrollment), Some(current)) => {
                let c1 = self
                    .monitor_successor
                    .as_ref()
                    .ok_or(WalletError::History)?;
                let grant = enrollment.completion.as_ref().ok_or(WalletError::History)?;
                grant.check_c1(c1)?;
                if self
                    .public_preimage
                    .as_ref()
                    .ok_or(WalletError::History)?
                    .digest()?
                    != grant.public_preimage_digest
                {
                    return Err(WalletError::History);
                }
                let captured = self
                    .commands
                    .iter()
                    .find(|command| command.command == c1.native_command)
                    .ok_or(WalletError::History)?;
                let request: crate::wallet_store::pndr_send_store::SendRequestData =
                    snapshot_decode(&captured.request)?;
                let intent: IntentData = snapshot_decode(&captured.intent)?;
                if cec_nam::digest(
                    b"CEC/SWAP/completion-request/v1",
                    &[&serde_json::to_vec(&request).map_err(|_| WalletError::Artifact)?],
                ) != grant.request_digest
                    || cec_nam::digest(
                        b"CEC/SWAP/completion-intent/v1",
                        &[&serde_json::to_vec(&intent).map_err(|_| WalletError::Artifact)?],
                    ) != grant.intent_digest
                {
                    return Err(WalletError::History);
                }
                enrollment.check(&self.trade)?;
                current.check(&self.trade)?;
                check_monitor_progress(enrollment, current)?;
            }
            _ => return Err(WalletError::History),
        }
        match (&self.claim_recovery, &self.claim_recovery_state) {
            (None, None) => (),
            (Some(consumed), Some(state)) => {
                consumed.check_snapshot()?;
                state.check_snapshot(consumed)?;
                let previous = self
                    .monitor_completion
                    .as_ref()
                    .and_then(|row| row.completion.as_ref())
                    .ok_or(WalletError::History)?;
                if consumed.grant.trade != self.trade.id
                    || consumed.grant.prior_completion_digest != previous.digest()?
                    || consumed.grant.completion.request_digest != previous.request_digest
                    || consumed.grant.completion.intent_digest != previous.intent_digest
                    || consumed.grant.completion.bounds.start_unix < previous.bounds.deadline_unix
                    || consumed.grant.base.binding.command
                        != self
                            .monitor_completion
                            .as_ref()
                            .ok_or(WalletError::History)?
                            .policy
                            .command
                    || consumed.grant.base.binding.native_command
                        != self
                            .monitor_completion
                            .as_ref()
                            .ok_or(WalletError::History)?
                            .native_command
                    || self
                        .public_preimage
                        .as_ref()
                        .ok_or(WalletError::History)?
                        .digest()?
                        != consumed.grant.completion.public_preimage_digest
                {
                    return Err(WalletError::History);
                }
                consumed.grant.completion.check_c1(
                    self.monitor_successor
                        .as_ref()
                        .ok_or(WalletError::History)?,
                )?;
            }
            _ => return Err(WalletError::History),
        }
        match (
            &self.claim_recovery_reissue,
            &self.claim_recovery_reissue_state,
        ) {
            (None, None) => (),
            (Some(row), Some(state)) => {
                row.check_snapshot(self.claim_recovery.as_ref().ok_or(WalletError::History)?)?;
                state.check_snapshot(&row.consumed)?;
                if !self
                    .claim_recovery_state
                    .as_ref()
                    .ok_or(WalletError::History)?
                    .enabled()
                {
                    return Err(WalletError::History);
                }
                row.consumed.grant.completion.check_c1(
                    self.monitor_successor
                        .as_ref()
                        .ok_or(WalletError::History)?,
                )?;
            }
            _ => return Err(WalletError::History),
        }
        match (
            &self.claim_recovery_unknown_reissue,
            &self.claim_recovery_unknown_reissue_state,
        ) {
            (None, None) => (),
            (Some(row), Some(state)) => {
                row.check_snapshot(
                    self.claim_recovery_reissue
                        .as_ref()
                        .ok_or(WalletError::History)?,
                )?;
                state.check_snapshot(&row.consumed)?;
                if !self
                    .claim_recovery_reissue_state
                    .as_ref()
                    .ok_or(WalletError::History)?
                    .enabled()
                {
                    return Err(WalletError::History);
                }
                row.consumed.grant.completion.check_c1(
                    self.monitor_successor
                        .as_ref()
                        .ok_or(WalletError::History)?,
                )?;
            }
            _ => return Err(WalletError::History),
        }
        match (
            &self.claim_recovery_unit4_reissue,
            &self.claim_recovery_unit4_reissue_state,
        ) {
            (None, None) => (),
            (Some(row), Some(state)) => {
                row.check_snapshot(
                    self.claim_recovery_unknown_reissue
                        .as_ref()
                        .ok_or(WalletError::History)?,
                )?;
                state.check_snapshot(&row.consumed)?;
                if !self
                    .claim_recovery_unknown_reissue_state
                    .as_ref()
                    .ok_or(WalletError::History)?
                    .enabled()
                {
                    return Err(WalletError::History);
                }
                row.consumed.grant.completion.check_c1(
                    self.monitor_successor
                        .as_ref()
                        .ok_or(WalletError::History)?,
                )?;
            }
            _ => return Err(WalletError::History),
        }
        if let Some(retained) = &self.retained_candidate_completion {
            retained.check_snapshot(
                self.claim_recovery_unit4_reissue
                    .as_ref()
                    .ok_or(WalletError::History)?,
            )?;
            let saved = self
                .commands
                .iter()
                .find(|command| command.command == retained.native_command)
                .ok_or(WalletError::History)?;
            let outbox: Option<super::pndr_send_store::SignedOutboxData> =
                snapshot_decode(&saved.outbox)?;
            let outbox = outbox.ok_or(WalletError::History)?;
            let candidate = cec_nam::operation::Candidate::decode(&outbox.bytes)
                .map_err(|_| WalletError::Artifact)?;
            if outbox.tx != retained.transaction
                || Sha256::digest(&outbox.bytes).as_slice() != retained.candidate_sha256
                || Sha256::digest(&candidate.proof).as_slice() != retained.proof_sha256
                || !matches!(snapshot_decode::<Option<IntentState>>(&saved.intent_state)?,Some(IntentState::Proved{tx}) if tx==retained.transaction)
            {
                return Err(WalletError::History);
            }
        }
        if let Some(protected) = &self.protected_candidate_completion {
            protected.check_snapshot(
                self.retained_candidate_completion
                    .as_ref()
                    .ok_or(WalletError::History)?,
            )?;
        }
        if let Some(readiness) = &self.protected_readiness_completion {
            readiness.check_snapshot(
                self.protected_candidate_completion
                    .as_ref()
                    .ok_or(WalletError::History)?,
            )?;
        }
        if let Some(release) = &self.protected_release_completion {
            release.check_snapshot(
                self.protected_readiness_completion
                    .as_ref()
                    .ok_or(WalletError::History)?,
            )?;
        }
        if let Some(handover) = &self.protected_handover_completion {
            handover.check_snapshot(
                self.protected_release_completion
                    .as_ref()
                    .ok_or(WalletError::History)?,
            )?;
        }
        if let Some(operational) = &self.operational_completion {
            let permit = operational.checked_permit()?;
            operational.check_snapshot(
                self.protected_handover_completion
                    .as_ref()
                    .ok_or(WalletError::History)?,
                &permit,
            )?;
            operational.check_original(
                self.retained_candidate_completion
                    .as_ref()
                    .ok_or(WalletError::History)?,
                &permit,
            )?;
            let claim = permit.original_claim();
            if self.trade.id != claim.trade
                || self.trade.escrow != claim.escrow
                || self.trade.consumption != claim.consumption
                || !permit.matches_context(
                    self.trade.native.network,
                    self.trade.native.configuration,
                    self.trade.native.profile,
                    self.trade.native.nam.genesis,
                )
            {
                return Err(WalletError::History);
            }
        }
        if let Some(lease) = &self.operational_effect_lease {
            if lease.run_ordinal != 2 {
                return Err(WalletError::History);
            }
            lease.check_base(
                self.operational_completion
                    .as_ref()
                    .ok_or(WalletError::History)?,
            )?;
        }
        if let Some(lease) = &self.operational_effect_lease_run3 {
            if lease.run_ordinal != 3 {
                return Err(WalletError::History);
            }
            lease.check_previous(
                self.operational_completion
                    .as_ref()
                    .ok_or(WalletError::History)?,
                self.operational_effect_lease.as_ref(),
            )?;
        }
        if let Some(lease) = &self.operational_effect_lease_run4 {
            if lease.run_ordinal != 4 {
                return Err(WalletError::History);
            }
            lease.check_previous(
                self.operational_completion
                    .as_ref()
                    .ok_or(WalletError::History)?,
                self.operational_effect_lease.as_ref(),
            )?;
        }
        if let Some(lease) = &self.operational_effect_lease_run5 {
            lease.check_run5_previous(
                self.operational_completion
                    .as_ref()
                    .ok_or(WalletError::History)?,
                self.operational_effect_lease.as_ref(),
                self.operational_effect_lease_run4.as_ref(),
            )?;
            if self.operational_effect_lease_run3.is_some() {
                return Err(WalletError::History);
            }
        }
        crate::wallet_store::pndr_workflow_store::OperationalEffectLease::check_further_collection(
            self.operational_completion.as_ref(),
            self.operational_effect_lease.as_ref(),
            self.operational_effect_lease_run3.as_ref(),
            self.operational_effect_lease_run4.as_ref(),
            self.operational_effect_lease_run5.as_ref(),
            &self.operational_further_leases,
        )?;
        if self.operational_effect_lease_run4.is_some()
            && self.operational_effect_lease_run3.is_some()
        {
            return Err(WalletError::History);
        }
        if [
            &self.monitor_enrollment,
            &self.monitor,
            &self.monitor_successor_enrollment,
            &self.monitor_successor,
            &self.monitor_completion_enrollment,
            &self.monitor_completion,
        ]
        .into_iter()
        .flatten()
        .any(|monitor| {
            monitor
                .operational_completion
                .as_ref()
                .is_some_and(|row| self.operational_completion.as_ref() != Some(row))
                || monitor
                    .operational_effect_lease
                    .as_ref()
                    .is_some_and(|row| self.operational_effect_lease.as_ref() != Some(row))
                || monitor
                    .operational_effect_lease_run3
                    .as_ref()
                    .is_some_and(|row| self.operational_effect_lease_run3.as_ref() != Some(row))
                || monitor
                    .operational_effect_lease_run4
                    .as_ref()
                    .is_some_and(|row| self.operational_effect_lease_run4.as_ref() != Some(row))
                || monitor
                    .operational_effect_lease_run5
                    .as_ref()
                    .is_some_and(|row| self.operational_effect_lease_run5.as_ref() != Some(row))
                || monitor
                    .operational_further_leases
                    .iter()
                    .any(|row| !self.operational_further_leases.contains(row))
        }) {
            return Err(WalletError::History);
        }
        if let Some(b) = &self.bitcoin_approval {
            if b.approval != self.approval.id
                || b.owner != self.owner
                || b.selection != self.external.selection
                || b.scopes.len() != 3
                || b.scopes.iter().collect::<BTreeSet<_>>().len() != 3
                || b.scopes.iter().any(|scope| {
                    !self.bitcoin_reservations.iter().any(|r| {
                        r.scope == *scope && r.owner == b.owner && r.approval == b.approval
                    })
                })
            {
                return Err(WalletError::RecoveryGuarded);
            }
        } else if !self.bitcoin_reservations.is_empty() {
            return Err(WalletError::History);
        }
        let mut scopes = BTreeSet::new();
        for r in &self.bitcoin_reservations {
            if r.approval != self.approval.id || r.owner != self.owner || !scopes.insert(r.scope) {
                return Err(WalletError::History);
            }
        }
        let mut commands = BTreeSet::new();
        for c in &self.commands {
            let request: super::pndr_send_store::SendRequestData = snapshot_decode(&c.request)?;
            let intent: IntentData = snapshot_decode(&c.intent)?;
            let plan = request.swap.as_ref().ok_or(WalletError::History)?;
            if !commands.insert(c.command)
                || request.command != c.command
                || intent.id != c.command
                || plan.trade != self.trade.id
                || plan.public()? != plan.build_statement(&self.trade, &intent)?
                || !request.matches_intent(&intent)?
                || c.input_locks.len() != intent.inputs.len()
            {
                return Err(WalletError::History);
            }
            let workflow: Option<super::pndr_workflow_store::WorkflowOperation> =
                snapshot_decode(&c.workflow)?;
            if let Some(workflow) = workflow {
                let approval = workflow.swap().ok_or(WalletError::History)?;
                if workflow.native_command != c.command
                    || workflow.command != request.local_command
                    || approval.trade != plan.trade
                    || approval.branch != plan.branch
                    || approval.fee != plan.fee
                    || approval.preimage != plan.preimage
                {
                    return Err(WalletError::History);
                }
            } else if c.proof_dispatched {
                return Err(WalletError::History);
            }

            let _: Option<IntentState> = snapshot_decode(&c.intent_state)?;
            let outbox: Option<super::pndr_send_store::SignedOutboxData> =
                snapshot_decode(&c.outbox)?;
            if let Some(outbox) = outbox {
                let candidate = cec_nam::operation::Candidate::decode(&outbox.bytes)
                    .map_err(|_| WalletError::Artifact)?;
                plan.check_candidate(&self.trade, &intent, &candidate)?;
                if outbox.command != c.command
                    || outbox.tx != candidate.identity().map_err(|_| WalletError::Artifact)?
                {
                    return Err(WalletError::History);
                }
            }
            for lock in &c.input_locks {
                let _: Option<LockData> = snapshot_decode(lock)?;
            }
            if plan.branch()? != Branch::Funding
                && c.reservation.as_ref()
                    != Some(&ConsumptionData {
                        command: c.command,
                        trade: self.trade.id,
                        consumption: self.trade.consumption,
                    })
            {
                return Err(WalletError::History);
            }
            if let Some(exposure) = &c.exposure {
                if exposure.command != c.command
                    || exposure.trade != self.trade.id
                    || Some(exposure.preimage_digest)
                        != plan.preimage.map(|p| Sha256::digest(p).into())
                {
                    return Err(WalletError::History);
                }
            } else if plan.branch()? == Branch::Claim
                && (c.proof_dispatched
                    || snapshot_decode::<Option<super::pndr_send_store::SignedOutboxData>>(
                        &c.outbox,
                    )?
                    .is_some())
            {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        for f in &self.funding {
            if f.trade != self.trade.id
                || f.approval != self.approval.id
                || self.trade.role != Role::NativeContributor
            {
                return Err(WalletError::History);
            }
        }
        Ok(())
    }
    pub(crate) fn canonical_bytes(&self) -> Result<Zeroizing<Vec<u8>>> {
        self.validate()?;
        let raw = serde_json::to_vec(self).map_err(|_| WalletError::Artifact)?;
        if raw.len() > 8 * 1024 * 1024 {
            return Err(WalletError::Limit);
        }
        Ok(Zeroizing::new(raw))
    }
    pub(crate) fn from_canonical(raw: &[u8]) -> Result<Self> {
        if raw.len() > 8 * 1024 * 1024 {
            return Err(WalletError::Limit);
        }
        let row: Self = serde_json::from_slice(raw).map_err(|_| WalletError::Artifact)?;
        if row.canonical_bytes()?.as_slice() != raw {
            return Err(WalletError::Artifact);
        }
        Ok(row)
    }
    pub(crate) fn checkpoint_identity(&self) -> Result<Id> {
        Ok(cec_nam::digest(
            b"CEC/SWAP/native-recovery-checkpoint/v1",
            &[&self.canonical_bytes()?],
        ))
    }
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct FundingData {
    command: Id,
    approval: Id,
    trade: Id,
}

pub(crate) struct PreparedSwapFunding {
    trade: TradeData,
    funding: FundingData,
}

impl PreparedSwapFunding {
    pub(crate) fn trade(&self) -> &TradeData {
        &self.trade
    }

    pub(super) fn stage(&self, batch: &mut Batch, command: Id, trade: Id) -> Result<()> {
        if self.funding.command != command || self.trade.id != trade || self.funding.trade != trade {
            return Err(WalletError::History);
        }
        batch.retained(key(TRADE, &trade), &self.trade)?;
        batch.retained(key(FUNDING, &command), &self.funding)
    }
}
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct ConsumptionData {
    command: Id,
    trade: Id,
    consumption: Id,
}
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct ExposureData {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    admission: Option<crate::WalletAdmissionPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    native: Option<NativeContext>,
    command: Id,
    trade: Id,
    preimage_digest: Id,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct BitcoinApprovalData {
    approval: Id,
    owner: Id,
    selection: Id,
    scopes: Vec<Id>,
}
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct BitcoinReservationData {
    approval: Id,
    owner: Id,
    scope: Id,
}

/// Authenticated knowledge, separately retained from native proof dispatch.
/// Construction requires an actually opened external adapter; neither IPC nor
/// a raw preimage can construct the checked input accepted by the store.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "backend", rename_all = "snake_case", deny_unknown_fields)]
enum PublicPreimageEvidence {
    Bitcoin {
        escrow: cec_swap_btc::Escrow,
        observed: String,
    },
    Evm {
        observed: String,
    },
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PublicPreimageData {
    schema: String,
    pub trade: Id,
    approval: Id,
    owner: Id,
    native: NativeContext,
    terms: Id,
    condition: Id,
    escrow: Id,
    consumption: Id,
    command: [u8; 16],
    pub native_command: Id,
    preimage_digest: Id,
    external_selection: Id,
    external_sequence: u64,
    external_head: Id,
    evidence: PublicPreimageEvidence,
}
pub(crate) struct CheckedPublicPreimage(PublicPreimageData);
impl CheckedPublicPreimage {
    pub(crate) fn bitcoin(
        trade: &TradeData,
        monitor: &crate::swap_monitor::MonitorData,
        adapter: &cec_swap_btc::nam::LocalNamAdapter,
        selection: Id,
        escrow: &cec_swap_btc::Escrow,
    ) -> Result<Self> {
        let observed = adapter
            .observed_preimage()
            .ok_or(WalletError::RecoveryGuarded)?;
        if adapter.terms_digest() != monitor.policy.terms {
            return Err(WalletError::RecoveryGuarded);
        }
        let checkpoint = adapter.journal_checkpoint();
        Self::new(
            trade,
            monitor,
            *observed.secret(),
            selection,
            checkpoint,
            PublicPreimageEvidence::Bitcoin {
                escrow: escrow.clone(),
                observed: serde_json::to_string(observed).map_err(|_| WalletError::Artifact)?,
            },
        )
    }
    pub(crate) fn evm(
        trade: &TradeData,
        monitor: &crate::swap_monitor::MonitorData,
        adapter: &cec_swap_base::nam::LocalNamAdapter,
        selection: Id,
    ) -> Result<Self> {
        let observed = adapter
            .observed_preimage()
            .ok_or(WalletError::RecoveryGuarded)?;
        if adapter.terms_digest() != monitor.policy.terms {
            return Err(WalletError::RecoveryGuarded);
        }
        Self::new(
            trade,
            monitor,
            *observed.secret(),
            selection,
            adapter.journal_checkpoint(),
            PublicPreimageEvidence::Evm {
                observed: serde_json::to_string(observed).map_err(|_| WalletError::Artifact)?,
            },
        )
    }
    fn new(
        trade: &TradeData,
        monitor: &crate::swap_monitor::MonitorData,
        preimage: Id,
        selection: Id,
        checkpoint: (u64, Id),
        evidence: PublicPreimageEvidence,
    ) -> Result<Self> {
        monitor.check(trade)?;
        let (approval, _) = trade.restore(&trade.native, trade.owner)?;
        let row = PublicPreimageData {
            schema: "cec-swap-public-preimage-v1".into(),
            trade: trade.id,
            approval: trade.approval,
            owner: trade.owner,
            native: trade.native.clone(),
            terms: approval.intent().terms,
            condition: approval.intent().condition,
            escrow: trade.escrow,
            consumption: trade.consumption,
            command: monitor.policy.command,
            native_command: monitor.native_command,
            preimage_digest: Sha256::digest(preimage).into(),
            external_selection: selection,
            external_sequence: checkpoint.0,
            external_head: checkpoint.1,
            evidence,
        };
        row.check(trade, monitor)?;
        Ok(Self(row))
    }
}
impl PublicPreimageData {
    pub(crate) fn digest(&self) -> Result<Id> {
        Ok(cec_nam::digest(
            b"CEC/SWAP/public-preimage/v1",
            &[&serde_json::to_vec(self).map_err(|_| WalletError::Artifact)?],
        ))
    }
    fn preimage(&self, trade: &TradeData) -> Result<Id> {
        let signed = SignedTerms::from_canonical(&bytes(&trade.agreement, 32768)?)
            .map_err(|_| WalletError::History)?;
        match &self.evidence {
            PublicPreimageEvidence::Bitcoin { escrow, observed } => {
                let observation: cec_swap_btc::nam::ObservedPreimage =
                    serde_json::from_str(observed).map_err(|_| WalletError::History)?;
                if observed.len() > 128 * 1024
                    || serde_json::to_string(&observation).map_err(|_| WalletError::Artifact)?
                        != *observed
                    || observation.terms != self.terms
                    || escrow.hash != self.condition
                    || u64::from(escrow.expiry) != signed.offer.terms.timing.external_refund
                    || !matches!(signed.offer.terms.external,cec_swap_core::nam_terms::External::Bitcoin{script_template,..}
                        if script_template == <Id>::from(Sha256::digest(escrow.witness_script().map_err(|_|WalletError::History)?.as_bytes())))
                {
                    return Err(WalletError::History);
                }
                let mut learned = false;
                for input in &observation.transaction.input {
                    let mut state = cec_swap_btc::ObservationState::new(input.previous_output);
                    if state
                        .learn_public_claim(&observation.transaction, escrow)
                        .map_err(|_| WalletError::History)?
                        && state.learned_secret == Some(*observation.secret())
                    {
                        learned = true;
                        break;
                    }
                }
                if !learned {
                    return Err(WalletError::History);
                }
                Ok(*observation.secret())
            }
            PublicPreimageEvidence::Evm { observed } => {
                let observation: cec_swap_base::nam::ObservedPreimage =
                    serde_json::from_str(observed).map_err(|_| WalletError::History)?;
                if observed.len() > 8192
                    || serde_json::to_string(&observation).map_err(|_| WalletError::Artifact)?
                        != *observed
                    || observation.transaction == [0; 32]
                    || observation.calldata_digest == [0; 32]
                    || matches!(
                        signed.offer.terms.external,
                        cec_swap_core::nam_terms::External::Bitcoin { .. }
                    )
                {
                    return Err(WalletError::History);
                }
                Ok(*observation.secret())
            }
        }
    }
    fn check(&self, trade: &TradeData, monitor: &crate::swap_monitor::MonitorData) -> Result<()> {
        let (approval, _) = trade.restore(&trade.native, trade.owner)?;
        let preimage = self.preimage(trade)?;
        if self.schema != "cec-swap-public-preimage-v1"
            || self.trade != trade.id
            || self.approval != trade.approval
            || self.owner != trade.owner
            || self.native != trade.native
            || self.terms != approval.intent().terms
            || self.condition != approval.intent().condition
            || self.escrow != trade.escrow
            || self.consumption != trade.consumption
            || self.command != monitor.policy.command
            || self.native_command != monitor.native_command
            || self.preimage_digest != self.condition
            || <Id>::from(Sha256::digest(preimage)) != self.condition
            || self.external_selection == [0; 32]
            || self.external_sequence == 0
            || self.external_head == [0; 32]
        {
            return Err(WalletError::History);
        }
        Ok(())
    }
}
fn check_monitor_progress(
    old: &crate::swap_monitor::MonitorData,
    row: &crate::swap_monitor::MonitorData,
) -> Result<()> {
    if !old.same_enrollment(row)
        || row.ticks < old.ticks
        || (old.issued && !row.issued)
        || row.last_check_unix < old.last_check_unix
        || row.last_verified_height < old.last_verified_height
        || (old.mode == crate::swap_monitor::Mode::Revoked && row.mode != old.mode)
    {
        return Err(WalletError::RecoveryGuarded);
    }
    Ok(())
}

impl WalletStore {
    pub(crate) fn swap_public_preimage(
        &mut self,
        command: &Id,
    ) -> Result<Option<PublicPreimageData>> {
        self.ensure_committed()?;
        let row: Option<PublicPreimageData> = self.optional(&key(PUBLIC_PREIMAGE, command))?;
        if let Some(row) = &row {
            let trade = self.swap_trade(&row.trade)?;
            let monitor = self
                .swap_monitor_successor(&row.trade)?
                .or(self.swap_monitor_original(&row.trade)?)
                .ok_or(WalletError::History)?;
            row.check(&trade, &monitor)?;
            if row.native_command != *command {
                return Err(WalletError::History);
            }
            let dependency: ExternalHistoryData =
                self.required(&key(EXTERNAL_HISTORY, &row.trade))?;
            let relocated = self.swap_external_recovery(&row.trade)?;
            if row.external_selection != dependency.selection
                && relocated
                    .as_ref()
                    .is_none_or(|r| row.external_selection != r.current.selection)
            {
                return Err(WalletError::History);
            }
            if let Some(request) = self.pndr_send_request(command)? {
                let plan = request.swap.as_ref().ok_or(WalletError::History)?;
                let intent = self.intent_data(command)?;
                self.check_swap_reservation(&intent, plan)?;
                if request.local_command != row.command
                    || plan.trade != row.trade
                    || plan.branch != 2
                    || plan.preimage != Some(row.preimage(&trade)?)
                {
                    return Err(WalletError::History);
                }
            }
        }
        Ok(row)
    }
    pub(crate) fn retain_swap_public_preimage(
        &mut self,
        checked: CheckedPublicPreimage,
    ) -> Result<bool> {
        self.check_native_writable()?;
        let row = checked.0;
        let monitor = self
            .swap_monitor(&row.trade)?
            .ok_or(WalletError::RecoveryGuarded)?;
        row.check(&self.swap_trade(&row.trade)?, &monitor)?;
        if let Some(old) = self.swap_public_preimage(&row.native_command)? {
            // Journal progress or a later public occurrence does not replace
            // the first immutable fact. The exact known preimage stays fixed.
            if old.trade != row.trade
                || old.command != row.command
                || old.preimage_digest != row.preimage_digest
                || row.external_sequence < old.external_sequence
                || (row.external_sequence == old.external_sequence
                    && row.external_head != old.external_head)
            {
                return Err(WalletError::History);
            }
            return Ok(false);
        }
        let mut batch = self.batch();
        batch.retained(key(PUBLIC_PREIMAGE, &row.native_command), &row)?;
        self.commit(batch)?;
        Ok(true)
    }
    pub(crate) fn swap_monitor_original(
        &mut self,
        trade: &Id,
    ) -> Result<Option<crate::swap_monitor::MonitorData>> {
        self.ensure_committed()?;
        let enrollment: Option<crate::swap_monitor::MonitorData> =
            self.optional(&key(MONITOR, trade))?;
        let current: Option<crate::swap_monitor::MonitorData> =
            self.optional(current_key(MONITOR_STATE, trade)?.as_bytes())?;
        match (&enrollment, &current) {
            (None, None) => (),
            (Some(enrollment), Some(row)) => {
                let trade = self.swap_trade(trade)?;
                enrollment.check(&trade)?;
                row.check(&trade)?;
                check_monitor_progress(enrollment, row)?;
            }
            _ => return Err(WalletError::History),
        }
        Ok(current)
    }
    pub(crate) fn swap_monitor_successor(
        &mut self,
        trade: &Id,
    ) -> Result<Option<crate::swap_monitor::MonitorData>> {
        self.ensure_committed()?;
        let enrollment: Option<crate::swap_monitor::MonitorData> =
            self.optional(&key(MONITOR_SUCCESSOR, trade))?;
        let current: Option<crate::swap_monitor::MonitorData> =
            self.optional(current_key(MONITOR_SUCCESSOR_STATE, trade)?.as_bytes())?;
        match (&enrollment, &current) {
            (None, None) => (),
            (Some(enrollment), Some(row)) => {
                let original = self
                    .swap_monitor_original(trade)?
                    .ok_or(WalletError::History)?;
                enrollment
                    .successor
                    .as_ref()
                    .ok_or(WalletError::History)?
                    .check_original(&original)?;
                enrollment.check(&self.swap_trade(trade)?)?;
                row.check(&self.swap_trade(trade)?)?;
                check_monitor_progress(enrollment, row)?;
            }
            _ => return Err(WalletError::History),
        }
        Ok(current)
    }
    pub(crate) fn swap_monitor(
        &mut self,
        trade: &Id,
    ) -> Result<Option<crate::swap_monitor::MonitorData>> {
        self.ensure_committed()?;
        if !self.synchronizing()
            && let Some((frozen, context, wallet)) = self.engine.prepare_selected_send_audit()?
        {
            let selected = frozen.selection_hash();
            let generation = frozen.generation();
            let row = frozen.swap_monitor_data(&context, wallet, trade)?;
            self.engine
                .check_selected_send_audit(selected, generation, &context, wallet)?;
            return Ok(row);
        }
        self.swap_monitor_rows(trade)
    }
    fn swap_monitor_rows(
        &mut self,
        trade: &Id,
    ) -> Result<Option<crate::swap_monitor::MonitorData>> {
        let original = self.swap_monitor_original(trade)?;
        let c1 = self.swap_monitor_successor(trade)?.or(original);
        let selected = self.swap_monitor_completion(trade)?.or(c1);
        match selected {
            Some(row) => {
                let selected = self.swap_claim_recovery_monitor(&row)?.unwrap_or(row);
                self.swap_retained_candidate_monitor(&selected).map(Some)
            }
            None => Ok(None),
        }
    }
    pub(crate) fn swap_claim_recovery_projection(
        &mut self,
        trade: Id,
        prior: Id,
        completion: &crate::swap_monitor::CompletionGrant,
    ) -> Result<crate::swap_monitor::MonitorData> {
        self.ensure_committed()?;
        if !self.synchronizing()
            && let Some((frozen, context, wallet)) = self.engine.prepare_selected_send_audit()?
        {
            let selected = frozen.selection_hash();
            let generation = frozen.generation();
            let row = frozen
                .swap_claim_recovery_projection_data(&context, wallet, trade, prior, completion)?;
            self.engine
                .check_selected_send_audit(selected, generation, &context, wallet)?;
            return Ok(row);
        }
        self.swap_claim_recovery_projection_rows(trade, prior, completion)
    }
    fn swap_claim_recovery_projection_rows(
        &mut self,
        trade: Id,
        prior: Id,
        completion: &crate::swap_monitor::CompletionGrant,
    ) -> Result<crate::swap_monitor::MonitorData> {
        let old = self
            .swap_monitor_completion(&trade)?
            .ok_or(WalletError::RecoveryGuarded)?;
        let previous = old
            .completion
            .as_ref()
            .ok_or(WalletError::RecoveryGuarded)?;
        if previous.digest()? != prior
            || completion.bounds.start_unix < previous.bounds.deadline_unix
            || old.mode == crate::swap_monitor::Mode::Revoked
            || old.recovery_completion.is_some()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let c1 = self
            .swap_monitor_successor(&trade)?
            .ok_or(WalletError::RecoveryGuarded)?;
        self.check_completion_bindings(&c1, completion)?;
        let mut row = old;
        row.recovery_completion = Some(completion.clone());
        row.check(&self.swap_trade(&trade)?)?;
        Ok(row)
    }
    pub(crate) fn swap_claim_binding_digests(&mut self, command: &Id) -> Result<Option<(Id, Id)>> {
        let Some(request) = self.pndr_send_request(command)? else {
            return Ok(None);
        };
        let intent = self.intent_data(command)?;
        Ok(Some((
            cec_nam::digest(
                b"CEC/SWAP/completion-request/v1",
                &[&serde_json::to_vec(&request).map_err(|_| WalletError::Artifact)?],
            ),
            cec_nam::digest(
                b"CEC/SWAP/completion-intent/v1",
                &[&serde_json::to_vec(&intent).map_err(|_| WalletError::Artifact)?],
            ),
        )))
    }
    fn check_completion_bindings(
        &mut self,
        c1: &crate::swap_monitor::MonitorData,
        grant: &crate::swap_monitor::CompletionGrant,
    ) -> Result<()> {
        grant.check_c1(c1)?;
        let (request, intent) = self
            .swap_claim_binding_digests(&c1.native_command)?
            .ok_or(WalletError::RecoveryGuarded)?;
        let fact = self
            .swap_public_preimage(&c1.native_command)?
            .ok_or(WalletError::RecoveryGuarded)?;
        let creation = self
            .pndr_send_request(&c1.native_command)?
            .ok_or(WalletError::History)?;
        let plan = creation.swap.as_ref().ok_or(WalletError::History)?;
        let reserved = self.intent_data(&c1.native_command)?;
        self.check_swap_reservation(&reserved, plan)?;
        let previous = c1.successor.as_ref().ok_or(WalletError::History)?;
        if request != grant.request_digest
            || intent != grant.intent_digest
            || fact.digest()? != grant.public_preimage_digest
            || plan.trade != c1.trade
            || plan.branch != 2
            || plan.fee != c1.policy.fee
            || creation.local_command != c1.policy.command
            || reserved.inputs != vec![previous.fee_nullifier]
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let note = self
            .nam_note(&previous.fee_nullifier)?
            .ok_or(WalletError::History)?;
        if note.commitment != previous.fee_note {
            return Err(WalletError::History);
        }
        Ok(())
    }
    pub(crate) fn swap_monitor_completion(
        &mut self,
        trade: &Id,
    ) -> Result<Option<crate::swap_monitor::MonitorData>> {
        self.ensure_committed()?;
        let enrollment: Option<crate::swap_monitor::MonitorData> =
            self.optional(&key(MONITOR_COMPLETION, trade))?;
        let current: Option<crate::swap_monitor::MonitorData> =
            self.optional(current_key(MONITOR_COMPLETION_STATE, trade)?.as_bytes())?;
        match (&enrollment, &current) {
            (None, None) => (),
            (Some(enrollment), Some(current)) => {
                let c1 = self
                    .swap_monitor_successor(trade)?
                    .ok_or(WalletError::History)?;
                let grant = enrollment.completion.as_ref().ok_or(WalletError::History)?;
                self.check_completion_bindings(&c1, grant)?;
                for row in [enrollment, current] {
                    if row.ticks != c1.ticks
                        || row.last_check_unix != c1.last_check_unix
                        || row.last_verified_height != c1.last_verified_height
                        || row.consecutive_failures != c1.consecutive_failures
                        || row.issued != c1.issued
                        || row.observation != c1.observation
                    {
                        return Err(WalletError::History);
                    }
                    row.check(&self.swap_trade(trade)?)?;
                }
                check_monitor_progress(enrollment, current)?;
            }
            _ => return Err(WalletError::History),
        }
        Ok(current)
    }
    fn retain_swap_monitor_completion(
        &mut self,
        row: &crate::swap_monitor::MonitorData,
    ) -> Result<bool> {
        self.check_native_writable()?;
        let c1 = self
            .swap_monitor_successor(&row.trade)?
            .ok_or(WalletError::RecoveryGuarded)?;
        let grant = row.completion.as_ref().ok_or(WalletError::Request)?;
        self.check_completion_bindings(&c1, grant)?;
        row.check(&self.swap_trade(&row.trade)?)?;
        if row.ticks != c1.ticks
            || row.last_check_unix != c1.last_check_unix
            || row.last_verified_height != c1.last_verified_height
            || row.consecutive_failures != c1.consecutive_failures
            || row.issued != c1.issued
            || row.observation != c1.observation
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let previous = self.swap_monitor_completion(&row.trade)?;
        if let Some(previous) = &previous {
            if previous == row {
                return Ok(false);
            };
            check_monitor_progress(previous, row)?;
        } else if c1.complete_request(grant.clone())? != *row {
            return Err(WalletError::RecoveryGuarded);
        }
        let mut batch = self.batch();
        if previous.is_none() {
            batch.retained(key(MONITOR_COMPLETION, &row.trade), row)?;
        }
        batch.current(current_key(MONITOR_COMPLETION_STATE, &row.trade)?, row)?;
        self.commit(batch)?;
        Ok(true)
    }
    pub(crate) fn retain_swap_monitor_successor(
        &mut self,
        row: &crate::swap_monitor::MonitorData,
    ) -> Result<bool> {
        self.check_native_writable()?;
        if self.swap_monitor_completion(&row.trade)?.is_some() {
            return Err(WalletError::RecoveryGuarded);
        }
        let original = self
            .swap_monitor_original(&row.trade)?
            .ok_or(WalletError::RecoveryGuarded)?;
        row.successor
            .as_ref()
            .ok_or(WalletError::Request)?
            .check_original(&original)?;
        row.check(&self.swap_trade(&row.trade)?)?;
        let previous = self.swap_monitor_successor(&row.trade)?;
        if let Some(old) = &previous {
            if old == row {
                return Ok(false);
            }
            check_monitor_progress(old, row)?;
        } else {
            let initial = original.succeed(row.successor.clone().ok_or(WalletError::Request)?)?;
            if initial != *row {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        let mut batch = self.batch();
        if previous.is_none() {
            batch.retained(key(MONITOR_SUCCESSOR, &row.trade), row)?;
        }
        batch.current(current_key(MONITOR_SUCCESSOR_STATE, &row.trade)?, row)?;
        self.commit(batch)?;
        Ok(true)
    }
    pub(crate) fn retain_swap_monitor(
        &mut self,
        row: &crate::swap_monitor::MonitorData,
    ) -> Result<bool> {
        if row.recovery_completion.is_some() {
            return self.retain_swap_claim_recovery_mode(row);
        }
        if self
            .pndr_swap_claim_recovery(&row.native_command)?
            .is_some()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        if row.completion.is_some() {
            return self.retain_swap_monitor_completion(row);
        }
        if row.successor.is_some() {
            return self.retain_swap_monitor_successor(row);
        }
        self.check_native_writable()?;
        if self.swap_monitor_successor(&row.trade)?.is_some() {
            return Err(WalletError::RecoveryGuarded);
        }
        row.check(&self.swap_trade(&row.trade)?)?;
        let previous = self.swap_monitor_original(&row.trade)?;
        if let Some(old) = &previous {
            if old == row {
                return Ok(false);
            }
            check_monitor_progress(old, row)?;
        }
        let mut batch = self.batch();
        if previous.is_none() {
            batch.retained(key(MONITOR, &row.trade), row)?;
        }
        batch.current(current_key(MONITOR_STATE, &row.trade)?, row)?;
        self.commit(batch)?;
        Ok(true)
    }
    pub(crate) fn swap_external_recovery(
        &mut self,
        trade: &Id,
    ) -> Result<Option<ExternalRecoveryData>> {
        self.ensure_committed()?;
        let row: Option<ExternalRecoveryData> = self.optional(&key(EXTERNAL_RECOVERY, trade))?;
        if let Some(row) = &row {
            row.check(&self.swap_trade(trade)?)?;
            let original: ExternalHistoryData = self.required(&key(EXTERNAL_HISTORY, trade))?;
            if original != row.original {
                return Err(WalletError::History);
            }
        }
        Ok(row)
    }
    /// Only called by authenticated package activation after genuine native
    /// restore. Financial history must already match; the locally retained
    /// external dependency and monitor are the only package-owned additions.
    pub(crate) fn check_swap_recovery_snapshot(
        &mut self,
        snapshot: &NativeRecoveryState,
    ) -> Result<()> {
        self.check_native_writable()?;
        snapshot.validate()?;
        if self.swap_trade(&snapshot.trade.id)? != snapshot.trade {
            return Err(WalletError::History);
        }
        self.check_recovery_financial_snapshot(snapshot)?;
        for (captured, current) in [
            (&snapshot.observed_floor, &self.metadata.observed_floor),
            (&snapshot.private_floor, &self.metadata.private_floor),
        ] {
            if captured.as_ref().is_some_and(|old| {
                current.as_ref().is_none_or(|now| {
                    now.height < old.height
                        || (now.height == old.height && now.state_hash != old.state_hash)
                })
            }) {
                return Err(WalletError::History);
            }
        }
        let external: Option<ExternalHistoryData> =
            self.optional(&key(EXTERNAL_HISTORY, &snapshot.trade.id))?;
        let enrollment: Option<crate::swap_monitor::MonitorData> =
            self.optional(&key(MONITOR, &snapshot.trade.id))?;
        let claim_recovery = match snapshot
            .monitor_successor
            .as_ref()
            .or(snapshot.monitor.as_ref())
        {
            Some(row) => self.pndr_swap_claim_recovery_original(&row.native_command)?,
            None => None,
        };
        if claim_recovery.as_ref().map(|(consumed, _)| consumed) != snapshot.claim_recovery.as_ref()
            || claim_recovery.as_ref().map(|(_, state)| state)
                != snapshot.claim_recovery_state.as_ref()
        {
            return Err(WalletError::History);
        }
        let reissue = match snapshot
            .monitor_successor
            .as_ref()
            .or(snapshot.monitor.as_ref())
        {
            Some(row) => self.pndr_swap_claim_recovery_reissue(&row.native_command)?,
            None => None,
        };
        if reissue.as_ref().map(|(row, _)| row) != snapshot.claim_recovery_reissue.as_ref()
            || reissue.as_ref().map(|(_, state)| state)
                != snapshot.claim_recovery_reissue_state.as_ref()
        {
            return Err(WalletError::History);
        }
        let unknown_reissue = match snapshot
            .monitor_successor
            .as_ref()
            .or(snapshot.monitor.as_ref())
        {
            Some(row) => self.pndr_swap_claim_recovery_unknown_reissue(&row.native_command)?,
            None => None,
        };
        if unknown_reissue.as_ref().map(|(row, _)| row)
            != snapshot.claim_recovery_unknown_reissue.as_ref()
            || unknown_reissue.as_ref().map(|(_, state)| state)
                != snapshot.claim_recovery_unknown_reissue_state.as_ref()
        {
            return Err(WalletError::History);
        }
        let unit4_reissue = match snapshot
            .monitor_successor
            .as_ref()
            .or(snapshot.monitor.as_ref())
        {
            Some(row) => self.pndr_swap_claim_recovery_unit4_reissue(&row.native_command)?,
            None => None,
        };
        if unit4_reissue.as_ref().map(|(row, _)| row)
            != snapshot.claim_recovery_unit4_reissue.as_ref()
            || unit4_reissue.as_ref().map(|(_, state)| state)
                != snapshot.claim_recovery_unit4_reissue_state.as_ref()
        {
            return Err(WalletError::History);
        }
        let retained = match snapshot
            .monitor_successor
            .as_ref()
            .or(snapshot.monitor.as_ref())
        {
            Some(row) => self.pndr_swap_retained_candidate_completion(&row.native_command)?,
            None => None,
        };
        if retained != snapshot.retained_candidate_completion {
            return Err(WalletError::History);
        }
        let protected = match snapshot
            .monitor_successor
            .as_ref()
            .or(snapshot.monitor.as_ref())
        {
            Some(row) => self.pndr_swap_protected_candidate_completion(&row.native_command)?,
            None => None,
        };
        if protected != snapshot.protected_candidate_completion {
            return Err(WalletError::History);
        }
        let readiness = match snapshot
            .monitor_successor
            .as_ref()
            .or(snapshot.monitor.as_ref())
        {
            Some(row) => self.pndr_swap_protected_readiness_completion(&row.native_command)?,
            None => None,
        };
        if readiness != snapshot.protected_readiness_completion {
            return Err(WalletError::History);
        }
        let release = match snapshot
            .monitor_successor
            .as_ref()
            .or(snapshot.monitor.as_ref())
        {
            Some(row) => self.pndr_swap_protected_release_completion(&row.native_command)?,
            None => None,
        };
        if release != snapshot.protected_release_completion {
            return Err(WalletError::History);
        }
        let handover = match snapshot
            .monitor_successor
            .as_ref()
            .or(snapshot.monitor.as_ref())
        {
            Some(row) => self.pndr_swap_protected_handover_completion(&row.native_command)?,
            None => None,
        };
        if handover != snapshot.protected_handover_completion {
            return Err(WalletError::History);
        }
        let (operational, lease, run3, run4, run5, further) = match snapshot
            .monitor_successor
            .as_ref()
            .or(snapshot.monitor.as_ref())
        {
            Some(row) => self.pndr_swap_operational_effect_data(&row.native_command)?,
            None => (None, None, None, None, None, Vec::new()),
        };
        if operational != snapshot.operational_completion
            || lease != snapshot.operational_effect_lease
            || run3 != snapshot.operational_effect_lease_run3
            || run4 != snapshot.operational_effect_lease_run4
            || run5 != snapshot.operational_effect_lease_run5
            || further != snapshot.operational_further_leases
        {
            return Err(WalletError::History);
        }

        let completion = self.swap_monitor_completion(&snapshot.trade.id)?;
        let completion_enrollment: Option<crate::swap_monitor::MonitorData> =
            self.optional(&key(MONITOR_COMPLETION, &snapshot.trade.id))?;
        let public_preimage = match snapshot
            .monitor_successor
            .as_ref()
            .or(snapshot.monitor.as_ref())
        {
            Some(monitor) => self.swap_public_preimage(&monitor.native_command)?,
            None => None,
        };
        if completion != snapshot.monitor_completion
            || completion_enrollment != snapshot.monitor_completion_enrollment
            || public_preimage != snapshot.public_preimage
        {
            return Err(WalletError::History);
        }
        let monitor = self.swap_monitor_original(&snapshot.trade.id)?;
        let successor = self.swap_monitor_successor(&snapshot.trade.id)?;
        let successor_enrollment: Option<crate::swap_monitor::MonitorData> =
            self.optional(&key(MONITOR_SUCCESSOR, &snapshot.trade.id))?;
        if successor != snapshot.monitor_successor
            || successor_enrollment != snapshot.monitor_successor_enrollment
        {
            return Err(WalletError::History);
        }
        if external.as_ref().is_some_and(|v| v != &snapshot.external)
            || enrollment
                .as_ref()
                .is_some_and(|v| Some(v) != snapshot.monitor_enrollment.as_ref())
            || monitor
                .as_ref()
                .is_some_and(|v| Some(v) != snapshot.monitor.as_ref())
        {
            return Err(WalletError::History);
        }
        Ok(())
    }
    pub(crate) fn activate_swap_recovery(
        &mut self,
        snapshot: &NativeRecoveryState,
        relocation: &ExternalRecoveryData,
    ) -> Result<bool> {
        self.check_native_writable()?;
        self.check_swap_recovery_snapshot(snapshot)?;
        let trade = self.swap_trade(&snapshot.trade.id)?;
        relocation.check(&trade)?;
        if snapshot.trade != trade
            || snapshot.external != relocation.original
            || snapshot.checkpoint_identity()? != relocation.native_checkpoint
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let original: Option<ExternalHistoryData> =
            self.optional(&key(EXTERNAL_HISTORY, &trade.id))?;
        if original.as_ref().is_some_and(|r| r != &snapshot.external) {
            return Err(WalletError::History);
        }
        let old_monitor = self.swap_monitor_original(&trade.id)?;
        if old_monitor
            .as_ref()
            .is_some_and(|m| Some(m) != snapshot.monitor.as_ref())
        {
            return Err(WalletError::History);
        }
        self.check_recovery_financial_snapshot(snapshot)?;
        if let Some(old) = self.swap_external_recovery(&trade.id)? {
            return if old == *relocation {
                Ok(false)
            } else {
                Err(WalletError::History)
            };
        }
        relocation.current.require_original_directories()?;
        let mut batch = self.batch();
        if original.is_none() {
            batch.retained(key(EXTERNAL_HISTORY, &trade.id), &snapshot.external)?;
        }
        if old_monitor.is_none() {
            if let (Some(enrollment), Some(current)) =
                (&snapshot.monitor_enrollment, &snapshot.monitor)
            {
                batch.retained(key(MONITOR, &trade.id), enrollment)?;
                batch.current(current_key(MONITOR_STATE, &trade.id)?, current)?;
            }
        }
        batch.retained(key(EXTERNAL_RECOVERY, &trade.id), relocation)?;
        self.commit(batch)?;
        Ok(true)
    }
    fn check_recovery_financial_snapshot(&mut self, snapshot: &NativeRecoveryState) -> Result<()> {
        // A later original action invalidates coverage even when all captured
        // rows still exist. Refuse extra commands/reservations instead of
        // appending the old monitor policy over newer native obligations.
        let mut current_commands = BTreeSet::new();
        for command in self.pndr_send_commands(256)? {
            let request = self
                .pndr_send_request(&command)?
                .ok_or(WalletError::History)?;
            if request
                .swap
                .as_ref()
                .is_some_and(|p| p.trade == snapshot.trade.id)
            {
                current_commands.insert(command);
            }
        }
        if current_commands != snapshot.commands.iter().map(|c| c.command).collect() {
            return Err(WalletError::History);
        }
        let mut current_scopes = BTreeSet::new();
        let mut current_funding = BTreeSet::new();
        for (prefix, bitcoin) in [(BITCOIN_RESERVATION, true), (FUNDING, false)] {
            let mut cursor = None;
            loop {
                let page = self.engine.prefix(
                    prefix,
                    cursor.as_ref(),
                    32,
                    indexed_store::MAX_PAGE_BYTES,
                )?;
                for (_, raw) in page.rows {
                    if bitcoin {
                        let row: BitcoinReservationData = decode(&raw)?;
                        if row.approval == snapshot.approval.id {
                            current_scopes.insert(row.scope);
                        }
                    } else {
                        let row: FundingData = decode(&raw)?;
                        if row.trade == snapshot.trade.id {
                            current_funding.insert(row.command);
                        }
                    }
                }
                cursor = page.next;
                if cursor.is_none() {
                    break;
                }
            }
        }
        if current_scopes
            != snapshot
                .bitcoin_reservations
                .iter()
                .map(|r| r.scope)
                .collect()
            || current_funding != snapshot.funding.iter().map(|r| r.command).collect()
        {
            return Err(WalletError::History);
        }
        if self.swap_approval(&snapshot.approval.id)? != snapshot.approval
            || self.swap_handoff(&snapshot.trade.id)? != snapshot.handoff
        {
            return Err(WalletError::History);
        }
        let bitcoin: Option<BitcoinApprovalData> =
            self.optional(&key(BITCOIN_APPROVAL, &snapshot.approval.id))?;
        if bitcoin != snapshot.bitcoin_approval {
            return Err(WalletError::History);
        }
        for r in &snapshot.bitcoin_reservations {
            if self
                .optional::<BitcoinReservationData>(&key(BITCOIN_RESERVATION, &r.scope))?
                .as_ref()
                != Some(r)
            {
                return Err(WalletError::History);
            }
        }
        for f in &snapshot.funding {
            if self
                .optional::<FundingData>(&key(FUNDING, &f.command))?
                .as_ref()
                != Some(f)
            {
                return Err(WalletError::History);
            }
        }
        for c in &snapshot.commands {
            if snapshot_encode(
                &self
                    .pndr_send_request(&c.command)?
                    .ok_or(WalletError::History)?,
            )? != c.request
                || snapshot_encode(&self.intent_data(&c.command)?)? != c.intent
                || snapshot_encode(&self.pndr_workflow_native_operation(c.command)?)? != c.workflow
                || snapshot_encode(&self.intent_state(&c.command)?)? != c.intent_state
                || snapshot_encode(&self.pndr_outbox(&c.command)?)? != c.outbox
                || self.optional::<ConsumptionData>(&key(RESERVATION, &c.command))? != c.reservation
                || self.optional::<ExposureData>(&key(EXPOSURE, &c.command))? != c.exposure
                || self.pndr_workflow_proof_dispatched(&c.command)? != c.proof_dispatched
            {
                return Err(WalletError::History);
            }
            let intent = self.intent_data(&c.command)?;
            for (nf, expected) in intent.inputs.iter().zip(&c.input_locks) {
                if snapshot_encode(&self.lock_data(nf)?)? != *expected {
                    return Err(WalletError::History);
                }
            }
        }
        Ok(())
    }
    /// One capture-edge proof of the actual current provider-protected native
    /// snapshot. Every enrolled private commit publishes its fully checked
    /// archive before local selection; a local-only Joint head is insufficient.
    /// The CaptureGuard retains the real writer and rechecks exact source bytes
    /// afterward, so it need not repeat this full certificate audit per reopen.
    pub(crate) fn verify_swap_recovery_checkpoint(&mut self) -> Result<()> {
        self.ensure_committed()?;
        self.check_native_writable()?;
        let head = self.joint_head()?;
        if !head.requires_publication_archive() {
            return Err(WalletError::RecoveryGuarded);
        }
        let authority = head
            .publication_authority()
            .ok_or(WalletError::RecoveryGuarded)?;
        let selected = head
            .selection_hash()
            .map_err(|_| WalletError::RecoveryGuarded)?;
        authority
            .verify_existing(selected)
            .map_err(|_| WalletError::RecoveryGuarded)
    }
    pub(crate) fn capture_swap_recovery_state(
        &mut self,
        trade: &Id,
    ) -> Result<NativeRecoveryState> {
        self.ensure_committed()?;
        self.audit_swap_owner()?;
        let trade = self.swap_trade(trade)?;
        if self.swap_external_recovery(&trade.id)?.is_some() {
            // A successor capture needs an explicitly updated independently
            // selected freshness contract; never silently reuse the old floor.
            return Err(WalletError::RecoveryGuarded);
        }
        let approval = self.swap_approval(&trade.approval)?;
        let external = self.required(&key(EXTERNAL_HISTORY, &trade.id))?;
        let monitor = self.swap_monitor_original(&trade.id)?;
        let monitor_successor = self.swap_monitor_successor(&trade.id)?;
        let monitor_successor_enrollment = self.optional(&key(MONITOR_SUCCESSOR, &trade.id))?;
        let monitor_completion = self.swap_monitor_completion(&trade.id)?;
        let claim_recovery_records = match monitor_successor.as_ref().or(monitor.as_ref()) {
            Some(row) => self.pndr_swap_claim_recovery_original(&row.native_command)?,
            None => None,
        };
        let (claim_recovery, claim_recovery_state) = match claim_recovery_records {
            Some((consumed, state)) => (Some(consumed), Some(state)),
            None => (None, None),
        };
        let reissue_records = match monitor_successor.as_ref().or(monitor.as_ref()) {
            Some(row) => self.pndr_swap_claim_recovery_reissue(&row.native_command)?,
            None => None,
        };
        let (claim_recovery_reissue, claim_recovery_reissue_state) = match reissue_records {
            Some((row, state)) => (Some(row), Some(state)),
            None => (None, None),
        };
        let unknown_reissue_records = match monitor_successor.as_ref().or(monitor.as_ref()) {
            Some(row) => self.pndr_swap_claim_recovery_unknown_reissue(&row.native_command)?,
            None => None,
        };
        let (claim_recovery_unknown_reissue, claim_recovery_unknown_reissue_state) =
            match unknown_reissue_records {
                Some((row, state)) => (Some(row), Some(state)),
                None => (None, None),
            };
        let unit4_reissue_records = match monitor_successor.as_ref().or(monitor.as_ref()) {
            Some(row) => self.pndr_swap_claim_recovery_unit4_reissue(&row.native_command)?,
            None => None,
        };
        let (claim_recovery_unit4_reissue, claim_recovery_unit4_reissue_state) =
            match unit4_reissue_records {
                Some((row, state)) => (Some(row), Some(state)),
                None => (None, None),
            };
        let retained_candidate_completion = match monitor_successor.as_ref().or(monitor.as_ref()) {
            Some(row) => self.pndr_swap_retained_candidate_completion(&row.native_command)?,
            None => None,
        };
        let protected_candidate_completion = match monitor_successor.as_ref().or(monitor.as_ref()) {
            Some(row) => self.pndr_swap_protected_candidate_completion(&row.native_command)?,
            None => None,
        };
        let protected_readiness_completion = match monitor_successor.as_ref().or(monitor.as_ref()) {
            Some(row) => self.pndr_swap_protected_readiness_completion(&row.native_command)?,
            None => None,
        };
        let protected_release_completion = match monitor_successor.as_ref().or(monitor.as_ref()) {
            Some(row) => self.pndr_swap_protected_release_completion(&row.native_command)?,
            None => None,
        };
        let protected_handover_completion = match monitor_successor.as_ref().or(monitor.as_ref()) {
            Some(row) => self.pndr_swap_protected_handover_completion(&row.native_command)?,
            None => None,
        };
        let (
            operational_completion,
            operational_effect_lease,
            operational_effect_lease_run3,
            operational_effect_lease_run4,
            operational_effect_lease_run5,
            operational_further_leases,
        ) = match monitor_successor.as_ref().or(monitor.as_ref()) {
            Some(row) => self.pndr_swap_operational_effect_data(&row.native_command)?,
            None => (None, None, None, None, None, Vec::new()),
        };
        let monitor_completion_enrollment = self.optional(&key(MONITOR_COMPLETION, &trade.id))?;
        let public_preimage = match monitor_successor.as_ref().or(monitor.as_ref()) {
            Some(monitor) => self.swap_public_preimage(&monitor.native_command)?,
            None => None,
        };
        let monitor_enrollment = self.optional(&key(MONITOR, &trade.id))?;
        let handoff = self.swap_handoff(&trade.id)?;
        let bitcoin_approval = self.optional(&key(BITCOIN_APPROVAL, &trade.approval))?;
        let mut bitcoin_reservations = Vec::new();
        let mut funding = Vec::new();
        for (prefix, bitcoin) in [(BITCOIN_RESERVATION, true), (FUNDING, false)] {
            let mut cursor = None;
            loop {
                let page = self.engine.prefix(
                    prefix,
                    cursor.as_ref(),
                    32,
                    indexed_store::MAX_PAGE_BYTES,
                )?;
                for (_, raw) in page.rows {
                    if bitcoin {
                        let r: BitcoinReservationData = decode(&raw)?;
                        if r.approval == trade.approval {
                            bitcoin_reservations.push(r);
                        }
                    } else {
                        let r: FundingData = decode(&raw)?;
                        if r.trade == trade.id {
                            funding.push(r);
                        }
                    }
                }
                cursor = page.next;
                if cursor.is_none() {
                    break;
                }
            }
        }
        let mut commands = Vec::new();
        for command in self.pndr_send_commands(256)? {
            let request = self
                .pndr_send_request(&command)?
                .ok_or(WalletError::History)?;
            if request.swap.as_ref().is_none_or(|p| p.trade != trade.id) {
                continue;
            }
            let intent = self.intent_data(&command)?;
            let mut input_locks = Vec::new();
            for nf in &intent.inputs {
                input_locks.push(snapshot_encode(&self.lock_data(nf)?)?);
            }
            commands.push(NativeRecoveryCommand {
                command,
                request: snapshot_encode(&request)?,
                intent: snapshot_encode(&intent)?,
                workflow: snapshot_encode(&self.pndr_workflow_native_operation(command)?)?,
                intent_state: snapshot_encode(&self.intent_state(&command)?)?,
                outbox: snapshot_encode(&self.pndr_outbox(&command)?)?,
                reservation: self.optional(&key(RESERVATION, &command))?,
                exposure: self.optional(&key(EXPOSURE, &command))?,
                input_locks,
                proof_dispatched: self.pndr_workflow_proof_dispatched(&command)?,
            });
        }
        let snapshot = NativeRecoveryState {
            schema: "cec-swap-native-recovery-state-v1".into(),
            owner: trade.owner,
            generation: self.generation(),
            native_head: Sha256::digest(
                self.joint_head()?
                    .selected_head_bytes()
                    .map_err(|_| WalletError::JournalRollback)?,
            )
            .into(),
            observed_floor: self.metadata.observed_floor.clone(),
            private_floor: self.metadata.private_floor.clone(),
            trade,
            approval,
            handoff,
            external,
            monitor_enrollment,
            monitor,
            monitor_successor_enrollment,
            monitor_successor,
            public_preimage,
            monitor_completion_enrollment,
            monitor_completion,
            claim_recovery,
            claim_recovery_state,
            claim_recovery_reissue,
            claim_recovery_reissue_state,
            claim_recovery_unknown_reissue,
            claim_recovery_unknown_reissue_state,
            claim_recovery_unit4_reissue,
            claim_recovery_unit4_reissue_state,
            retained_candidate_completion,
            protected_candidate_completion,
            protected_readiness_completion,
            protected_release_completion,
            protected_handover_completion,
            operational_completion,
            operational_effect_lease,
            operational_effect_lease_run3,
            operational_effect_lease_run4,
            operational_effect_lease_run5,
            operational_further_leases,
            bitcoin_approval,
            bitcoin_reservations,
            funding,
            commands,
        };
        snapshot.validate()?;
        Ok(snapshot)
    }
    /// Registered history cannot silently become a fresh journal, even when
    /// both original directory trees are missing. Journal contents and retained
    /// encrypted heads are checked separately by the existing external store.
    pub(crate) fn swap_external_history(&mut self, row: &ExternalHistoryData) -> Result<bool> {
        self.ensure_committed()?;
        row.check(&self.swap_trade(&row.trade)?)?;
        if let Some(old) =
            self.optional::<ExternalHistoryData>(&key(EXTERNAL_HISTORY, &row.trade))?
        {
            if old != *row {
                let relocation = self
                    .swap_external_recovery(&row.trade)?
                    .ok_or(WalletError::History)?;
                if relocation.original != old || relocation.current != *row {
                    return Err(WalletError::History);
                }
            }
            row.require_original_directories()?;
            Ok(true)
        } else {
            Ok(false)
        }
    }
    pub(crate) fn retain_swap_external_history(
        &mut self,
        row: &ExternalHistoryData,
    ) -> Result<bool> {
        self.check_native_writable()?;
        if self.swap_external_history(row)? {
            return Ok(false);
        }
        row.require_original_directories()?;
        let mut batch = self.batch();
        batch.retained(key(EXTERNAL_HISTORY, &row.trade), row)?;
        self.commit(batch)?;
        Ok(true)
    }

    /// Caller has already opened and authenticated the participant package,
    /// independent original approval/contact and complete native funding proof.
    /// Retain both closure members atomically; a retry cannot change ciphertext
    /// or move the accepted funding locator to another native output.
    pub(crate) fn retain_swap_handoff(
        &mut self,
        trade: &TradeData,
        frame: &[u8],
        funding: &cec_ledger::paged_state::PublicPaymentRow,
        package: &cec_crypto::pndr_escrow::ParticipantPackage,
        signature: &[u8; 64],
        funder_contact: Id,
    ) -> Result<bool> {
        self.check_native_writable()?;
        self.check_swap_trade(trade)?;
        if self.swap_approval(&trade.approval)? != trade.approval_data() {
            return Err(WalletError::History);
        }
        let row = HandoffData {
            schema: "cec-swap-participant-handoff-v1".into(),
            trade: trade.id,
            frame: cec_api::encode(frame),
            package: cec_api::encode(&package.encode().map_err(|_| WalletError::Artifact)?),
            signature: cec_api::encode(signature),
            funder_contact,
            candidate: cec_api::encode(&funding.payment),
            height: funding.height,
            index: funding.index,
            first_position: funding.first_position,
            tx: funding.tx,
            nullifiers: funding.nullifiers.clone(),
            output_positions: funding.output_positions.clone(),
        };
        row.check(trade)?;
        self.check_swap_handoff_auth(&row, trade)?;
        self.check_swap_handoff_position(&row)?;
        if let Some(old) = self.optional::<HandoffData>(&key(HANDOFF, &trade.id))? {
            let retained: TradeData = self.required(&key(TRADE, &trade.id))?;
            return if old == row && retained == *trade {
                Ok(false)
            } else {
                Err(WalletError::History)
            };
        }
        let old = self.optional::<TradeData>(&key(TRADE, &trade.id))?;
        if old.as_ref().is_some_and(|old| old != trade) {
            return Err(WalletError::History);
        }
        let trades =
            self.engine
                .prefix(TRADE, None, MAX_TRADES + 1, indexed_store::MAX_PAGE_BYTES)?;
        if trades.next.is_some() || trades.rows.len() >= MAX_TRADES {
            return Err(WalletError::Limit);
        }
        let mut batch = self.batch();
        if old.is_none() {
            batch.retained(key(TRADE, &trade.id), trade)?;
        }
        batch.retained(key(HANDOFF, &trade.id), &row)?;
        self.commit(batch)?;
        Ok(true)
    }
    pub(crate) fn swap_handoff(&mut self, trade: &Id) -> Result<Option<HandoffData>> {
        self.ensure_committed()?;
        let row: Option<HandoffData> = self.optional(&key(HANDOFF, trade))?;
        if let Some(row) = &row {
            if row.trade != *trade {
                return Err(WalletError::Artifact);
            }
            let retained: TradeData = self.required(&key(TRADE, trade))?;
            row.check(&retained)?;
            self.check_swap_handoff_auth(row, &retained)?;
            self.check_swap_handoff_position(row)?;
        }
        Ok(row)
    }
    fn check_swap_handoff_auth(&mut self, row: &HandoffData, trade: &TradeData) -> Result<()> {
        self.pndr_workflow_contact(&row.funder_contact)?
            .ok_or(WalletError::RecoveryGuarded)?;
        let package = cec_crypto::pndr_escrow::ParticipantPackage::decode(&bytes(
            &row.package,
            cec_crypto::pndr_escrow::PACKAGE_LEN,
        )?)
        .map_err(|_| WalletError::Artifact)?;
        let association = package.association();
        let mut matches = 0usize;
        for grant in self.pndr_ring()? {
            let context = cec_crypto::pndr_nd1::Context::decode(&grant.context)
                .map_err(|_| WalletError::Artifact)?;
            if grant.recipient == trade.owner
                && grant.delivery_key == association.delivery_key
                && grant.recovery_key == association.recovery_key
                && context.generation() == association.generation
                && context.purpose() == cec_crypto::pndr_nd1::Purpose::Delivery
                && context.role() == 1
                && context.network() == trade.native.network
                && context.config() == trade.native.configuration
                && context.profile() == trade.native.nam.proof
                && context.genesis() == trade.native.nam.genesis
            {
                matches += 1;
            }
        }
        if matches != 1 {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(())
    }
    fn check_swap_handoff_position(&mut self, row: &HandoffData) -> Result<()> {
        let position = self
            .payment_position(&row.tx)?
            .ok_or(WalletError::History)?;
        if position.height != row.height
            || position.index != row.index
            || position.first_position != row.first_position
        {
            return Err(WalletError::History);
        }
        Ok(())
    }
    /// This is the sole new-funding opening constructor. An exact command
    /// reuses its original rho after lost replies/reopen; no request timeout
    /// creates replacement randomness. The caller first checks current funding
    /// policy using the actual clock and authenticated native environment.
    pub(crate) fn funding_swap_trade(
        &mut self,
        command: Id,
        approval: &ApprovalData,
    ) -> Result<TradeData> {
        self.check_swap_funding_request(command, approval)?;
        if let Some(old) = self.optional::<FundingData>(&key(FUNDING, &command))? {
            let trade = self.swap_trade(&old.trade)?;
            if old.command != command
                || old.approval != approval.id
                || trade.approval != approval.id
            {
                return Err(WalletError::History);
            }
            return Ok(trade);
        }
        let funding = self.build_swap_funding(command, approval)?;
        let mut batch = self.batch();
        funding.stage(&mut batch, command, funding.trade.id)?;
        self.commit(batch)?;
        Ok(funding.trade)
    }

    pub(crate) fn prepare_new_swap_funding(
        &mut self,
        command: Id,
        approval: &ApprovalData,
    ) -> Result<PreparedSwapFunding> {
        self.check_swap_funding_request(command, approval)?;
        if self.optional::<FundingData>(&key(FUNDING, &command))?.is_some() {
            return Err(WalletError::RecoveryGuarded);
        }
        self.build_swap_funding(command, approval)
    }

    fn check_swap_funding_request(&mut self, command: Id, approval: &ApprovalData) -> Result<()> {
        self.check_native_writable()?;
        if command == [0; 32]
            || approval.role != Role::NativeContributor
            || self.swap_approval(&approval.id)? != *approval
        {
            return Err(WalletError::Request);
        }
        self.require_s09_funding(approval)
    }

    fn build_swap_funding(
        &mut self,
        command: Id,
        approval: &ApprovalData,
    ) -> Result<PreparedSwapFunding> {
        self.check_fresh_swap_funding(approval.id)?;
        let restored = approval.restore(&approval.native, approval.owner)?;
        let escrow =
            EscrowOpening::new(restored.intent().clone()).map_err(|_| WalletError::Artifact)?;
        let trade = TradeData::from_approval(approval, &escrow, &approval.native, approval.owner)?;
        self.check_swap_trade(&trade)?;
        let trades =
            self.engine
                .prefix(TRADE, None, MAX_TRADES + 1, indexed_store::MAX_PAGE_BYTES)?;
        if trades.next.is_some() || trades.rows.len() >= MAX_TRADES {
            return Err(WalletError::Limit);
        }
        let funding = FundingData { command, approval: approval.id, trade: trade.id };
        Ok(PreparedSwapFunding { trade, funding })
    }
    pub(crate) fn check_fresh_swap_funding(
        &mut self,
        approval: Id,
    ) -> Result<()> {
        let rows =
            self.engine
                .prefix(FUNDING, None, MAX_TRADES + 1, indexed_store::MAX_PAGE_BYTES)?;
        if rows.next.is_some() || rows.rows.len() >= MAX_TRADES {
            return Err(WalletError::Limit);
        }
        for (key_bytes, raw) in rows.rows {
            let previous: FundingData = decode(&raw)?;
            if key_bytes != key(FUNDING, &previous.command) {
                return Err(WalletError::History);
            }
            if previous.approval == approval {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        Ok(())
    }
    fn check_swap_approval(&self, approval: &ApprovalData) -> Result<()> {
        let binding = self.metadata.binding.as_ref().ok_or(WalletError::Network)?;
        let owner = crate::nam_owner_from_seed(&self.metadata.seed)?;
        if approval.native.network != self.metadata.network
            || approval.native.nam.proof != self.metadata.profile
            || approval.native.configuration != binding.config
            || approval.native.nam.genesis != binding.genesis
        {
            return Err(WalletError::Network);
        }
        approval.restore(&approval.native, owner)?;
        Ok(())
    }
    pub(crate) fn swap_approval(&mut self, id: &Id) -> Result<ApprovalData> {
        self.ensure_committed()?;
        let row: ApprovalData = self.required(&key(APPROVAL, id))?;
        if row.id != *id {
            return Err(WalletError::Artifact);
        }
        self.check_swap_approval(&row)?;
        Ok(row)
    }
    pub(crate) fn retain_swap_approval(&mut self, row: &ApprovalData) -> Result<bool> {
        self.retain_swap_approval_scoped(row, None)
    }
    /// The Bitcoin owner claims its script, hashlock and own fee reserve before
    /// native funding can create another obligation against those same bytes.
    pub(crate) fn retain_bitcoin_approval(
        &mut self,
        row: &ApprovalData,
        selection: Id,
        scopes: Vec<Id>,
    ) -> Result<bool> {
        if selection == [0; 32]
            || scopes.len() != 3
            || scopes.iter().any(|id| *id == [0; 32])
            || scopes.iter().collect::<BTreeSet<_>>().len() != scopes.len()
        {
            return Err(WalletError::Request);
        }
        self.retain_swap_approval_scoped(
            row,
            Some(BitcoinApprovalData {
                approval: row.id,
                owner: row.owner,
                selection,
                scopes,
            }),
        )
    }
    fn retain_swap_approval_scoped(
        &mut self,
        row: &ApprovalData,
        bitcoin: Option<BitcoinApprovalData>,
    ) -> Result<bool> {
        self.check_native_writable()?;
        self.check_swap_approval(row)?;
        self.require_s09_funding(row)?;
        let old = self.optional::<ApprovalData>(&key(APPROVAL, &row.id))?;
        if old.as_ref().is_some_and(|old| old != row) {
            return Err(WalletError::History);
        }
        if let Some(bitcoin) = &bitcoin {
            self.check_bitcoin_scope_rows(bitcoin)?;
            if old.is_some() {
                self.require_bitcoin_approval(row, bitcoin.selection, &bitcoin.scopes)?;
                return Ok(false);
            }
        } else if old.is_some() {
            return Ok(false);
        }
        let rows = self.engine.prefix(
            APPROVAL,
            None,
            MAX_TRADES + 1,
            indexed_store::MAX_PAGE_BYTES,
        )?;
        if rows.next.is_some() || rows.rows.len() >= MAX_TRADES {
            return Err(WalletError::Limit);
        }
        let mut batch = self.batch();
        batch.retained(key(APPROVAL, &row.id), row)?;
        if let Some(bitcoin) = bitcoin {
            batch.retained(key(BITCOIN_APPROVAL, &row.id), &bitcoin)?;
            for scope in bitcoin.scopes {
                batch.retained(
                    key(BITCOIN_RESERVATION, &scope),
                    &BitcoinReservationData {
                        approval: row.id,
                        owner: row.owner,
                        scope,
                    },
                )?;
            }
        }
        self.commit(batch)?;
        Ok(true)
    }
    fn check_bitcoin_scope_rows(&mut self, row: &BitcoinApprovalData) -> Result<()> {
        for scope in &row.scopes {
            if let Some(old) =
                self.optional::<BitcoinReservationData>(&key(BITCOIN_RESERVATION, scope))?
            {
                if old
                    != (BitcoinReservationData {
                        approval: row.approval,
                        owner: row.owner,
                        scope: *scope,
                    })
                {
                    return Err(WalletError::RecoveryGuarded);
                }
            }
        }
        Ok(())
    }
    pub(crate) fn require_bitcoin_approval(
        &mut self,
        approval: &ApprovalData,
        selection: Id,
        scopes: &[Id],
    ) -> Result<()> {
        self.ensure_committed()?;
        self.check_swap_approval(approval)?;
        let row: BitcoinApprovalData = self.required(&key(BITCOIN_APPROVAL, &approval.id))?;
        if row.approval != approval.id || row.owner != approval.owner || row.scopes != scopes {
            return Err(WalletError::RecoveryGuarded);
        }
        if row.selection != selection {
            let mut matched = false;
            for trade in self.swap_trade_ids()? {
                if let Some(relocation) = self.swap_external_recovery(&trade)? {
                    if relocation.original.approval == approval.id
                        && relocation.original.selection == row.selection
                        && relocation.current.selection == selection
                    {
                        matched = true;
                    }
                }
            }
            if !matched {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        for scope in &row.scopes {
            let actual: BitcoinReservationData = self.required(&key(BITCOIN_RESERVATION, scope))?;
            if actual
                != (BitcoinReservationData {
                    approval: row.approval,
                    owner: row.owner,
                    scope: *scope,
                })
            {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        Ok(())
    }
    /// Exact original and replacement inputs stay assigned to one approval.
    /// Canonical consumption, UNKNOWN and reorgs never free them for a new trade.
    pub(crate) fn reserve_bitcoin_inputs(&mut self, approval: Id, scopes: &[Id]) -> Result<bool> {
        self.check_native_writable()?;
        let binding: BitcoinApprovalData = self.required(&key(BITCOIN_APPROVAL, &approval))?;
        let original = self.swap_approval(&approval)?;
        self.require_bitcoin_approval(&original, binding.selection, &binding.scopes)?;
        if scopes.is_empty()
            || scopes.len() > 16
            || scopes.iter().collect::<BTreeSet<_>>().len() != scopes.len()
        {
            return Err(WalletError::Request);
        }
        let mut missing = Vec::new();
        for scope in scopes {
            let row = BitcoinReservationData {
                approval,
                owner: original.owner,
                scope: *scope,
            };
            match self.optional::<BitcoinReservationData>(&key(BITCOIN_RESERVATION, scope))? {
                Some(old) if old != row => return Err(WalletError::RecoveryGuarded),
                Some(_) => (),
                None => missing.push(row),
            }
        }
        if missing.is_empty() {
            return Ok(false);
        }
        let mut batch = self.batch();
        for row in missing {
            batch.retained(key(BITCOIN_RESERVATION, &row.scope), &row)?;
        }
        self.commit(batch)?;
        Ok(true)
    }
    fn check_swap_trade(&self, trade: &TradeData) -> Result<()> {
        let binding = self.metadata.binding.as_ref().ok_or(WalletError::Network)?;
        let owner = crate::nam_owner_from_seed(&self.metadata.seed)?;
        if trade.native.network != self.metadata.network
            || trade.native.nam.proof != self.metadata.profile
            || trade.native.configuration != binding.config
            || trade.native.nam.genesis != binding.genesis
        {
            return Err(WalletError::Network);
        }
        trade.restore(&trade.native, owner)?;
        Ok(())
    }
    pub(crate) fn swap_trade(&mut self, id: &Id) -> Result<TradeData> {
        self.ensure_committed()?;
        let trade: TradeData = self.required(&key(TRADE, id))?;
        if trade.id != *id {
            return Err(WalletError::Artifact);
        }
        self.check_swap_trade(&trade)?;
        if self.swap_approval(&trade.approval)? != trade.approval_data() {
            return Err(WalletError::History);
        }
        if trade.role == Role::ExternalContributor && self.swap_handoff(&trade.id)?.is_none() {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(trade)
    }
    pub(crate) fn retain_swap_trade(&mut self, trade: &TradeData) -> Result<bool> {
        self.check_native_writable()?;
        self.check_swap_trade(trade)?;
        if self.swap_approval(&trade.approval)? != trade.approval_data() {
            return Err(WalletError::History);
        }
        if let Some(old) = self.optional::<TradeData>(&key(TRADE, &trade.id))? {
            return if old == *trade {
                Ok(false)
            } else {
                Err(WalletError::History)
            };
        }
        let rows =
            self.engine
                .prefix(TRADE, None, MAX_TRADES + 1, indexed_store::MAX_PAGE_BYTES)?;
        if rows.next.is_some() || rows.rows.len() >= MAX_TRADES {
            return Err(WalletError::Limit);
        }
        let mut batch = self.batch();
        batch.retained(key(TRADE, &trade.id), trade)?;
        self.commit(batch)?;
        Ok(true)
    }
    /// Validates exact money, branch rights and membership BEFORE dispatch. It
    /// does not claim funding inclusion, maturity, policy admission or protection.
    pub(crate) fn check_swap_plan(
        &mut self,
        intent: &IntentData,
        plan: &SwapPlanData,
    ) -> Result<TradeData> {
        let trade = self.swap_trade(&plan.trade)?;
        if plan.branch()? == Branch::Funding {
            let association: FundingData = self.required(&key(FUNDING, &intent.id))?;
            if association.command != intent.id
                || association.trade != trade.id
                || association.approval != trade.approval
            {
                return Err(WalletError::History);
            }
        }

        let (approval, _) = trade.restore(&trade.native, trade.owner)?;
        let native = approval.intent();
        let branch = plan.branch()?;
        let cap = match branch {
            Branch::Funding => native.funding_fee_cap,
            Branch::Claim => native.claim_fee_cap,
            Branch::Refund => native.refund_fee_cap,
        };
        if plan.admission.is_some_and(|p| !p.valid())
            || plan.schema != "cec-swap-owner-plan-v1"
            || plan.swap_profile == [0; 32]
            || plan.fee > cap
            || intent.inputs.len() != intent.witnesses.len()
            || intent.inputs.windows(2).any(|w| w[0] >= w[1])
            || (branch == Branch::Claim) != plan.preimage.is_some()
            || (branch == Branch::Funding) != plan.principal_input.is_some()
            || (branch == Branch::Funding) != plan.escrow_membership.is_none()
            || (branch == Branch::Funding) != plan.payout.is_none()
            || (branch != Branch::Funding && plan.principal_change.is_some())
            || (branch == Branch::Claim) != (trade.role == Role::ExternalContributor)
        {
            return Err(WalletError::Request);
        }
        if let Some(preimage) = plan.preimage {
            if <Id>::from(Sha256::digest(preimage)) != native.condition {
                return Err(WalletError::Request);
            }
        }
        let principal = plan.principal_input.map(usize::from);
        if principal.is_some_and(|i| i >= intent.inputs.len())
            || intent.inputs.len() > if principal.is_some() { 3 } else { 2 }
            || (plan.fee > 0 && intent.inputs.len() == usize::from(principal.is_some()))
            || (plan.fee == 0 && intent.inputs.len() != usize::from(principal.is_some()))
        {
            return Err(WalletError::Request);
        }
        let secret = crate::nam_spending_secret(&self.metadata.seed)?;
        let mut principal_amount = 0u64;
        let mut fee_amount = 0u64;
        for (i, (nf, path)) in intent.inputs.iter().zip(&intent.witnesses).enumerate() {
            let row = self.nam_note(nf)?.ok_or(WalletError::Note)?;
            let note = row.opening()?;
            let membership = PathData {
                position: path.position,
                siblings: path.siblings.clone(),
            }
            .membership()?;
            if note.owner.bytes() != trade.owner
                || note
                    .nullifier(secret.field())
                    .map_err(|_| WalletError::Note)?
                    .bytes()
                    != *nf
                || membership
                    .root(note.commitment().map_err(|_| WalletError::Note)?)
                    .bytes()
                    != intent.anchor
            {
                return Err(WalletError::Note);
            }
            if principal == Some(i) {
                if note.asset != native.asset {
                    return Err(WalletError::Request);
                }
                principal_amount = note.amount;
            } else {
                if note.asset != NATIVE {
                    return Err(WalletError::Request);
                }
                fee_amount = fee_amount
                    .checked_add(note.amount)
                    .ok_or(WalletError::Limit)?;
            }
        }
        let check_output = |out: Option<Opening>,
                            asset: Id,
                            amount: u64,
                            owner: Id|
         -> Result<()> {
            match (out, amount) {
                (None, 0) => Ok(()),
                (Some(o), a)
                    if a > 0 && o.asset == asset && o.amount == a && o.owner.bytes() == owner =>
                {
                    Ok(())
                }
                _ => Err(WalletError::Request),
            }
        };
        if branch == Branch::Funding {
            check_output(
                plan.principal_change_opening()?,
                native.asset,
                principal_amount
                    .checked_sub(native.principal)
                    .ok_or(WalletError::Request)?,
                trade.owner,
            )?;
        } else {
            let owner = if branch == Branch::Claim {
                native.claim_owner
            } else {
                native.refund_owner
            };
            check_output(
                plan.payout_opening()?,
                native.asset,
                native.principal,
                owner.bytes(),
            )?;
            let membership = plan
                .escrow_membership
                .as_ref()
                .ok_or(WalletError::Artifact)?
                .membership()?;
            if membership.root(field(trade.escrow)?).bytes() != intent.anchor {
                return Err(WalletError::History);
            }
        }
        check_output(
            plan.fee_change_opening()?,
            NATIVE,
            fee_amount
                .checked_sub(plan.fee)
                .ok_or(WalletError::Request)?,
            trade.owner,
        )?;
        if plan.public()? != plan.build_statement(&trade, intent)? {
            return Err(WalletError::Artifact);
        }
        Ok(trade)
    }
    pub(crate) fn check_swap_reservation(
        &mut self,
        intent: &IntentData,
        plan: &SwapPlanData,
    ) -> Result<TradeData> {
        let trade = self.check_swap_plan(intent, plan)?;
        if plan.branch()? != Branch::Funding {
            let expected = ConsumptionData {
                command: intent.id,
                trade: trade.id,
                consumption: trade.consumption,
            };
            let row: ConsumptionData = self.required(&key(RESERVATION, &intent.id))?;
            let lock: ConsumptionData =
                self.required(current_key(LOCK, &trade.consumption)?.as_bytes())?;
            if row != expected || lock != expected {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        Ok(trade)
    }
    /// Called inside the SAME reservation batch as IntentData and ordinary note
    /// locks. There is deliberately no timeout/unlock method for consumption N.
    pub(super) fn reserve_swap_plan(
        &mut self,
        batch: &mut Batch,
        intent: &IntentData,
        plan: &SwapPlanData,
    ) -> Result<()> {
        let trade = self.check_swap_plan(intent, plan)?;
        if plan.branch()? == Branch::Funding {
            return Ok(());
        }
        if self
            .engine
            .read(current_key(LOCK, &trade.consumption)?.as_bytes())?
            .is_some()
            || self.engine.read(&key(RESERVATION, &intent.id))?.is_some()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let data = ConsumptionData {
            command: intent.id,
            trade: trade.id,
            consumption: trade.consumption,
        };
        batch.retained(key(RESERVATION, &intent.id), &data)?;
        batch.current(current_key(LOCK, &trade.consumption)?, &data)
    }
    /// Must commit before any worker receives a claim preimage. Retention is
    /// monotonic even if dispatch itself fails or its acknowledgement is lost.
    pub(crate) fn mark_swap_exposed(&mut self, command: Id) -> Result<()> {
        self.check_native_writable()?;
        let request = self
            .pndr_send_request(&command)?
            .ok_or(WalletError::Artifact)?;
        let plan = request.swap.as_ref().ok_or(WalletError::Request)?;
        let intent = self.intent_data(&command)?;
        self.check_swap_reservation(&intent, plan)?;
        let preimage = plan.preimage.ok_or(WalletError::Request)?;
        let data = ExposureData {
            admission: plan.admission,
            native: plan
                .admission
                .map(|_| self.swap_trade(&plan.trade).map(|t| t.native))
                .transpose()?,
            command,
            trade: plan.trade,
            preimage_digest: Sha256::digest(preimage).into(),
        };
        if let Some(old) = self.optional::<ExposureData>(&key(EXPOSURE, &command))? {
            return if old == data {
                Ok(())
            } else {
                Err(WalletError::History)
            };
        }
        let mut batch = self.batch();
        batch.retained(key(EXPOSURE, &command), &data)?;
        self.commit(batch)
    }
    pub(crate) fn swap_admission_exposed(&mut self, command: Id) -> Result<bool> {
        let Some(saved) = self.optional::<Id>(&key(ADMISSION_EXPOSURE, &command))? else {
            return Ok(false);
        };
        let row = self.pndr_outbox(&command)?.ok_or(WalletError::History)?;
        let request = self
            .pndr_send_request(&command)?
            .ok_or(WalletError::History)?;
        if request.admission.is_none()
            || request.swap.as_ref().is_none_or(|p| p.branch != 2)
            || saved != row.tx
            || !self.swap_exposed(&command)?
        {
            return Err(WalletError::History);
        }
        Ok(true)
    }
    pub(crate) fn mark_swap_admission_exposed(&mut self, command: Id) -> Result<()> {
        self.check_native_writable()?;
        if self.swap_admission_exposed(command)? {
            return Ok(());
        }
        let request = self
            .pndr_send_request(&command)?
            .ok_or(WalletError::History)?;
        if request.admission.is_none() || request.swap.as_ref().is_none_or(|p| p.branch != 2) {
            return Err(WalletError::Request);
        }
        let row = self.pndr_outbox(&command)?.ok_or(WalletError::History)?;
        self.mark_swap_exposed(command)?;
        let mut batch = self.batch();
        batch.retained(key(ADMISSION_EXPOSURE, &command), &row.tx)?;
        self.commit(batch)
    }
    pub(crate) fn swap_exposed(&mut self, command: &Id) -> Result<bool> {
        Ok(self
            .optional::<ExposureData>(&key(EXPOSURE, command))?
            .is_some())
    }
    /// Current runtime supplies the independently authenticated descriptor,
    /// including engine genesis and all native bindings. Retained self-context
    /// alone cannot establish that a restored approval belongs to this runtime.
    pub(crate) fn audit_swap_native_context(&mut self, actual: &NativeContext) -> Result<()> {
        self.ensure_committed()?;
        let binding = self.metadata.binding.as_ref().ok_or(WalletError::Network)?;
        if actual.network != self.metadata.network
            || actual.configuration != binding.config
            || actual.nam.genesis != binding.genesis
            || actual.nam.proof != self.metadata.profile
        {
            return Err(WalletError::Network);
        }
        let owner = crate::nam_owner_from_seed(&self.metadata.seed)?;
        let approvals = self.engine.prefix(
            APPROVAL,
            None,
            MAX_TRADES + 1,
            indexed_store::MAX_PAGE_BYTES,
        )?;
        if approvals.next.is_some() || approvals.rows.len() > MAX_TRADES {
            return Err(WalletError::Limit);
        }
        for (k, raw) in approvals.rows {
            let approval: ApprovalData = decode(&raw)?;
            if k != key(APPROVAL, &approval.id) {
                return Err(WalletError::Artifact);
            }
            approval.restore(actual, owner)?;
        }
        let trades =
            self.engine
                .prefix(TRADE, None, MAX_TRADES + 1, indexed_store::MAX_PAGE_BYTES)?;
        if trades.next.is_some() || trades.rows.len() > MAX_TRADES {
            return Err(WalletError::Limit);
        }
        for (k, raw) in trades.rows {
            let trade: TradeData = decode(&raw)?;
            if k != key(TRADE, &trade.id) {
                return Err(WalletError::Artifact);
            }
            trade.restore(actual, owner)?;
            if self.swap_approval(&trade.approval)? != trade.approval_data() {
                return Err(WalletError::History);
            }
        }
        Ok(())
    }
    pub(crate) fn swap_handoffs(&mut self) -> Result<Vec<HandoffData>> {
        self.ensure_committed()?;
        let rows =
            self.engine
                .prefix(HANDOFF, None, MAX_TRADES + 1, indexed_store::MAX_PAGE_BYTES)?;
        if rows.next.is_some() || rows.rows.len() > MAX_TRADES {
            return Err(WalletError::Limit);
        }
        let mut result = Vec::with_capacity(rows.rows.len());
        for (k, raw) in rows.rows {
            let row: HandoffData = decode(&raw)?;
            if k != key(HANDOFF, &row.trade) {
                return Err(WalletError::Artifact);
            }
            result.push(
                self.swap_handoff(&row.trade)?
                    .ok_or(WalletError::Artifact)?,
            );
        }
        Ok(result)
    }
    pub(crate) fn swap_trade_ids(&mut self) -> Result<Vec<Id>> {
        self.ensure_committed()?;
        let rows =
            self.engine
                .prefix(TRADE, None, MAX_TRADES + 1, indexed_store::MAX_PAGE_BYTES)?;
        if rows.next.is_some() || rows.rows.len() > MAX_TRADES {
            return Err(WalletError::Limit);
        }
        rows.rows
            .into_iter()
            .map(|(k, raw)| {
                let row: TradeData = decode(&raw)?;
                if k != key(TRADE, &row.id) {
                    return Err(WalletError::Artifact);
                }
                Ok(row.id)
            })
            .collect()
    }
    /// Publication and restoration use this same closure audit, including
    /// orphan rows. Existing send/workflow audits own frames, proof-dispatch and
    /// outbox dependencies; this joins their exact typed swap association.
    pub(crate) fn audit_swap_owner(&mut self) -> Result<()> {
        self.ensure_committed()?;
        if !self.synchronizing()
            && let Some((frozen, context, wallet)) = self.engine.prepare_selected_send_audit()?
        {
            let selected = frozen.selection_hash();
            let generation = frozen.generation();
            frozen.audit_swap_owner_data(&context, wallet)?;
            self.engine
                .check_selected_send_audit(selected, generation, &context, wallet)?;
            return Ok(());
        }
        self.audit_swap_owner_rows()
    }
    fn audit_swap_owner_rows(&mut self) -> Result<()> {
        self.ensure_committed()?;
        let mut expected: BTreeMap<Vec<u8>, BTreeSet<Vec<u8>>> = BTreeMap::new();
        for p in [RESERVATION, EXPOSURE, ADMISSION_EXPOSURE, HANDOFF] {
            expected.insert(p.to_vec(), BTreeSet::new());
        }
        let lock_prefix = CurrentIndexKey::new(LOCK)?.as_bytes().to_vec();
        expected.insert(lock_prefix.clone(), BTreeSet::new());
        let approvals = self.engine.prefix(
            APPROVAL,
            None,
            MAX_TRADES + 1,
            indexed_store::MAX_PAGE_BYTES,
        )?;
        if approvals.next.is_some() || approvals.rows.len() > MAX_TRADES {
            return Err(WalletError::Limit);
        }
        for (k, raw) in approvals.rows {
            let row: ApprovalData = decode(&raw)?;
            if k != key(APPROVAL, &row.id) {
                return Err(WalletError::Artifact);
            }
            self.check_swap_approval(&row)?;
        }
        let bitcoin = self.engine.prefix(
            BITCOIN_APPROVAL,
            None,
            MAX_TRADES + 1,
            indexed_store::MAX_PAGE_BYTES,
        )?;
        if bitcoin.next.is_some() || bitcoin.rows.len() > MAX_TRADES {
            return Err(WalletError::Limit);
        }
        for (k, raw) in bitcoin.rows {
            let row: BitcoinApprovalData = decode(&raw)?;
            if k != key(BITCOIN_APPROVAL, &row.approval)
                || row.selection == [0; 32]
                || row.scopes.len() != 3
                || row.scopes.iter().collect::<BTreeSet<_>>().len() != 3
            {
                return Err(WalletError::History);
            }
            let approval = self.swap_approval(&row.approval)?;
            self.require_bitcoin_approval(&approval, row.selection, &row.scopes)?;
        }
        let mut cursor = None;
        let mut bitcoin_input_count = 0usize;
        loop {
            let page = self.engine.prefix(
                BITCOIN_RESERVATION,
                cursor.as_ref(),
                indexed_store::MAX_PAGE_ROWS,
                indexed_store::MAX_PAGE_BYTES,
            )?;
            bitcoin_input_count += page.rows.len();
            if bitcoin_input_count > MAX_TRADES * 20 {
                return Err(WalletError::Limit);
            }
            for (k, raw) in page.rows {
                let row: BitcoinReservationData = decode(&raw)?;
                let binding: BitcoinApprovalData =
                    self.required(&key(BITCOIN_APPROVAL, &row.approval))?;
                if k != key(BITCOIN_RESERVATION, &row.scope) || row.owner != binding.owner {
                    return Err(WalletError::History);
                }
            }
            cursor = page.next;
            if cursor.is_none() {
                break;
            }
        }
        let rows =
            self.engine
                .prefix(TRADE, None, MAX_TRADES + 1, indexed_store::MAX_PAGE_BYTES)?;
        if rows.next.is_some() || rows.rows.len() > MAX_TRADES {
            return Err(WalletError::Limit);
        }
        let mut trades = BTreeSet::new();
        for (k, raw) in rows.rows {
            let trade: TradeData = decode(&raw)?;
            if k != key(TRADE, &trade.id) || !trades.insert(trade.id) {
                return Err(WalletError::Artifact);
            }
            self.check_swap_trade(&trade)?;
            if self.swap_approval(&trade.approval)? != trade.approval_data() {
                return Err(WalletError::History);
            }
            if trade.role == Role::ExternalContributor {
                self.swap_handoff(&trade.id)?
                    .ok_or(WalletError::RecoveryGuarded)?;
                expected
                    .get_mut(HANDOFF)
                    .unwrap()
                    .insert(key(HANDOFF, &trade.id));
            }
        }
        let external = self.engine.prefix(
            EXTERNAL_HISTORY,
            None,
            MAX_TRADES + 1,
            indexed_store::MAX_PAGE_BYTES,
        )?;
        if external.next.is_some() || external.rows.len() > MAX_TRADES {
            return Err(WalletError::Limit);
        }
        for (k, raw) in external.rows {
            let row: ExternalHistoryData = decode(&raw)?;
            if k != key(EXTERNAL_HISTORY, &row.trade) || !trades.contains(&row.trade) {
                return Err(WalletError::History);
            }
            row.check(&self.swap_trade(&row.trade)?)?;
        }
        let mut monitor_ids = BTreeSet::new();
        for prefix in [MONITOR, EXTERNAL_RECOVERY] {
            let rows =
                self.engine
                    .prefix(prefix, None, MAX_TRADES + 1, indexed_store::MAX_PAGE_BYTES)?;
            if rows.next.is_some() || rows.rows.len() > MAX_TRADES {
                return Err(WalletError::Limit);
            }
            for (k, raw) in rows.rows {
                if prefix == MONITOR {
                    let row: crate::swap_monitor::MonitorData = decode(&raw)?;
                    if k != key(prefix, &row.trade) || !trades.contains(&row.trade) {
                        return Err(WalletError::History);
                    }
                    let current = self
                        .swap_monitor_original(&row.trade)?
                        .ok_or(WalletError::History)?;
                    if !row.same_enrollment(&current) || !monitor_ids.insert(row.trade) {
                        return Err(WalletError::History);
                    }
                } else {
                    let row: ExternalRecoveryData = decode(&raw)?;
                    if k != key(prefix, &row.trade)
                        || !trades.contains(&row.trade)
                        || self.swap_external_recovery(&row.trade)?.as_ref() != Some(&row)
                    {
                        return Err(WalletError::History);
                    }
                }
            }
        }
        let state_prefix = CurrentIndexKey::new(MONITOR_STATE)?;
        let states = self.engine.prefix(
            state_prefix.as_bytes(),
            None,
            MAX_TRADES + 1,
            indexed_store::MAX_PAGE_BYTES,
        )?;
        if states.next.is_some() || states.rows.len() != monitor_ids.len() {
            return Err(WalletError::History);
        }
        for (k, raw) in states.rows {
            let row: crate::swap_monitor::MonitorData = decode(&raw)?;
            if k != current_key(MONITOR_STATE, &row.trade)?.as_bytes()
                || !monitor_ids.remove(&row.trade)
            {
                return Err(WalletError::History);
            }
            row.check(&self.swap_trade(&row.trade)?)?;
        }
        if !monitor_ids.is_empty() {
            return Err(WalletError::History);
        }
        let successors = self.engine.prefix(
            MONITOR_SUCCESSOR,
            None,
            MAX_TRADES + 1,
            indexed_store::MAX_PAGE_BYTES,
        )?;
        let successor_states = self.engine.prefix(
            CurrentIndexKey::new(MONITOR_SUCCESSOR_STATE)?.as_bytes(),
            None,
            MAX_TRADES + 1,
            indexed_store::MAX_PAGE_BYTES,
        )?;
        if successors.next.is_some()
            || successor_states.next.is_some()
            || successors.rows.len() > MAX_TRADES
            || successors.rows.len() != successor_states.rows.len()
        {
            return Err(WalletError::History);
        }
        let mut successor_ids = BTreeSet::new();
        for (k, raw) in successors.rows {
            let row: crate::swap_monitor::MonitorData = decode(&raw)?;
            if k != key(MONITOR_SUCCESSOR, &row.trade)
                || !trades.contains(&row.trade)
                || !successor_ids.insert(row.trade)
            {
                return Err(WalletError::History);
            }
            self.swap_monitor_successor(&row.trade)?
                .ok_or(WalletError::History)?;
        }
        for (k, raw) in successor_states.rows {
            let row: crate::swap_monitor::MonitorData = decode(&raw)?;
            if k != current_key(MONITOR_SUCCESSOR_STATE, &row.trade)?.as_bytes()
                || !successor_ids.remove(&row.trade)
            {
                return Err(WalletError::History);
            }
        }
        let facts = self.engine.prefix(
            PUBLIC_PREIMAGE,
            None,
            MAX_TRADES + 1,
            indexed_store::MAX_PAGE_BYTES,
        )?;
        if facts.next.is_some() || facts.rows.len() > MAX_TRADES {
            return Err(WalletError::History);
        }
        for (k, raw) in facts.rows {
            let fact: PublicPreimageData = decode(&raw)?;
            if k != key(PUBLIC_PREIMAGE, &fact.native_command)
                || !trades.contains(&fact.trade)
                || self.swap_public_preimage(&fact.native_command)?.as_ref() != Some(&fact)
            {
                return Err(WalletError::History);
            }
        }
        let completions = self.engine.prefix(
            MONITOR_COMPLETION,
            None,
            MAX_TRADES + 1,
            indexed_store::MAX_PAGE_BYTES,
        )?;
        let states = self.engine.prefix(
            CurrentIndexKey::new(MONITOR_COMPLETION_STATE)?.as_bytes(),
            None,
            MAX_TRADES + 1,
            indexed_store::MAX_PAGE_BYTES,
        )?;
        if completions.next.is_some()
            || states.next.is_some()
            || completions.rows.len() > MAX_TRADES
            || completions.rows.len() != states.rows.len()
        {
            return Err(WalletError::History);
        }
        let mut ids = BTreeSet::new();
        for (k, raw) in completions.rows {
            let row: crate::swap_monitor::MonitorData = decode(&raw)?;
            if k != key(MONITOR_COMPLETION, &row.trade)
                || !trades.contains(&row.trade)
                || !ids.insert(row.trade)
            {
                return Err(WalletError::History);
            }
            self.swap_monitor_completion(&row.trade)?
                .ok_or(WalletError::History)?;
        }
        for (k, raw) in states.rows {
            let row: crate::swap_monitor::MonitorData = decode(&raw)?;
            if k != current_key(MONITOR_COMPLETION_STATE, &row.trade)?.as_bytes()
                || !ids.remove(&row.trade)
            {
                return Err(WalletError::History);
            }
        }
        let funding =
            self.engine
                .prefix(FUNDING, None, MAX_TRADES + 1, indexed_store::MAX_PAGE_BYTES)?;
        if funding.next.is_some() || funding.rows.len() > MAX_TRADES {
            return Err(WalletError::Limit);
        }
        let mut funded_approvals = BTreeSet::new();
        let mut funded_trades = BTreeSet::new();
        for (k, raw) in funding.rows {
            let row: FundingData = decode(&raw)?;
            let trade = self.swap_trade(&row.trade)?;
            if row.command == [0; 32]
                || k != key(FUNDING, &row.command)
                || row.approval != trade.approval
                || trade.role != Role::NativeContributor
                || !funded_approvals.insert(row.approval)
                || !funded_trades.insert(row.trade)
            {
                return Err(WalletError::History);
            }
            if let Some(request) = self.pndr_send_request(&row.command)? {
                let plan = request.swap.as_ref().ok_or(WalletError::History)?;
                if plan.trade != row.trade || plan.branch()? != Branch::Funding {
                    return Err(WalletError::History);
                }
            }
        }
        for command in self.pndr_send_commands(256)? {
            let request = self
                .pndr_send_request(&command)?
                .ok_or(WalletError::Artifact)?;
            let Some(plan) = request.swap.as_ref() else {
                continue;
            };
            self.pndr_check_swap_workflow(&request)?;
            let intent = self.intent_data(&command)?;
            let trade = self.check_swap_plan(&intent, plan)?;
            if !trades.contains(&trade.id) || request.fee != plan.fee {
                return Err(WalletError::Artifact);
            }
            if plan.branch()? != Branch::Funding {
                let wanted = ConsumptionData {
                    command,
                    trade: trade.id,
                    consumption: trade.consumption,
                };
                let row_key = key(RESERVATION, &command);
                let row: ConsumptionData = self.required(&row_key)?;
                let lock_key = current_key(LOCK, &trade.consumption)?;
                let lock: ConsumptionData = self.required(lock_key.as_bytes())?;
                if row != wanted
                    || lock != wanted
                    || !expected
                        .get_mut(&lock_prefix)
                        .unwrap()
                        .insert(lock_key.as_bytes().to_vec())
                {
                    return Err(WalletError::RecoveryGuarded);
                }
                expected.get_mut(RESERVATION).unwrap().insert(row_key);
            }
            if self.swap_admission_exposed(command)? {
                expected
                    .get_mut(ADMISSION_EXPOSURE)
                    .unwrap()
                    .insert(key(ADMISSION_EXPOSURE, &command));
            }
            let exposure = self.optional::<ExposureData>(&key(EXPOSURE, &command))?;
            if let Some(exposure) = exposure {
                let preimage = plan.preimage.ok_or(WalletError::Artifact)?;
                if exposure
                    != (ExposureData {
                        admission: plan.admission,
                        native: plan.admission.map(|_| trade.native.clone()),
                        command,
                        trade: trade.id,
                        preimage_digest: Sha256::digest(preimage).into(),
                    })
                {
                    return Err(WalletError::History);
                }
                expected
                    .get_mut(EXPOSURE)
                    .unwrap()
                    .insert(key(EXPOSURE, &command));
            } else if plan.branch()? == Branch::Claim
                && (self.pndr_workflow_proof_dispatched(&command)?
                    || self.pndr_outbox(&command)?.is_some())
            {
                return Err(WalletError::RecoveryGuarded);
            }
            if let Some(outbox) = self.pndr_outbox(&command)? {
                let candidate = cec_nam::operation::Candidate::decode(&outbox.bytes)
                    .map_err(|_| WalletError::Artifact)?;
                plan.check_candidate(&trade, &intent, &candidate)?;
                if candidate.identity().map_err(|_| WalletError::Artifact)? != outbox.tx {
                    return Err(WalletError::Artifact);
                }
            }
        }
        for (prefix, wanted) in expected {
            let mut cursor = None;
            let mut actual = BTreeSet::new();
            loop {
                let page = self.engine.prefix(
                    &prefix,
                    cursor.as_ref(),
                    32,
                    indexed_store::MAX_PAGE_BYTES,
                )?;
                for (k, _) in page.rows {
                    if !actual.insert(k) {
                        return Err(WalletError::Artifact);
                    }
                }
                cursor = page.next;
                if cursor.is_none() {
                    break;
                }
            }
            if actual != wanted {
                return Err(WalletError::Artifact);
            }
        }
        self.audit_swap_retained_completions()?;
        Ok(())
    }
}

/// The whole monitor selector runs on one immutable selected DATA reader.
/// Current action authority and clocks remain the live backend's obligation.
pub(crate) fn swap_monitor_data(
    reader: crate::indexed_store::IndexedStore,
    context: &cec_abci::joint_head::Context,
    wallet: Id,
    trade: &Id,
) -> Result<Option<crate::swap_monitor::MonitorData>> {
    let mut data = crate::wallet_store::pndr_recovery::retained_projection_store(reader)?;
    data.check_workflow_audit_context(context)?;
    let row = data.swap_monitor_rows(trade)?;
    if row
        .as_ref()
        .and_then(|row| {
            row.effect_lease()
                .map(|row| &row.completion)
                .or_else(|| {
                    row.operational_completion
                        .as_ref()
                        .map(|row| &row.completion)
                })
                .or(row.retained_completion.as_ref())
                .or(row.recovery_completion.as_ref())
        })
        .is_some_and(|grant| grant.authority.wallet != wallet)
    {
        return Err(WalletError::History);
    }
    Ok(row)
}

/// A prospective projection is immutable DATA; its live use separately checks
/// current authority, history, clocks, reservations and service admission.
pub(crate) fn swap_claim_recovery_projection_data(
    reader: crate::indexed_store::IndexedStore,
    context: &cec_abci::joint_head::Context,
    wallet: Id,
    trade: Id,
    prior: Id,
    completion: &crate::swap_monitor::CompletionGrant,
) -> Result<crate::swap_monitor::MonitorData> {
    let mut data = crate::wallet_store::pndr_recovery::retained_projection_store(reader)?;
    data.check_workflow_audit_context(context)?;
    if completion.authority.wallet != wallet {
        return Err(WalletError::History);
    }
    data.swap_claim_recovery_projection_rows(trade, prior, completion)
}

/// Complete finite swap closure DATA audit, including orphan rows. This reader
/// cannot acquire a writer, contact providers or authorize an effect.
pub(crate) fn audit_swap_owner_data(
    reader: crate::indexed_store::IndexedStore,
    context: &cec_abci::joint_head::Context,
) -> Result<()> {
    let mut data = crate::wallet_store::pndr_recovery::retained_projection_store(reader)?;
    data.check_workflow_audit_context(context)?;
    data.audit_swap_owner_rows()
}

#[cfg(test)]
#[path = "swap_owner_store_tests.rs"]
mod tests;
