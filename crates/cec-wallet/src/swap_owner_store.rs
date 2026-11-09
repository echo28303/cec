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
const EXPOSURE: &[u8] = b"p/swap-exposure/";
const EXTERNAL_HISTORY: &[u8] = b"p/swap-external-history/";
const BITCOIN_APPROVAL: &[u8] = b"p/swap-bitcoin-approval/";
const BITCOIN_RESERVATION: &[u8] = b"p/swap-bitcoin-reservation/";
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
        if self.schema != "cec-swap-owner-approval-v1"
            || self.owner != owner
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
            schema: "cec-swap-owner-trade-v1".into(),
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
            schema: "cec-swap-owner-approval-v1".into(),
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
        if self.schema != "cec-swap-owner-trade-v1" || self.owner != owner || &self.native != actual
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
                    .body(escrow.intent().context.clone())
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
                .body(intent.context.clone())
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
    pub signer_key_path: std::path::PathBuf,
    pub directory: std::path::PathBuf,
    pub keyring: std::path::PathBuf,
}
impl ExternalHistoryData {
    fn check(&self, trade: &TradeData) -> Result<()> {
        let parent = self.directory.parent().ok_or(WalletError::History)?;
        let owner = parent.parent().ok_or(WalletError::History)?;
        if self.schema != "cec-swap-external-history-dependency-v1"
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
            || self.selection_path != owner.join("swap-external-selection.json")
            || self.signer_key_path != owner.join("swap-external-key")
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

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct FundingData {
    command: Id,
    approval: Id,
    trade: Id,
}
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct ConsumptionData {
    command: Id,
    trade: Id,
    consumption: Id,
}
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct ExposureData {
    command: Id,
    trade: Id,
    preimage_digest: Id,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct BitcoinApprovalData {
    approval: Id,
    owner: Id,
    selection: Id,
    scopes: Vec<Id>,
}
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct BitcoinReservationData {
    approval: Id,
    owner: Id,
    scope: Id,
}

impl WalletStore {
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
                return Err(WalletError::History);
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
        self.check_native_writable()?;
        if command == [0; 32]
            || approval.role != Role::NativeContributor
            || self.swap_approval(&approval.id)? != *approval
        {
            return Err(WalletError::Request);
        }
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
        let rows =
            self.engine
                .prefix(FUNDING, None, MAX_TRADES + 1, indexed_store::MAX_PAGE_BYTES)?;
        if rows.next.is_some() || rows.rows.len() >= MAX_TRADES {
            return Err(WalletError::Limit);
        }
        for (_, raw) in rows.rows {
            let previous: FundingData = decode(&raw)?;
            if previous.approval == approval.id {
                return Err(WalletError::RecoveryGuarded);
            }
        }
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
        let mut batch = self.batch();
        batch.retained(key(TRADE, &trade.id), &trade)?;
        batch.retained(
            key(FUNDING, &command),
            &FundingData {
                command,
                approval: approval.id,
                trade: trade.id,
            },
        )?;
        self.commit(batch)?;
        Ok(trade)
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
        if row
            != (BitcoinApprovalData {
                approval: approval.id,
                owner: approval.owner,
                selection,
                scopes: scopes.to_vec(),
            })
        {
            return Err(WalletError::RecoveryGuarded);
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
        if plan.schema != "cec-swap-owner-plan-v1"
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
        let mut expected: BTreeMap<Vec<u8>, BTreeSet<Vec<u8>>> = BTreeMap::new();
        for p in [RESERVATION, EXPOSURE, HANDOFF] {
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
            let exposure = self.optional::<ExposureData>(&key(EXPOSURE, &command))?;
            if let Some(exposure) = exposure {
                let preimage = plan.preimage.ok_or(WalletError::Artifact)?;
                if exposure
                    != (ExposureData {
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
        Ok(())
    }
}

#[cfg(test)]
#[path = "swap_owner_store_tests.rs"]
mod tests;
