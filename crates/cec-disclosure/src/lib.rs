//! Selected private note fields bound to one ordinary NAM output.
//!
//! [`check_candidate`] provides only syntactic association. [`verify_receipt`]
//! additionally requires independently selected initialization and authenticated
//! native replay, including the signed successor of the selected execution cut.
//! The separate [`control`] proof and [`verify_control`] compose owner knowledge
//! and explicitly optional nullifier-bound spent status at that same cut.
//! See `docs/disclosure/CONTRACT.md` for the wire format and trust boundary.

#[cfg(target_os = "linux")]
pub mod account_observer;
#[cfg(target_os = "linux")]
pub mod account_reader;
pub mod account_reader_wire;
#[cfg(target_os = "linux")]
pub mod account_view;
pub mod account_view_wire;
#[cfg(target_os = "linux")]
pub mod bounded_worker;
mod composed;
pub mod control;
pub mod grant;
#[cfg(target_os = "linux")]
pub mod observation_cache;
pub mod snapshot;
pub use composed::{
    AuthenticatedControl, AuthenticatedLaterSpent, ControlVerificationError, LaterObservationError,
    SpentStatus, observe_later_spent, verify_control,
};

use cec_abci::{genesis::ApplicationGenesis, observer::VerifiedReplay};
use cec_core::wire::Context as LedgerContext;
use cec_nam::{
    Id,
    note::{OPENING_LEN, Opening},
    operation::{Candidate, Context, Kind},
    swap::{Branch, Statement as SwapStatement},
};
use zeroize::Zeroizing;

const TAG: &[u8; 8] = b"CECVSP01";
const OPENING_OFFSET: usize = TAG.len() + 4 * 32 + 32 + 2;
pub const SELECTED_OUTPUT_DISCLOSURE_V1_LEN: usize = OPENING_OFFSET + OPENING_LEN;

/// Untrusted selected-output data. Contains private opening fields.
///
/// Encoding validates the opening, but only [`check_candidate`] binds it to a
/// candidate. No Debug/Display/serde implementation exposes private fields.
#[derive(Clone, PartialEq, Eq)]
pub struct SelectedOutputDisclosureV1 {
    pub context: Context,
    pub transaction: Id,
    pub output_index: u16,
    pub opening: Opening,
}

impl SelectedOutputDisclosureV1 {
    /// Explicit private disclosure export. Both inner and outer buffers zeroize
    /// on drop; callers remain responsible for borrowed inputs and any copies.
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, DisclosureError> {
        let opening = self
            .opening
            .encode()
            .map_err(|_| DisclosureError::InvalidOpening)?;
        let mut bytes = Zeroizing::new(Vec::with_capacity(SELECTED_OUTPUT_DISCLOSURE_V1_LEN));
        bytes.extend_from_slice(TAG);
        bytes.extend(self.context.bootstrap);
        bytes.extend(self.context.genesis);
        bytes.extend(self.context.proof);
        bytes.extend(self.context.policy);
        bytes.extend(self.transaction);
        bytes.extend(self.output_index.to_le_bytes());
        bytes.extend_from_slice(&opening);
        Ok(bytes)
    }

    /// Exact current format only; no fallback, conversion or trailing bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, DisclosureError> {
        if bytes.len() != SELECTED_OUTPUT_DISCLOSURE_V1_LEN || !bytes.starts_with(TAG) {
            return Err(DisclosureError::InvalidEncoding);
        }
        let id = |offset: usize| {
            bytes[offset..offset + 32]
                .try_into()
                .map_err(|_| DisclosureError::InvalidEncoding)
        };
        Ok(Self {
            context: Context {
                bootstrap: id(8)?,
                genesis: id(40)?,
                proof: id(72)?,
                policy: id(104)?,
            },
            transaction: id(136)?,
            output_index: u16::from_le_bytes(
                bytes[168..OPENING_OFFSET]
                    .try_into()
                    .map_err(|_| DisclosureError::InvalidEncoding)?,
            ),
            opening: Opening::decode(&bytes[OPENING_OFFSET..])
                .map_err(|_| DisclosureError::InvalidOpening)?,
        })
    }
}

/// Bounded refusal classes; errors never carry input bytes or private fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DisclosureError {
    InvalidEncoding,
    InvalidOpening,
    InvalidCandidate,
    UnsupportedKind,
    ContextMismatch,
    TransactionMismatch,
    OutputIndex,
    CommitmentMismatch,
}

impl std::fmt::Display for DisclosureError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "DISCLOSURE_{self:?}")
    }
}

impl std::error::Error for DisclosureError {}

/// Descriptive origin derived from canonical candidate bytes, never serialized
/// as verification authority. Serde encodes metadata DATA only: verifiers always
/// derive origin again from candidate bytes. Swap origins support selected receipts only.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReceiptOrigin {
    Transfer,
    SwapClaim,
    SwapRefund,
}
impl ReceiptOrigin {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Transfer => "transfer",
            Self::SwapClaim => "swap_claim",
            Self::SwapRefund => "swap_refund",
        }
    }
    /// Stronger disclosure modes retain their original Transfer-only contract.
    pub fn require_transfer(self) -> Result<(), DisclosureError> {
        if self == Self::Transfer {
            Ok(())
        } else {
            Err(DisclosureError::UnsupportedKind)
        }
    }
}

/// Classify the selected ordinary output of a canonical candidate. This does
/// not verify opaque monetary proof bytes or independently bind native context.
/// Body validation uses the maintained Swap decoder and exact body projection,
/// including statement version, NAM context, nullifiers and output order.
pub fn receipt_origin(
    candidate: &Candidate,
    output_index: u16,
) -> Result<ReceiptOrigin, DisclosureError> {
    candidate
        .body
        .validate()
        .map_err(|_| DisclosureError::InvalidCandidate)?;
    let origin = match &candidate.body.kind {
        Kind::Transfer => ReceiptOrigin::Transfer,
        Kind::Swap { statement } => {
            let statement =
                SwapStatement::decode(statement).map_err(|_| DisclosureError::InvalidCandidate)?;
            let origin = match statement.branch {
                Branch::Claim => ReceiptOrigin::SwapClaim,
                Branch::Refund => ReceiptOrigin::SwapRefund,
                Branch::Funding => return Err(DisclosureError::UnsupportedKind),
            };
            if output_index != 0 {
                return Err(DisclosureError::OutputIndex);
            }
            origin
        }
        _ => return Err(DisclosureError::UnsupportedKind),
    };
    candidate
        .body
        .outputs
        .get(usize::from(output_index))
        .ok_or(DisclosureError::OutputIndex)?;
    Ok(origin)
}

/// The selected opening matches an exact candidate output under the caller's
/// expected context. The owned record is immutable through this result and its
/// transaction ID binds the canonical candidate bytes used by the check.
///
/// Monetary-proof validity, acceptance/finality, owner control, spent status,
/// coverage and source legitimacy remain unchecked. This is neither a checked
/// payment nor authenticated history. A fabricated matching pair can pass.
///
/// Callers cannot construct success from an unchecked record:
/// ```compile_fail
/// use cec_disclosure::{OpeningMatchesCandidate, SelectedOutputDisclosureV1};
/// fn forge(disclosure: SelectedOutputDisclosureV1) -> OpeningMatchesCandidate {
///     OpeningMatchesCandidate { disclosure }
/// }
/// ```
pub struct OpeningMatchesCandidate {
    disclosure: SelectedOutputDisclosureV1,
    origin: ReceiptOrigin,
}

impl OpeningMatchesCandidate {
    pub fn origin(&self) -> ReceiptOrigin {
        self.origin
    }
    /// The exact checked binding, including its private opening. No mutable
    /// access is provided; mutating a cloned record cannot change this result.
    /// ```compile_fail
    /// use cec_disclosure::OpeningMatchesCandidate;
    /// fn alter(checked: &mut OpeningMatchesCandidate) {
    ///     checked.disclosure().opening.amount = 123;
    /// }
    /// ```
    pub fn disclosure(&self) -> &SelectedOutputDisclosureV1 {
        &self.disclosure
    }
}

/// Bind one disclosed opening to the actual indexed output of a syntactically
/// valid Transfer or native Swap Claim/Refund payout candidate. The caller must
/// independently supply `expected_context`, never infer it from this disclosure.
///
/// Candidate proof bytes are opaque here. Success establishes only association,
/// even for a coherent candidate that has never had a valid monetary proof.
pub fn check_candidate(
    disclosure_bytes: &[u8],
    candidate_bytes: &[u8],
    expected_context: &Context,
) -> Result<OpeningMatchesCandidate, DisclosureError> {
    let disclosure = SelectedOutputDisclosureV1::decode(disclosure_bytes)?;
    let candidate =
        Candidate::decode(candidate_bytes).map_err(|_| DisclosureError::InvalidCandidate)?;
    let origin = receipt_origin(&candidate, disclosure.output_index)?;
    if disclosure.context != *expected_context || candidate.body.context != *expected_context {
        return Err(DisclosureError::ContextMismatch);
    }
    if candidate
        .identity()
        .map_err(|_| DisclosureError::InvalidCandidate)?
        != disclosure.transaction
    {
        return Err(DisclosureError::TransactionMismatch);
    }
    let output = candidate
        .body
        .outputs
        .get(usize::from(disclosure.output_index))
        .ok_or(DisclosureError::OutputIndex)?;
    if disclosure
        .opening
        .commitment()
        .map_err(|_| DisclosureError::InvalidOpening)?
        != *output
    {
        return Err(DisclosureError::CommitmentMismatch);
    }
    Ok(OpeningMatchesCandidate { disclosure, origin })
}

/// Bounded receipt refusals. No variant carries private fields or input bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReceiptError {
    Association(DisclosureError),
    HistoryMismatch,
    /// Absent from this supplied replay, not necessarily every history.
    MissingTransaction,
    /// Replay the signed successor before claiming this execution cut.
    SuccessorRequired,
    MonetaryEvidenceRequired,
    InconsistentLocation,
    Arithmetic,
}

impl std::fmt::Display for ReceiptError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "RECEIPT_{self:?}")
    }
}

impl std::error::Error for ReceiptError {}

/// An exact selected output accepted in the independently selected history
/// through `cut_height`, whose application state is covered by the authenticated
/// native successor at `anchor_height`.
///
/// This owns the checked opening and immutable location/anchor binding. It has
/// no unchecked constructor, deserializer, mutable access or private Debug dump.
/// It does not establish identity, ownership, unspent status, spendability,
/// balances, completeness, source legitimacy or freshness after the cut.
///
/// Neither an S01 result nor a raw ledger can manufacture this result:
/// ```compile_fail
/// use cec_disclosure::{AuthenticatedReceipt, OpeningMatchesCandidate};
/// fn forge(checked: OpeningMatchesCandidate) -> AuthenticatedReceipt {
///     AuthenticatedReceipt {
///         checked, commitment: [0; 32], committed_height: 1,
///         transaction_index: 0, position: 0, included_block_hash: [0; 32],
///         cut_height: 1, cut_state_hash: [0; 32], anchor_height: 2,
///         anchor_block_hash: [0; 32], engine_genesis_sha256: [0; 32],
///         context: cec_core::wire::Context {
///             network: [0; 32], config: [0; 32], profile: [0; 32],
///         },
///     }
/// }
/// ```
pub struct AuthenticatedReceipt {
    checked: OpeningMatchesCandidate,
    commitment: Id,
    committed_height: u64,
    transaction_index: u32,
    position: u64,
    included_block_hash: Id,
    cut_height: u64,
    cut_state_hash: Id,
    anchor_height: u64,
    anchor_block_hash: Id,
    engine_genesis_sha256: Id,
    context: LedgerContext,
}

impl AuthenticatedReceipt {
    pub fn origin(&self) -> ReceiptOrigin {
        self.checked.origin()
    }
    /// The exact checked opening and NAM binding, containing private note data.
    /// ```compile_fail
    /// use cec_disclosure::AuthenticatedReceipt;
    /// fn alter(receipt: &mut AuthenticatedReceipt) {
    ///     receipt.disclosure().opening.amount = 123;
    /// }
    /// ```
    pub fn disclosure(&self) -> &SelectedOutputDisclosureV1 {
        self.checked.disclosure()
    }
    pub fn commitment(&self) -> Id {
        self.commitment
    }
    pub fn committed_height(&self) -> u64 {
        self.committed_height
    }
    pub fn transaction_index(&self) -> u32 {
        self.transaction_index
    }
    pub fn position(&self) -> u64 {
        self.position
    }
    pub fn included_block_hash(&self) -> Id {
        self.included_block_hash
    }
    pub fn cut_height(&self) -> u64 {
        self.cut_height
    }
    pub fn cut_state_hash(&self) -> Id {
        self.cut_state_hash
    }
    pub fn anchor_height(&self) -> u64 {
        self.anchor_height
    }
    pub fn anchor_block_hash(&self) -> Id {
        self.anchor_block_hash
    }
    pub fn engine_genesis_sha256(&self) -> Id {
        self.engine_genesis_sha256
    }
    /// Core network/configuration/profile context, distinct from the NAM context
    /// retained in [`Self::disclosure`].
    pub fn context(&self) -> LedgerContext {
        self.context
    }
}

/// Verify one disclosure against exact monetary-checked committed bytes in an
/// opaque full replay. `expected` must be loaded through production
/// `ApplicationGenesis::load_nam` (or its maintained equivalent), using pins
/// selected independently of the exporter. The replay must also have passed
/// production native authentication under independently selected helper pins.
///
/// With replay height R, this requires R >= 2 and transaction height h <= F =
/// R - 1. The returned cut hash comes from the replay's evidence at F, never its
/// post-R ledger hash. No proof is reverified here: the replay retains the
/// inseparable monetary verification for these exact bytes.
///
/// A raw ledger or caller-supplied public block evidence is not authority:
/// ```compile_fail
/// use cec_abci::{genesis::ApplicationGenesis, observer::BlockEvidence};
/// use cec_disclosure::verify_receipt;
/// fn appoint(bytes: &[u8], block: &BlockEvidence, expected: &ApplicationGenesis) {
///     let _ = verify_receipt(bytes, block, expected);
/// }
/// ```
pub fn verify_receipt(
    disclosure_bytes: &[u8],
    replay: &VerifiedReplay,
    expected: &ApplicationGenesis,
) -> Result<AuthenticatedReceipt, ReceiptError> {
    let disclosed =
        SelectedOutputDisclosureV1::decode(disclosure_bytes).map_err(ReceiptError::Association)?;
    let ledger = replay.ledger();
    let expected_ledger = expected.ledger();
    let expected_nam = expected_ledger.descriptor().nam_context();
    if replay.engine_genesis_sha256() != expected.engine_sha256()
        || replay.genesis_state_hash() != expected_ledger.state_hash()
        || ledger.context() != expected_ledger.context()
        || ledger.genesis_hash() != expected_ledger.genesis_hash()
        || ledger.descriptor().nam_context() != expected_nam
    {
        return Err(ReceiptError::HistoryMismatch);
    }

    let anchor_height = ledger.height();
    if anchor_height < 2 {
        return Err(ReceiptError::SuccessorRequired);
    }
    let cut_height = anchor_height
        .checked_sub(1)
        .ok_or(ReceiptError::Arithmetic)?;
    // These rows are authoritative only because they are borrowed from the
    // opaque replay, not from a caller-provided/deserialized BlockEvidence.
    let at_height = |height: u64| {
        let index = height.checked_sub(1).ok_or(ReceiptError::Arithmetic)?;
        let index = usize::try_from(index).map_err(|_| ReceiptError::Arithmetic)?;
        replay
            .blocks()
            .get(index)
            .filter(|block| block.height == height)
            .ok_or(ReceiptError::InconsistentLocation)
    };
    let cut = at_height(cut_height)?;
    let anchor = at_height(anchor_height)?;
    if anchor.block_hash != replay.native_tip() {
        return Err(ReceiptError::InconsistentLocation);
    }

    let committed = ledger
        .committed_payments()
        .iter()
        .find(|committed| committed.payment().tx_id() == &disclosed.transaction)
        .ok_or(ReceiptError::MissingTransaction)?;
    let payment = committed.payment();
    let monetary = payment
        .nam()
        .ok_or(ReceiptError::MonetaryEvidenceRequired)?;
    let checked = check_candidate(disclosure_bytes, payment.bytes(), expected_nam)
        .map_err(ReceiptError::Association)?;
    if monetary.identity() != disclosed.transaction || monetary.bytes() != payment.bytes() {
        return Err(ReceiptError::InconsistentLocation);
    }
    // The NAM context and canonical statement projection were checked above.
    // Bind Swap's separate complete native context to independent initialization;
    // association alone deliberately cannot establish this external trust.
    if checked.origin() != ReceiptOrigin::Transfer {
        let Kind::Swap { statement } = &monetary.body().kind else {
            return Err(ReceiptError::InconsistentLocation);
        };
        let statement = SwapStatement::decode(statement)
            .map_err(|_| ReceiptError::Association(DisclosureError::InvalidCandidate))?;
        let native = expected_ledger
            .descriptor()
            .swap_native_bindings()
            .map_err(|_| ReceiptError::HistoryMismatch)?;
        if statement.native_bindings != native {
            return Err(ReceiptError::HistoryMismatch);
        }
    }
    let committed_height = committed.height();
    if committed_height == 0
        || ledger.applied().get(&disclosed.transaction)
            != Some(&(committed_height, committed.index()))
    {
        return Err(ReceiptError::InconsistentLocation);
    }
    if committed_height > cut_height {
        return Err(ReceiptError::SuccessorRequired);
    }
    let included = at_height(committed_height)?;
    let output_index = usize::from(disclosed.output_index);
    let commitment = *payment
        .commitments()
        .get(output_index)
        .ok_or(ReceiptError::InconsistentLocation)?;
    let position = committed
        .first_position()
        .checked_add(u64::from(disclosed.output_index))
        .ok_or(ReceiptError::Arithmetic)?;
    let position_index = usize::try_from(position).map_err(|_| ReceiptError::Arithmetic)?;
    if monetary
        .body()
        .outputs
        .get(output_index)
        .map(|output| output.bytes())
        != Some(commitment)
        || ledger.commitments().get(position_index) != Some(&commitment)
    {
        return Err(ReceiptError::InconsistentLocation);
    }

    Ok(AuthenticatedReceipt {
        checked,
        commitment,
        committed_height,
        transaction_index: committed.index(),
        position,
        included_block_hash: included.block_hash,
        cut_height,
        cut_state_hash: cut.state_hash,
        anchor_height,
        anchor_block_hash: anchor.block_hash,
        engine_genesis_sha256: replay.engine_genesis_sha256(),
        context: ledger.context(),
    })
}

/// Receipt verification for consumers whose qualified origin contract remains
/// Transfer-only (control, fixed snapshots/grants and reusable account views).
/// The same production replay owns validity; this adds only the mode boundary.
pub fn verify_transfer_receipt(
    disclosure_bytes: &[u8],
    replay: &VerifiedReplay,
    expected: &ApplicationGenesis,
) -> Result<AuthenticatedReceipt, ReceiptError> {
    let receipt = verify_receipt(disclosure_bytes, replay, expected)?;
    receipt
        .origin()
        .require_transfer()
        .map_err(ReceiptError::Association)?;
    Ok(receipt)
}
