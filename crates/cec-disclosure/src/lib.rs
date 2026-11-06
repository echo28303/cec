//! Selected private note fields bound to one syntactic NAM Transfer candidate.
//!
//! Success is only [`OpeningMatchesCandidate`]: no monetary proof, acceptance,
//! finality, owner control, spent status, coverage or source legitimacy is checked.
//! See `docs/disclosure/CONTRACT.md` for the wire format and trust boundary.

use cec_nam::{
    Id,
    note::{OPENING_LEN, Opening},
    operation::{Candidate, Context, Kind},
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
}

impl OpeningMatchesCandidate {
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
/// valid Transfer candidate. `expected_context` must be supplied independently
/// by the caller, never inferred from the disclosure being checked.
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
    if candidate.body.kind != Kind::Transfer {
        return Err(DisclosureError::UnsupportedKind);
    }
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
    Ok(OpeningMatchesCandidate { disclosure })
}
