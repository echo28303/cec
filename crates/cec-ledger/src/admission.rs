//! Exact committed first-reservation permission. Decoding is DATA; only the
//! common evaluator and normal authenticated checkpoint activation install it.
use crate::{Id, Ledger, LedgerError, Result, state_view::StateView};
use cec_core::wire::{Reader, put_bytes};
use cec_nam::operation::{AdmissionPolicy, Candidate};

const TAG: &[u8; 8] = b"CECADM01";

/// This is an entry/index identity, never a second payment or spending authority.
pub fn identity(candidate: &Candidate) -> Result<Id> {
    if !matches!(candidate.body.admission, AdmissionPolicy::ThroughHeight(_)) {
        return Err(LedgerError::UnsupportedKind);
    }
    Ok(cec_nam::digest(
        b"NAM/committed-reservation-permission/v1",
        &[&candidate.identity().map_err(LedgerError::Nam)?],
    ))
}

/// Exact framed native checkpoint entry. Submission/Stage is not commitment.
pub fn encode(candidate: &[u8]) -> Result<Vec<u8>> {
    let parsed = Candidate::decode(candidate).map_err(LedgerError::Nam)?;
    identity(&parsed)?;
    let mut body = TAG.to_vec();
    put_bytes(&mut body, candidate)?;
    let mut entry = Vec::new();
    put_bytes(&mut entry, &body)?;
    Ok(entry)
}

/// Recognize the distinct entry grammar; this alone grants no permission.
pub fn is_body(body: &[u8]) -> bool {
    body.starts_with(TAG)
}

/// Decode canonical candidate DATA. Only authenticated native commitment can
/// install the corresponding permission in staking state.
pub fn decode_body(body: &[u8]) -> Result<&[u8]> {
    let mut r = Reader::new(body, cec_nam::operation::MAX_CANDIDATE + 12)?;
    if r.take(TAG.len())? != TAG {
        return Err(LedgerError::UnsupportedKind);
    }
    let bytes = r.bytes(cec_nam::operation::MAX_CANDIDATE)?;
    r.finish()?;
    let parsed = Candidate::decode(bytes).map_err(LedgerError::Nam)?;
    identity(&parsed)?;
    Ok(bytes)
}

/// Read the exact permission from the selected validated committed state. This
/// check deliberately ignores today's height once the original was admitted.
pub(crate) fn admitted<V: StateView>(
    view: &mut V,
    descriptor: &crate::NetworkDescriptor,
    candidate: &Candidate,
) -> Result<bool> {
    descriptor.check_payment_kind(candidate)?;
    let AdmissionPolicy::ThroughHeight(deadline) = candidate.body.admission else {
        return Ok(true);
    };
    let staking = view.staking().ok_or(LedgerError::Height)?;
    let tx = candidate.identity().map_err(LedgerError::Nam)?;
    let Some(height) = staking
        .admission_permission(&tx)
        .map_err(LedgerError::Staking)?
    else {
        return Ok(false);
    };
    if height == 0 || height > deadline || height > view.summary().height {
        return Err(LedgerError::PublicStateCorrupt);
    }
    // A proposal overlay cannot supply a committed native context. These facts
    // originate in the same authenticated native activation as the index row.
    staking
        .committed_native_context(height)
        .map_err(LedgerError::Staking)?;
    if view.native_context_identity().is_none() {
        return Err(LedgerError::Height);
    }
    Ok(true)
}

impl Ledger {
    /// Advisory reader for the normal collector. The serialized writer repeats
    /// the decisive check after native proof and current-context validation.
    pub fn reservation_admitted(&self, raw: &[u8]) -> Result<bool> {
        let candidate = Candidate::decode(raw).map_err(LedgerError::Nam)?;
        let mut view = crate::state_view::MemoryView { ledger: self };
        admitted(&mut view, self.descriptor(), &candidate)
    }

    pub fn require_reservation_admission(&self, candidate: &Candidate) -> Result<()> {
        let mut view = crate::state_view::MemoryView { ledger: self };
        if admitted(&mut view, self.descriptor(), candidate)? {
            return Ok(());
        }
        let AdmissionPolicy::ThroughHeight(deadline) = candidate.body.admission else {
            return Err(LedgerError::UnsupportedKind);
        };
        if self.height() >= deadline {
            Err(LedgerError::AdmissionExpired)
        } else {
            Err(LedgerError::AdmissionRequired)
        }
    }
}
