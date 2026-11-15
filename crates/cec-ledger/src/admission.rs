//! Exact committed first-reservation permission. Decoding is DATA; only the
//! common evaluator and normal authenticated checkpoint activation install it.
use crate::{Id, Ledger, LedgerError, Result, state_view::StateView};
use cec_core::wire::{Reader, put_bytes};
use cec_nam::operation::{AdmissionPolicy, Candidate};

const TAG: &[u8; 8] = b"CECADM01";
const CONDITIONAL_TAG: &[u8; 8] = b"CECADM02";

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
    if matches!(
        parsed.body.kind,
        cec_nam::operation::Kind::FeeContribution { .. }
    ) {
        return Err(LedgerError::UnsupportedKind);
    }
    let mut body = TAG.to_vec();
    put_bytes(&mut body, candidate)?;
    let mut entry = Vec::new();
    put_bytes(&mut entry, &body)?;
    Ok(entry)
}

/// Contextual finite-contribution admission. These bounded public bytes are
/// DATA until the ordinary native evaluator authenticates the entire join.
/// No conditional certificate (and therefore no prior conditional duty) is needed.
pub fn encode_conditional(candidate: &[u8], target: &[u8], reserve: &[u8]) -> Result<Vec<u8>> {
    let parsed = Candidate::decode(candidate).map_err(LedgerError::Nam)?;
    identity(&parsed)?;
    if !matches!(
        parsed.body.kind,
        cec_nam::operation::Kind::FeeContribution { .. }
    ) {
        return Err(LedgerError::UnsupportedKind);
    }
    Candidate::decode(target).map_err(LedgerError::Nam)?;
    if reserve.is_empty() || reserve.len() > cec_core::conditional::MAX_CERTIFICATE_BYTES {
        return Err(LedgerError::Capacity);
    }
    let mut body = CONDITIONAL_TAG.to_vec();
    put_bytes(&mut body, candidate)?;
    put_bytes(&mut body, target)?;
    put_bytes(&mut body, reserve)?;
    let mut entry = Vec::new();
    put_bytes(&mut entry, &body)?;
    Ok(entry)
}

/// Recognize the distinct entry grammar; this alone grants no permission.
pub fn is_body(body: &[u8]) -> bool {
    body.starts_with(TAG) || body.starts_with(CONDITIONAL_TAG)
}

/// Decode canonical candidate DATA from either supported admission envelope.
pub fn decode_body(body: &[u8]) -> Result<&[u8]> {
    Ok(decode_context(body)?.0)
}

/// The optional target and full Reserve are authenticated by the native
/// evaluator, never by decoding or by a caller-supplied eligibility flag.
pub fn decode_context(body: &[u8]) -> Result<(&[u8], Option<(&[u8], &[u8])>)> {
    let limit =
        2 * cec_nam::operation::MAX_CANDIDATE + cec_core::conditional::MAX_CERTIFICATE_BYTES + 20;
    let mut r = Reader::new(body, limit)?;
    let tag = r.take(TAG.len())?;
    let contextual = tag == CONDITIONAL_TAG;
    if tag != TAG && !contextual {
        return Err(LedgerError::UnsupportedKind);
    }
    let bytes = r.bytes(cec_nam::operation::MAX_CANDIDATE)?;
    let parsed = Candidate::decode(bytes).map_err(LedgerError::Nam)?;
    identity(&parsed)?;
    if contextual
        != matches!(
            parsed.body.kind,
            cec_nam::operation::Kind::FeeContribution { .. }
        )
    {
        return Err(LedgerError::UnsupportedKind);
    }
    let context = if contextual {
        let target = r.bytes(cec_nam::operation::MAX_CANDIDATE)?;
        Candidate::decode(target).map_err(LedgerError::Nam)?;
        let reserve = r.bytes(cec_core::conditional::MAX_CERTIFICATE_BYTES)?;
        if reserve.is_empty() {
            return Err(LedgerError::UnsupportedKind);
        }
        Some((target, reserve))
    } else {
        None
    };
    r.finish()?;
    Ok((bytes, context))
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

#[cfg(test)]
mod tests {
    use super::*;
    use cec_nam::{
        note::FieldBytes,
        operation::{Body, Context, Kind},
    };

    fn candidate(kind: Kind, policy: AdmissionPolicy) -> Vec<u8> {
        let field = |n: u8| {
            let mut b = [0; 32];
            b[0] = n;
            FieldBytes::new(b).unwrap()
        };
        Candidate {
            body: Body {
                context: Context {
                    bootstrap: [1; 32],
                    genesis: [2; 32],
                    proof: [3; 32],
                    policy: [4; 32],
                },
                root: field(1),
                nullifiers: vec![field(2)],
                outputs: vec![field(3)],
                fee: 1,
                admission: policy,
                kind,
            },
            // DATA only: this test establishes envelope separation, not proof validity.
            proof: vec![1],
            signature: None,
        }
        .encode()
        .unwrap()
    }

    #[test]
    fn conditional_marker_requires_explicit_complete_context_and_finite_policy() {
        let target = candidate(Kind::Transfer, AdmissionPolicy::NoExpiration);
        let kind = Kind::FeeContribution {
            target: [5; 32],
            exclusion: [6; 32],
        };
        let payment = candidate(kind.clone(), AdmissionPolicy::ThroughHeight(7));
        assert!(encode(&payment).is_err());
        assert!(encode_conditional(&payment, &target, &[]).is_err());
        assert!(
            encode_conditional(
                &candidate(kind, AdmissionPolicy::NoExpiration),
                &target,
                &[1]
            )
            .is_err()
        );
        let entry = encode_conditional(&payment, &target, &[1]).unwrap();
        let mut outer = Reader::new(&entry, entry.len()).unwrap();
        let body = outer.bytes(entry.len()).unwrap();
        outer.finish().unwrap();
        let (decoded, context) = decode_context(body).unwrap();
        assert_eq!(decoded, payment);
        assert_eq!(context, Some((target.as_slice(), &[1][..])));
        assert_eq!(decode_body(body).unwrap(), payment);
        let mut stripped = TAG.to_vec();
        put_bytes(&mut stripped, &payment).unwrap();
        assert!(decode_body(&stripped).is_err());
        assert!(decode_body(&body[..body.len() - 1]).is_err());
        let mut extended = body.to_vec();
        extended.push(0);
        assert!(decode_body(&extended).is_err());
    }
}
