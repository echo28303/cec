//! Prospective S23 original transport carrier, using the existing owner packet
//! primitive and its unchanged 32 KiB plaintext limit. This local authority
//! material never goes to Tor, a gateway or a provider service. Opening it grants
//! no native writer, payment, quota or contact authority; consumers independently
//! parse and authenticate the exact typed bootstrap payload.
use crate::authority_vault::{Enrollment, Error, Result, Route, SoftwareBackend};
use zeroize::Zeroizing;

pub const PAYLOAD_TAG: &[u8] = b"PNDRS23B\x01";
pub const RECIPIENT_PAYLOAD_TAG: &[u8] = b"PNDRS23R\x01";
fn typed_payload(payload: &[u8]) -> bool {
    payload.starts_with(PAYLOAD_TAG) || payload.starts_with(RECIPIENT_PAYLOAD_TAG)
}
const ENVELOPE_TAG: &[u8] = b"PNDRS23K\x01";
const PLAIN_TAG: &[u8] = b"PNDRS23O\x01";
pub const MAX_PAYLOAD_BYTES: usize = 32768 - PLAIN_TAG.len() - 160 - 4;
pub const MAX_CARRIER_BYTES: usize = ENVELOPE_TAG.len() + 160 + 4 + 65536;

fn original(enrollment: &Enrollment) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(160);
    enrollment.encode(&mut bytes);
    bytes
}

fn context(backend: &SoftwareBackend, enrollment: &Enrollment) -> Result<()> {
    if backend.route != Route::Recovery {
        return Err(Error::Permission);
    }
    if backend.enrollment != *enrollment {
        return Err(Error::Context);
    }
    Ok(())
}

/// Seal once during the new original enrollment, before relevant deposits or
/// payment creation. The caller must supply the canonical PNDRS23B1 sender or PNDRS23R1 recipient subset payload;
/// this wrapper authenticates its exact bytes and never manufactures a pin.
pub fn seal_original(
    backend: &SoftwareBackend,
    enrollment: &Enrollment,
    payload: &[u8],
) -> Result<Vec<u8>> {
    context(backend, enrollment)?;
    if !typed_payload(payload) || payload.len() > MAX_PAYLOAD_BYTES {
        return Err(Error::Bounds);
    }
    let original = original(enrollment);
    let mut plain = Zeroizing::new(PLAIN_TAG.to_vec());
    plain.extend(&original);
    plain.extend((payload.len() as u32).to_be_bytes());
    plain.extend(payload);
    let cipher = backend.seal_owner_coordinator_packet(0, &plain)?;
    let mut out = ENVELOPE_TAG.to_vec();
    out.extend(original);
    out.extend((cipher.len() as u32).to_be_bytes());
    out.extend(cipher);
    if out.len() > MAX_CARRIER_BYTES {
        return Err(Error::Bounds);
    }
    Ok(out)
}

/// An authenticated original payload. No Debug, Clone, serialization or owner
/// secret accessor is provided. A current/latest fetched record cannot create it.
pub struct OpenedEnrollment {
    payload: Zeroizing<Vec<u8>>,
}
impl OpenedEnrollment {
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }
}

/// Only the local pinned owner worker opens this retained original carrier.
/// `enrollment` is independently retained original material, never read from the
/// carrier to select a backend or replace the expected owner/network context.
pub fn open_original(
    backend: &SoftwareBackend,
    enrollment: &Enrollment,
    carrier: &[u8],
) -> Result<OpenedEnrollment> {
    context(backend, enrollment)?;
    let original = original(enrollment);
    let header = ENVELOPE_TAG.len() + 160 + 4;
    if carrier.len() < header
        || carrier.len() > MAX_CARRIER_BYTES
        || !carrier.starts_with(ENVELOPE_TAG)
        || carrier[ENVELOPE_TAG.len()..ENVELOPE_TAG.len() + 160] != original
    {
        return Err(Error::Context);
    }
    let declared = u32::from_be_bytes(
        carrier[header - 4..header]
            .try_into()
            .map_err(|_| Error::Encoding)?,
    ) as usize;
    if declared == 0 || header.checked_add(declared) != Some(carrier.len()) {
        return Err(Error::Bounds);
    }
    let plain = backend.open_owner_coordinator_packet(0, &carrier[header..])?;
    let header = PLAIN_TAG.len() + 160 + 4;
    if plain.len() < header
        || !plain.starts_with(PLAIN_TAG)
        || plain[PLAIN_TAG.len()..PLAIN_TAG.len() + 160] != original
    {
        return Err(Error::Context);
    }
    let declared = u32::from_be_bytes(
        plain[header - 4..header]
            .try_into()
            .map_err(|_| Error::Encoding)?,
    ) as usize;
    if declared > MAX_PAYLOAD_BYTES
        || header.checked_add(declared) != Some(plain.len())
        || !typed_payload(&plain[header..])
    {
        return Err(Error::Encoding);
    }
    Ok(OpenedEnrollment {
        payload: Zeroizing::new(plain[header..].to_vec()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn enrollment() -> Enrollment {
        Enrollment {
            network: [1; 32],
            config: [2; 32],
            profile: [3; 32],
            genesis: [4; 32],
            vault: [5; 32],
        }
    }

    #[test]
    fn original_transport_carrier_authenticates_exact_payload_and_context() {
        let e = enrollment();
        let backend = SoftwareBackend::enroll(e.clone(), Route::Recovery).unwrap();
        let mut payload = PAYLOAD_TAG.to_vec();
        payload.extend(b"public component fixture, not current wallet state");
        let carrier = seal_original(&backend, &e, &payload).unwrap();
        assert_eq!(
            open_original(&backend, &e, &carrier).unwrap().payload(),
            payload
        );
        let mut recipient_payload = RECIPIENT_PAYLOAD_TAG.to_vec();
        recipient_payload.extend(b"recipient public routes and own read scope only");
        let recipient_carrier = seal_original(&backend, &e, &recipient_payload).unwrap();
        assert_eq!(
            open_original(&backend, &e, &recipient_carrier)
                .unwrap()
                .payload(),
            recipient_payload
        );
        let mut wrong = e.clone();
        wrong.config[0] ^= 1;
        assert!(open_original(&backend, &wrong, &carrier).is_err());
        let mut corrupt = carrier.clone();
        *corrupt.last_mut().unwrap() ^= 1;
        assert!(open_original(&backend, &e, &corrupt).is_err());
        let mut extra = carrier.clone();
        extra.push(0);
        assert!(open_original(&backend, &e, &extra).is_err());
        let foreign = SoftwareBackend::enroll(e.clone(), Route::Recovery).unwrap();
        assert!(open_original(&foreign, &e, &carrier).is_err());
        assert!(seal_original(&backend, &e, b"untyped").is_err());
        let mut oversized = PAYLOAD_TAG.to_vec();
        oversized.resize(MAX_PAYLOAD_BYTES + 1, 0);
        assert!(seal_original(&backend, &e, &oversized).is_err());
    }
}
