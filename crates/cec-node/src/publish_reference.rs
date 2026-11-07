//! Explicitly negotiated exact public-payment references. The complete selected
//! RC remains inline; only retained public payment bytes can be referenced.
use crate::{Node, error, peer};
use cec_api::{Code, Result};
use cec_core::{
    Id,
    certificate::{Certificate, Roster},
    wire::{Reader, put_bytes},
};
use cec_store::ArtifactKind;
use sha2::{Digest, Sha256};

pub(crate) const MAGIC: &[u8] = b"CEC-PREF\0";
pub(crate) const VERSION: u16 = 1;
const DOMAIN: &[u8] = b"CEC-PUBLISH-PUBLIC-PAYMENT-v1\0";

pub(crate) fn digest(payment: &[u8]) -> Id {
    let mut hash = Sha256::new();
    hash.update(DOMAIN);
    hash.update((payment.len() as u64).to_le_bytes());
    hash.update(payment);
    hash.finalize().into()
}

pub(crate) fn request(tx: Id, payment: &[u8], rc: &[u8]) -> Result<Vec<u8>> {
    let mut body = MAGIC.to_vec();
    body.extend(VERSION.to_le_bytes());
    body.extend(tx);
    body.extend(
        u32::try_from(payment.len())
            .map_err(|_| Code::Malformed)?
            .to_le_bytes(),
    );
    body.extend(digest(payment));
    put_bytes(&mut body, rc).map_err(error::core)?;
    Ok(body)
}

#[cfg(test)]
static LOOKUPS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
#[cfg(test)]
static LOOKUP_NS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
#[cfg(test)]
pub(crate) fn lookup_ns() -> u64 {
    LOOKUP_NS.load(std::sync::atomic::Ordering::Relaxed)
}
#[cfg(test)]
pub(crate) fn lookup_count() -> u64 {
    LOOKUPS.load(std::sync::atomic::Ordering::Relaxed)
}

fn parse_reference<'a>(
    envelope: &'a [u8],
    max_frame: usize,
    max_payment: usize,
    current_roster: &Roster,
) -> Result<(Id, usize, Id, &'a [u8])> {
    let mut reader = Reader::new(envelope, max_frame).map_err(error::core)?;
    if reader.u16().map_err(error::core)? != VERSION {
        return Err(Code::FastPathDisabled);
    }
    let tx = reader.fixed().map_err(error::core)?;
    let length = reader.u32().map_err(error::core)? as usize;
    if length > max_payment {
        return Err(Code::Malformed);
    }
    let expected = reader.fixed::<32>().map_err(error::core)?;
    // Match full Publish framing: native authorities carry a forty-byte tag.
    // The ordinary signing path still authenticates the selected RC's own
    // historical authority; this bound does not choose or verify that authority.
    let rc = reader
        .bytes(Certificate::max_size(current_roster).map_err(error::core)?)
        .map_err(error::core)?;
    reader.finish().map_err(error::core)?;
    Ok((tx, length, expected, rc))
}

/// None means the unchanged complete Publish body. No remote fetch, reserve,
/// signing, or certificate substitution occurs while resolving a reference.
pub(crate) fn resolve<'a>(node: &Node, body: &'a [u8]) -> Result<Option<(Vec<u8>, &'a [u8])>> {
    let Some(envelope) = body.strip_prefix(MAGIC) else {
        return Ok(None);
    };
    node.require_ready()?;
    let limits = node.descriptor.limits();
    let (tx, length, expected, rc) = parse_reference(
        envelope,
        limits.max_frame_bytes,
        limits.max_transaction_bytes,
        &node.current_roster()?,
    )?;
    #[cfg(test)]
    LOOKUPS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    #[cfg(test)]
    let lookup_started = std::time::Instant::now();
    let retained = node.writer.artifacts(ArtifactKind::Payment, tx, 1);
    #[cfg(test)]
    LOOKUP_NS.fetch_add(
        lookup_started
            .elapsed()
            .as_nanos()
            .min(u128::from(u64::MAX)) as u64,
        std::sync::atomic::Ordering::Relaxed,
    );
    let payment = retained
        .map_err(error::store)?
        .pop()
        .ok_or(Code::NotFound)?;
    if payment.len() != length || digest(&payment) != expected || node.payment_id(&payment)? != tx {
        return Err(Code::InvalidProof);
    }
    peer::cheap_payment(node, &payment)?;
    Ok(Some((payment, rc)))
}

#[cfg(test)]
#[path = "publish_reference_tests.rs"]
mod tests;

pub(crate) const FAILURE_KIND: u8 = 14;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Failure {
    Unsupported,
    Missing,
    Malformed,
    Integrity,
    Operational(Code),
}
impl Failure {
    pub(crate) fn code(self) -> Code {
        match self {
            Self::Unsupported => Code::FastPathDisabled,
            Self::Missing => Code::NotFound,
            Self::Malformed => Code::Malformed,
            Self::Integrity => Code::InvalidProof,
            Self::Operational(code) => code,
        }
    }
    pub(crate) fn permits_full_next_round(self) -> bool {
        matches!(self, Self::Unsupported | Self::Missing)
    }
}
/// Scoped resolution failures do not conflate corrupt referenced bytes with a
/// halt or I/O error from the ordinary durable signing path.
pub(crate) fn failure(code: Code) -> (u8, Vec<u8>) {
    let status = match code {
        Code::FastPathDisabled => 1u8,
        Code::NotFound => 2,
        Code::Malformed => 3,
        Code::InvalidProof => 4,
        _ => 5,
    };
    let mut body = VERSION.to_le_bytes().to_vec();
    body.push(status);
    body.extend((code as u16).to_le_bytes());
    (FAILURE_KIND, body)
}
/// Only fixed transport-authenticated and request-correlated responses reach
/// this parser. An absent response is a transport failure, never Missing.
pub(crate) fn parse_failure(node: &Node, raw: &[u8]) -> Result<Option<Failure>> {
    let frame =
        cec_core::wire::Frame::decode(raw, &node.context, node.descriptor.limits().max_frame_bytes)
            .map_err(error::core)?;
    parse_failure_body(frame.message_type, frame.body)
}
fn parse_failure_body(kind: u8, body: &[u8]) -> Result<Option<Failure>> {
    if kind != FAILURE_KIND {
        return Ok(None);
    }
    let mut reader = Reader::new(body, 5).map_err(error::core)?;
    if reader.u16().map_err(error::core)? != VERSION {
        return Err(Code::Malformed);
    }
    let status = reader.u8().map_err(error::core)?;
    let code = Code::try_from(reader.u16().map_err(error::core)?)?;
    reader.finish().map_err(error::core)?;
    let found = match (status, code) {
        (1, Code::FastPathDisabled) => Failure::Unsupported,
        (2, Code::NotFound) => Failure::Missing,
        (3, Code::Malformed) => Failure::Malformed,
        (4, Code::InvalidProof) => Failure::Integrity,
        (5, code) => Failure::Operational(code),
        _ => return Err(Code::Malformed),
    };
    Ok(Some(found))
}

/// Owned by one exact collector operation; dropped on completion/restart.
/// Cardinality cannot exceed the configured roster because callers only add
/// the target of a successfully verified Reserve response.
#[derive(Default)]
pub(crate) struct Preferences(std::sync::Mutex<std::collections::BTreeSet<libp2p::PeerId>>);
impl Preferences {
    pub(crate) fn reserved(&self, peer: libp2p::PeerId, supported: bool) {
        if let Ok(mut peers) = self.0.lock() {
            if supported {
                peers.insert(peer);
            } else {
                peers.remove(&peer);
            }
        }
    }
    pub(crate) fn prefers(&self, peer: libp2p::PeerId) -> bool {
        self.0.lock().is_ok_and(|peers| peers.contains(&peer))
    }
    pub(crate) fn downgrade(&self, peer: libp2p::PeerId) {
        if let Ok(mut peers) = self.0.lock() {
            peers.remove(&peer);
        }
    }
}
