//! Explicitly requested compact validator receipt acknowledgement, version 1.
//! This is transport acknowledgement only, never settlement/payment evidence.
use crate::{error, peer};
use cec_api::{Code, Result};
use cec_core::{
    Id,
    wire::{Context, Frame, Reader},
};
use sha2::{Digest, Sha256};

pub(crate) const MAGIC: &[u8] = b"CEC-RACK\0";
pub(crate) const VERSION: u16 = 1;
pub(crate) const ACK_KIND: u8 = 13;
const DOMAIN: &[u8] = b"CEC-VALIDATOR-RECEIPT-ACK-v1\0";

pub(crate) fn digest(receipt: &[u8]) -> Id {
    let mut hash = Sha256::new();
    hash.update(DOMAIN);
    hash.update((receipt.len() as u64).to_le_bytes());
    hash.update(receipt);
    hash.finalize().into()
}

/// Old peers parse this kind-5 body as a receipt and reject it. A new peer
/// recognizes the envelope; plain kind-5 receipts keep their legacy reply.
pub(crate) fn request(receipt: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(MAGIC.len() + 2 + receipt.len());
    body.extend_from_slice(MAGIC);
    body.extend(VERSION.to_le_bytes());
    body.extend_from_slice(receipt);
    body
}

pub(crate) fn receipt(body: &[u8]) -> Result<Option<&[u8]>> {
    let Some(versioned) = body.strip_prefix(MAGIC) else {
        return Ok(None);
    };
    let mut reader = Reader::new(versioned, versioned.len()).map_err(error::core)?;
    if reader.u16().map_err(error::core)? != VERSION {
        return Err(Code::Malformed);
    }
    // The receipt decoder, not this envelope, validates the remaining bytes.
    Ok(Some(&versioned[2..]))
}

pub(crate) fn ack(receipt: &[u8]) -> Vec<u8> {
    let mut body = VERSION.to_le_bytes().to_vec();
    body.extend(peer::FINAL.to_le_bytes());
    body.extend(digest(receipt));
    body
}

/// The only handler ACK construction path. A failed or unfinished retention
/// cannot produce a successful acknowledgement.
pub(crate) fn retain_then_ack(
    receipt: &[u8],
    compact: bool,
    retain: impl FnOnce(&[u8]) -> Result<()>,
) -> Result<(u8, Vec<u8>)> {
    retain(receipt)?;
    if compact {
        Ok((ACK_KIND, ack(receipt)))
    } else {
        Ok((9, peer::response_body(peer::FINAL, receipt)?))
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Acknowledgement {
    Retained,
    Unsupported,
}

/// Called only after fixed transport authenticated the expected peer and
/// correlated its response with this attempt's request ID and context.
pub(crate) fn verify(
    context: &Context,
    max: usize,
    raw: &[u8],
    expected: &[u8],
    compact: bool,
) -> Result<Acknowledgement> {
    let frame = Frame::decode(raw, context, max).map_err(error::core)?;
    let mut r = Reader::new(frame.body, max).map_err(error::core)?;
    if frame.message_type == 10 {
        let code = Code::try_from(r.u16().map_err(error::core)?)?;
        r.finish().map_err(error::core)?;
        return if compact && code == Code::Malformed {
            Ok(Acknowledgement::Unsupported)
        } else {
            Err(code)
        };
    }
    if compact {
        if frame.message_type != ACK_KIND
            || r.u16().map_err(error::core)? != VERSION
            || r.u16().map_err(error::core)? != peer::FINAL
            || r.fixed::<32>().map_err(error::core)? != digest(expected)
        {
            return Err(Code::Malformed);
        }
    } else if frame.message_type != 9
        || !matches!(
            r.u16().map_err(error::core)?,
            peer::FINAL | peer::CHECKPOINTED
        )
        || r.bytes(max).map_err(error::core)? != expected
    {
        return Err(Code::Malformed);
    }
    r.finish().map_err(error::core)?;
    Ok(Acknowledgement::Retained)
}

/// One target, at most the existing three requests. Unsupported negotiation
/// consumes one request from that bound; each retry has fresh correlation.
pub(crate) async fn relay(
    network: &cec_network::fixed::NetworkHandle,
    context: &Context,
    max: usize,
    target: libp2p::PeerId,
    receipt: &[u8],
    mut observe: impl FnMut(u8, crate::metrics::Origin, &Result<()>),
) -> Result<()> {
    use crate::metrics::Origin;
    let envelope = request(receipt);
    let mut compact = envelope.len().checked_add(83).is_some_and(|n| n <= max);
    for attempt in 0..3 {
        let body = if compact {
            envelope.as_slice()
        } else {
            receipt
        };
        let exchange = async {
            let id = crate::collector::request_id().map_err(|code| (code, Origin::Local))?;
            let packet = cec_network::fixed::encode(context, 5, id, body, max)
                .map_err(|e| (error::network(e), Origin::Local))?;
            let response = network
                .request(target, packet)
                .await
                .map_err(|e| (error::network(e), Origin::Transport))?;
            verify(context, max, &response, receipt, compact).map_err(|code| (code, Origin::Remote))
        }
        .await;
        let (origin, result) = match exchange {
            Ok(value) => (Origin::Remote, Ok(value)),
            Err((code, origin)) => (origin, Err(code)),
        };
        let unsupported = result == Ok(Acknowledgement::Unsupported);
        let result = if unsupported {
            Err(Code::Malformed)
        } else {
            result.map(|_| ())
        };
        observe(attempt, origin, &result);
        match result {
            Err(Code::Malformed) if unsupported && compact && attempt < 2 => compact = false,
            Err(Code::Busy | Code::NotReady | Code::Unavailable) if attempt < 2 => {
                let mut jitter = [0];
                getrandom::fill(&mut jitter).map_err(|_| Code::Unavailable)?;
                tokio::time::sleep(std::time::Duration::from_millis(
                    100 * (1 << attempt) + u64::from(jitter[0]),
                ))
                .await;
            }
            _ => return result,
        }
    }
    Err(Code::Unavailable)
}

#[cfg(test)]
#[path = "receipt_relay_tests.rs"]
pub(crate) mod tests;
