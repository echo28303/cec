//! One bounded direct exchange for a public checkpoint and its challenge response.
use super::{
    Code, GuardedIo, Instant, MAX_RESPONSE, Operation, Request, Result, SocketAddr, TcpStream,
    guarded_budget, post_connected_body, remaining_private,
};
use bytes::Bytes;
use std::time::Duration;

pub const CHECKPOINT_CHALLENGE_HEADER: &str = "cec-checkpoint-challenge";
pub const CHECKPOINT_SIGNATURE_HEADER: &str = "cec-checkpoint-signature";

/// The exact response bytes and detached signature. The caller must verify
/// its enrolled service's signature before decoding or trusting the body.
pub struct ChallengedCheckpoint {
    pub body: Bytes,
    pub signature: [u8; 64],
}

pub(super) fn response_signature(headers: &hyper::HeaderMap) -> Result<[u8; 64]> {
    let mut values = headers.get_all(CHECKPOINT_SIGNATURE_HEADER).iter();
    let encoded = values.next().ok_or(Code::Malformed)?.as_bytes();
    let mut signature = [0; 64];
    if values.next().is_some()
        || encoded.len() != 2 * signature.len()
        || !encoded
            .iter()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte))
    {
        return Err(Code::Malformed);
    }
    hex::decode_to_slice(encoded, &mut signature).map_err(|_| Code::Malformed)?;
    Ok(signature)
}

/// Ask the exact enrolled socket for a single public checkpoint. The caller
/// supplies a fresh challenge for this attempt and guards every socket write.
/// TCP and HTTP share one bounded I/O allowance under the original deadline.
pub fn post_checkpoint_blocking_challenged_direct_until<F: FnMut() -> Result<()>>(
    address: SocketAddr,
    height: u64,
    challenge: [u8; 32],
    max_response: usize,
    timeout: Duration,
    deadline: Instant,
    mut guard: F,
) -> Result<ChallengedCheckpoint> {
    Operation::Get { height }.validate()?;
    if address.port() == 0
        || address.ip().is_unspecified()
        || address.ip().is_multicast()
        || challenge == [0; 32]
        || max_response == 0
        || max_response > MAX_RESPONSE
        || timeout.is_zero()
        || timeout > Duration::from_secs(120)
    {
        return Err(Code::Malformed);
    }
    let body =
        serde_json::to_vec(&Request::GetCheckpoint { height }).map_err(|_| Code::Malformed)?;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| Code::Unavailable)?
        .block_on(async {
            remaining_private(deadline)?;
            guard()?;
            let budget = guarded_budget::Budget::with_deadline(deadline)?;
            budget.limit(timeout)?;
            guarded_budget::run(&budget, async {
                let stream = TcpStream::connect(address)
                    .await
                    .map_err(|_| Code::Unavailable)?;
                let stream = GuardedIo {
                    stream: guarded_budget::BudgetIo {
                        stream,
                        budget: Some(budget.clone()),
                    },
                    guard: Box::new(guard),
                    #[cfg(feature = "local-fault-tests")]
                    first_payment_write: false,
                };
                let (body, signature) = post_connected_body(
                    stream,
                    address.to_string(),
                    "/v0",
                    body,
                    max_response,
                    None,
                    true,
                    None,
                    Some(challenge),
                )
                .await?;
                Ok(ChallengedCheckpoint {
                    body,
                    signature: signature.ok_or(Code::Malformed)?,
                })
            })
            .await
        })
}
