//! Explicit discovery from an independently enrolled disposable loopback source.
//!
//! One TCP connection starts with a fixed challenge and a live 64-byte Ed25519
//! source proof. Then each sender half-closes after a request or reply framed
//! as domain || u32 BE length || compact JSON in declaration order. A reply
//! appends a 64-byte Ed25519 signature over the entire preceding frame.

use crate::native_swap_quote::canonical_pay_amount;
use cec_swap_core::{
    nam_offer::{Acceptance, MAX_PRIVATE_ENVELOPE, PublicExternal},
    nam_terms::{NativeContext, Role},
};
use ed25519_dalek::{Signature, VerifyingKey};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{Read, Write},
    net::{Shutdown, SocketAddr, TcpStream},
    os::unix::fs::MetadataExt,
    sync::Arc,
    time::{Duration, Instant},
};

pub const SWAP_QUOTE_SOURCE_ENROLLMENT_DOMAIN: &[u8] = b"CEC-LOCAL-SWAP-QUOTE-SOURCE-v1\0";
pub const SWAP_QUOTE_SOURCE_CHALLENGE_DOMAIN: &[u8] = b"CEC-LOCAL-SWAP-QUOTE-CHALLENGE-v1\0";
pub const SWAP_QUOTE_SOURCE_PROOF_DOMAIN: &[u8] = b"CEC-LOCAL-SWAP-QUOTE-PROOF-v1\0";
pub const SWAP_QUOTE_FIND_REQUEST_DOMAIN: &[u8] = b"CEC-LOCAL-SWAP-QUOTE-FIND-v1\0";
pub const SWAP_QUOTE_FIND_RESPONSE_DOMAIN: &[u8] = b"CEC-LOCAL-SWAP-QUOTE-REPLY-v1\0";
pub const SWAP_QUOTE_FIND_MAX_REQUEST: usize = 4096;
pub const SWAP_QUOTE_FIND_MAX_RESPONSE: usize = MAX_PRIVATE_ENVELOPE + 1024;
pub const SWAP_QUOTE_FIND_MAX_REPLY_LIFETIME: u64 = 30;
pub const SWAP_QUOTE_FIND_TIMEOUT: Duration = Duration::from_secs(2);
const NET_NAMESPACE: &str = "/proc/thread-self/ns/net";

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SwapQuoteSourceError {
    #[error("invalid swap quote source enrollment")]
    InvalidEnrollment,
    #[error("invalid or unselected swap quote selector")]
    InvalidSelector,
    #[error("swap quote source unavailable")]
    Unavailable,
    #[error("swap quote source or response expired")]
    Expired,
    #[error("invalid swap quote source response")]
    InvalidResponse,
}

type Result<T> = std::result::Result<T, SwapQuoteSourceError>;

/// Public market selectors only. A Bitcoin selector identifies the public
/// script family. The concrete witness script and private counterparties stay
/// in the owner's independently checked quote policy and agreement.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwapQuoteSelector {
    pub native: NativeContext,
    pub native_asset: [u8; 32],
    pub external: PublicExternal,
    pub role: Role,
    pub pay_atoms: String,
}

impl SwapQuoteSelector {
    fn validate(&self) -> Result<()> {
        if !canonical_pay_amount(self.role, &self.pay_atoms) {
            return Err(SwapQuoteSourceError::InvalidSelector);
        }
        Ok(())
    }
}

/// The host chooses every enrollment field independently of the service.
/// The enrollment domain binds the direct, transient, no-source-logs fixture
/// policy and the sole operation, Find quote. The signature attests that the
/// pinned signer enrolled this exact scope under that policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwapQuoteSourceEnrollment {
    pub endpoint: SocketAddr,
    pub signer: [u8; 32],
    pub native: NativeContext,
    pub native_asset: [u8; 32],
    pub external: PublicExternal,
    pub role: Role,
    pub not_before: u64,
    pub expires_at: u64,
}

impl SwapQuoteSourceEnrollment {
    pub fn signing_message(&self) -> Result<Vec<u8>> {
        if !self.endpoint.ip().is_loopback()
            || self.endpoint.port() == 0
            || matches!(self.endpoint, SocketAddr::V6(addr) if addr.flowinfo() != 0 || addr.scope_id() != 0)
            || self.not_before >= self.expires_at
        {
            return Err(SwapQuoteSourceError::InvalidEnrollment);
        }
        frame(
            SWAP_QUOTE_SOURCE_ENROLLMENT_DOMAIN,
            self,
            SWAP_QUOTE_FIND_MAX_REQUEST,
        )
        .ok_or(SwapQuoteSourceError::InvalidEnrollment)
    }

    pub fn binding(&self) -> Result<[u8; 32]> {
        Ok(Sha256::digest(self.signing_message()?).into())
    }

    /// Sign this message and return its 64-byte Ed25519 signature after the
    /// fixture receives the prefix and random 32-byte challenge.
    pub fn proof_message(&self, challenge: [u8; 32]) -> Result<Vec<u8>> {
        Ok(proof_message(self.binding()?, challenge))
    }

    fn verify(&self, signature: [u8; 64]) -> Result<(VerifyingKey, [u8; 32])> {
        let signer = VerifyingKey::from_bytes(&self.signer)
            .map_err(|_| SwapQuoteSourceError::InvalidEnrollment)?;
        let message = self.signing_message()?;
        if signer.is_weak()
            || signer
                .verify_strict(&message, &Signature::from_bytes(&signature))
                .is_err()
        {
            return Err(SwapQuoteSourceError::InvalidEnrollment);
        }
        Ok((signer, Sha256::digest(message).into()))
    }

    fn check_selector(&self, selector: &SwapQuoteSelector) -> Result<()> {
        selector.validate()?;
        if self.native != selector.native
            || self.native_asset != selector.native_asset
            || self.external != selector.external
            || self.role != selector.role
        {
            return Err(SwapQuoteSourceError::InvalidSelector);
        }
        Ok(())
    }

    fn check_time(&self, now: u64) -> Result<()> {
        if now < self.not_before || now >= self.expires_at {
            return Err(SwapQuoteSourceError::Expired);
        }
        Ok(())
    }
}

/// Data for the explicit approval display. The packet selector and random
/// challenge are the only outbound fields. A loopback listener can observe the
/// local client address/port, timing, size, and selectors during this query.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SwapQuoteSourceDisclosure {
    pub name: &'static str,
    pub endpoint: SocketAddr,
    pub signer: [u8; 32],
    pub enrollment: [u8; 32],
    pub selector: SwapQuoteSelector,
    pub expires_at: u64,
    pub outbound_fields: &'static [&'static str],
    pub transport: &'static str,
    pub observable_metadata: &'static str,
    pub retention: &'static str,
    pub max_reply_bytes: usize,
    pub max_reply_lifetime_seconds: u64,
    pub timeout: Duration,
}

#[derive(Clone)]
pub struct LocalSwapQuoteSource {
    enrollment: SwapQuoteSourceEnrollment,
    signer: VerifyingKey,
    binding: [u8; 32],
    namespace: Arc<File>,
}

impl LocalSwapQuoteSource {
    /// Install from trusted host configuration and an exact signed enrollment.
    /// The fixture launcher supplies the original host network namespace inode
    /// captured before isolation. A held namespace descriptor pins the new
    /// identity for every subsequent request. This performs no connection.
    pub fn install(
        expected: SwapQuoteSourceEnrollment,
        signature: [u8; 64],
        host_network_namespace: u64,
    ) -> Result<Self> {
        let (signer, binding) = expected.verify(signature)?;
        expected.check_time(now()?)?;
        let namespace = File::open(NET_NAMESPACE).map_err(|_| SwapQuoteSourceError::Unavailable)?;
        let identity = namespace
            .metadata()
            .map_err(|_| SwapQuoteSourceError::Unavailable)?;
        if host_network_namespace == 0 || identity.ino() == host_network_namespace {
            return Err(SwapQuoteSourceError::Unavailable);
        }
        check_loopback_namespace(&namespace)?;
        Ok(Self {
            enrollment: expected,
            signer,
            binding,
            namespace: Arc::new(namespace),
        })
    }

    pub fn binding(&self) -> [u8; 32] {
        self.binding
    }

    pub fn check_current(&self) -> Result<()> {
        self.enrollment.check_time(now()?)?;
        check_loopback_namespace(&self.namespace)
    }

    /// Prepare display data without sending or retaining a request.
    pub fn disclosure(&self, selector: &SwapQuoteSelector) -> Result<SwapQuoteSourceDisclosure> {
        self.check_current()?;
        self.enrollment.check_selector(selector)?;
        Ok(SwapQuoteSourceDisclosure {
            name: "CEC disposable local quote fixture",
            endpoint: self.enrollment.endpoint,
            signer: self.enrollment.signer,
            enrollment: self.binding,
            selector: selector.clone(),
            expires_at: self.enrollment.expires_at,
            outbound_fields: &[
                "selector.native",
                "selector.native_asset",
                "selector.external",
                "selector.role",
                "selector.pay_atoms",
                "challenge",
            ],
            transport: "Direct TCP inside the disposable loopback network namespace, without Tor",
            observable_metadata: "The listener sees local socket addresses and ports, timing, byte counts and a random challenge. The selector follows verification of the listener's enrolled identity",
            retention: "The source processes a request in memory and keeps no source logs or retained requests. The verification host records lengths, SHA-256 request digests and case outcomes in private evidence",
            max_reply_bytes: SWAP_QUOTE_FIND_MAX_RESPONSE,
            max_reply_lifetime_seconds: SWAP_QUOTE_FIND_MAX_REPLY_LIFETIME,
            timeout: SWAP_QUOTE_FIND_TIMEOUT,
        })
    }

    /// Only the selected native wallet caller can initiate a query. This
    /// sends only the random challenge while the approved scope is held.
    pub(crate) fn begin(&self, selector: &SwapQuoteSelector) -> Result<PendingSwapQuoteChallenge> {
        let started_at = now()?;
        self.enrollment.check_time(started_at)?;
        self.enrollment.check_selector(selector)?;
        check_loopback_namespace(&self.namespace)?;
        let mut challenge = [0; 32];
        OsRng
            .try_fill_bytes(&mut challenge)
            .map_err(|_| SwapQuoteSourceError::Unavailable)?;
        let request = SwapQuoteFindRequest {
            selector: selector.clone(),
            challenge,
        }
        .canonical()?;
        let deadline = Instant::now() + SWAP_QUOTE_FIND_TIMEOUT;
        let mut stream =
            TcpStream::connect_timeout(&self.enrollment.endpoint, remaining(deadline)?)
                .map_err(|_| SwapQuoteSourceError::Unavailable)?;
        if stream.peer_addr().ok() != Some(self.enrollment.endpoint)
            || !stream
                .local_addr()
                .is_ok_and(|address| address.ip().is_loopback())
        {
            return Err(SwapQuoteSourceError::Unavailable);
        }
        self.check_current()?;
        let mut preface = SWAP_QUOTE_SOURCE_CHALLENGE_DOMAIN.to_vec();
        preface.extend(challenge);
        write_before(&mut stream, &preface, deadline)?;
        Ok(PendingSwapQuoteChallenge(SwapQuoteConnection {
            stream,
            deadline,
            challenge,
            namespace: self.namespace.clone(),
            expected: ReplyBinding {
                started_at,
                source_expires_at: self.enrollment.expires_at,
                request_digest: Sha256::digest(&request).into(),
                enrollment: self.binding,
                signer: self.signer,
            },
            request,
        }))
    }
}

/// Public wire reader for the isolated fixture. A decoded request reaches the
/// fixture only when its entire frame is canonical and selector is exact.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwapQuoteFindRequest {
    pub selector: SwapQuoteSelector,
    pub challenge: [u8; 32],
}

impl SwapQuoteFindRequest {
    pub fn canonical(&self) -> Result<Vec<u8>> {
        self.selector.validate()?;
        if self.challenge == [0; 32] {
            return Err(SwapQuoteSourceError::InvalidSelector);
        }
        frame(
            SWAP_QUOTE_FIND_REQUEST_DOMAIN,
            self,
            SWAP_QUOTE_FIND_MAX_REQUEST,
        )
        .ok_or(SwapQuoteSourceError::InvalidSelector)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let request: Self = decode_frame(
            SWAP_QUOTE_FIND_REQUEST_DOMAIN,
            bytes,
            SWAP_QUOTE_FIND_MAX_REQUEST,
        )
        .ok_or(SwapQuoteSourceError::InvalidSelector)?;
        if request.canonical()? != bytes {
            return Err(SwapQuoteSourceError::InvalidSelector);
        }
        Ok(request)
    }

    pub fn digest(&self) -> Result<[u8; 32]> {
        Ok(Sha256::digest(self.canonical()?).into())
    }
}

/// Complete response payload. A signed null acceptance is an authenticated
/// absence. A present agreement still requires native policy verification.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwapQuoteFindResponse {
    pub enrollment: [u8; 32],
    pub request_digest: [u8; 32],
    pub issued_at: u64,
    pub expires_at: u64,
    pub acceptance: Option<Acceptance>,
}

impl SwapQuoteFindResponse {
    pub fn signing_message(&self) -> Result<Vec<u8>> {
        frame(
            SWAP_QUOTE_FIND_RESPONSE_DOMAIN,
            self,
            SWAP_QUOTE_FIND_MAX_RESPONSE - 64,
        )
        .ok_or(SwapQuoteSourceError::InvalidResponse)
    }
}

struct SwapQuoteConnection {
    stream: TcpStream,
    deadline: Instant,
    challenge: [u8; 32],
    namespace: Arc<File>,
    expected: ReplyBinding,
    request: Vec<u8>,
}

pub(crate) struct PendingSwapQuoteChallenge(SwapQuoteConnection);

impl PendingSwapQuoteChallenge {
    /// Wait for source identity while the selected wallet remains lockable.
    pub(crate) fn authenticate(self) -> Result<AuthenticatedSwapQuoteSource> {
        let Self(mut connection) = self;
        let mut signature = [0; 64];
        let mut unread = signature.as_mut_slice();
        while !unread.is_empty() {
            let count = read_before(&mut connection.stream, unread, connection.deadline)?;
            if count == 0 {
                return Err(SwapQuoteSourceError::InvalidResponse);
            }
            unread = &mut unread[count..];
        }
        connection
            .expected
            .signer
            .verify_strict(
                &proof_message(connection.expected.enrollment, connection.challenge),
                &Signature::from_bytes(&signature),
            )
            .map_err(|_| SwapQuoteSourceError::InvalidResponse)?;
        Ok(AuthenticatedSwapQuoteSource(connection))
    }
}

pub(crate) struct AuthenticatedSwapQuoteSource(SwapQuoteConnection);

impl AuthenticatedSwapQuoteSource {
    /// Send the selector only after the caller has rechecked the approved
    /// selection under its lifecycle guard.
    pub(crate) fn send(self) -> Result<PendingSwapQuoteReply> {
        let Self(mut connection) = self;
        check_loopback_namespace(&connection.namespace)?;
        let now = now()?;
        if now < connection.expected.started_at || now >= connection.expected.source_expires_at {
            return Err(SwapQuoteSourceError::Expired);
        }
        write_before(
            &mut connection.stream,
            &connection.request,
            connection.deadline,
        )?;
        connection
            .stream
            .shutdown(Shutdown::Write)
            .map_err(|_| SwapQuoteSourceError::Unavailable)?;
        Ok(PendingSwapQuoteReply {
            stream: connection.stream,
            deadline: connection.deadline,
            expected: connection.expected,
        })
    }
}

pub(crate) struct PendingSwapQuoteReply {
    stream: TcpStream,
    deadline: Instant,
    expected: ReplyBinding,
}

struct ReplyBinding {
    started_at: u64,
    source_expires_at: u64,
    request_digest: [u8; 32],
    enrollment: [u8; 32],
    signer: VerifyingKey,
}

impl PendingSwapQuoteReply {
    pub(crate) fn read(mut self) -> Result<Option<(Acceptance, u64)>> {
        let mut bytes = Vec::new();
        let mut chunk = [0; 4096];
        loop {
            let count = read_before(&mut self.stream, &mut chunk, self.deadline)?;
            if count == 0 {
                break;
            }
            if bytes.len() + count > SWAP_QUOTE_FIND_MAX_RESPONSE {
                return Err(SwapQuoteSourceError::InvalidResponse);
            }
            bytes.extend_from_slice(&chunk[..count]);
        }
        remaining(self.deadline)?;
        self.expected.verify(&bytes, now()?)
    }
}

impl ReplyBinding {
    fn verify(&self, bytes: &[u8], now: u64) -> Result<Option<(Acceptance, u64)>> {
        use SwapQuoteSourceError::{Expired, InvalidResponse};
        if bytes.len() > SWAP_QUOTE_FIND_MAX_RESPONSE {
            return Err(InvalidResponse);
        }
        let signature_start = bytes.len().checked_sub(64).ok_or(InvalidResponse)?;
        let (message, signature) = bytes.split_at(signature_start);
        let signature = Signature::from_slice(signature).map_err(|_| InvalidResponse)?;
        self.signer
            .verify_strict(message, &signature)
            .map_err(|_| InvalidResponse)?;
        let response: SwapQuoteFindResponse = decode_frame(
            SWAP_QUOTE_FIND_RESPONSE_DOMAIN,
            message,
            SWAP_QUOTE_FIND_MAX_RESPONSE - 64,
        )
        .ok_or(InvalidResponse)?;
        if response.signing_message()? != message
            || response.enrollment != self.enrollment
            || response.request_digest != self.request_digest
            || response.issued_at < self.started_at
            || response.issued_at > now
            || response.expires_at > self.source_expires_at
            || response.expires_at.saturating_sub(response.issued_at)
                > SWAP_QUOTE_FIND_MAX_REPLY_LIFETIME
        {
            return Err(InvalidResponse);
        }
        if now >= response.expires_at {
            return Err(Expired);
        }
        Ok(response
            .acceptance
            .map(|acceptance| (acceptance, response.expires_at)))
    }
}

fn proof_message(binding: [u8; 32], challenge: [u8; 32]) -> Vec<u8> {
    let mut message = SWAP_QUOTE_SOURCE_PROOF_DOMAIN.to_vec();
    message.extend(binding);
    message.extend(challenge);
    message
}

fn write_before(stream: &mut TcpStream, mut bytes: &[u8], deadline: Instant) -> Result<()> {
    while !bytes.is_empty() {
        stream
            .set_write_timeout(Some(remaining(deadline)?))
            .map_err(|_| SwapQuoteSourceError::Unavailable)?;
        let sent = stream
            .write(bytes)
            .map_err(|_| SwapQuoteSourceError::Unavailable)?;
        if sent == 0 {
            return Err(SwapQuoteSourceError::Unavailable);
        }
        bytes = &bytes[sent..];
    }
    Ok(())
}

fn read_before(stream: &mut TcpStream, bytes: &mut [u8], deadline: Instant) -> Result<usize> {
    stream
        .set_read_timeout(Some(remaining(deadline)?))
        .map_err(|_| SwapQuoteSourceError::Unavailable)?;
    stream
        .read(bytes)
        .map_err(|_| SwapQuoteSourceError::Unavailable)
}

fn check_loopback_namespace(namespace: &File) -> Result<()> {
    let current = fs::metadata(NET_NAMESPACE).map_err(|_| SwapQuoteSourceError::Unavailable)?;
    let expected = namespace
        .metadata()
        .map_err(|_| SwapQuoteSourceError::Unavailable)?;
    if (current.dev(), current.ino()) != (expected.dev(), expected.ino()) {
        return Err(SwapQuoteSourceError::Unavailable);
    }
    let interfaces = fs::read_to_string("/proc/thread-self/net/dev")
        .map_err(|_| SwapQuoteSourceError::Unavailable)?;
    let mut rows = interfaces.lines().skip(2);
    if !rows.next().is_some_and(|row| {
        row.split_once(':')
            .is_some_and(|(name, _)| name.trim() == "lo")
    }) || rows.next().is_some()
    {
        return Err(SwapQuoteSourceError::Unavailable);
    }
    Ok(())
}

fn now() -> Result<u64> {
    crate::private_network::now().map_err(|_| SwapQuoteSourceError::Unavailable)
}

fn remaining(deadline: Instant) -> Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|remaining| !remaining.is_zero())
        .ok_or(SwapQuoteSourceError::Unavailable)
}

fn frame(domain: &[u8], value: &impl Serialize, max_bytes: usize) -> Option<Vec<u8>> {
    let payload = serde_json::to_vec(value).ok()?;
    let length = domain.len().checked_add(4)?.checked_add(payload.len())?;
    if length > max_bytes {
        return None;
    }
    let mut bytes = Vec::with_capacity(length);
    bytes.extend_from_slice(domain);
    bytes.extend_from_slice(&u32::try_from(payload.len()).ok()?.to_be_bytes());
    bytes.extend_from_slice(&payload);
    Some(bytes)
}

fn decode_frame<T: DeserializeOwned>(domain: &[u8], bytes: &[u8], max_bytes: usize) -> Option<T> {
    if bytes.len() > max_bytes {
        return None;
    }
    let (size, payload) = bytes.strip_prefix(domain)?.split_at_checked(4)?;
    if u32::from_be_bytes(size.try_into().ok()?) as usize != payload.len() {
        return None;
    }
    serde_json::from_slice(payload).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use cec_swap_core::{nam_offer::BitcoinFamily, nam_terms::NamContext};
    use ed25519_dalek::{Signer, SigningKey};

    fn request() -> SwapQuoteFindRequest {
        SwapQuoteFindRequest {
            selector: SwapQuoteSelector {
                native: NativeContext {
                    nam: NamContext {
                        bootstrap: [1; 32],
                        genesis: [2; 32],
                        proof: [3; 32],
                        policy: [4; 32],
                    },
                    network: [5; 32],
                    configuration: [6; 32],
                    suite: 1,
                    profile: [7; 32],
                    engine_genesis: [8; 32],
                },
                native_asset: [0; 32],
                external: PublicExternal::Bitcoin {
                    genesis: [9; 32],
                    protocol: BitcoinFamily::P2wshSha256TimestampCltvV1,
                },
                role: Role::NativeContributor,
                pay_atoms: u64::MAX.to_string(),
            },
            challenge: [10; 32],
        }
    }

    fn sign_frame(mut message: Vec<u8>, key: &SigningKey) -> Vec<u8> {
        let signature = key.sign(&message);
        message.extend(signature.to_bytes());
        message
    }

    #[test]
    fn request_is_canonical_and_contains_only_disclosed_fields() {
        let mut request = request();
        let bytes = request.canonical().unwrap();
        assert_eq!(SwapQuoteFindRequest::decode(&bytes).unwrap(), request);
        let mut json: serde_json::Value =
            serde_json::from_slice(&bytes[SWAP_QUOTE_FIND_REQUEST_DOMAIN.len() + 4..]).unwrap();
        assert_eq!(json.as_object().unwrap().len(), 2);
        let selector = json["selector"].as_object().unwrap();
        assert_eq!(selector.len(), 5);
        assert_eq!(selector["pay_atoms"], "18446744073709551615");
        assert_eq!(selector["external"].as_object().unwrap().len(), 3);

        json["selector"]["account"] = "unexpected".into();
        let extra = frame(
            SWAP_QUOTE_FIND_REQUEST_DOMAIN,
            &json,
            SWAP_QUOTE_FIND_MAX_REQUEST,
        )
        .unwrap();
        assert_eq!(
            SwapQuoteFindRequest::decode(&extra),
            Err(SwapQuoteSourceError::InvalidSelector)
        );

        for invalid in ["0", "01", "+1", "1e6", "18446744073709551616"] {
            request.selector.pay_atoms = invalid.to_string();
            assert_eq!(
                request.canonical(),
                Err(SwapQuoteSourceError::InvalidSelector)
            );
        }
        request.selector.role = Role::ExternalContributor;
        request.selector.pay_atoms = u128::MAX.to_string();
        assert!(request.canonical().is_ok());
    }

    #[test]
    fn independently_enrolled_signature_binds_port_scope_and_signer() {
        let key = SigningKey::from_bytes(&[15; 32]);
        let other = SigningKey::from_bytes(&[16; 32]);
        let request = request();
        let mut enrolled = SwapQuoteSourceEnrollment {
            endpoint: "127.0.0.1:18000".parse().unwrap(),
            signer: key.verifying_key().to_bytes(),
            native: request.selector.native.clone(),
            native_asset: request.selector.native_asset,
            external: request.selector.external.clone(),
            role: request.selector.role,
            not_before: 10,
            expires_at: 40,
        };
        let signature = key.sign(&enrolled.signing_message().unwrap()).to_bytes();
        assert!(enrolled.verify(signature).is_ok());
        assert!(enrolled.check_selector(&request.selector).is_ok());
        let mut altered = request.selector;
        altered.external = PublicExternal::Bitcoin {
            genesis: [11; 32],
            protocol: BitcoinFamily::P2wshSha256TimestampCltvV1,
        };
        assert_eq!(
            enrolled.check_selector(&altered),
            Err(SwapQuoteSourceError::InvalidSelector)
        );
        enrolled.endpoint.set_port(18001);
        assert_eq!(
            enrolled.verify(signature),
            Err(SwapQuoteSourceError::InvalidEnrollment)
        );
        enrolled.endpoint.set_port(18000);
        enrolled.signer = other.verifying_key().to_bytes();
        assert_eq!(
            enrolled.verify(signature),
            Err(SwapQuoteSourceError::InvalidEnrollment)
        );
        enrolled.endpoint = "192.0.2.1:18000".parse().unwrap();
        assert_eq!(
            enrolled.signing_message(),
            Err(SwapQuoteSourceError::InvalidEnrollment)
        );
    }

    #[test]
    fn signed_empty_response_binds_whole_request_and_expires() {
        use SwapQuoteSourceError::{Expired, InvalidResponse};
        let key = SigningKey::from_bytes(&[15; 32]);
        let other = SigningKey::from_bytes(&[16; 32]);
        let mut request = request();
        let expected = ReplyBinding {
            started_at: 20,
            source_expires_at: 40,
            request_digest: request.digest().unwrap(),
            enrollment: [12; 32],
            signer: key.verifying_key(),
        };
        let mut response = SwapQuoteFindResponse {
            enrollment: expected.enrollment,
            request_digest: expected.request_digest,
            issued_at: 20,
            expires_at: 30,
            acceptance: None,
        };
        let message = response.signing_message().unwrap();
        let bytes = sign_frame(message.clone(), &key);
        assert_eq!(expected.verify(&bytes, 20), Ok(None));
        assert_eq!(expected.verify(&bytes, 30), Err(Expired));
        assert_eq!(
            expected.verify(&sign_frame(message, &other), 20),
            Err(InvalidResponse)
        );

        request.selector.pay_atoms = "1".into();
        response.request_digest = request.digest().unwrap();
        assert_eq!(
            expected.verify(&sign_frame(response.signing_message().unwrap(), &key), 20),
            Err(InvalidResponse)
        );
        request.selector.pay_atoms = u64::MAX.to_string();
        request.challenge = [17; 32];
        response.request_digest = request.digest().unwrap();
        assert_eq!(
            expected.verify(&sign_frame(response.signing_message().unwrap(), &key), 20),
            Err(InvalidResponse)
        );

        response.request_digest = expected.request_digest;
        response.issued_at = expected.started_at - 1;
        assert_eq!(
            expected.verify(&sign_frame(response.signing_message().unwrap(), &key), 20),
            Err(InvalidResponse)
        );
        response.issued_at = expected.started_at;
        response.enrollment = [19; 32];
        assert_eq!(
            expected.verify(&sign_frame(response.signing_message().unwrap(), &key), 20),
            Err(InvalidResponse)
        );
    }
}
