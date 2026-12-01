//! Compact public references and bounded, caller-supplied complete packages.
//!
//! These readers authenticate unapproved DATA only. A locator is an opaque
//! local caller key, never a URL, path, trust anchor or permission to fetch.
//! Native session, selection and deliberate draft guards belong to the caller.
use crate::{
    Id,
    native_requests::{FixedRequestProposal, verify_fixed_request_proposal},
    receiving_package::{MAX_PACKAGE_BYTES, ReceivingPackage},
};
use cec_crypto::{
    pndr_contacts::{ContactPublicKey, FIXED_REQUEST_LEN},
    pndr_nd1::Context,
};
use sha2::{Digest, Sha256};

const MAGIC: &[u8; 9] = b"CECSHARE\x01";
const HEADER_LEN: usize = MAGIC.len() + 1 + 4 + 4;
/// Largest possible canonical text: three full SHA256/root hex values and a
/// 64-byte opaque local key. The shortest key produces 215 bytes, longest 278.
pub const MAX_REFERENCE_BYTES: usize = 278;
pub const MAX_LOCATOR_KEY_BYTES: usize = 64;
pub const MAX_COMPLETE_RECEIVING_BYTES: usize = HEADER_LEN + MAX_PACKAGE_BYTES;
pub const MAX_COMPLETE_BYTES: usize = HEADER_LEN + MAX_PACKAGE_BYTES + FIXED_REQUEST_LEN;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SharePurpose {
    Receiving,
    FixedRequest,
}
impl SharePurpose {
    fn tag(self) -> u8 {
        match self {
            Self::Receiving => 1,
            Self::FixedRequest => 2,
        }
    }
    fn text(self) -> &'static str {
        match self {
            Self::Receiving => "r",
            Self::FixedRequest => "f",
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShareError {
    Malformed,
    Limit,
    UnsupportedVersion,
    UnsupportedPurpose,
    UnsupportedLocator,
    UnsupportedLegacyRequest,
    Unresolved,
    Binding,
    Authentication,
    NotCurrent,
}
pub type ShareResult<T> = std::result::Result<T, ShareError>;

/// Every expectation is selected independently by the native host. In
/// particular, none may be filled from a reference or resolver response.
pub struct ShareExpectations<'a> {
    pub recipient: ContactPublicKey,
    pub delivery: &'a Context,
    pub destination: Id,
    pub payer: ContactPublicKey,
}

/// Untrusted claims, even after canonical parsing. No serde construction or
/// verification/acceptance capability is provided by a reference.
#[derive(Clone, PartialEq, Eq)]
pub struct ShareReference {
    purpose: SharePurpose,
    context_digest: Id,
    root: Id,
    content_digest: Id,
    locator: String,
}
impl std::fmt::Debug for ShareReference {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ShareReference([UNAPPROVED PUBLIC DATA])")
    }
}
impl ShareReference {
    /// Exactly `cecshare:1:{r|f}:<context>:<root>:<content>:local:<key>`.
    /// Hex is lowercase and fixed width. No escapes, whitespace, redirects,
    /// slashes, percent encoding, Unicode or extra fields are accepted.
    pub fn parse(text: &str) -> ShareResult<Self> {
        if text.len() > MAX_REFERENCE_BYTES {
            return Err(ShareError::Limit);
        }
        let fields: Vec<_> = text.split(':').collect();
        if fields.len() != 8 || fields[0] != "cecshare" {
            return Err(ShareError::Malformed);
        }
        if fields[1] != "1" {
            return Err(ShareError::UnsupportedVersion);
        }
        let purpose = match fields[2] {
            "r" => SharePurpose::Receiving,
            "f" => SharePurpose::FixedRequest,
            _ => return Err(ShareError::UnsupportedPurpose),
        };
        let locator = format!("{}:{}", fields[6], fields[7]);
        check_locator(&locator)?;
        let value = Self {
            purpose,
            context_digest: parse_hex(fields[3])?,
            root: parse_hex(fields[4])?,
            content_digest: parse_hex(fields[5])?,
            locator,
        };
        if value.export() != text {
            return Err(ShareError::Malformed);
        }
        Ok(value)
    }
    pub fn export(&self) -> String {
        format!(
            "cecshare:1:{}:{}:{}:{}:{}",
            self.purpose.text(),
            hex::encode(self.context_digest),
            hex::encode(self.root),
            hex::encode(self.content_digest),
            self.locator,
        )
    }
    /// UTF-8/ASCII bytes ready for a QR encoder or exact copy operation.
    pub fn encoder_bytes(&self) -> Vec<u8> {
        self.export().into_bytes()
    }
    pub fn purpose(&self) -> SharePurpose {
        self.purpose
    }
    pub fn locator(&self) -> &str {
        &self.locator
    }
    pub fn context_digest(&self) -> Id {
        self.context_digest
    }
    pub fn root(&self) -> Id {
        self.root
    }
    pub fn content_digest(&self) -> Id {
        self.content_digest
    }
}
fn parse_hex(text: &str) -> ShareResult<Id> {
    if text.len() != 64
        || !text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(ShareError::Malformed);
    }
    let mut value = [0; 32];
    hex::decode_to_slice(text, &mut value).map_err(|_| ShareError::Malformed)?;
    Ok(value)
}
fn check_locator(locator: &str) -> ShareResult<()> {
    let key = locator
        .strip_prefix("local:")
        .ok_or(ShareError::UnsupportedLocator)?;
    if key.is_empty() || key.len() > MAX_LOCATOR_KEY_BYTES {
        return Err(ShareError::Limit);
    }
    if !key
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(ShareError::UnsupportedLocator);
    }
    Ok(())
}
/// Domain-separated digest of the actual full canonical Context, including
/// purpose, role and generation, plus the share output purpose.
pub fn context_digest(context: &Context, purpose: SharePurpose) -> Id {
    let mut digest = Sha256::new();
    digest.update(b"CEC-SHARE-CONTEXT\x01");
    digest.update([purpose.tag()]);
    digest.update(context.encode().as_slice());
    digest.finalize().into()
}

enum VerifiedContent {
    Receiving(ReceivingPackage),
    FixedRequest(FixedRequestProposal),
}
/// The only authenticated result; still unapproved and without native authority.
/// Exact complete bytes are retained once for protected draft storage/fallback.
pub struct VerifiedShareProposal {
    content: VerifiedContent,
    encoded: Vec<u8>,
    verified_at: u64,
}
impl std::fmt::Debug for VerifiedShareProposal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("VerifiedShareProposal([UNAPPROVED DATA REDACTED])")
    }
}
impl VerifiedShareProposal {
    pub fn purpose(&self) -> SharePurpose {
        match self.content {
            VerifiedContent::Receiving(_) => SharePurpose::Receiving,
            VerifiedContent::FixedRequest(_) => SharePurpose::FixedRequest,
        }
    }
    pub fn receiving(&self) -> &ReceivingPackage {
        match &self.content {
            VerifiedContent::Receiving(value) => value,
            VerifiedContent::FixedRequest(value) => value.receiving(),
        }
    }
    pub fn fixed_request(&self) -> Option<&FixedRequestProposal> {
        match &self.content {
            VerifiedContent::Receiving(_) => None,
            VerifiedContent::FixedRequest(value) => Some(value),
        }
    }
    pub fn bytes(&self) -> &[u8] {
        &self.encoded
    }
    /// Reuse the checked immutable signatures, but never renew their lifetime.
    /// Native account/session/CURRENT/S06 checks remain separate requirements.
    pub fn ensure_current(&self, trusted_now: u64) -> ShareResult<()> {
        let receiving = self.receiving();
        if trusted_now < self.verified_at
            || trusted_now < receiving.issued_at()
            || trusted_now >= receiving.valid_until()
        {
            return Err(ShareError::NotCurrent);
        }
        if let Some(request) = self.fixed_request() {
            let body = request.request().body();
            if trusted_now < body.issued_at || trusted_now >= body.expires_at {
                return Err(ShareError::NotCurrent);
            }
        }
        Ok(())
    }
    /// Deliberate public export. The locator chooses no signer or trust anchor.
    pub fn reference(&self, locator: &str) -> ShareResult<ShareReference> {
        check_locator(locator)?;
        Ok(ShareReference {
            purpose: self.purpose(),
            context_digest: context_digest(self.receiving().context(), self.purpose()),
            root: self.receiving().root(),
            content_digest: Sha256::digest(&self.encoded).into(),
            locator: locator.to_owned(),
        })
    }
}

/// Wrap existing signed originals without conversion. Constructors establish
/// only a bounded envelope; `verify_complete` establishes authentication.
pub fn encode_complete_receiving(receiving: &[u8]) -> ShareResult<Vec<u8>> {
    encode_complete(SharePurpose::Receiving, receiving, &[])
}
pub fn encode_complete_fixed_request(receiving: &[u8], signed: &[u8]) -> ShareResult<Vec<u8>> {
    if signed.starts_with(b"PNDRS25R\x02") {
        return Err(ShareError::UnsupportedLegacyRequest);
    }
    encode_complete(SharePurpose::FixedRequest, receiving, signed)
}
fn encode_complete(purpose: SharePurpose, receiving: &[u8], signed: &[u8]) -> ShareResult<Vec<u8>> {
    if receiving.is_empty() || receiving.len() > MAX_PACKAGE_BYTES {
        return Err(ShareError::Limit);
    }
    if (purpose == SharePurpose::Receiving && !signed.is_empty())
        || (purpose == SharePurpose::FixedRequest && signed.len() != FIXED_REQUEST_LEN)
    {
        return Err(ShareError::Malformed);
    }
    let mut encoded = Vec::with_capacity(HEADER_LEN + receiving.len() + signed.len());
    encoded.extend_from_slice(MAGIC);
    encoded.push(purpose.tag());
    encoded.extend_from_slice(&(receiving.len() as u32).to_be_bytes());
    encoded.extend_from_slice(&(signed.len() as u32).to_be_bytes());
    encoded.extend_from_slice(receiving);
    encoded.extend_from_slice(signed);
    Ok(encoded)
}
pub(crate) fn decode_complete(bytes: &[u8]) -> ShareResult<(SharePurpose, &[u8], &[u8])> {
    if bytes.len() > MAX_COMPLETE_BYTES {
        return Err(ShareError::Limit);
    }
    if bytes.len() < HEADER_LEN || !bytes.starts_with(b"CECSHARE") {
        return Err(ShareError::Malformed);
    }
    if !bytes.starts_with(MAGIC) {
        return Err(ShareError::UnsupportedVersion);
    }
    let purpose = match bytes[9] {
        1 => SharePurpose::Receiving,
        2 => SharePurpose::FixedRequest,
        _ => return Err(ShareError::UnsupportedPurpose),
    };
    let receiving_len = u32::from_be_bytes(bytes[10..14].try_into().unwrap()) as usize;
    let signed_len = u32::from_be_bytes(bytes[14..18].try_into().unwrap()) as usize;
    if receiving_len == 0 || receiving_len > MAX_PACKAGE_BYTES || signed_len > FIXED_REQUEST_LEN {
        return Err(ShareError::Limit);
    }
    if HEADER_LEN + receiving_len + signed_len != bytes.len() {
        return Err(ShareError::Malformed);
    }
    let receiving = &bytes[HEADER_LEN..HEADER_LEN + receiving_len];
    let signed = &bytes[HEADER_LEN + receiving_len..];
    if signed.starts_with(b"PNDRS25R\x02") {
        return Err(ShareError::UnsupportedLegacyRequest);
    }
    if (purpose == SharePurpose::Receiving && signed_len != 0)
        || (purpose == SharePurpose::FixedRequest && signed_len != FIXED_REQUEST_LEN)
    {
        return Err(ShareError::Malformed);
    }
    Ok((purpose, receiving, signed))
}
/// Complete-package fallback, requiring no configured resolver. Uses the same
/// existing complete history and v3 request readers as resolved content.
pub fn verify_complete(
    bytes: &[u8],
    expected: &ShareExpectations<'_>,
    trusted_now: u64,
) -> ShareResult<VerifiedShareProposal> {
    let (purpose, receiving, signed) = decode_complete(bytes)?;
    let content = match purpose {
        SharePurpose::Receiving => VerifiedContent::Receiving(
            ReceivingPackage::verify(
                receiving,
                expected.recipient,
                expected.delivery,
                expected.destination,
                trusted_now,
            )
            .map_err(|_| ShareError::Authentication)?,
        ),
        SharePurpose::FixedRequest => VerifiedContent::FixedRequest(
            verify_fixed_request_proposal(
                signed,
                expected.recipient,
                expected.delivery,
                expected.destination,
                receiving,
                expected.payer,
                trusted_now,
            )
            .map_err(|_| ShareError::Authentication)?,
        ),
    };
    Ok(VerifiedShareProposal {
        content,
        encoded: bytes.to_vec(),
        verified_at: trusted_now,
    })
}

/// Authenticate only a receiving proposal. This route has no payer or request
/// terms and uses the complete original signed receiving history.
pub fn verify_complete_receiving(
    bytes: &[u8],
    recipient: ContactPublicKey,
    delivery: &Context,
    destination: Id,
    trusted_now: u64,
) -> ShareResult<VerifiedShareProposal> {
    let receiving = authenticate_retained_complete_receiving(
        bytes,
        recipient,
        delivery,
        destination,
        trusted_now,
    )?;
    receiving
        .checked_policy()
        .contact_valid_at(trusted_now)
        .map_err(|_| ShareError::Authentication)?;
    Ok(VerifiedShareProposal {
        content: VerifiedContent::Receiving(receiving),
        encoded: bytes.to_vec(),
        verified_at: trusted_now,
    })
}

/// Verify the copied installed role-1 successor against the independently
/// selected exact original Receive envelope. The original remains usable as
/// historical trust evidence after its send-validity interval ends.
#[cfg(all(
    feature = "wallet-accounts-candidate",
    feature = "pndr-local-network-candidate",
    target_os = "linux"
))]
pub fn verify_complete_receiving_successor(
    bytes: &[u8],
    trusted_original_envelope: &[u8],
    recipient: ContactPublicKey,
    delivery: &Context,
    destination: Id,
    trusted_now: u64,
) -> ShareResult<VerifiedShareProposal> {
    let (purpose, original, _) = decode_complete(trusted_original_envelope)?;
    if purpose != SharePurpose::Receiving {
        return Err(ShareError::UnsupportedPurpose);
    }
    let value = verify_complete_receiving(bytes, recipient, delivery, destination, trusted_now)?;
    value
        .receiving()
        .check_exact_successor(original)
        .map_err(|_| ShareError::Authentication)?;
    Ok(value)
}

/// Authenticate a saved receiving envelope for historical display. Spending
/// callers separately enforce validity for any leg they intend to approve.
pub(crate) fn authenticate_retained_complete_receiving(
    bytes: &[u8],
    recipient: ContactPublicKey,
    delivery: &Context,
    destination: Id,
    trusted_now: u64,
) -> ShareResult<ReceivingPackage> {
    let (purpose, receiving, _) = decode_complete(bytes)?;
    if purpose != SharePurpose::Receiving {
        return Err(ShareError::UnsupportedPurpose);
    }
    ReceivingPackage::authenticate_retained(
        receiving,
        recipient,
        delivery,
        destination,
        trusted_now,
    )
    .map_err(|_| ShareError::Authentication)
}
/// One explicitly selected local source supplies one bounded complete response.
/// This adapter performs no I/O, redirects, retries or credential forwarding.
/// `None` is explicitly unresolved; the caller may deliberately use full bytes
/// with `verify_complete` instead. An old pending reference still binds exact
/// bytes when the caller supplies that fallback through this function.
pub fn resolve_supplied(
    reference: &ShareReference,
    supplied_locator: &str,
    supplied_bytes: Option<&[u8]>,
    expected: &ShareExpectations<'_>,
    trusted_now: u64,
) -> ShareResult<VerifiedShareProposal> {
    check_locator(supplied_locator)?;
    if supplied_locator != reference.locator
        || reference.root != expected.recipient.contact_exchange_bytes()
        || reference.context_digest != context_digest(expected.delivery, reference.purpose)
    {
        return Err(ShareError::Binding);
    }
    let bytes = supplied_bytes.ok_or(ShareError::Unresolved)?;
    if bytes.len() > MAX_COMPLETE_BYTES {
        return Err(ShareError::Limit);
    }
    if Id::from(Sha256::digest(bytes)) != reference.content_digest {
        return Err(ShareError::Binding);
    }
    let proposal = verify_complete(bytes, expected, trusted_now)?;
    if proposal.purpose() != reference.purpose {
        return Err(ShareError::Binding);
    }
    Ok(proposal)
}

#[cfg(test)]
#[path = "native_share_tests.rs"]
mod tests;
