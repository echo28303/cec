//! S07 trusted-display transcript and protected carrier framing.
//!
//! QR2 authenticates the response only when the native host gets it from the
//! user's direct scan of the intended source display. Age alone does not
//! authenticate who encrypted a file to the public request recipient.

use std::{
    io::{Read, Write},
    time::Duration,
};

use age::x25519::{Identity, Recipient};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{
    WalletError,
    native_session::exchange_selected::{SPENDING_EXPECTATION_BYTES, VIEWING_EXPECTATION_BYTES},
    selected_spending, wallet_recovery_package,
};

pub const MAX_QR_DECODED_BYTES: usize = 512;
pub const MAX_QR_ASCII_BYTES: usize = 704;
pub const PAIRING_LIFETIME: Duration = Duration::from_secs(600);

const QR_PREFIX: &str = "CEC-S07:";
const REQUEST_TAG: &[u8; 8] = b"CECS07R1";
const CONFIRMATION_TAG: &[u8; 8] = b"CECS07C1";
const FILE_TAG: &[u8; 8] = b"CECS07A1";
const ENVELOPE_TAG: &[u8; 8] = b"CECS07E1";

const RECIPIENT_TEXT_BYTES: usize = 62;
const REQUEST_BYTES: usize = 8 + 1 + 32 + RECIPIENT_TEXT_BYTES + 32 + 8;
const CONFIRMATION_BYTES: usize = 8 + 1 + 32 + 32 + 32 + 8 + 32;

// The exchange supports at most 8 MiB of exact typed expectation bytes.
// FullWallet's bundle contains the bounded PortablePlan and existing canonical
// IntendedRecord/ApprovalRecord JSON. It includes every covered and uncovered
// row, even for v2 catalogs with thousands of uncovered import receipts.
// An oversized bundle refuses before approval. Neither a count nor an inner
// format limit can substitute for checking the combined serialized length.
pub(crate) const MAX_EXPECTATIONS: usize = 8 * 1024 * 1024;
const ENVELOPE_FIXED_BYTES: usize = 8 + REQUEST_BYTES + 32 + 8 + 4 + 4;
const FULL_WALLET_SECRET_BYTES: usize = 32;
const AGE_HEADER_BYTES: usize = 512;
const AGE_NONCE_BYTES: usize = 16;
const AGE_CHUNK_BYTES: usize = 64 * 1024;
const AGE_CHUNK_TAG_BYTES: usize = 16;
static FULL_WALLET_ZERO_SUFFIX: [u8; AGE_CHUNK_BYTES] = [0; AGE_CHUNK_BYTES];

pub(crate) const MAX_CARRIER_BYTES: usize = ExchangeKind::FullWallet.max_carrier_bytes();

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExchangeKind {
    FullWallet,
    SelectedSpending,
    SelectedViewing,
}

impl ExchangeKind {
    fn tag(self) -> u8 {
        match self {
            Self::FullWallet => 1,
            Self::SelectedSpending => 2,
            Self::SelectedViewing => 3,
        }
    }

    fn from_tag(tag: u8) -> Result<Self, ExchangeError> {
        match tag {
            1 => Ok(Self::FullWallet),
            2 => Ok(Self::SelectedSpending),
            3 => Ok(Self::SelectedViewing),
            _ => Err(ExchangeError::Framing),
        }
    }

    const fn max_inner_bytes(self) -> usize {
        match self {
            Self::FullWallet => wallet_recovery_package::MAX_CIPHERTEXT,
            Self::SelectedSpending => selected_spending::MAX_SELECTED_CIPHERTEXT_BYTES,
            Self::SelectedViewing => cec_disclosure::account_view::MAX_CIPHERTEXT_BYTES,
        }
    }

    const fn opening_secret_bytes(self) -> usize {
        match self {
            Self::FullWallet => FULL_WALLET_SECRET_BYTES + AGE_CHUNK_BYTES,
            Self::SelectedSpending | Self::SelectedViewing => 0,
        }
    }

    const fn max_expectation_bytes(self) -> usize {
        match self {
            Self::FullWallet => MAX_EXPECTATIONS,
            Self::SelectedSpending => SPENDING_EXPECTATION_BYTES,
            Self::SelectedViewing => VIEWING_EXPECTATION_BYTES,
        }
    }
    const fn max_carrier_bytes(self) -> usize {
        let plain = ENVELOPE_FIXED_BYTES
            + self.opening_secret_bytes()
            + self.max_expectation_bytes()
            + self.max_inner_bytes();
        FILE_TAG.len()
            + AGE_HEADER_BYTES
            + AGE_NONCE_BYTES
            + plain
            + plain.div_ceil(AGE_CHUNK_BYTES) * AGE_CHUNK_TAG_BYTES
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ExchangeError {
    #[error("invalid exchange framing")]
    Framing,
    #[error("invalid pairing lifetime")]
    Expired,
    #[error("exchange binding mismatch")]
    Binding,
    #[error("exchange cryptographic operation refused")]
    Crypto,
    #[error("exchange byte limit exceeded")]
    Limit,
}

impl From<ExchangeError> for WalletError {
    fn from(err: ExchangeError) -> Self {
        match err {
            ExchangeError::Crypto => Self::Crypto,
            _ => Self::RecoveryGuarded,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairingRequest {
    pub(crate) request_id: [u8; 32],
    pub(crate) kind: ExchangeKind,
    pub(crate) recipient: Recipient,
    pub(crate) destination_token: [u8; 32],
    pub(crate) expires_unix_seconds: u64,
}

impl PairingRequest {
    pub fn request_id(&self) -> [u8; 32] {
        self.request_id
    }

    pub fn kind(&self) -> ExchangeKind {
        self.kind
    }

    pub fn recipient(&self) -> &Recipient {
        &self.recipient
    }

    pub(crate) fn new(
        kind: ExchangeKind,
        identity: &Identity,
        now_unix_seconds: u64,
    ) -> Result<Self, ExchangeError> {
        let mut request_id = [0; 32];
        let mut destination_token = [0; 32];
        OsRng
            .try_fill_bytes(&mut request_id)
            .and_then(|_| OsRng.try_fill_bytes(&mut destination_token))
            .map_err(|_| ExchangeError::Crypto)?;
        if request_id == [0; 32] || destination_token == [0; 32] {
            return Err(ExchangeError::Crypto);
        }
        Ok(Self {
            request_id,
            kind,
            recipient: identity.to_public(),
            destination_token,
            expires_unix_seconds: now_unix_seconds
                .checked_add(PAIRING_LIFETIME.as_secs())
                .ok_or(ExchangeError::Expired)?,
        })
    }

    /// Convert the public wall-clock expiry to a bounded local duration once.
    /// The native coordinator owns the monotonic deadline and replay checks.
    pub(crate) fn remaining(&self, now_unix_seconds: u64) -> Result<Duration, ExchangeError> {
        let remaining = self
            .expires_unix_seconds
            .checked_sub(now_unix_seconds)
            .filter(|seconds| (1..=PAIRING_LIFETIME.as_secs()).contains(seconds))
            .ok_or(ExchangeError::Expired)?;
        Ok(Duration::from_secs(remaining))
    }

    fn canonical_bytes(&self) -> [u8; REQUEST_BYTES] {
        let mut bytes = [0; REQUEST_BYTES];
        bytes[..8].copy_from_slice(REQUEST_TAG);
        bytes[8] = self.kind.tag();
        bytes[9..41].copy_from_slice(&self.request_id);
        bytes[41..103].copy_from_slice(self.recipient.to_string().as_bytes());
        bytes[103..135].copy_from_slice(&self.destination_token);
        bytes[135..].copy_from_slice(&self.expires_unix_seconds.to_be_bytes());
        bytes
    }

    pub fn to_qr(&self) -> String {
        encode_qr(&self.canonical_bytes())
    }

    pub fn from_qr(qr: &str) -> Result<Self, ExchangeError> {
        let bytes = decode_qr::<REQUEST_BYTES>(qr)?;
        if &bytes[..8] != REQUEST_TAG {
            return Err(ExchangeError::Framing);
        }
        let recipient_text =
            std::str::from_utf8(&bytes[41..103]).map_err(|_| ExchangeError::Framing)?;
        let request = Self {
            kind: ExchangeKind::from_tag(bytes[8])?,
            request_id: array(&bytes[9..41])?,
            recipient: checked_recipient(recipient_text)?,
            destination_token: array(&bytes[103..135])?,
            expires_unix_seconds: u64::from_be_bytes(array(&bytes[135..])?),
        };
        if request.request_id == [0; 32]
            || request.destination_token == [0; 32]
            || request.expires_unix_seconds == 0
        {
            return Err(ExchangeError::Framing);
        }
        Ok(request)
    }

    pub(crate) fn commitment(&self) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(b"CEC-S07-REQUEST-v1\0");
        hash.update(self.canonical_bytes());
        hash.finalize().into()
    }
}

/// Age 0.12.1 panics when wrapping to a low-order key. Reuse its checksum
/// and canonical encoding checks before unpacking the public Bech32 groups
/// to inspect their little-endian X25519 coordinate.
fn checked_recipient(text: &str) -> Result<Recipient, ExchangeError> {
    let recipient: Recipient = text.parse().map_err(|_| ExchangeError::Framing)?;
    if recipient.to_string() != text {
        return Err(ExchangeError::Framing);
    }
    let groups = text
        .as_bytes()
        .get(4..RECIPIENT_TEXT_BYTES - 6)
        .ok_or(ExchangeError::Framing)?;
    let mut coordinate = [0; 32];
    const DATA_ALPHABET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    let mut accumulator = 0u16;
    let mut bits = 0;
    let mut bytes = coordinate.iter_mut();
    for group in groups {
        let value = DATA_ALPHABET
            .iter()
            .position(|&symbol| symbol == *group)
            .ok_or(ExchangeError::Framing)?;
        accumulator = (accumulator << 5) | value as u16;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            *bytes.next().ok_or(ExchangeError::Framing)? = (accumulator >> bits) as u8;
        }
    }
    if bytes.next().is_some() || accumulator & 15 != 0 || !contributory_u(&coordinate) {
        return Err(ExchangeError::Framing);
    }
    Ok(recipient)
}

fn contributory_u(coordinate: &[u8; 32]) -> bool {
    // Require u < p-1 (p = 2^255 - 19), rejecting p-1 and any noncanonical aliases.
    let mut minus_one = [0xff; 32];
    minus_one[0] = 0xec;
    minus_one[31] = 0x7f;
    let mut one = [0; 32];
    one[0] = 1;
    // The remaining two canonical low-order coordinates are from the X25519
    // low-order table in curve25519-dalek (adapted from cr.yp.to/ecdh.html).
    const ORDER_EIGHT: [[u8; 32]; 2] = [
        [
            0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f,
            0xc4, 0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16,
            0x5f, 0x49, 0xb8, 0x00,
        ],
        [
            0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83,
            0xef, 0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd,
            0xd0, 0x9f, 0x11, 0x57,
        ],
    ];
    coordinate.iter().rev().cmp(minus_one.iter().rev()).is_lt()
        && *coordinate != [0; 32]
        && *coordinate != one
        && !ORDER_EIGHT.contains(coordinate)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairingConfirmation {
    pub(crate) kind: ExchangeKind,
    pub(crate) request_commitment: [u8; 32],
    pub(crate) source_commitment: [u8; 32],
    pub(crate) expectation_commitment: [u8; 32],
    pub(crate) saved_len: u64,
    pub(crate) saved_digest: [u8; 32],
}

impl PairingConfirmation {
    pub fn saved_digest(&self) -> [u8; 32] {
        self.saved_digest
    }

    pub fn kind(&self) -> ExchangeKind {
        self.kind
    }

    pub(crate) fn for_saved(
        request: &PairingRequest,
        source_capture: [u8; 32],
        source_generation: u64,
        expectations: &[u8],
        saved: &[u8],
    ) -> Result<Self, ExchangeError> {
        check_expectations(request.kind, expectations)?;
        check_saved_length(request.kind, saved.len() as u64)?;
        let request_commitment = request.commitment();
        Ok(Self {
            kind: request.kind,
            request_commitment,
            source_commitment: source_commitment(
                request_commitment,
                source_capture,
                source_generation,
            ),
            expectation_commitment: expectation_commitment(request_commitment, expectations),
            saved_len: saved.len() as u64,
            saved_digest: Sha256::digest(saved).into(),
        })
    }

    pub fn to_qr(&self) -> String {
        let mut bytes = [0; CONFIRMATION_BYTES];
        bytes[..8].copy_from_slice(CONFIRMATION_TAG);
        bytes[8] = self.kind.tag();
        bytes[9..41].copy_from_slice(&self.request_commitment);
        bytes[41..73].copy_from_slice(&self.source_commitment);
        bytes[73..105].copy_from_slice(&self.expectation_commitment);
        bytes[105..113].copy_from_slice(&self.saved_len.to_be_bytes());
        bytes[113..].copy_from_slice(&self.saved_digest);
        encode_qr(&bytes)
    }

    pub fn from_qr(qr: &str) -> Result<Self, ExchangeError> {
        let bytes = decode_qr::<CONFIRMATION_BYTES>(qr)?;
        if &bytes[..8] != CONFIRMATION_TAG {
            return Err(ExchangeError::Framing);
        }
        let confirmation = Self {
            kind: ExchangeKind::from_tag(bytes[8])?,
            request_commitment: array(&bytes[9..41])?,
            source_commitment: array(&bytes[41..73])?,
            expectation_commitment: array(&bytes[73..105])?,
            saved_len: u64::from_be_bytes(array(&bytes[105..113])?),
            saved_digest: array(&bytes[113..])?,
        };
        check_saved_length(confirmation.kind, confirmation.saved_len)?;
        Ok(confirmation)
    }

    pub(crate) fn matches_request(&self, request: &PairingRequest) -> Result<(), ExchangeError> {
        if self.kind != request.kind || self.request_commitment != request.commitment() {
            return Err(ExchangeError::Binding);
        }
        Ok(())
    }

    pub(crate) fn verify_saved(&self, saved: &[u8]) -> Result<(), ExchangeError> {
        check_saved_length(self.kind, self.saved_len)?;
        if saved.len() as u64 != self.saved_len
            || self.saved_digest != <[u8; 32]>::from(Sha256::digest(saved))
        {
            return Err(ExchangeError::Binding);
        }
        Ok(())
    }
}

fn array<const N: usize>(bytes: &[u8]) -> Result<[u8; N], ExchangeError> {
    bytes.try_into().map_err(|_| ExchangeError::Framing)
}

fn encode_qr(bytes: &[u8]) -> String {
    format!("{QR_PREFIX}{}", URL_SAFE_NO_PAD.encode(bytes))
}

fn decode_qr<const N: usize>(qr: &str) -> Result<[u8; N], ExchangeError> {
    if qr.len() > MAX_QR_ASCII_BYTES || N > MAX_QR_DECODED_BYTES {
        return Err(ExchangeError::Limit);
    }
    let base64 = qr.strip_prefix(QR_PREFIX).ok_or(ExchangeError::Framing)?;
    if base64.len() != (N * 4).div_ceil(3) {
        return Err(ExchangeError::Framing);
    }
    let mut bytes = [0; MAX_QR_DECODED_BYTES];
    let len = URL_SAFE_NO_PAD
        .decode_slice(base64, &mut bytes)
        .map_err(|_| ExchangeError::Framing)?;
    if len != N || encode_qr(&bytes[..len]) != qr {
        return Err(ExchangeError::Framing);
    }
    array(&bytes[..len])
}

fn source_commitment(request: [u8; 32], capture: [u8; 32], generation: u64) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"CEC-S07-SOURCE-v1\0");
    hash.update(request);
    hash.update(capture);
    hash.update(generation.to_be_bytes());
    hash.finalize().into()
}

fn expectation_commitment(request: [u8; 32], expectations: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"CEC-S07-EXPECTATIONS-v1\0");
    hash.update(request);
    hash.update(expectations);
    hash.finalize().into()
}

fn check_expectations(kind: ExchangeKind, expectations: &[u8]) -> Result<(), ExchangeError> {
    check_field_length(expectations.len(), kind.max_expectation_bytes())
}

fn check_field_length(len: usize, cap: usize) -> Result<(), ExchangeError> {
    if len > cap {
        return Err(ExchangeError::Limit);
    }
    if len == 0 {
        return Err(ExchangeError::Framing);
    }
    Ok(())
}

fn check_saved_length(kind: ExchangeKind, len: u64) -> Result<(), ExchangeError> {
    if len > kind.max_carrier_bytes() as u64 {
        return Err(ExchangeError::Limit);
    }
    if len <= FILE_TAG.len() as u64 {
        return Err(ExchangeError::Framing);
    }
    Ok(())
}

pub(crate) fn seal_carrier(
    request: &PairingRequest,
    source_capture: [u8; 32],
    source_generation: u64,
    expectations: &[u8],
    inner: &[u8],
    opening_secret: Option<&[u8; FULL_WALLET_SECRET_BYTES]>,
) -> Result<Vec<u8>, ExchangeError> {
    check_expectations(request.kind, expectations)?;
    check_field_length(inner.len(), request.kind.max_inner_bytes())?;
    if opening_secret.is_some() != (request.kind == ExchangeKind::FullWallet) {
        return Err(ExchangeError::Framing);
    }

    let recipient = checked_recipient(&request.recipient.to_string())?;
    let encryptor =
        age::Encryptor::with_recipients(std::iter::once(&recipient as &dyn age::Recipient))
            .map_err(|_| ExchangeError::Crypto)?;
    let plain_len = ENVELOPE_FIXED_BYTES
        .checked_add(request.kind.opening_secret_bytes())
        .and_then(|len| len.checked_add(expectations.len()))
        .and_then(|len| len.checked_add(inner.len()))
        .ok_or(ExchangeError::Limit)?;
    let mut saved = Vec::new();
    saved
        .try_reserve_exact(
            FILE_TAG.len()
                + AGE_HEADER_BYTES
                + AGE_NONCE_BYTES
                + plain_len
                + plain_len.div_ceil(AGE_CHUNK_BYTES) * AGE_CHUNK_TAG_BYTES,
        )
        .map_err(|_| ExchangeError::Limit)?;
    saved.extend_from_slice(FILE_TAG);
    let mut writer = encryptor
        .wrap_output(saved)
        .map_err(|_| ExchangeError::Crypto)?;
    writer
        .write_all(ENVELOPE_TAG)
        .and_then(|_| writer.write_all(&request.canonical_bytes()))
        .and_then(|_| writer.write_all(&source_capture))
        .and_then(|_| writer.write_all(&source_generation.to_be_bytes()))
        .and_then(|_| writer.write_all(&(expectations.len() as u32).to_be_bytes()))
        .and_then(|_| writer.write_all(&(inner.len() as u32).to_be_bytes()))
        .map_err(|_| ExchangeError::Crypto)?;
    writer
        .write_all(expectations)
        .and_then(|_| writer.write_all(inner))
        .map_err(|_| ExchangeError::Crypto)?;
    if let Some(secret) = opening_secret {
        // Pinned age 0.12.1 reuses one preallocated 64 KiB plaintext Vec.
        // One full zero chunk overwrites every slot regardless of the current
        // offset. The in-memory output already has capacity for all bytes.
        writer
            .write_all(secret)
            .and_then(|_| writer.write_all(&FULL_WALLET_ZERO_SUFFIX))
            .map_err(|_| ExchangeError::Crypto)?;
    }
    let saved = writer.finish().map_err(|_| ExchangeError::Crypto)?;
    check_saved_length(request.kind, saved.len() as u64)?;
    Ok(saved)
}

pub(crate) struct OpenedCarrier {
    pub(crate) source_capture: [u8; 32],
    pub(crate) source_generation: u64,
    pub(crate) expectations: Zeroizing<Vec<u8>>,
    pub(crate) inner: Zeroizing<Vec<u8>>,
    pub(crate) opening_secret: Option<Zeroizing<[u8; FULL_WALLET_SECRET_BYTES]>>,
}

pub(crate) fn open_carrier(
    request: &PairingRequest,
    confirmation: &PairingConfirmation,
    identity: &Identity,
    saved: &[u8],
) -> Result<OpenedCarrier, ExchangeError> {
    confirmation.matches_request(request)?;
    confirmation.verify_saved(saved)?;
    if identity.to_public() != request.recipient {
        return Err(ExchangeError::Binding);
    }
    let encrypted = saved.strip_prefix(FILE_TAG).ok_or(ExchangeError::Framing)?;
    check_age_header(encrypted)?;
    let decryptor = age::Decryptor::new_buffered(encrypted).map_err(|_| ExchangeError::Framing)?;
    let mut reader = decryptor
        .decrypt(std::iter::once(identity as &dyn age::Identity))
        .map_err(|_| ExchangeError::Crypto)?;

    let tag = read_array::<8>(&mut reader)?;
    let repeated_request = read_array::<REQUEST_BYTES>(&mut reader)?;
    if &tag != ENVELOPE_TAG || repeated_request != request.canonical_bytes() {
        return Err(ExchangeError::Binding);
    }
    let source_capture = read_array(&mut reader)?;
    let source_generation = u64::from_be_bytes(read_array(&mut reader)?);
    if source_commitment(
        confirmation.request_commitment,
        source_capture,
        source_generation,
    ) != confirmation.source_commitment
    {
        return Err(ExchangeError::Binding);
    }
    let expectation_len = u32::from_be_bytes(read_array(&mut reader)?) as usize;
    let inner_len = u32::from_be_bytes(read_array(&mut reader)?) as usize;
    check_field_length(expectation_len, request.kind.max_expectation_bytes())?;
    check_field_length(inner_len, request.kind.max_inner_bytes())?;
    let plain_len = ENVELOPE_FIXED_BYTES
        .checked_add(request.kind.opening_secret_bytes())
        .and_then(|len| len.checked_add(expectation_len))
        .and_then(|len| len.checked_add(inner_len))
        .ok_or(ExchangeError::Limit)?;
    if plain_len >= encrypted.len() {
        return Err(ExchangeError::Framing);
    }

    let expectations = read_field(&mut reader, expectation_len)?;
    if expectation_commitment(confirmation.request_commitment, &expectations)
        != confirmation.expectation_commitment
    {
        return Err(ExchangeError::Binding);
    }
    let inner = read_field(&mut reader, inner_len)?;
    let opening_secret = if request.kind == ExchangeKind::FullWallet {
        let mut secret = Zeroizing::new([0; FULL_WALLET_SECRET_BYTES]);
        reader
            .read_exact(secret.as_mut_slice())
            .map_err(|_| ExchangeError::Crypto)?;
        let mut block = Zeroizing::new([0; 1024]);
        for expected in FULL_WALLET_ZERO_SUFFIX.chunks_exact(block.len()) {
            reader
                .read_exact(block.as_mut_slice())
                .map_err(|_| ExchangeError::Crypto)?;
            if block.as_slice() != expected {
                return Err(ExchangeError::Framing);
            }
        }
        Some(secret)
    } else {
        None
    };
    let mut trailing = Zeroizing::new([0; 1]);
    if reader
        .read(trailing.as_mut_slice())
        .map_err(|_| ExchangeError::Crypto)?
        != 0
    {
        return Err(ExchangeError::Framing);
    }
    Ok(OpenedCarrier {
        source_capture,
        source_generation,
        expectations,
        inner,
        opening_secret,
    })
}

/// Bound the age parser before it allocates a header. The writer uses one
/// X25519 stanza and age 0.12.1 adds one random grease stanza. Reject any
/// additional recipient stanza. The age library checks the actual header MAC.
fn check_age_header(encrypted: &[u8]) -> Result<(), ExchangeError> {
    let prefix = &encrypted[..encrypted.len().min(AGE_HEADER_BYTES)];
    let mut lines = prefix.split_inclusive(|byte| *byte == b'\n');
    if lines.next() != Some(b"age-encryption.org/v1\n")
        || !lines
            .next()
            .is_some_and(|line| line.starts_with(b"-> X25519 "))
        || !lines.next().is_some_and(|line| line.len() == 44)
        || !lines.next().is_some_and(|line| {
            line.strip_prefix(b"-> ")
                .and_then(|tail| tail.split(|byte| byte.is_ascii_whitespace()).next())
                .is_some_and(|tag| tag.ends_with(b"-grease"))
        })
    {
        return Err(ExchangeError::Framing);
    }
    for line in lines {
        if line.starts_with(b"-> ") {
            return Err(ExchangeError::Framing);
        }
        if line.starts_with(b"--- ") {
            if line.len() == 48 && line.ends_with(b"\n") {
                return Ok(());
            }
            break;
        }
    }
    Err(ExchangeError::Framing)
}

fn read_array<const N: usize>(reader: &mut impl Read) -> Result<[u8; N], ExchangeError> {
    let mut bytes = [0; N];
    reader
        .read_exact(&mut bytes)
        .map_err(|_| ExchangeError::Crypto)?;
    Ok(bytes)
}

fn read_field(reader: &mut impl Read, len: usize) -> Result<Zeroizing<Vec<u8>>, ExchangeError> {
    let mut bytes = Zeroizing::new(Vec::new());
    bytes
        .try_reserve_exact(len)
        .map_err(|_| ExchangeError::Limit)?;
    bytes.resize(len, 0);
    reader
        .read_exact(bytes.as_mut_slice())
        .map_err(|_| ExchangeError::Crypto)?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 10_000;
    const SOURCE: [u8; 32] = [7; 32];
    const GENERATION: u64 = 42;
    const EXPECTATIONS: &[u8] = b"native expectation encoding";
    const INNER: &[u8] = b"already protected inner ciphertext";

    fn fixture(kind: ExchangeKind) -> (Identity, PairingRequest) {
        let identity = Identity::generate();
        let request = PairingRequest::new(kind, &identity, NOW).unwrap();
        (identity, request)
    }

    fn confirm(request: &PairingRequest, saved: &[u8]) -> PairingConfirmation {
        PairingConfirmation::for_saved(request, SOURCE, GENERATION, EXPECTATIONS, saved).unwrap()
    }

    #[test]
    fn strict_qr_roles_lengths_recipient_and_lifetime() {
        let (_, request) = fixture(ExchangeKind::SelectedViewing);
        let qr = request.to_qr();
        assert_eq!(qr.len(), 199);
        assert_eq!(PairingRequest::from_qr(&qr).unwrap(), request);
        assert_eq!(request.remaining(NOW), Ok(PAIRING_LIFETIME));
        assert_eq!(request.remaining(NOW + 599), Ok(Duration::from_secs(1)));
        assert_eq!(request.remaining(NOW - 1), Err(ExchangeError::Expired));
        assert_eq!(request.remaining(NOW + 600), Err(ExchangeError::Expired));
        assert!(PairingConfirmation::from_qr(&qr).is_err());
        assert!(PairingRequest::from_qr(&format!("{qr}=")).is_err());
        assert!(PairingRequest::from_qr(&format!("{qr}\n")).is_err());
        assert_eq!(
            PairingRequest::from_qr(&"a".repeat(MAX_QR_ASCII_BYTES + 1)),
            Err(ExchangeError::Limit)
        );

        let mut bytes = request.canonical_bytes();
        bytes[8] = 4;
        assert!(PairingRequest::from_qr(&encode_qr(&bytes)).is_err());
        bytes[8] = request.kind.tag();
        for bad_recipient in [
            "age1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq5cu47z",
            "age1qyqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqj7vrya",
            "age1ur4h5lpmgxu2u9jku0a0r87ydtdqnr0tnsetrlvxvgz3vh6fhqqqzyt4v9",
            "age1t7wft09r2zxzfvwsk92eeql0tvzyghxytqwgapkcyf8dm5ylz9ts6wm9s8",
            "age1anlllllllllllllllllllllllllllllllllllllllllllllllals4n2t7m",
            "age1ahlllllllllllllllllllllllllllllllllllllllllllllllalsn46ayy",
            "age1pyqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqzqqyr3apl",
        ] {
            assert!(bad_recipient.parse::<Recipient>().is_ok());
            bytes[41..103].copy_from_slice(bad_recipient.as_bytes());
            assert_eq!(
                PairingRequest::from_qr(&encode_qr(&bytes)),
                Err(ExchangeError::Framing)
            );
        }

        let saved = seal_carrier(&request, SOURCE, GENERATION, EXPECTATIONS, INNER, None).unwrap();
        let confirmation = confirm(&request, &saved);
        let qr = confirmation.to_qr();
        assert_eq!(qr.len(), 202);
        assert_eq!(PairingConfirmation::from_qr(&qr).unwrap(), confirmation);
        assert!(PairingRequest::from_qr(&qr).is_err());

        let mut excessive = confirmation;
        excessive.saved_len = request.kind.max_carrier_bytes() as u64 + 1;
        assert_eq!(
            PairingConfirmation::from_qr(&excessive.to_qr()),
            Err(ExchangeError::Limit)
        );
    }

    #[test]
    fn all_three_carriers_bind_exact_request_and_typed_expectations() {
        for kind in [
            ExchangeKind::FullWallet,
            ExchangeKind::SelectedSpending,
            ExchangeKind::SelectedViewing,
        ] {
            let (identity, request) = fixture(kind);
            let secret = [31; 32];
            let secret = (kind == ExchangeKind::FullWallet).then_some(&secret);
            let saved =
                seal_carrier(&request, SOURCE, GENERATION, EXPECTATIONS, INNER, secret).unwrap();
            let confirmation = confirm(&request, &saved);
            let opened = open_carrier(&request, &confirmation, &identity, &saved).unwrap();
            assert_eq!(opened.source_capture, SOURCE);
            assert_eq!(opened.source_generation, GENERATION);
            assert_eq!(opened.expectations.as_slice(), EXPECTATIONS);
            assert_eq!(opened.inner.as_slice(), INNER);
            assert_eq!(opened.opening_secret.as_deref(), secret);

            let fresh = PairingRequest::new(kind, &identity, NOW).unwrap();
            let fresh_commitments = confirm(&fresh, &saved);
            assert_ne!(
                confirmation.source_commitment,
                fresh_commitments.source_commitment
            );
            assert_ne!(
                confirmation.expectation_commitment,
                fresh_commitments.expectation_commitment
            );
            assert!(matches!(
                open_carrier(&fresh, &confirmation, &identity, &saved),
                Err(ExchangeError::Binding)
            ));
            assert!(matches!(
                open_carrier(&fresh, &fresh_commitments, &identity, &saved),
                Err(ExchangeError::Binding)
            ));
        }
    }

    #[test]
    fn trusted_confirmation_refuses_attacker_ciphertext_and_other_bindings() {
        let (identity, request) = fixture(ExchangeKind::SelectedSpending);
        let saved = seal_carrier(&request, SOURCE, GENERATION, EXPECTATIONS, INNER, None).unwrap();
        let confirmation = confirm(&request, &saved);
        let attacker =
            seal_carrier(&request, [8; 32], GENERATION, EXPECTATIONS, INNER, None).unwrap();
        assert!(matches!(
            open_carrier(&request, &confirmation, &identity, &attacker),
            Err(ExchangeError::Binding)
        ));
        let other_identity = Identity::generate();
        assert!(matches!(
            open_carrier(&request, &confirmation, &other_identity, &saved),
            Err(ExchangeError::Binding)
        ));

        let mut changed = request.clone();
        changed.destination_token[0] ^= 1;
        assert!(matches!(
            open_carrier(&changed, &confirm(&changed, &saved), &identity, &saved),
            Err(ExchangeError::Binding)
        ));

        changed.kind = ExchangeKind::SelectedViewing;
        assert!(matches!(
            open_carrier(&changed, &confirm(&changed, &saved), &identity, &saved),
            Err(ExchangeError::Binding)
        ));

        let mut wrong_expectation = confirmation;
        wrong_expectation.expectation_commitment[0] ^= 1;
        assert!(matches!(
            open_carrier(&request, &wrong_expectation, &identity, &saved),
            Err(ExchangeError::Binding)
        ));
    }

    #[test]
    fn full_wallet_requires_the_exact_authenticated_zero_suffix() {
        let (identity, request) = fixture(ExchangeKind::FullWallet);
        let secret = Zeroizing::new([31; FULL_WALLET_SECRET_BYTES]);
        for len in [
            INNER.len(),
            AGE_CHUNK_BYTES - ENVELOPE_FIXED_BYTES - EXPECTATIONS.len() - 16,
        ] {
            let inner = vec![9; len];
            let saved = seal_carrier(
                &request,
                SOURCE,
                GENERATION,
                EXPECTATIONS,
                &inner,
                Some(&secret),
            )
            .unwrap();
            let opened =
                open_carrier(&request, &confirm(&request, &saved), &identity, &saved).unwrap();
            assert_eq!(opened.opening_secret.unwrap().as_slice(), secret.as_slice());

            let mut changed =
                Zeroizing::new(age::decrypt(&identity, &saved[FILE_TAG.len()..]).unwrap());
            let suffix = changed.len() - AGE_CHUNK_BYTES;
            assert_eq!(&changed[suffix - secret.len()..suffix], secret.as_slice());
            assert_eq!(&changed[suffix..], FULL_WALLET_ZERO_SUFFIX.as_slice());
            changed[suffix + 1024] = 1;
            let mut damaged = FILE_TAG.to_vec();
            damaged.extend(age::encrypt(&request.recipient, &changed).unwrap());
            assert!(matches!(
                open_carrier(&request, &confirm(&request, &damaged), &identity, &damaged),
                Err(ExchangeError::Framing)
            ));
        }
    }

    #[test]
    fn bounded_envelope_requires_authenticated_eof() {
        let (identity, request) = fixture(ExchangeKind::SelectedViewing);
        assert_eq!(
            check_expectations(ExchangeKind::FullWallet, &vec![0; MAX_EXPECTATIONS + 1]),
            Err(ExchangeError::Limit)
        );
        assert_eq!(
            seal_carrier(
                &request,
                SOURCE,
                GENERATION,
                EXPECTATIONS,
                &vec![0; request.kind.max_inner_bytes() + 1],
                None,
            ),
            Err(ExchangeError::Limit)
        );
        assert_eq!(
            seal_carrier(
                &request,
                SOURCE,
                GENERATION,
                EXPECTATIONS,
                INNER,
                Some(&[7; 32]),
            ),
            Err(ExchangeError::Framing)
        );

        // A valid full-size last age chunk requires an additional authenticated
        // read to distinguish EOF from a subsequent trailing chunk.
        let inner = vec![0; AGE_CHUNK_BYTES - ENVELOPE_FIXED_BYTES - EXPECTATIONS.len()];
        let saved = seal_carrier(&request, SOURCE, GENERATION, EXPECTATIONS, &inner, None).unwrap();
        let confirmation = confirm(&request, &saved);
        assert!(open_carrier(&request, &confirmation, &identity, &saved).is_ok());

        let mut tampered = saved.clone();
        *tampered.last_mut().unwrap() ^= 1;
        let truncated = &saved[..saved.len() - 1];
        let mut appended = saved.clone();
        appended.push(0);
        for damaged in [tampered.as_slice(), truncated, appended.as_slice()] {
            assert!(matches!(
                open_carrier(&request, &confirmation, &identity, damaged),
                Err(ExchangeError::Binding)
            ));
            assert!(
                open_carrier(&request, &confirm(&request, damaged), &identity, damaged).is_err()
            );
        }

        let plaintext = age::decrypt(&identity, &saved[FILE_TAG.len()..]).unwrap();
        let mut plaintext = Zeroizing::new(plaintext);
        plaintext.push(0);
        let mut padded = FILE_TAG.to_vec();
        padded.extend(age::encrypt(&request.recipient, &plaintext).unwrap());
        assert!(matches!(
            open_carrier(&request, &confirm(&request, &padded), &identity, &padded),
            Err(ExchangeError::Framing)
        ));
    }
}
