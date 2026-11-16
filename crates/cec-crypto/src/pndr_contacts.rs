//! Inactive application contact authority. Never a native SpendingKey or signer.
use orchard::primitives::redpallas::{Signature, SigningKey, SpendAuth, VerificationKey};
use rand_core::RngCore;
use std::sync::Mutex;
use zeroize::{Zeroize, Zeroizing};

pub const BUNDLE_BODY_LEN: usize = 2844;
/// Current receiving grammar: magic, format, root, four context IDs, bundle
/// generation/parent, issued/expiry, owner format and canonical owner32.
/// The unsigned projection is DATA; callers still verify the complete bundle.
pub const BUNDLE_DELIVERY_GENERATION_OFFSET: usize = 9 + 2 + 32 + 4 * 32 + 8 + 32 + 8 + 8 + 1 + 32;
pub const NOTICE_BODY_LEN: usize = 265;
pub const OBJECT_CAP: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Bounds,
    Kind,
    Key,
    Entropy,
    Signature,
    Context,
    Recipient,
    Policy,
    Expired,
    Future,
    Conflict,
}
pub type Result<T> = std::result::Result<T, Error>;

#[derive(Clone, Copy, Default)]
pub struct Metrics {
    pub keys: u64,
    pub exports: u64,
    pub import_attempts: u64,
    pub imports: u64,
    pub draws: u64,
    pub signs: u64,
    pub verifies: u64,
}
static COUNTS: Mutex<Metrics> = Mutex::new(Metrics {
    keys: 0,
    exports: 0,
    import_attempts: 0,
    imports: 0,
    draws: 0,
    signs: 0,
    verifies: 0,
});
pub fn metrics() -> Metrics {
    *COUNTS.lock().expect("CONTACT_COUNTER")
}

/// Full canonical nonidentity key. No alias, directory trust bit or short fingerprint.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ContactPublicKey([u8; 32]);
impl ContactPublicKey {
    pub fn parse(bytes: [u8; 32]) -> Result<Self> {
        let vk = VerificationKey::<SpendAuth>::try_from(bytes).map_err(|_| Error::Key)?;
        if vk.is_identity() || <[u8; 32]>::from(&vk) != bytes {
            return Err(Error::Key);
        }
        Ok(Self(bytes))
    }
    /// Explicit contact sharing; callers must not put this in public telemetry.
    pub fn contact_exchange_bytes(&self) -> [u8; 32] {
        self.0
    }
    pub fn verify_bundle(&self, body: &[u8], signature: &[u8; 64]) -> Result<()> {
        self.verify(1, body, signature)
    }
    pub fn verify_notice(&self, body: &[u8], signature: &[u8; 64]) -> Result<()> {
        self.verify(2, body, signature)
    }
    /// Typed application request verification. This is never monetary authority.
    pub fn verify_payment_request(&self, request: &SignedPaymentRequest) -> Result<()> {
        if request.body.requester != *self {
            return Err(Error::Key);
        }
        self.verify(3, &request.body.encode()?, &request.signature)
    }
    /// Verify the explicit v3 payer rule; this grants no payment authority.
    pub fn verify_fixed_request(&self, request: &SignedFixedRequest) -> Result<()> {
        if request.body.requester != *self {
            return Err(Error::Key);
        }
        self.verify(5, &request.body.encode()?, &request.signature)
    }
    /// S04 participant handoff authentication, independent of funding/release.
    pub fn verify_escrow_package(
        &self,
        package: &crate::pndr_escrow::ParticipantPackage,
        signature: &[u8; 64],
    ) -> Result<()> {
        self.verify(4, &package.encode().map_err(|_| Error::Bounds)?, signature)
    }
    fn verify(&self, kind: u8, body: &[u8], signature: &[u8; 64]) -> Result<()> {
        let msg = message(kind, body)?;
        let vk = VerificationKey::<SpendAuth>::try_from(self.0).map_err(|_| Error::Key)?;
        if vk.is_identity() {
            return Err(Error::Key);
        }
        COUNTS.lock().expect("CONTACT_COUNTER").verifies += 1;
        vk.verify(&msg, &Signature::<SpendAuth>::from(*signature))
            .map_err(|_| Error::Signature)
    }
}

/// Secret owner-recovery bytes for private persistence only. No Clone or Debug.
/// Owned bytes clear on drop; caller copies and upstream temporaries are not
/// covered by an all-copy erasure guarantee.
pub struct OwnerRecoveryMaterial([u8; 32]);
impl OwnerRecoveryMaterial {
    pub fn from_owner_recovery_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
    pub fn owner_recovery_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}
impl Drop for OwnerRecoveryMaterial {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// Independent issuer authority. No Clone or Debug; owner recovery is explicit.
/// Supported owned bytes and upstream scalars clear on drop; not all-copy erasure.
pub struct ContactIssuer(SigningKey<SpendAuth>);
impl ContactIssuer {
    pub fn generate() -> Result<Self> {
        for _ in 0..128 {
            let mut bytes = Zeroizing::new([0; 32]);
            COUNTS.lock().expect("CONTACT_COUNTER").draws += 1;
            rand_core::OsRng
                .try_fill_bytes(bytes.as_mut())
                .map_err(|_| Error::Entropy)?;
            if let Ok(sk) = SigningKey::<SpendAuth>::try_from(*bytes) {
                if !VerificationKey::from(&sk).is_identity() {
                    COUNTS.lock().expect("CONTACT_COUNTER").keys += 1;
                    return Ok(Self(sk));
                }
            }
        }
        Err(Error::Entropy)
    }
    pub fn public_key(&self) -> ContactPublicKey {
        ContactPublicKey(<[u8; 32]>::from(&VerificationKey::from(&self.0)))
    }
    /// Export only for private owner recovery; never log or publish these bytes.
    pub fn export_owner_recovery(&self) -> OwnerRecoveryMaterial {
        let material = OwnerRecoveryMaterial(self.0.to_bytes());
        COUNTS.lock().expect("CONTACT_COUNTER").exports += 1;
        material
    }
    /// Restore the exact canonical issuer scalar bound to the retained public key.
    /// No randomness is drawn and no substitute issuer is generated on failure.
    pub fn import_owner_recovery(
        material: OwnerRecoveryMaterial,
        expected: ContactPublicKey,
    ) -> Result<Self> {
        COUNTS.lock().expect("CONTACT_COUNTER").import_attempts += 1;
        let sk = SigningKey::<SpendAuth>::try_from(*material.owner_recovery_bytes())
            .map_err(|_| Error::Key)?;
        let canonical = Zeroizing::new(sk.to_bytes());
        let vk = VerificationKey::from(&sk);
        if &*canonical != material.owner_recovery_bytes()
            || vk.is_identity()
            || <[u8; 32]>::from(&vk) != expected.0
        {
            return Err(Error::Key);
        }
        COUNTS.lock().expect("CONTACT_COUNTER").imports += 1;
        Ok(Self(sk))
    }
    pub fn sign_bundle(&self, body: &[u8]) -> Result<[u8; 64]> {
        self.sign(1, body)
    }
    pub fn sign_notice(&self, body: &[u8]) -> Result<[u8; 64]> {
        self.sign(2, body)
    }
    /// Signs only the canonical fixed-amount request grammar, with its own domain.
    /// A request does not reserve inputs, authorize a payment, or prove payment.
    pub fn sign_payment_request(&self, body: PaymentRequestBody) -> Result<SignedPaymentRequest> {
        if body.requester != self.public_key() {
            return Err(Error::Key);
        }
        let signature = self.sign(3, &body.encode()?)?;
        Ok(SignedPaymentRequest { body, signature })
    }
    /// Signs only v3 canonical request terms, including the explicit payer rule.
    /// Sharing these signed terms does not identify a payer or prove payment.
    pub fn sign_fixed_request(&self, body: FixedRequestBody) -> Result<SignedFixedRequest> {
        if body.requester != self.public_key() {
            return Err(Error::Key);
        }
        let signature = self.sign(5, &body.encode()?)?;
        Ok(SignedFixedRequest { body, signature })
    }
    /// Signs only the bounded typed S04 escrow package; never a native signer.
    pub fn sign_escrow_package(
        &self,
        package: &crate::pndr_escrow::ParticipantPackage,
    ) -> Result<[u8; 64]> {
        self.sign(4, &package.encode().map_err(|_| Error::Bounds)?)
    }
    fn sign(&self, kind: u8, body: &[u8]) -> Result<[u8; 64]> {
        let msg = message(kind, body)?;
        COUNTS.lock().expect("CONTACT_COUNTER").signs += 1;
        // The maintained native OS RNG panics on entropy failure. Convert that
        // failure to an error; never substitute randomness or a deterministic RNG.
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            <[u8; 64]>::from(&self.0.sign(super::native_rng(), &msg))
        }))
        .map_err(|_| Error::Entropy)
    }
}
fn message(kind: u8, body: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let (len, tag): (usize, &[u8]) = match kind {
        1 => (BUNDLE_BODY_LEN, b"PNDRS08B\x02"),
        2 => (NOTICE_BODY_LEN, b"PNDRS08N\x01"),
        3 => (PAYMENT_REQUEST_BODY_LEN, b"PNDRS25R\x02"),
        4 => (crate::pndr_escrow::PACKAGE_LEN, b"CEC-SWAP-PARTICIPANT\x01"),
        5 => (FIXED_REQUEST_BODY_LEN, b"PNDRS25R\x03"),
        _ => return Err(Error::Kind),
    };
    if body.len() != len || body.len() + 64 > OBJECT_CAP {
        return Err(Error::Bounds);
    }
    if !body.starts_with(tag) {
        return Err(Error::Kind);
    }
    let mut out = Zeroizing::new(match kind {
        3 => b"CEC-PNDR-S25-REQUEST-AUTH\x02".to_vec(),
        4 => b"CEC-PNDR-S04-ESCROW-AUTH\x01".to_vec(),
        5 => b"CEC-PNDR-S25-REQUEST-AUTH\x03".to_vec(),
        _ => b"CEC-PNDR-S08-AUTH\x02".to_vec(),
    });
    out.push(kind);
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(body);
    Ok(out)
}

pub const PAYMENT_REQUEST_MEMO_CAP: usize = 256;
pub const PAYMENT_REQUEST_BODY_LEN: usize = 652;
pub const PAYMENT_REQUEST_LEN: usize = PAYMENT_REQUEST_BODY_LEN + 64;
/// Finite v1 admission policy; the authenticated contact may expire sooner.
pub const PAYMENT_REQUEST_MAX_LIFETIME: u64 = 604_800;

#[derive(Clone, PartialEq, Eq)]
pub struct RequestContext {
    pub network: [u8; 32],
    pub config: [u8; 32],
    pub profile: [u8; 32],
    pub genesis: [u8; 32],
}

/// Owner-private fixed-amount request data, never a public notification payload.
/// The bundle ID commits the complete authenticated receiving arrangement.
#[derive(Clone, PartialEq, Eq)]
pub struct PaymentRequestBody {
    pub context: RequestContext,
    pub requester: ContactPublicKey,
    pub intended_payer: ContactPublicKey,
    pub receiving_bundle_id: [u8; 32],
    pub receiving_bundle_generation: u64,
    pub receiving_policy_commitment: [u8; 32],
    pub destination: [u8; 32],
    pub asset: [u8; 32],
    pub amount: u64,
    pub memo: Vec<u8>,
    pub request_id: [u8; 32],
    pub issued_at: u64,
    pub expires_at: u64,
}
impl PaymentRequestBody {
    /// Canonical unsigned request grammar, used only at owner-private boundaries.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != PAYMENT_REQUEST_BODY_LEN {
            return Err(Error::Bounds);
        }
        let mut signed = Zeroizing::new(bytes.to_vec());
        signed.extend_from_slice(&[0; 64]);
        Ok(SignedPaymentRequest::parse(&signed)?.body)
    }
    pub fn unpredictable_id() -> Result<[u8; 32]> {
        let mut id = [0; 32];
        rand_core::OsRng
            .try_fill_bytes(&mut id)
            .map_err(|_| Error::Entropy)?;
        if id == [0; 32] {
            return Err(Error::Entropy);
        }
        Ok(id)
    }
    fn validate(&self) -> Result<()> {
        if self.amount == 0
            || self.request_id == [0; 32]
            || self.receiving_bundle_id == [0; 32]
            || self.receiving_bundle_generation == 0
            || self
                .expires_at
                .checked_sub(self.issued_at)
                .filter(|n| *n > 0 && *n <= PAYMENT_REQUEST_MAX_LIFETIME)
                .is_none()
        {
            return Err(Error::Policy);
        }
        if self.memo.len() > PAYMENT_REQUEST_MEMO_CAP || std::str::from_utf8(&self.memo).is_err() {
            return Err(Error::Bounds);
        }
        let owner = cec_nam::note::FieldBytes::new(self.destination).map_err(|_| Error::Policy)?;
        if owner.is_zero() {
            return Err(Error::Policy);
        }
        Ok(())
    }
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>> {
        self.validate()?;
        let mut b = Zeroizing::new(b"PNDRS25R\x02".to_vec());
        for v in [
            &self.context.network,
            &self.context.config,
            &self.context.profile,
            &self.context.genesis,
        ] {
            b.extend_from_slice(v);
        }
        b.extend_from_slice(&self.requester.contact_exchange_bytes());
        b.extend_from_slice(&self.intended_payer.contact_exchange_bytes());
        b.extend_from_slice(&self.receiving_bundle_id);
        b.extend_from_slice(&self.receiving_bundle_generation.to_be_bytes());
        b.extend_from_slice(&self.receiving_policy_commitment);
        b.extend_from_slice(&self.destination);
        b.extend_from_slice(&self.asset);
        b.extend_from_slice(&self.amount.to_be_bytes());
        // Only absent memo or private bounded UTF-8 are supported. No open amount.
        b.push(u8::from(!self.memo.is_empty()));
        b.extend_from_slice(&(self.memo.len() as u16).to_be_bytes());
        b.extend_from_slice(&self.memo);
        let padded_memo_end = b.len() + PAYMENT_REQUEST_MEMO_CAP - self.memo.len();
        b.resize(padded_memo_end, 0);
        b.extend_from_slice(&self.request_id);
        b.extend_from_slice(&self.issued_at.to_be_bytes());
        b.extend_from_slice(&self.expires_at.to_be_bytes());
        debug_assert_eq!(b.len(), PAYMENT_REQUEST_BODY_LEN);
        Ok(b)
    }
    /// Signature-independent identity for deduplication of randomized signatures.
    /// Keep this private along with the request; it is not a telemetry identifier.
    pub fn content_id(&self) -> Result<[u8; 32]> {
        use sha2::{Digest, Sha256};
        Ok(Sha256::digest(&*self.encode()?).into())
    }
    pub fn validate_for(
        &self,
        context: &RequestContext,
        payer: ContactPublicKey,
        now: u64,
    ) -> Result<()> {
        self.validate()?;
        if &self.context != context {
            return Err(Error::Context);
        }
        if self.intended_payer != payer {
            return Err(Error::Recipient);
        }
        if now < self.issued_at {
            return Err(Error::Future);
        }
        if now >= self.expires_at {
            return Err(Error::Expired);
        }
        Ok(())
    }
}

/// Parsed bytes remain untrusted until the pinned requester's verifier succeeds.
#[derive(Clone)]
pub struct SignedPaymentRequest {
    body: PaymentRequestBody,
    signature: [u8; 64],
}
impl SignedPaymentRequest {
    pub fn body(&self) -> &PaymentRequestBody {
        &self.body
    }
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>> {
        let mut b = self.body.encode()?;
        b.extend_from_slice(&self.signature);
        Ok(b)
    }
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != PAYMENT_REQUEST_LEN {
            return Err(Error::Bounds);
        }
        let mut r = RequestReader { bytes, position: 0 };
        if &r.array::<9>()? != b"PNDRS25R\x02" {
            return Err(Error::Kind);
        }
        let context = RequestContext {
            network: r.array()?,
            config: r.array()?,
            profile: r.array()?,
            genesis: r.array()?,
        };
        let requester = ContactPublicKey::parse(r.array()?)?;
        let intended_payer = ContactPublicKey::parse(r.array()?)?;
        let receiving_bundle_id = r.array()?;
        let receiving_bundle_generation = u64::from_be_bytes(r.array()?);
        let receiving_policy_commitment = r.array()?;
        let destination = r.array()?;
        let asset = r.array()?;
        let amount = u64::from_be_bytes(r.array()?);
        let memo_policy = r.array::<1>()?[0];
        let memo_len = usize::from(u16::from_be_bytes(r.array()?));
        let memo_bytes = r.array::<PAYMENT_REQUEST_MEMO_CAP>()?;
        if memo_len > PAYMENT_REQUEST_MEMO_CAP
            || memo_policy != u8::from(memo_len > 0)
            || memo_bytes[memo_len..].iter().any(|b| *b != 0)
        {
            return Err(Error::Policy);
        }
        let body = PaymentRequestBody {
            context,
            requester,
            intended_payer,
            receiving_bundle_id,
            receiving_bundle_generation,
            receiving_policy_commitment,
            destination,
            asset,
            amount,
            memo: memo_bytes[..memo_len].to_vec(),
            request_id: r.array()?,
            issued_at: u64::from_be_bytes(r.array()?),
            expires_at: u64::from_be_bytes(r.array()?),
        };
        body.validate()?;
        Ok(Self {
            body,
            signature: r.array()?,
        })
    }
    pub fn verify_for(
        &self,
        requester: ContactPublicKey,
        context: &RequestContext,
        payer: ContactPublicKey,
        now: u64,
    ) -> Result<()> {
        requester.verify_payment_request(self)?;
        self.body.validate_for(context, payer, now)
    }
    /// Same authenticated issuer/context/ID with different canonical content is a conflict.
    /// Persistent replay/approval associations belong in the durable owner actor.
    pub fn check_duplicate(&self, retained: &Self) -> Result<bool> {
        self.body.requester.verify_payment_request(self)?;
        retained.body.requester.verify_payment_request(retained)?;
        if self.body.requester == retained.body.requester
            && self.body.context == retained.body.context
            && self.body.request_id == retained.body.request_id
        {
            if self.body != retained.body {
                return Err(Error::Conflict);
            }
            return Ok(true);
        }
        Ok(false)
    }
}
/// Explicit payer semantics, authenticated as part of the v3 request body.
/// AnyPayer makes no statement about the identity of an eventual sender.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PayerRule {
    AnyPayer,
    RestrictedPayer(ContactPublicKey),
}
impl std::fmt::Debug for PayerRule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AnyPayer => f.write_str("AnyPayer"),
            Self::RestrictedPayer(_) => f.write_str("RestrictedPayer([REDACTED])"),
        }
    }
}

/// V3 adds an explicit mode byte and retains one fixed-width payer slot.
/// AnyPayer requires zero *padding* in that slot; it never decodes a zero key.
pub const FIXED_REQUEST_BODY_LEN: usize = 653;
pub const FIXED_REQUEST_LEN: usize = FIXED_REQUEST_BODY_LEN + 64;

/// Complete signed request terms. Sharing exposes the terms and bounded memo.
/// Requester trust and the complete signed receiving arrangement are independent
/// caller prerequisites; this object grants neither contact nor payment approval.
#[derive(Clone, PartialEq, Eq)]
pub struct FixedRequestBody {
    pub context: RequestContext,
    pub requester: ContactPublicKey,
    pub payer_rule: PayerRule,
    pub receiving_bundle_id: [u8; 32],
    pub receiving_bundle_generation: u64,
    pub receiving_policy_commitment: [u8; 32],
    pub destination: [u8; 32],
    pub asset: [u8; 32],
    pub amount: u64,
    pub memo: Vec<u8>,
    pub request_id: [u8; 32],
    pub issued_at: u64,
    pub expires_at: u64,
}
impl std::fmt::Debug for FixedRequestBody {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FixedRequestBody([REDACTED])")
    }
}
impl FixedRequestBody {
    pub fn unpredictable_id() -> Result<[u8; 32]> {
        PaymentRequestBody::unpredictable_id()
    }
    fn validate(&self) -> Result<()> {
        if self.amount == 0
            || self.request_id == [0; 32]
            || self.receiving_bundle_id == [0; 32]
            || self.receiving_bundle_generation == 0
            || self
                .expires_at
                .checked_sub(self.issued_at)
                .filter(|n| *n > 0 && *n <= PAYMENT_REQUEST_MAX_LIFETIME)
                .is_none()
        {
            return Err(Error::Policy);
        }
        if self.memo.len() > PAYMENT_REQUEST_MEMO_CAP || std::str::from_utf8(&self.memo).is_err() {
            return Err(Error::Bounds);
        }
        let owner = cec_nam::note::FieldBytes::new(self.destination).map_err(|_| Error::Policy)?;
        if owner.is_zero() {
            return Err(Error::Policy);
        }
        Ok(())
    }
    /// Canonical v3 unsigned bytes; no old-format fallback or conversion.
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>> {
        self.validate()?;
        let mut b = Zeroizing::new(b"PNDRS25R\x03".to_vec());
        for v in [
            &self.context.network,
            &self.context.config,
            &self.context.profile,
            &self.context.genesis,
        ] {
            b.extend_from_slice(v);
        }
        b.extend_from_slice(&self.requester.contact_exchange_bytes());
        match self.payer_rule {
            PayerRule::AnyPayer => {
                b.push(0);
                b.extend_from_slice(&[0; 32]);
            }
            PayerRule::RestrictedPayer(payer) => {
                b.push(1);
                b.extend_from_slice(&payer.contact_exchange_bytes());
            }
        }
        b.extend_from_slice(&self.receiving_bundle_id);
        b.extend_from_slice(&self.receiving_bundle_generation.to_be_bytes());
        b.extend_from_slice(&self.receiving_policy_commitment);
        b.extend_from_slice(&self.destination);
        b.extend_from_slice(&self.asset);
        b.extend_from_slice(&self.amount.to_be_bytes());
        b.push(u8::from(!self.memo.is_empty()));
        b.extend_from_slice(&(self.memo.len() as u16).to_be_bytes());
        b.extend_from_slice(&self.memo);
        let padded_memo_end = b.len() + PAYMENT_REQUEST_MEMO_CAP - self.memo.len();
        b.resize(padded_memo_end, 0);
        b.extend_from_slice(&self.request_id);
        b.extend_from_slice(&self.issued_at.to_be_bytes());
        b.extend_from_slice(&self.expires_at.to_be_bytes());
        debug_assert_eq!(b.len(), FIXED_REQUEST_BODY_LEN);
        Ok(b)
    }
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != FIXED_REQUEST_BODY_LEN {
            return Err(Error::Bounds);
        }
        let mut r = RequestReader { bytes, position: 0 };
        if &r.array::<9>()? != b"PNDRS25R\x03" {
            return Err(Error::Kind);
        }
        let context = RequestContext {
            network: r.array()?,
            config: r.array()?,
            profile: r.array()?,
            genesis: r.array()?,
        };
        let requester = ContactPublicKey::parse(r.array()?)?;
        let mode = r.array::<1>()?[0];
        let payer_bytes = r.array()?;
        let payer_rule = match mode {
            0 if payer_bytes == [0; 32] => PayerRule::AnyPayer,
            0 => return Err(Error::Policy),
            1 => PayerRule::RestrictedPayer(ContactPublicKey::parse(payer_bytes)?),
            _ => return Err(Error::Kind),
        };
        let receiving_bundle_id = r.array()?;
        let receiving_bundle_generation = u64::from_be_bytes(r.array()?);
        let receiving_policy_commitment = r.array()?;
        let destination = r.array()?;
        let asset = r.array()?;
        let amount = u64::from_be_bytes(r.array()?);
        let memo_policy = r.array::<1>()?[0];
        let memo_len = usize::from(u16::from_be_bytes(r.array()?));
        let memo_bytes = r.array::<PAYMENT_REQUEST_MEMO_CAP>()?;
        if memo_len > PAYMENT_REQUEST_MEMO_CAP
            || memo_policy != u8::from(memo_len > 0)
            || memo_bytes[memo_len..].iter().any(|b| *b != 0)
        {
            return Err(Error::Policy);
        }
        let body = Self {
            context,
            requester,
            payer_rule,
            receiving_bundle_id,
            receiving_bundle_generation,
            receiving_policy_commitment,
            destination,
            asset,
            amount,
            memo: memo_bytes[..memo_len].to_vec(),
            request_id: r.array()?,
            issued_at: u64::from_be_bytes(r.array()?),
            expires_at: u64::from_be_bytes(r.array()?),
        };
        if r.position != bytes.len() {
            return Err(Error::Bounds);
        }
        body.validate()?;
        Ok(body)
    }
    /// Signature-independent, private identity of every canonical signed term.
    pub fn content_id(&self) -> Result<[u8; 32]> {
        use sha2::{Digest, Sha256};
        Ok(Sha256::digest(&*self.encode()?).into())
    }
    pub fn validate_for(
        &self,
        context: &RequestContext,
        payer: ContactPublicKey,
        now: u64,
    ) -> Result<()> {
        self.validate()?;
        if &self.context != context {
            return Err(Error::Context);
        }
        if let PayerRule::RestrictedPayer(expected) = self.payer_rule {
            if expected != payer {
                return Err(Error::Recipient);
            }
        }
        if now < self.issued_at {
            return Err(Error::Future);
        }
        if now >= self.expires_at {
            return Err(Error::Expired);
        }
        Ok(())
    }
}

/// Parsed bytes remain untrusted until verification against the independently
/// selected requester. This signed object is never an encrypted mailbox frame.
#[derive(Clone)]
pub struct SignedFixedRequest {
    body: FixedRequestBody,
    signature: [u8; 64],
}
impl std::fmt::Debug for SignedFixedRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SignedFixedRequest([REDACTED])")
    }
}
impl SignedFixedRequest {
    pub fn body(&self) -> &FixedRequestBody {
        &self.body
    }
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>> {
        let mut b = self.body.encode()?;
        b.extend_from_slice(&self.signature);
        Ok(b)
    }
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != FIXED_REQUEST_LEN {
            return Err(Error::Bounds);
        }
        Ok(Self {
            body: FixedRequestBody::parse(&bytes[..FIXED_REQUEST_BODY_LEN])?,
            signature: bytes[FIXED_REQUEST_BODY_LEN..]
                .try_into()
                .map_err(|_| Error::Bounds)?,
        })
    }
    pub fn verify_for(
        &self,
        requester: ContactPublicKey,
        context: &RequestContext,
        payer: ContactPublicKey,
        now: u64,
    ) -> Result<()> {
        requester.verify_fixed_request(self)?;
        self.body.validate_for(context, payer, now)
    }
    /// Authenticated identity collision refuses changed terms, including mode.
    /// Durable command identity and approval remain the owner actor's duty.
    pub fn check_duplicate(&self, retained: &Self) -> Result<bool> {
        self.body.requester.verify_fixed_request(self)?;
        retained.body.requester.verify_fixed_request(retained)?;
        if self.body.requester == retained.body.requester
            && self.body.context == retained.body.context
            && self.body.request_id == retained.body.request_id
        {
            if self.body != retained.body {
                return Err(Error::Conflict);
            }
            return Ok(true);
        }
        Ok(false)
    }
}

struct RequestReader<'a> {
    bytes: &'a [u8],
    position: usize,
}
impl RequestReader<'_> {
    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let end = self.position.checked_add(N).ok_or(Error::Bounds)?;
        let bytes = self.bytes.get(self.position..end).ok_or(Error::Bounds)?;
        self.position = end;
        bytes.try_into().map_err(|_| Error::Bounds)
    }
}

#[cfg(test)]
mod payment_request_tests {
    use super::*;

    fn body(requester: ContactPublicKey, payer: ContactPublicKey) -> PaymentRequestBody {
        PaymentRequestBody {
            context: RequestContext {
                network: [1; 32],
                config: [2; 32],
                profile: [3; 32],
                genesis: [4; 32],
            },
            requester,
            intended_payer: payer,
            receiving_bundle_id: [5; 32],
            receiving_bundle_generation: 1,
            receiving_policy_commitment: [6; 32],
            destination: {
                let mut owner = [0; 32];
                owner[0] = 7;
                owner
            },
            asset: [9; 32],
            amount: 23,
            memo: b"private request".to_vec(),
            request_id: PaymentRequestBody::unpredictable_id().unwrap(),
            issued_at: 100,
            expires_at: 200,
        }
    }
    #[test]
    fn typed_request_canonical_signature_and_boundaries() {
        let issuer = ContactIssuer::generate().unwrap();
        let payer = ContactIssuer::generate().unwrap();
        let body = body(issuer.public_key(), payer.public_key());
        let signed = issuer.sign_payment_request(body.clone()).unwrap();
        let decoded = SignedPaymentRequest::parse(&signed.encode().unwrap()).unwrap();
        decoded
            .verify_for(issuer.public_key(), &body.context, payer.public_key(), 150)
            .unwrap();
        assert_eq!(body.encode().unwrap().len(), PAYMENT_REQUEST_BODY_LEN);
        assert_eq!(decoded.encode().unwrap().len(), PAYMENT_REQUEST_LEN);
        assert_eq!(
            decoded.body().content_id().unwrap(),
            body.content_id().unwrap()
        );
        let resigned = issuer.sign_payment_request(body.clone()).unwrap();
        assert!(decoded.check_duplicate(&resigned).unwrap());
        assert_eq!(
            decoded.verify_for(issuer.public_key(), &body.context, payer.public_key(), 200),
            Err(Error::Expired)
        );
        assert_eq!(
            decoded.verify_for(issuer.public_key(), &body.context, issuer.public_key(), 150),
            Err(Error::Recipient)
        );
        let mut foreign = body.context.clone();
        foreign.genesis[0] ^= 1;
        assert_eq!(
            decoded.verify_for(issuer.public_key(), &foreign, payer.public_key(), 150),
            Err(Error::Context)
        );
        let mut changed = body.clone();
        changed.amount += 1;
        let conflicting = issuer.sign_payment_request(changed).unwrap();
        assert_eq!(decoded.check_duplicate(&conflicting), Err(Error::Conflict));
        let mut changed_asset = body.clone();
        changed_asset.asset[31] ^= 1;
        let other_asset = issuer.sign_payment_request(changed_asset).unwrap();
        assert_eq!(decoded.check_duplicate(&other_asset), Err(Error::Conflict));
        assert_ne!(
            decoded.body().content_id().unwrap(),
            other_asset.body().content_id().unwrap()
        );
        for owner in [[0; 32], [255; 32]] {
            let mut invalid = body.clone();
            invalid.destination = owner;
            assert!(issuer.sign_payment_request(invalid).is_err());
        }
        let mut predecessor = signed.encode().unwrap();
        predecessor[8] = 1;
        assert!(SignedPaymentRequest::parse(&predecessor).is_err());
        let mut tampered = signed.encode().unwrap();
        tampered[PAYMENT_REQUEST_BODY_LEN - 1] ^= 1;
        let tampered = SignedPaymentRequest::parse(&tampered).unwrap();
        assert_eq!(
            issuer.public_key().verify_payment_request(&tampered),
            Err(Error::Signature)
        );
        assert!(issuer.sign_notice(&body.encode().unwrap()).is_err());
        let mut unsupported = body.clone();
        unsupported.amount = 0;
        assert!(issuer.sign_payment_request(unsupported).is_err());
        let mut noncanonical = signed.encode().unwrap();
        const MEMO_POLICY: usize = 9 + 4 * 32 + 2 * 32 + 32 + 8 + 32 + 32 + 32 + 8;
        noncanonical[MEMO_POLICY + 3 + body.memo.len()] = 1;
        assert!(SignedPaymentRequest::parse(&noncanonical).is_err());
        let mut wrong_policy = signed.encode().unwrap();
        wrong_policy[MEMO_POLICY] = 2;
        assert!(SignedPaymentRequest::parse(&wrong_policy).is_err());
        let mut overlong = body;
        overlong.memo = vec![b'a'; PAYMENT_REQUEST_MEMO_CAP + 1];
        assert!(issuer.sign_payment_request(overlong).is_err());
    }
}
