//! Owner-private S25 request worker boundary. The immutable executable and bounded
//! child lifecycle use the existing local sealer transport. No secret enters argv,
//! environment, diagnostics formatting or a second signing-state store.
use crate::pndr_seal::{self, PinnedSealWorker, SealError};
use cec_crypto::pndr_contacts::{
    ContactPublicKey, FIXED_REQUEST_LEN, FixedRequestBody, OwnerRecoveryMaterial,
    PAYMENT_REQUEST_LEN, PaymentRequestBody, RequestContext, SignedFixedRequest,
    SignedPaymentRequest,
};
use std::{path::Path, time::Duration};
use zeroize::Zeroizing;

pub(crate) const REQUEST_ENVELOPE_LEN: usize = 2048;
const WORKER_TAG: &[u8; 9] = b"PNDRS25W\x01";
const ENVELOPE_PREFIX: &[u8; 16] = b"PNDRS25E\x01\x00\x64\x7a\x00\x01\x00\x03";
const HEADER_LEN: usize = 1142;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ErrorKind {
    Rejected,
    Input,
    Worker,
    Exchange,
    Output,
}

/// Deliberately no Debug/Display/serde. Captures are private evidence only.
pub(crate) struct RequestWorkerError {
    kind: ErrorKind,
    transport: Option<SealError>,
    output: Zeroizing<Vec<u8>>,
}
impl RequestWorkerError {
    fn new(kind: ErrorKind) -> Self {
        Self {
            kind,
            transport: None,
            output: Zeroizing::new(Vec::new()),
        }
    }
    fn transport(kind: ErrorKind, error: SealError) -> Self {
        Self {
            kind,
            transport: Some(error),
            output: Zeroizing::new(Vec::new()),
        }
    }
    fn output(output: Zeroizing<Vec<u8>>) -> Self {
        Self {
            kind: ErrorKind::Output,
            transport: None,
            output,
        }
    }
    pub(crate) fn input() -> Self {
        Self::new(ErrorKind::Input)
    }
    pub(crate) fn bad_output(output: Zeroizing<Vec<u8>>) -> Self {
        Self::output(output)
    }
    pub(crate) fn kind(&self) -> ErrorKind {
        self.kind
    }
    pub(crate) fn transport_kind(&self) -> Option<pndr_seal::ErrorKind> {
        self.transport.as_ref().map(SealError::kind)
    }
    pub(crate) fn stdout_capture(&self) -> &[u8] {
        self.transport
            .as_ref()
            .map_or(self.output.as_slice(), SealError::stdout_capture)
    }
    pub(crate) fn stderr_capture(&self) -> &[u8] {
        self.transport
            .as_ref()
            .map_or(&[], SealError::stderr_capture)
    }
    pub(crate) fn exit_code(&self) -> Option<i32> {
        self.transport.as_ref().and_then(SealError::exit_code)
    }
    pub(crate) fn signal(&self) -> Option<i32> {
        self.transport.as_ref().and_then(SealError::signal)
    }
}
pub(crate) type Result<T> = std::result::Result<T, RequestWorkerError>;

/// Digest must come from the reviewed source-bound role manifest. The existing
/// pin requires a regular owner executable with no write bits and holds its fd
/// across path replacement; a mutable Cargo output cannot be reused here.
pub(crate) struct PinnedRequestWorker(PinnedSealWorker);
impl PinnedRequestWorker {
    pub(crate) fn pin(path: &Path, expected_sha256: [u8; 32]) -> Result<Self> {
        PinnedSealWorker::pin(path, expected_sha256)
            .map(Self)
            .map_err(|e| RequestWorkerError::transport(ErrorKind::Worker, e))
    }
}

/// Trusted actor-selected context. None of these fields are clear envelope metadata.
pub(crate) struct RequestEnvelopeContext {
    pub(crate) context: RequestContext,
    pub(crate) requester: ContactPublicKey,
    pub(crate) payer: ContactPublicKey,
    pub(crate) delivery_generation: u64,
}

/// Persist both exact parts before mailbox publication. Retrying publication must
/// reuse envelope(), rather than signing or sealing a fresh operation.
pub(crate) struct SignedSealedRequest {
    signed: SignedPaymentRequest,
    envelope: Zeroizing<Vec<u8>>,
}
impl SignedSealedRequest {
    pub(crate) fn signed(&self) -> &SignedPaymentRequest {
        &self.signed
    }
    pub(crate) fn envelope(&self) -> &[u8] {
        &self.envelope
    }
}

fn start(operation: u8) -> Zeroizing<Vec<u8>> {
    let mut raw = Zeroizing::new(WORKER_TAG.to_vec());
    raw.push(operation);
    raw
}
fn valid_envelope(frame: &[u8]) -> bool {
    frame.len() == REQUEST_ENVELOPE_LEN
        && frame.get(..16) == Some(ENVELOPE_PREFIX.as_slice())
        && frame[16..18] == 1120u16.to_be_bytes()
        && frame[18..22] == ((REQUEST_ENVELOPE_LEN - HEADER_LEN) as u32).to_be_bytes()
}
fn valid_recipient(public_key: &[u8; 1216], generation: u64) -> Result<()> {
    if generation == 0 || *public_key == [0; 1216] {
        return Err(RequestWorkerError::new(ErrorKind::Input));
    }
    Ok(())
}
pub(crate) fn exchange(
    worker: &PinnedRequestWorker,
    raw: &[u8],
    timeout: Duration,
) -> Result<Zeroizing<Vec<u8>>> {
    // The shared helper enforces finite 0 < timeout <= 120s, complete bounded
    // stdout/stderr EOF, empty successful diagnostics, and normal reaped exit.
    // Every error kills/reaps the owned process group and retains private captures.
    if raw.is_empty() || raw.len() > 4096 {
        return Err(RequestWorkerError::new(ErrorKind::Input));
    }
    pndr_seal::exchange_bounded(&worker.0, raw, timeout)
        .map_err(|e| RequestWorkerError::transport(ErrorKind::Exchange, e))
}

/// The enrolled issuer scalar is supplied from private in-memory configuration,
/// never through a normal command field, argv, environment or plaintext sidecar.
pub(crate) fn sign_and_seal(
    worker: &PinnedRequestWorker,
    issuer_material: &OwnerRecoveryMaterial,
    body: &PaymentRequestBody,
    payer_public_key: &[u8; 1216],
    delivery_generation: u64,
    timeout: Duration,
) -> Result<SignedSealedRequest> {
    valid_recipient(payer_public_key, delivery_generation)?;
    let encoded = body
        .encode()
        .map_err(|_| RequestWorkerError::new(ErrorKind::Input))?;
    let mut raw = start(1);
    raw.extend_from_slice(issuer_material.owner_recovery_bytes());
    raw.extend_from_slice(&encoded);
    raw.extend_from_slice(payer_public_key);
    raw.extend_from_slice(&delivery_generation.to_be_bytes());
    decode_signed_sealed(exchange(worker, &raw, timeout)?, body)
}

/// Sign the exact persisted S08 original for portable sharing. A payer kit is
/// intentionally absent: AnyPayer has no public mailbox delivery destination.
/// The child only accepts the canonical fixed-request grammar, never arbitrary
/// bytes to sign, and checks recovery material against the body's issuer.
pub(crate) fn sign_fixed(
    worker: &PinnedRequestWorker,
    issuer_material: &OwnerRecoveryMaterial,
    body: &FixedRequestBody,
    timeout: Duration,
) -> Result<SignedFixedRequest> {
    let encoded = body
        .encode()
        .map_err(|_| RequestWorkerError::new(ErrorKind::Input))?;
    let mut raw = start(6);
    raw.extend_from_slice(issuer_material.owner_recovery_bytes());
    raw.extend_from_slice(&encoded);
    let binding = cec_crypto::pndr_nd1::request_binding(&raw);
    decode_signed_fixed(exchange(worker, &raw, timeout)?, body, &binding)
}

fn decode_signed_fixed(
    output: Zeroizing<Vec<u8>>,
    expected: &FixedRequestBody,
    binding: &[u8; 32],
) -> Result<SignedFixedRequest> {
    if output.len() != 32 + FIXED_REQUEST_LEN || output[..32] != *binding {
        return Err(RequestWorkerError::output(output));
    }
    match SignedFixedRequest::parse(&output[32..]) {
        Ok(signed)
            if signed.body() == expected
                && expected.requester.verify_fixed_request(&signed).is_ok() =>
        {
            Ok(signed)
        }
        _ => Err(RequestWorkerError::output(output)),
    }
}

fn decode_signed_sealed(
    output: Zeroizing<Vec<u8>>,
    expected: &PaymentRequestBody,
) -> Result<SignedSealedRequest> {
    if output.len() != PAYMENT_REQUEST_LEN + REQUEST_ENVELOPE_LEN {
        return Err(RequestWorkerError::output(output));
    }
    let signed = match SignedPaymentRequest::parse(&output[..PAYMENT_REQUEST_LEN]) {
        Ok(signed)
            if signed.body() == expected
                && expected.requester.verify_payment_request(&signed).is_ok() =>
        {
            signed
        }
        _ => return Err(RequestWorkerError::output(output)),
    };
    let frame = &output[PAYMENT_REQUEST_LEN..];
    if !valid_envelope(frame) {
        return Err(RequestWorkerError::output(output));
    }
    Ok(SignedSealedRequest {
        signed,
        envelope: Zeroizing::new(frame.to_vec()),
    })
}

/// Recovery-only resealing of an existing authenticated request does not change
/// its canonical identity. Ordinary delivery retries retain the original envelope.
pub(crate) fn seal_retained(
    worker: &PinnedRequestWorker,
    signed: &SignedPaymentRequest,
    payer_public_key: &[u8; 1216],
    delivery_generation: u64,
    timeout: Duration,
) -> Result<Zeroizing<Vec<u8>>> {
    valid_recipient(payer_public_key, delivery_generation)?;
    signed
        .body()
        .requester
        .verify_payment_request(signed)
        .map_err(|_| RequestWorkerError::new(ErrorKind::Input))?;
    let mut raw = start(3);
    raw.extend_from_slice(
        &signed
            .encode()
            .map_err(|_| RequestWorkerError::new(ErrorKind::Input))?,
    );
    raw.extend_from_slice(payer_public_key);
    raw.extend_from_slice(&delivery_generation.to_be_bytes());
    let output = exchange(worker, &raw, timeout)?;
    if !valid_envelope(&output) {
        return Err(RequestWorkerError::output(output));
    }
    Ok(output)
}

/// Opening is unprivileged request ingestion. The caller still verifies contact
/// floors/receiving selection and persists deduplication before presenting approval.
pub(crate) fn open(
    worker: &PinnedRequestWorker,
    delivery_seed: &[u8; 32],
    envelope: &[u8],
    expected: &RequestEnvelopeContext,
    trusted_now: u64,
    timeout: Duration,
) -> Result<SignedPaymentRequest> {
    if expected.delivery_generation == 0 || !valid_envelope(envelope) {
        return Err(RequestWorkerError::new(ErrorKind::Input));
    }
    let mut raw = start(2);
    raw.extend_from_slice(delivery_seed);
    raw.extend_from_slice(envelope);
    for value in [
        &expected.context.network,
        &expected.context.config,
        &expected.context.profile,
        &expected.context.genesis,
    ] {
        raw.extend_from_slice(value);
    }
    raw.extend_from_slice(&expected.requester.contact_exchange_bytes());
    raw.extend_from_slice(&expected.payer.contact_exchange_bytes());
    raw.extend_from_slice(&expected.delivery_generation.to_be_bytes());
    raw.extend_from_slice(&trusted_now.to_be_bytes());
    let output = exchange(worker, &raw, timeout)?;
    if output.as_slice() == b"PNDRS25-REJECTED" {
        return Err(RequestWorkerError::new(ErrorKind::Rejected));
    }
    let signed = match SignedPaymentRequest::parse(&output) {
        Ok(signed)
            if signed
                .verify_for(
                    expected.requester,
                    &expected.context,
                    expected.payer,
                    trusted_now,
                )
                .is_ok() =>
        {
            signed
        }
        _ => return Err(RequestWorkerError::output(output)),
    };
    Ok(signed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use cec_crypto::pndr_contacts::ContactIssuer;

    #[test]
    #[ignore = "requires source-reviewed immutable normal request and wrong-role worker pins"]
    fn s08_actual_worker_signs_exact_original_and_refuses_hash_and_role_substitution() {
        use cec_crypto::pndr_contacts::PayerRule;
        use std::path::PathBuf;

        let pin = |path_name: &str, hash_name: &str| {
            let path = PathBuf::from(std::env::var_os(path_name).expect(path_name));
            assert!(path.is_absolute());
            let hash: [u8; 32] = hex::decode(std::env::var(hash_name).expect(hash_name))
                .expect("public worker hash must be hex")
                .try_into()
                .expect("public worker hash must be 32 bytes");
            (path, hash)
        };
        let (path, expected_hash) = pin("CEC_S08_REQUEST_WORKER", "CEC_S08_REQUEST_WORKER_SHA256");
        let (wrong_path, wrong_hash) = pin("CEC_S08_WRONG_WORKER", "CEC_S08_WRONG_WORKER_SHA256");
        let issuer = ContactIssuer::generate().unwrap();
        let payer = ContactIssuer::generate().unwrap();
        let body = FixedRequestBody {
            context: RequestContext {
                network: [1; 32],
                config: [2; 32],
                profile: [3; 32],
                genesis: [4; 32],
            },
            requester: issuer.public_key(),
            payer_rule: PayerRule::AnyPayer,
            receiving_bundle_id: [5; 32],
            receiving_bundle_generation: 1,
            receiving_policy_commitment: [6; 32],
            destination: crate::nam_owner_from_seed(&[7; 32]).unwrap(),
            asset: [8; 32],
            amount: 42,
            memo: b"public signed request terms".to_vec(),
            request_id: FixedRequestBody::unpredictable_id().unwrap(),
            issued_at: 100,
            expires_at: 200,
        };
        let authority = issuer.export_owner_recovery();
        let worker = PinnedRequestWorker::pin(&path, expected_hash)
            .unwrap_or_else(|_| panic!("reviewed request worker pin refused"));
        let signed = sign_fixed(&worker, &authority, &body, Duration::from_secs(10))
            .unwrap_or_else(|_| panic!("reviewed request worker refused valid original"));
        assert!(signed.body() == &body);
        assert!(issuer.public_key().verify_fixed_request(&signed).is_ok());
        assert!(
            signed
                .verify_for(issuer.public_key(), &body.context, payer.public_key(), 150)
                .is_ok()
        );

        // The incorrect expected digest refuses before a child can receive any
        // private input. A reviewed executable of another role pins honestly,
        // but its closed request grammar cannot provide an S08 signature.
        let mut substituted_hash = expected_hash;
        substituted_hash[0] ^= 1;
        assert!(PinnedRequestWorker::pin(&path, substituted_hash).is_err());
        let wrong_worker = PinnedRequestWorker::pin(&wrong_path, wrong_hash)
            .unwrap_or_else(|_| panic!("reviewed wrong-role worker pin refused"));
        assert!(sign_fixed(&wrong_worker, &authority, &body, Duration::from_secs(10)).is_err());
    }

    #[test]
    fn s08_fixed_output_requires_original_binding_body_signature_and_eof() {
        use cec_crypto::pndr_contacts::PayerRule;
        let issuer = ContactIssuer::generate().unwrap();
        let body = FixedRequestBody {
            context: RequestContext {
                network: [1; 32],
                config: [2; 32],
                profile: [3; 32],
                genesis: [4; 32],
            },
            requester: issuer.public_key(),
            payer_rule: PayerRule::AnyPayer,
            receiving_bundle_id: [5; 32],
            receiving_bundle_generation: 1,
            receiving_policy_commitment: [6; 32],
            destination: crate::nam_owner_from_seed(&[7; 32]).unwrap(),
            asset: [8; 32],
            amount: 42,
            memo: Vec::new(),
            request_id: [9; 32],
            issued_at: 100,
            expires_at: 200,
        };
        let signed = issuer.sign_fixed_request(body.clone()).unwrap();
        let binding = [10; 32];
        let mut output = Zeroizing::new(binding.to_vec());
        output.extend_from_slice(&signed.encode().unwrap());
        assert!(decode_signed_fixed(output.clone(), &body, &binding).is_ok());
        assert!(decode_signed_fixed(output.clone(), &body, &[11; 32]).is_err());
        let mut changed = body.clone();
        changed.amount += 1;
        assert!(decode_signed_fixed(output.clone(), &changed, &binding).is_err());
        let mut changed = body.clone();
        changed.payer_rule = PayerRule::RestrictedPayer(issuer.public_key());
        assert!(decode_signed_fixed(output.clone(), &changed, &binding).is_err());
        let mut invalid = output.clone();
        let last = invalid.len() - 1;
        invalid[last] ^= 1;
        assert!(decode_signed_fixed(invalid, &body, &binding).is_err());
        let mut invalid = output.clone();
        invalid.push(0);
        assert!(decode_signed_fixed(invalid, &body, &binding).is_err());
        output.pop();
        assert!(decode_signed_fixed(output, &body, &binding).is_err());
    }

    #[test]
    fn refuses_substituted_worker_request_and_wrong_envelope_class() {
        let issuer = ContactIssuer::generate().unwrap();
        let payer = ContactIssuer::generate().unwrap();
        let body = PaymentRequestBody {
            context: RequestContext {
                network: [1; 32],
                config: [2; 32],
                profile: [3; 32],
                genesis: [4; 32],
            },
            requester: issuer.public_key(),
            intended_payer: payer.public_key(),
            receiving_bundle_id: [5; 32],
            receiving_bundle_generation: 1,
            receiving_policy_commitment: [6; 32],
            destination: crate::nam_owner_from_seed(&[7; 32]).unwrap(),
            asset: [10; 32],
            amount: 42,
            memo: Vec::new(),
            request_id: [9; 32],
            issued_at: 100,
            expires_at: 200,
        };
        let signed = issuer.sign_payment_request(body.clone()).unwrap();
        // Synthetic output control only: a header cannot establish actual encryption.
        let mut frame = ENVELOPE_PREFIX.to_vec();
        frame.extend_from_slice(&1120u16.to_be_bytes());
        frame.extend_from_slice(&((REQUEST_ENVELOPE_LEN - HEADER_LEN) as u32).to_be_bytes());
        frame.resize(REQUEST_ENVELOPE_LEN, 0);
        let mut output = signed.encode().unwrap();
        output.extend_from_slice(&frame);
        assert!(decode_signed_sealed(output, &body).is_ok());
        let mut changed = body.clone();
        changed.amount += 1;
        let mut output = issuer
            .sign_payment_request(changed)
            .unwrap()
            .encode()
            .unwrap();
        output.extend_from_slice(&frame);
        assert!(
            matches!(decode_signed_sealed(output,&body), Err(e) if e.kind()==ErrorKind::Output)
        );
        frame[..8].copy_from_slice(b"PNDRND1E");
        assert!(!valid_envelope(&frame));
        assert!(!valid_envelope(&frame[..REQUEST_ENVELOPE_LEN - 1]));
    }
}
