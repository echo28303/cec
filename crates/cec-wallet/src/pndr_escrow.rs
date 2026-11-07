//! S04 escrow handoff over the existing pinned contact worker. The caller must
//! persist exact package/frame bytes, and independently authenticate approval and
//! the funding receipt before making the original escrow claim eligible.
use crate::pndr_request_worker::{
    self, PinnedRequestWorker, RequestEnvelopeContext, RequestWorkerError,
};
use cec_crypto::{
    pndr_contacts::OwnerRecoveryMaterial,
    pndr_escrow::{self as codec, ParticipantPackage},
};
use cec_nam::{Id, note::FieldBytes, private::Association, swap::NativeIntent};
use std::time::Duration;
use zeroize::Zeroizing;

/// Contact signature and checked private package. This sealed local token conveys
/// contact authentication only, never native funding or claim eligibility.
pub(crate) struct AuthenticatedParticipant {
    package: ParticipantPackage,
    signature: [u8; 64],
}
impl AuthenticatedParticipant {
    pub(crate) fn package(&self) -> &ParticipantPackage {
        &self.package
    }
    pub(crate) fn signature(&self) -> &[u8; 64] {
        &self.signature
    }
    pub(crate) fn into_package(self) -> ParticipantPackage {
        self.package
    }
}

/// Retained local expectation from authenticated approval and current contacts.
/// It is never populated by decoding the incoming participant package.
pub(crate) struct ParticipantExpectation<'a> {
    pub intent: &'a NativeIntent,
    pub commitment: FieldBytes,
    pub consumption: FieldBytes,
    pub candidate: Id,
    pub output_index: u16,
    pub association: &'a Association,
}
impl ParticipantExpectation<'_> {
    pub(crate) fn check(&self, raw: &[u8]) -> cec_nam::Result<ParticipantPackage> {
        ParticipantPackage::decode_checked(
            raw,
            self.intent,
            self.commitment,
            self.consumption,
            self.candidate,
            self.output_index,
            self.association,
        )
    }
}
fn append_context(raw: &mut Vec<u8>, context: &RequestEnvelopeContext) {
    for id in [
        context.context.network,
        context.context.config,
        context.context.profile,
        context.context.genesis,
        context.requester.contact_exchange_bytes(),
        context.payer.contact_exchange_bytes(),
    ] {
        raw.extend(id);
    }
    raw.extend(context.delivery_generation.to_be_bytes());
}

fn exchange(
    worker: &PinnedRequestWorker,
    raw: &[u8],
    timeout: Duration,
) -> pndr_request_worker::Result<Zeroizing<Vec<u8>>> {
    let output = pndr_request_worker::exchange(worker, raw, timeout)?;
    let binding = cec_crypto::pndr_nd1::request_binding(raw);
    if output.get(..32) != Some(binding.as_slice()) {
        return Err(RequestWorkerError::bad_output(output));
    }
    Ok(Zeroizing::new(output[32..].to_vec()))
}

/// Seal once for a newly retained exact funding candidate. Persist the returned
/// frame before publication; continuation reuses it and never invokes a new seal.
pub(crate) fn seal(
    worker: &PinnedRequestWorker,
    issuer_material: &OwnerRecoveryMaterial,
    package: &ParticipantPackage,
    expected: &ParticipantExpectation<'_>,
    recipient_public_key: &[u8; 1216],
    context: &RequestEnvelopeContext,
    timeout: Duration,
) -> pndr_request_worker::Result<Zeroizing<Vec<u8>>> {
    let packet = package.encode().map_err(|_| RequestWorkerError::input())?;
    expected
        .check(&packet)
        .map_err(|_| RequestWorkerError::input())?;
    if context.delivery_generation != expected.association.generation
        || context.context.genesis != expected.intent.context.genesis
        || cec_crypto::pndr_nd1::key_id(recipient_public_key)
            .map_err(|_| RequestWorkerError::input())?
            != expected.association.delivery_key
    {
        return Err(RequestWorkerError::input());
    }
    let mut raw = Zeroizing::new(b"PNDRS25W\x01\x04".to_vec());
    raw.extend_from_slice(issuer_material.owner_recovery_bytes());
    raw.extend_from_slice(&packet);
    raw.extend_from_slice(recipient_public_key);
    append_context(&mut raw, context);
    let frame = exchange(worker, &raw, timeout)?;
    if !codec::valid_envelope(&frame) {
        return Err(RequestWorkerError::bad_output(frame));
    }
    Ok(frame)
}
/// Opens a contact-authenticated package against independent prior approval.
/// Candidate/C/N remain DATA until joined to authenticated native funding.
/// This permits learning the candidate lookup identity without requiring a
/// future committed locator or letting the packet appoint its own approval.
pub(crate) fn open_authenticated_for_approved_participant(
    worker: &PinnedRequestWorker,
    delivery_seed: &[u8; 32],
    frame: &[u8],
    intent: &NativeIntent,
    association: &Association,
    context: &RequestEnvelopeContext,
    timeout: Duration,
) -> pndr_request_worker::Result<AuthenticatedParticipant> {
    if !codec::valid_envelope(frame)
        || context.delivery_generation != association.generation
        || context.context.genesis != intent.context.genesis
    {
        return Err(RequestWorkerError::input());
    }
    let mut raw = Zeroizing::new(b"PNDRS25W\x01\x05".to_vec());
    raw.extend_from_slice(delivery_seed);
    raw.extend_from_slice(frame);
    append_context(&mut raw, context);
    let signed = exchange(worker, &raw, timeout)?;
    if signed.len() != codec::PACKAGE_LEN + 64 {
        return Err(RequestWorkerError::bad_output(signed));
    }
    let package = match ParticipantPackage::decode(&signed[..codec::PACKAGE_LEN]) {
        Ok(package)
            if package.opening().intent() == intent && package.association() == association =>
        {
            package
        }
        _ => return Err(RequestWorkerError::bad_output(signed)),
    };
    let signature: [u8; 64] = signed[codec::PACKAGE_LEN..]
        .try_into()
        .map_err(|_| RequestWorkerError::input())?;
    if context
        .requester
        .verify_escrow_package(&package, &signature)
        .is_err()
    {
        return Err(RequestWorkerError::bad_output(signed));
    }
    Ok(AuthenticatedParticipant { package, signature })
}
/// Checked private DATA convenience path. Retain the authenticated token's
/// signature instead when publication/recovery audits require replayable proof.
pub(crate) fn open_for_approved_participant(
    worker: &PinnedRequestWorker,
    delivery_seed: &[u8; 32],
    frame: &[u8],
    intent: &NativeIntent,
    association: &Association,
    context: &RequestEnvelopeContext,
    timeout: Duration,
) -> pndr_request_worker::Result<ParticipantPackage> {
    open_authenticated_for_approved_participant(
        worker,
        delivery_seed,
        frame,
        intent,
        association,
        context,
        timeout,
    )
    .map(AuthenticatedParticipant::into_package)
}
/// Exact retained/native association reopen: does not confer claim eligibility.
pub(crate) fn open(
    worker: &PinnedRequestWorker,
    delivery_seed: &[u8; 32],
    frame: &[u8],
    expected: &ParticipantExpectation<'_>,
    context: &RequestEnvelopeContext,
    timeout: Duration,
) -> pndr_request_worker::Result<ParticipantPackage> {
    let package = open_for_approved_participant(
        worker,
        delivery_seed,
        frame,
        expected.intent,
        expected.association,
        context,
        timeout,
    )?;
    expected
        .check(&package.encode().map_err(|_| RequestWorkerError::input())?)
        .map_err(|_| RequestWorkerError::input())
}
