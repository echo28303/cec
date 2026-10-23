//! S25 private fixed-amount requests. No monetary authorization or note import.
//! This distinct 2,048-byte message class does not change any retained ND1 frame.
use crate::nd1::DeliveryKey;
use cec_crypto::pndr_contacts::{
    ContactIssuer, ContactPublicKey, OwnerRecoveryMaterial, PAYMENT_REQUEST_BODY_LEN,
    PAYMENT_REQUEST_LEN, PaymentRequestBody, RequestContext, SignedPaymentRequest,
};
use hpke::{
    Deserializable, Kem, OpModeR, OpModeS, Serializable, aead::ChaCha20Poly1305, kdf::HkdfSha256,
    kem::XWing,
};
use std::io::{Read, Write};
use zeroize::Zeroizing;

pub const ENVELOPE_LEN: usize = 2048;
pub const HEADER_LEN: usize = 1142;
const INNER_LEN: usize = ENVELOPE_LEN - HEADER_LEN - 16;
const PREFIX: &[u8; 16] = b"PNDRS25E\x01\x00\x64\x7a\x00\x01\x00\x03";
const WORKER_TAG: &[u8; 9] = b"PNDRS25W\x01";
pub const WORKER_INPUT_CAP: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Input,
    Key,
    Signature,
    Context,
    Crypto,
    Authentication,
    Padding,
    Io,
}
pub type Result<T> = std::result::Result<T, Error>;

/// Verifies the request against the owner's authenticated contact history and
/// current receiving arrangement. The returned update must be durably retained
/// by the owner actor; this helper grants no financial permission.
pub fn verify_receiving_selection(
    request: &SignedPaymentRequest,
    retained: &crate::contacts::ContactState,
    receiving_bundle: &[u8],
    payer: ContactPublicKey,
    trusted_now: u64,
) -> Result<crate::contacts::ProposedContactState> {
    use crate::contacts::{PlannedUpdate, SignedBundle};
    let context = retained.trusted_context();
    request
        .verify_for(
            retained.contact_root(),
            &RequestContext {
                network: context.network,
                config: context.config,
                profile: context.profile,
                genesis: context.genesis,
            },
            payer,
            trusted_now,
        )
        .map_err(|_| Error::Signature)?;
    let updated = match retained
        .plan_update(receiving_bundle, trusted_now)
        .map_err(|_| Error::Context)?
    {
        PlannedUpdate::Accepted(updated) => updated,
        PlannedUpdate::Conflict(_) => return Err(Error::Context),
    };
    let bundle = SignedBundle::parse(receiving_bundle).map_err(|_| Error::Input)?;
    let body = request.body();
    if body.receiving_bundle_id != bundle.body_id()
        || body.receiving_bundle_generation != bundle.body().generation
        || body.receiving_policy_commitment != bundle.body().policy_commitment
        || body.destination != bundle.body().destination
        || body.issued_at < bundle.body().issued_at
        || body.expires_at > bundle.body().new_send_until
    {
        return Err(Error::Context);
    }
    Ok(updated)
}

/// Independently selected trusted recipient and issuer, never clear frame fields.
#[derive(Clone)]
pub struct EnvelopeContext {
    pub context: RequestContext,
    pub requester: ContactPublicKey,
    pub payer: ContactPublicKey,
    pub delivery_generation: u64,
}
impl EnvelopeContext {
    pub fn for_request(body: &PaymentRequestBody, delivery_generation: u64) -> Self {
        Self {
            context: body.context.clone(),
            requester: body.requester,
            payer: body.intended_payer,
            delivery_generation,
        }
    }
    fn info(&self) -> Result<Zeroizing<Vec<u8>>> {
        if self.delivery_generation == 0 {
            return Err(Error::Context);
        }
        let mut b = Zeroizing::new(b"CEC-PNDR-S25-REQUEST-HPKE\x01".to_vec());
        for v in [
            &self.context.network,
            &self.context.config,
            &self.context.profile,
            &self.context.genesis,
        ] {
            b.extend_from_slice(v);
        }
        b.extend_from_slice(&self.requester.contact_exchange_bytes());
        b.extend_from_slice(&self.payer.contact_exchange_bytes());
        b.extend_from_slice(&self.delivery_generation.to_be_bytes());
        Ok(b)
    }
    fn matches(&self, body: &PaymentRequestBody) -> bool {
        body.context == self.context
            && body.requester == self.requester
            && body.intended_payer == self.payer
    }
}

/// Sealing authenticates neither provider admission nor financial delivery protection.
pub fn seal(
    public_key: &[u8],
    request: &SignedPaymentRequest,
    context: &EnvelopeContext,
) -> Result<Vec<u8>> {
    context
        .requester
        .verify_payment_request(request)
        .map_err(|_| Error::Signature)?;
    if !context.matches(request.body()) {
        return Err(Error::Context);
    }
    let raw = request.encode().map_err(|_| Error::Input)?;
    let mut inner = Zeroizing::new(b"PNDRS25P\x01".to_vec());
    inner.extend_from_slice(&(PAYMENT_REQUEST_LEN as u16).to_be_bytes());
    inner.extend_from_slice(&raw);
    inner.resize(INNER_LEN, 0);
    let pk = <XWing as Kem>::PublicKey::from_bytes(public_key).map_err(|_| Error::Key)?;
    if pk.to_bytes().as_slice() != public_key {
        return Err(Error::Key);
    }
    let (enc, mut sender) = hpke::setup_sender::<ChaCha20Poly1305, HkdfSha256, XWing>(
        &OpModeS::Base,
        &pk,
        &context.info()?,
    )
    .map_err(|_| Error::Crypto)?;
    let mut frame = Vec::with_capacity(ENVELOPE_LEN);
    frame.extend_from_slice(PREFIX);
    frame.extend_from_slice(&1120u16.to_be_bytes());
    frame.extend_from_slice(&((ENVELOPE_LEN - HEADER_LEN) as u32).to_be_bytes());
    frame.extend_from_slice(&enc.to_bytes());
    let ciphertext = sender.seal(&inner, &frame).map_err(|_| Error::Crypto)?;
    frame.extend_from_slice(&ciphertext);
    if frame.len() != ENVELOPE_LEN {
        return Err(Error::Input);
    }
    Ok(frame)
}

/// Opening verifies the pinned issuer, recipient, context and validity. It cannot
/// approve spending; the owner actor must authenticate the receiving bundle and
/// persist replay/approval associations before offering or confirming a quote.
pub fn open(
    key: &DeliveryKey,
    frame: &[u8],
    context: &EnvelopeContext,
    trusted_now: u64,
) -> Result<SignedPaymentRequest> {
    if frame.len() != ENVELOPE_LEN
        || frame.get(..16) != Some(PREFIX.as_slice())
        || frame[16..18] != 1120u16.to_be_bytes()
        || frame[18..22] != ((ENVELOPE_LEN - HEADER_LEN) as u32).to_be_bytes()
    {
        return Err(Error::Input);
    }
    let sk = <XWing as Kem>::PrivateKey::from_bytes(key.seed()).map_err(|_| Error::Key)?;
    let enc =
        <XWing as Kem>::EncappedKey::from_bytes(&frame[22..HEADER_LEN]).map_err(|_| Error::Key)?;
    let mut receiver = hpke::setup_receiver::<ChaCha20Poly1305, HkdfSha256, XWing>(
        &OpModeR::Base,
        &sk,
        &enc,
        &context.info()?,
    )
    .map_err(|_| Error::Crypto)?;
    let inner = Zeroizing::new(
        receiver
            .open(&frame[HEADER_LEN..], &frame[..HEADER_LEN])
            .map_err(|_| Error::Authentication)?,
    );
    let end = 11 + PAYMENT_REQUEST_LEN;
    if inner.len() != INNER_LEN
        || &inner[..9] != b"PNDRS25P\x01"
        || inner[9..11] != (PAYMENT_REQUEST_LEN as u16).to_be_bytes()
        || inner[end..].iter().any(|b| *b != 0)
    {
        return Err(Error::Padding);
    }
    let request = SignedPaymentRequest::parse(&inner[11..end]).map_err(|_| Error::Input)?;
    request
        .verify_for(
            context.requester,
            &context.context,
            context.payer,
            trusted_now,
        )
        .map_err(|_| Error::Signature)?;
    Ok(request)
}

/// Owner-private bounded stdin only. No keys or request data in command arguments.
/// op1 = issuer recovery32 + unsigned631 + payer public1216 + generation8;
/// output = signed695 + envelope2048.
/// op2 = delivery seed32 + envelope2048 + context128 + issuer32 + payer32 + generation8 + now8;
/// output = signed695. op3 = signed695 + public1216 + generation8; output = envelope2048.
/// All inputs start PNDRS25W/version1 + operation. No generic signer exists.
pub fn run_worker() -> Result<()> {
    let mut input = Zeroizing::new(Vec::new());
    std::io::stdin()
        .take((WORKER_INPUT_CAP + 1) as u64)
        .read_to_end(&mut input)
        .map_err(|_| Error::Io)?;
    let output = worker_output(&input)?;
    std::io::stdout()
        .write_all(&output)
        .map_err(|_| Error::Io)?;
    std::io::stdout().flush().map_err(|_| Error::Io)
}
pub fn worker_output(input: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if input.len() > WORKER_INPUT_CAP {
        return Err(Error::Input);
    }
    let mut r = Reader {
        bytes: input,
        position: 0,
    };
    if &r.array::<9>()? != WORKER_TAG {
        return Err(Error::Input);
    }
    let output = match r.array::<1>()?[0] {
        1 => {
            let recovery = OwnerRecoveryMaterial::from_owner_recovery_bytes(r.array()?);
            let body = PaymentRequestBody::parse(r.take(PAYMENT_REQUEST_BODY_LEN)?)
                .map_err(|_| Error::Input)?;
            let issuer = ContactIssuer::import_owner_recovery(recovery, body.requester)
                .map_err(|_| Error::Key)?;
            let public_key = r.take(1216)?;
            let generation = u64::from_be_bytes(r.array()?);
            r.end()?;
            let context = EnvelopeContext::for_request(&body, generation);
            let signed = issuer
                .sign_payment_request(body)
                .map_err(|_| Error::Signature)?;
            let frame = seal(public_key, &signed, &context)?;
            let mut out = signed.encode().map_err(|_| Error::Input)?;
            out.extend_from_slice(&frame);
            out
        }
        2 => {
            let key = DeliveryKey::from_seed(r.array()?).map_err(|_| Error::Key)?;
            let frame = r.take(ENVELOPE_LEN)?;
            let context = EnvelopeContext {
                context: RequestContext {
                    network: r.array()?,
                    config: r.array()?,
                    profile: r.array()?,
                    genesis: r.array()?,
                },
                requester: ContactPublicKey::parse(r.array()?).map_err(|_| Error::Key)?,
                payer: ContactPublicKey::parse(r.array()?).map_err(|_| Error::Key)?,
                delivery_generation: u64::from_be_bytes(r.array()?),
            };
            let now = u64::from_be_bytes(r.array()?);
            r.end()?;
            match open(&key, frame, &context, now) {
                Ok(request) => request.encode().map_err(|_| Error::Input)?,
                Err(_) => Zeroizing::new(b"PNDRS25-REJECTED".to_vec()),
            }
        }
        3 => {
            let signed = SignedPaymentRequest::parse(r.take(PAYMENT_REQUEST_LEN)?)
                .map_err(|_| Error::Input)?;
            let public_key = r.take(1216)?;
            let generation = u64::from_be_bytes(r.array()?);
            r.end()?;
            Zeroizing::new(seal(
                public_key,
                &signed,
                &EnvelopeContext::for_request(signed.body(), generation),
            )?)
        }
        _ => return Err(Error::Input),
    };
    Ok(output)
}
struct Reader<'a> {
    bytes: &'a [u8],
    position: usize,
}
impl<'a> Reader<'a> {
    fn take(&mut self, count: usize) -> Result<&'a [u8]> {
        let end = self.position.checked_add(count).ok_or(Error::Input)?;
        let bytes = self.bytes.get(self.position..end).ok_or(Error::Input)?;
        self.position = end;
        Ok(bytes)
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.take(N)?.try_into().map_err(|_| Error::Input)
    }
    fn end(&self) -> Result<()> {
        if self.position == self.bytes.len() {
            Ok(())
        } else {
            Err(Error::Input)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contacts::{
        BundleBody, OwnerTrustEvent, PlannedUpdate, SignedBundle, TrustedContext,
    };

    #[test]
    fn request_worker_hpke_and_authenticated_selection() {
        let issuer = ContactIssuer::generate().unwrap();
        let payer = ContactIssuer::generate().unwrap();
        let key = DeliveryKey::from_seed([19; 32]).unwrap();
        let recovery = DeliveryKey::from_seed([20; 32]).unwrap();
        let spending =
            Option::<cec_crypto::SpendingKey>::from(cec_crypto::SpendingKey::from_bytes([7; 32]))
                .unwrap();
        let context = TrustedContext {
            network: [1; 32],
            config: [2; 32],
            profile: [3; 32],
            genesis: [4; 32],
        };
        let bundle = BundleBody {
            authentication_suite: 1,
            root: issuer.public_key(),
            context: context.clone(),
            generation: 1,
            parent: [0; 32],
            issued_at: 100,
            new_send_until: 500,
            destination: cec_crypto::FullViewingKey::from(&spending)
                .address_at(0u32, cec_crypto::Scope::External)
                .to_raw_address_bytes(),
            delivery_generation: 1,
            delivery_key: key.public_key().try_into().unwrap(),
            recovery_generation: 1,
            recovery_key: recovery.public_key().try_into().unwrap(),
            mode: 0,
            kem: 0x647a,
            kdf: 1,
            aead: 3,
            directory_root: [5; 32],
            arrangement_root: [6; 32],
            policy_commitment: [7; 32],
            locator: [8; 32],
            authority: 1,
        };
        let bundle_bytes = bundle.issue_for_contact_sharing(&issuer).unwrap();
        let retained = OwnerTrustEvent::independently_verified_exchange(
            [9; 16],
            b"requester",
            issuer.public_key().contact_exchange_bytes(),
            context.clone(),
        )
        .unwrap();
        let retained = match retained.plan_update(&bundle_bytes, 110).unwrap() {
            PlannedUpdate::Accepted(update) => update.into_state(),
            _ => panic!("REQUEST_CONTACT_CONFLICT"),
        };
        let body = PaymentRequestBody {
            context: RequestContext {
                network: context.network,
                config: context.config,
                profile: context.profile,
                genesis: context.genesis,
            },
            requester: issuer.public_key(),
            intended_payer: payer.public_key(),
            receiving_bundle_id: SignedBundle::parse(&bundle_bytes).unwrap().body_id(),
            receiving_bundle_generation: 1,
            receiving_policy_commitment: bundle.policy_commitment,
            destination: bundle.destination,
            amount: 42,
            memo: b"fixed private request".to_vec(),
            request_id: PaymentRequestBody::unpredictable_id().unwrap(),
            issued_at: 120,
            expires_at: 200,
        };
        let mut sign_input = Zeroizing::new(WORKER_TAG.to_vec());
        sign_input.push(1);
        sign_input.extend_from_slice(issuer.export_owner_recovery().owner_recovery_bytes());
        sign_input.extend_from_slice(&body.encode().unwrap());
        sign_input.extend_from_slice(key.public_key());
        sign_input.extend_from_slice(&1u64.to_be_bytes());
        let output = worker_output(&sign_input).unwrap();
        assert_eq!(output.len(), PAYMENT_REQUEST_LEN + ENVELOPE_LEN);
        let signed = SignedPaymentRequest::parse(&output[..PAYMENT_REQUEST_LEN]).unwrap();
        verify_receiving_selection(&signed, &retained, &bundle_bytes, payer.public_key(), 150)
            .unwrap();
        let frame = &output[PAYMENT_REQUEST_LEN..];
        let envelope_context = EnvelopeContext::for_request(&body, 1);
        let opened = open(&key, frame, &envelope_context, 150).unwrap();
        assert_eq!(
            opened.body().content_id().unwrap(),
            body.content_id().unwrap()
        );
        assert!(open(&key, frame, &envelope_context, 200).is_err());
        let mut foreign = envelope_context.clone();
        foreign.context.genesis[0] ^= 1;
        assert!(matches!(
            open(&key, frame, &foreign, 150),
            Err(Error::Authentication)
        ));
        let mut wrong_payer = envelope_context.clone();
        wrong_payer.payer = issuer.public_key();
        assert!(matches!(
            open(&key, frame, &wrong_payer, 150),
            Err(Error::Authentication)
        ));
        let mut tampered = frame.to_vec();
        tampered[ENVELOPE_LEN - 1] ^= 1;
        assert!(matches!(
            open(&key, &tampered, &envelope_context, 150),
            Err(Error::Authentication)
        ));
        assert!(open(&key, &frame[..ENVELOPE_LEN - 1], &envelope_context, 150).is_err());
        let mut changed = body.clone();
        changed.destination[0] ^= 1;
        // A legitimate re-sign with a changed authenticated policy still refuses.
        changed.receiving_policy_commitment[0] ^= 1;
        changed.destination = body.destination;
        let changed = issuer.sign_payment_request(changed).unwrap();
        assert!(
            verify_receiving_selection(&changed, &retained, &bundle_bytes, payer.public_key(), 150)
                .is_err()
        );
        assert!(SignedPaymentRequest::parse(&output[..PAYMENT_REQUEST_LEN - 1]).is_err());
        let mut trailing = sign_input.to_vec();
        trailing.push(0);
        assert!(worker_output(&trailing).is_err());

        let mut open_input = Zeroizing::new(WORKER_TAG.to_vec());
        open_input.push(2);
        open_input.extend_from_slice(key.seed());
        open_input.extend_from_slice(frame);
        for value in [
            &context.network,
            &context.config,
            &context.profile,
            &context.genesis,
        ] {
            open_input.extend_from_slice(value);
        }
        open_input.extend_from_slice(&issuer.public_key().contact_exchange_bytes());
        open_input.extend_from_slice(&payer.public_key().contact_exchange_bytes());
        open_input.extend_from_slice(&1u64.to_be_bytes());
        open_input.extend_from_slice(&150u64.to_be_bytes());
        assert_eq!(
            worker_output(&open_input).unwrap().as_slice(),
            signed.encode().unwrap().as_slice()
        );
        let mut refused = open_input.to_vec();
        refused[42 + ENVELOPE_LEN - 1] ^= 1;
        assert_eq!(
            worker_output(&refused).unwrap().as_slice(),
            b"PNDRS25-REJECTED"
        );
        let mut seal_input = Zeroizing::new(WORKER_TAG.to_vec());
        seal_input.push(3);
        seal_input.extend_from_slice(&signed.encode().unwrap());
        seal_input.extend_from_slice(key.public_key());
        seal_input.extend_from_slice(&1u64.to_be_bytes());
        let resealed = worker_output(&seal_input).unwrap();
        assert_eq!(resealed.len(), ENVELOPE_LEN);
        assert!(
            open(&key, &resealed, &envelope_context, 150)
                .unwrap()
                .check_duplicate(&opened)
                .unwrap()
        );
    }
}
