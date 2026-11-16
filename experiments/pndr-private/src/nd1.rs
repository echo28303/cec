//! S16 isolated ND1 HPKE worker. Holds only a scoped delivery key and context.
//! No viewing/spending key, wallet/store path, or accepted-history capability.
use cec_crypto::pndr_nd1 as codec;
pub use cec_crypto::pndr_nd1::{Association, Context, KeyPurpose, Payload, Purpose};
use hpke::{
    Deserializable, Kem, OpModeR, OpModeS, Serializable, aead::ChaCha20Poly1305, kdf::HkdfSha256,
    kem::XWing,
};
use std::io::{Read, Write};
use x_wing::{Decapsulator, KeyExport};
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Input,
    Key,
    Random,
    Sender,
    Seal,
    Receiver,
    Authentication,
    Codec,
    Io,
}
pub type Result<T> = std::result::Result<T, Error>;
type PrivateKey = <XWing as Kem>::PrivateKey;
type PublicKey = <XWing as Kem>::PublicKey;
pub struct DeliveryKey {
    seed: Zeroizing<[u8; 32]>,
    public: Vec<u8>,
}
impl DeliveryKey {
    pub fn generate() -> Result<Self> {
        let mut seed = Zeroizing::new([0; 32]);
        getrandom::fill(seed.as_mut()).map_err(|_| Error::Random)?;
        Self::from_seed(*seed)
    }
    pub fn from_seed(seed: [u8; 32]) -> Result<Self> {
        let seed = Zeroizing::new(seed);
        let raw = x_wing::DecapsulationKey::from(*seed);
        let public = raw.encapsulation_key().to_bytes().to_vec();
        let sk = PrivateKey::from_bytes(raw.as_bytes()).map_err(|_| Error::Key)?;
        let pk = PublicKey::from_bytes(&public).map_err(|_| Error::Key)?;
        if XWing::sk_to_pk(&sk) != pk {
            return Err(Error::Key);
        }
        Ok(Self { seed, public })
    }
    /// Private fixture/grant retention only. Never include this in diagnostics.
    pub fn seed(&self) -> &[u8; 32] {
        &self.seed
    }
    pub fn public_key(&self) -> &[u8] {
        &self.public
    }
}
pub fn seal(public_key: &[u8], plaintext: &[u8], context: &Context) -> Result<Vec<u8>> {
    seal_with_policy(
        public_key,
        plaintext,
        context,
        codec::EnvelopePolicy::Current,
    )
}
pub fn seal_with_policy(
    public_key: &[u8],
    plaintext: &[u8],
    context: &Context,
    policy: codec::EnvelopePolicy,
) -> Result<Vec<u8>> {
    codec::check_seal_key(context, public_key, plaintext).map_err(|_| Error::Key)?;
    let padded = policy
        .encode_plaintext(plaintext, context)
        .map_err(|_| Error::Codec)?;
    let pk = PublicKey::from_bytes(public_key).map_err(|_| Error::Key)?;
    let (enc, mut sender) = hpke::setup_sender::<ChaCha20Poly1305, HkdfSha256, XWing>(
        &OpModeS::Base,
        &pk,
        &context.encode(),
    )
    .map_err(|_| Error::Sender)?;
    let mut frame = codec::frame_header_for_policy(&enc.to_bytes(), context.purpose(), policy)
        .map_err(|_| Error::Codec)?;
    // Exactly one seal in a fresh library sender context.
    let ct = sender.seal(&padded, &frame).map_err(|_| Error::Seal)?;
    frame.extend(ct);
    codec::parse_frame(&frame, context.purpose()).map_err(|_| Error::Codec)?;
    Ok(frame)
}
pub fn open(key: &DeliveryKey, frame: &[u8], context: &Context) -> Result<Zeroizing<Vec<u8>>> {
    let frame = codec::parse_frame(frame, context.purpose()).map_err(|_| Error::Codec)?;
    let sk = PrivateKey::from_bytes(key.seed.as_ref()).map_err(|_| Error::Key)?;
    let enc =
        <XWing as Kem>::EncappedKey::from_bytes(frame.encapsulation).map_err(|_| Error::Codec)?;
    let mut receiver = hpke::setup_receiver::<ChaCha20Poly1305, HkdfSha256, XWing>(
        &OpModeR::Base,
        &sk,
        &enc,
        &context.encode(),
    )
    .map_err(|_| Error::Receiver)?;
    let plain = Zeroizing::new(
        receiver
            .open(frame.ciphertext, frame.header)
            .map_err(|_| Error::Authentication)?,
    );
    let raw = frame
        .policy
        .decode_plaintext(&plain, context)
        .map_err(|_| Error::Codec)?;
    Ok(Zeroizing::new(raw.to_vec()))
}
fn open_worker_output(raw: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let request = codec::OpenRequest::decode(raw).map_err(|_| Error::Input)?;
    let key = DeliveryKey::from_seed(*request.seed)?;
    let key_id = codec::key_id(key.public_key()).map_err(|_| Error::Key)?;
    let expected = match request.context.purpose() {
        Purpose::Delivery => request.grant.delivery_key,
        Purpose::Recovery => request.grant.recovery_key,
    };
    let binding = codec::request_binding(raw);
    if key_id != expected {
        return Ok(codec::encode_refusal(binding));
    }
    match open(&key, &request.frame, &request.context) {
        Ok(plain) => {
            let payload = Payload::decode(&plain).map_err(|_| Error::Codec)?;
            if payload.association != request.grant {
                return Ok(codec::encode_refusal(binding));
            }
            codec::encode_response(binding, &plain).map_err(|_| Error::Codec)
        }
        Err(Error::Authentication) => Ok(codec::encode_refusal(binding)),
        Err(error) => Err(error),
    }
}
pub fn run_worker() -> Result<()> {
    let mut raw = Zeroizing::new(Vec::new());
    std::io::stdin()
        .take((codec::INPUT_CAP + 1) as u64)
        .read_to_end(&mut raw)
        .map_err(|_| Error::Io)?;
    if raw.len() > codec::INPUT_CAP {
        return Err(Error::Input);
    }
    let response = open_worker_output(&raw)?;
    std::io::stdout()
        .write_all(&response)
        .map_err(|_| Error::Io)?;
    std::io::stdout().flush().map_err(|_| Error::Io)
}

/// Product seal-only entrypoint. Its accepted grammar has no private key or
/// operation selector; fixture generation and S16 opening remain separate roles.
pub fn run_seal_worker() -> Result<()> {
    let mut raw = Zeroizing::new(Vec::new());
    std::io::stdin()
        .take((codec::INPUT_CAP + 1) as u64)
        .read_to_end(&mut raw)
        .map_err(|_| Error::Io)?;
    let response = seal_worker_output(&raw)?;
    std::io::stdout()
        .write_all(&response)
        .map_err(|_| Error::Io)?;
    std::io::stdout().flush().map_err(|_| Error::Io)
}
fn seal_worker_output(raw: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let (request, policy) =
        codec::SealRequest::decode_with_policy(raw).map_err(|_| Error::Input)?;
    let frame = seal_with_policy(
        &request.public_key,
        &request.plaintext,
        &request.context,
        policy,
    )?;
    codec::encode_seal_response(codec::request_binding(raw), &frame, &request.context)
        .map_err(|_| Error::Codec)
}

/// Separate fixture target protocol; it never runs in the open-only worker.
/// Q = PNDRND1F/version1 + op1; R = raw32 seed + X-Wing public key.
/// Q = PNDRND1F/version1 + op2 + raw32 seed + INFO156 + canonical plaintext;
/// R = exact ND1 frame. All bytes are private local fixture material.
/// Q = PNDRND1F/version1 + op3 + public1216 + INFO156 + canonical plaintext;
/// R = exact ND1 frame. Op3 receives no private delivery/owner key.
pub fn run_fixture() -> Result<()> {
    let mut raw = Zeroizing::new(Vec::new());
    std::io::stdin()
        .take((codec::INPUT_CAP + 1) as u64)
        .read_to_end(&mut raw)
        .map_err(|_| Error::Io)?;
    let output = fixture_output(&raw)?;
    std::io::stdout()
        .write_all(&output)
        .map_err(|_| Error::Io)?;
    std::io::stdout().flush().map_err(|_| Error::Io)
}
fn fixture_output(raw: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if raw.len() > codec::INPUT_CAP || raw.get(..9) != Some(b"PNDRNAMF\x01") {
        return Err(Error::Input);
    }
    let op = *raw.get(9).ok_or(Error::Input)?;
    let output = match op {
        1 if raw.len() == 10 => {
            let key = DeliveryKey::generate()?;
            let mut output = Zeroizing::new(key.seed().to_vec());
            output.extend(key.public_key());
            output
        }
        2 if raw.len() >= 10 + 32 + codec::INFO_LEN => {
            let key = DeliveryKey::from_seed(raw[10..42].try_into().map_err(|_| Error::Input)?)?;
            let context =
                Context::decode(&raw[42..42 + codec::INFO_LEN]).map_err(|_| Error::Input)?;
            Zeroizing::new(seal(
                key.public_key(),
                &raw[42 + codec::INFO_LEN..],
                &context,
            )?)
        }
        3 if raw.len() >= 10 + 1216 + codec::INFO_LEN => {
            let context =
                Context::decode(&raw[1226..1226 + codec::INFO_LEN]).map_err(|_| Error::Input)?;
            if !context
                .purpose()
                .accepts_plaintext_len(raw.len() - 1226 - codec::INFO_LEN)
            {
                return Err(Error::Input);
            }
            Zeroizing::new(seal(
                &raw[10..1226],
                &raw[1226 + codec::INFO_LEN..],
                &context,
            )?)
        }
        _ => return Err(Error::Input),
    };
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn field(n: u8) -> codec::FieldBytes {
        let mut bytes = [0; 32];
        bytes[0] = n;
        codec::FieldBytes::new(bytes).unwrap()
    }
    fn context(purpose: Purpose, role: u8, generation: u64) -> Context {
        Context::new(
            [1; 32], [2; 32], [3; 32], [4; 32], purpose, role, generation,
        )
        .unwrap()
    }
    fn payload(delivery: &DeliveryKey, recovery: &DeliveryKey, purpose: Purpose) -> Payload {
        Payload {
            context: [8; 32],
            transaction: [9; 32],
            output_index: 6,
            opening: codec::Opening {
                asset: [7; 32],
                amount: 17,
                owner: field(11),
                rho: field(13),
            },
            association: Association {
                recipient: field(11).bytes(),
                delivery_key: codec::key_id(delivery.public_key()).unwrap(),
                recovery_key: codec::key_id(recovery.public_key()).unwrap(),
                generation: 1,
                purpose: purpose.key_purpose(),
            },
            request: None,
        }
    }
    #[test]
    fn final_payload_current_frame_and_authenticated_context() {
        let delivery = DeliveryKey::generate().unwrap();
        let recovery = DeliveryKey::generate().unwrap();
        for purpose in [Purpose::Delivery, Purpose::Recovery] {
            let c = context(purpose, 2, 1);
            let p = payload(&delivery, &recovery, purpose);
            let plain = p.encode().unwrap();
            let key = if purpose == Purpose::Delivery {
                &delivery
            } else {
                &recovery
            };
            let frame = seal(key.public_key(), &plain, &c).unwrap();
            assert_eq!(frame.len(), codec::NOTE_FRAME_LEN);
            assert_eq!(open(key, &frame, &c).unwrap().as_slice(), plain.as_slice());
            assert_ne!(seal(key.public_key(), &plain, &c).unwrap(), frame);
            let restored = DeliveryKey::from_seed(*key.seed()).unwrap();
            assert_eq!(
                open(&restored, &frame, &c).unwrap().as_slice(),
                plain.as_slice()
            );
            let wrong = DeliveryKey::generate().unwrap();
            assert!(matches!(
                open(&wrong, &frame, &c),
                Err(Error::Authentication)
            ));
            for i in 0..4 {
                let mut encoded = c.encode();
                encoded[18 + 32 * i] ^= 1;
                let foreign = Context::decode(&encoded).unwrap();
                assert!(matches!(
                    open(key, &frame, &foreign),
                    Err(Error::Authentication)
                ));
            }
            assert!(open(key, &frame, &context(purpose, 1, 1)).is_err());
            assert!(open(key, &frame, &context(purpose, 2, 2)).is_err());
            let other = if purpose == Purpose::Delivery {
                Purpose::Recovery
            } else {
                Purpose::Delivery
            };
            assert!(open(key, &frame, &context(other, 2, 1)).is_err());
            let mut corrupt = frame.clone();
            *corrupt.last_mut().unwrap() ^= 1;
            assert!(matches!(
                open(key, &corrupt, &c),
                Err(Error::Authentication)
            ));
            for n in [0, 15, codec::HEADER_LEN, frame.len() - 1] {
                assert!(codec::parse_frame(&frame[..n], purpose).is_err());
            }
            let mut old = frame.clone();
            old[..8].copy_from_slice(b"PNDRND1E");
            assert!(codec::parse_frame(&old, purpose).is_err());
            let mut padded = codec::EnvelopePolicy::Current
                .encode_plaintext(&plain, &c)
                .unwrap();
            *padded.last_mut().unwrap() = 1;
            assert!(
                codec::EnvelopePolicy::Current
                    .decode_plaintext(&padded, &c)
                    .is_err()
            );
        }
    }
    #[test]
    fn worker_roles_bind_exact_request_and_actual_key_purpose() {
        let delivery = DeliveryKey::generate().unwrap();
        let recovery = DeliveryKey::generate().unwrap();
        for purpose in [Purpose::Delivery, Purpose::Recovery] {
            let c = context(purpose, 1, 1);
            let p = payload(&delivery, &recovery, purpose);
            let plain = p.encode().unwrap();
            let key = if purpose == Purpose::Delivery {
                &delivery
            } else {
                &recovery
            };
            let seal_request = codec::SealRequest {
                association: [3; 32],
                context: c.clone(),
                public_key: key.public_key().try_into().unwrap(),
                plaintext: plain.clone(),
            }
            .encode()
            .unwrap();
            let sealed = seal_worker_output(&seal_request).unwrap();
            let binding = codec::request_binding(&seal_request);
            let frame = codec::decode_seal_response(&sealed, &binding, &c).unwrap();
            assert!(codec::decode_seal_response(&sealed, &[4; 32], &c).is_err());
            assert!(codec::OpenRequest::decode(&seal_request).is_err());
            let request = codec::OpenRequest {
                association: [5; 32],
                context: c.clone(),
                seed: Zeroizing::new(*key.seed()),
                grant: p.association.clone(),
                frame: frame.to_vec(),
            }
            .encode()
            .unwrap();
            let opened = open_worker_output(&request).unwrap();
            assert!(
                matches!(codec::decode_response(&opened,&codec::request_binding(&request),&c),
                Ok(codec::OpenResponse::Authenticated(bytes)) if bytes == plain.as_slice())
            );
            assert!(seal_worker_output(&request).is_err());
            assert!(codec::decode_response(&opened, &[7; 32], &c).is_err());
            let mut wrong = codec::OpenRequest::decode(&request).unwrap();
            wrong.seed = Zeroizing::new(*DeliveryKey::generate().unwrap().seed());
            assert!(matches!(
                codec::decode_response(
                    &open_worker_output(&wrong.encode().unwrap()).unwrap(),
                    &codec::request_binding(&wrong.encode().unwrap()),
                    &c
                ),
                Ok(codec::OpenResponse::Refused)
            ));
            wrong = codec::OpenRequest::decode(&request).unwrap();
            wrong.grant.recipient = field(12).bytes();
            assert!(matches!(
                codec::decode_response(
                    &open_worker_output(&wrong.encode().unwrap()).unwrap(),
                    &codec::request_binding(&wrong.encode().unwrap()),
                    &c
                ),
                Ok(codec::OpenResponse::Refused)
            ));
            for n in [0, 15, request.len() - 1] {
                assert!(open_worker_output(&request[..n]).is_err());
            }
            let refusal = codec::encode_refusal([6; 32]);
            assert!(matches!(
                codec::decode_response(&refusal, &[6; 32], &c),
                Ok(codec::OpenResponse::Refused)
            ));
            assert!(codec::decode_response(&refusal, &[7; 32], &c).is_err());
        }
    }
    #[test]
    fn final_payload_parser_and_seal_only_fixture_refuse_old_grammar() {
        let delivery = DeliveryKey::generate().unwrap();
        let recovery = DeliveryKey::generate().unwrap();
        let c = context(Purpose::Delivery, 1, 1);
        let p = payload(&delivery, &recovery, Purpose::Delivery);
        let plain = p.encode().unwrap();
        assert_eq!(plain.len(), codec::PAYLOAD_LEN);
        for n in [0, 14, plain.len() - 1] {
            assert!(Payload::decode(&plain[..n]).is_err());
        }
        let mut extra = plain.to_vec();
        extra.push(0);
        assert!(Payload::decode(&extra).is_err());
        assert!(Payload::decode(b"CEC-PNDR-ND1-P\x01").is_err());
        let mut request = Zeroizing::new(b"PNDRNAMF\x01\x03".to_vec());
        request.extend(delivery.public_key());
        request.extend(c.encode().as_slice());
        request.extend(plain.as_slice());
        let frame = fixture_output(&request).unwrap();
        assert_eq!(
            open(&delivery, &frame, &c).unwrap().as_slice(),
            plain.as_slice()
        );
        assert!(fixture_output(b"PNDRND1F\x01\x01").is_err());
    }
    #[test]
    fn request_payload_real_hpke_reencrypt_and_worker_codec() {
        let delivery = DeliveryKey::generate().unwrap();
        let recovery = DeliveryKey::generate().unwrap();
        assert_eq!(codec::RAW_PLAINTEXT_CAP, 886);
        assert!(codec::REQUEST_PAYLOAD_LEN <= codec::RAW_PLAINTEXT_CAP);
        for format in [2, 3] {
            let c = context(Purpose::Delivery, 1, 1);
            let mut p = payload(&delivery, &recovery, Purpose::Delivery);
            let request = codec::RequestAssociation::new(format, [23; 32]).unwrap();
            p.opening = request
                .opening(
                    &p.context,
                    p.output_index,
                    p.opening.asset,
                    p.opening.amount,
                    p.opening.owner,
                )
                .unwrap();
            p.request = Some(request);
            let plain = p.encode().unwrap();
            let frame = seal(delivery.public_key(), &plain, &c).unwrap();
            assert_eq!(frame.len(), codec::NOTE_FRAME_LEN);
            let opened = open(&delivery, &frame, &c).unwrap();
            assert_eq!(opened.as_slice(), plain.as_slice());
            let opened_payload = Payload::decode(&opened).unwrap();
            assert!(opened_payload.request == p.request);
            let response = codec::encode_response([31; 32], &opened).unwrap();
            assert!(
                matches!(codec::decode_response(&response, &[31; 32], &c), Ok(codec::OpenResponse::Authenticated(bytes)) if bytes == plain.as_slice())
            );
            let seal_request = codec::SealRequest {
                association: [32; 32],
                context: c.clone(),
                public_key: delivery.public_key().try_into().unwrap(),
                plaintext: plain.clone(),
            }
            .encode()
            .unwrap();
            let sealed = seal_worker_output(&seal_request).unwrap();
            let worker_frame =
                codec::decode_seal_response(&sealed, &codec::request_binding(&seal_request), &c)
                    .unwrap();
            assert_eq!(
                open(&delivery, worker_frame, &c).unwrap().as_slice(),
                plain.as_slice()
            );
            // The real re-encryption boundary changes only the transport purpose;
            // the associated private opening, digest and salt survive intact.
            let mut recovered = Payload::decode(&opened).unwrap();
            recovered.association.purpose = KeyPurpose::Recovery;
            let recovery_context = context(Purpose::Recovery, 1, 1);
            let recovery_plain = recovered.encode().unwrap();
            let recovery_frame =
                seal(recovery.public_key(), &recovery_plain, &recovery_context).unwrap();
            let restored = open(&recovery, &recovery_frame, &recovery_context).unwrap();
            assert!(Payload::decode(&restored).unwrap() == recovered);
            assert!(recovered.request == p.request);
            assert!(recovered.opening == p.opening);
            assert!(open(&delivery, &recovery_frame, &c).is_err());
            let mut fixture = Zeroizing::new(b"PNDRNAMF\x01\x03".to_vec());
            fixture.extend(delivery.public_key());
            fixture.extend(c.encode().as_slice());
            fixture.extend(plain.as_slice());
            let fixture_frame = fixture_output(&fixture).unwrap();
            assert_eq!(
                open(&delivery, &fixture_frame, &c).unwrap().as_slice(),
                plain.as_slice()
            );
            fixture.push(0);
            assert!(fixture_output(&fixture).is_err());
            let mut padded = codec::EnvelopePolicy::Current
                .encode_plaintext(&plain, &c)
                .unwrap();
            padded[..4].copy_from_slice(&(codec::RAW_PLAINTEXT_CAP as u32 + 1).to_be_bytes());
            assert!(
                codec::EnvelopePolicy::Current
                    .decode_plaintext(&padded, &c)
                    .is_err()
            );
            let mut malformed = plain.to_vec();
            *malformed.last_mut().unwrap() ^= 1;
            assert!(seal(delivery.public_key(), &malformed, &c).is_err());
        }
    }
}
