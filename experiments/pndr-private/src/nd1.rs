//! S16 isolated ND1 HPKE worker. Holds only a scoped delivery key and context.
//! No viewing/spending key, wallet/store path, or accepted-history capability.
use cec_crypto::pndr_nd1 as codec;
pub use cec_crypto::pndr_nd1::{Context, Package, Purpose, Reference};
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
    context
        .validate_plaintext(plaintext)
        .map_err(|_| Error::Codec)?;
    let pk = PublicKey::from_bytes(public_key).map_err(|_| Error::Key)?;
    let (enc, mut sender) = hpke::setup_sender::<ChaCha20Poly1305, HkdfSha256, XWing>(
        &OpModeS::Base,
        &pk,
        &context.encode(),
    )
    .map_err(|_| Error::Sender)?;
    let mut frame =
        codec::frame_header(&enc.to_bytes(), context.purpose()).map_err(|_| Error::Codec)?;
    // Exactly one seal in a fresh library sender context.
    let ct = sender.seal(plaintext, &frame).map_err(|_| Error::Seal)?;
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
    context
        .validate_plaintext(&plain)
        .map_err(|_| Error::Codec)?;
    Ok(plain)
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
    let request = codec::OpenRequest::decode(&raw).map_err(|_| Error::Input)?;
    let key = DeliveryKey::from_seed(*request.seed)?;
    let binding = codec::request_binding(&raw);
    let response = match open(&key, &request.frame, &request.context) {
        Ok(plain) => codec::encode_response(binding, &plain).map_err(|_| Error::Codec)?,
        Err(Error::Authentication) => codec::encode_refusal(binding),
        Err(error) => return Err(error),
    };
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
    let request = codec::SealRequest::decode(raw).map_err(|_| Error::Input)?;
    let frame = seal(&request.public_key, &request.plaintext, &request.context)?;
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
    if raw.len() > codec::INPUT_CAP || raw.get(..9) != Some(b"PNDRND1F\x01") {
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
            if raw.len() != 1226 + codec::INFO_LEN + context.purpose().plaintext_len() {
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
    use cec_crypto::{SpendingKey, pndr_private as native};

    fn package() -> Package {
        let key =
            Option::<SpendingKey>::from(SpendingKey::from_bytes([7; 32])).expect("ND1_TEST_KEY");
        let (input, _) = native::component_input(&key).expect("ND1_TEST_INPUT");
        Package {
            role: 1,
            eid: [2; 32],
            slot: 0,
            generation: 1,
            opening: native::Opening {
                version: 3,
                cmx: [0; 32],
                address: input.note.recipient().to_raw_address_bytes(),
                value: input.note.value().inner(),
                rho: input.note.rho().to_bytes(),
                rseed: *input.note.rseed().as_bytes(),
                memo: [0; 512],
            },
        }
    }
    fn context(purpose: Purpose, role: u8, generation: u64) -> Context {
        Context::new(
            [1; 32], [2; 32], [3; 32], [4; 32], purpose, role, generation,
        )
        .expect("ND1_TEST_CONTEXT")
    }
    #[test]
    fn canonical_codec_and_frame_controls() {
        let p = package();
        let bytes = p.encode().expect("ND1_TEST_PACKAGE");
        assert_eq!(bytes.len(), codec::PACKAGE_LEN);
        assert!(Package::decode(&bytes).is_ok());
        for n in [0, 14, 716] {
            assert!(Package::decode(&bytes[..n]).is_err());
        }
        let mut extra = bytes.to_vec();
        extra.push(0);
        assert!(Package::decode(&extra).is_err());
        for (offset, value) in [(14, 2), (15, 0), (48, 2), (49, 2)] {
            let mut changed = bytes.to_vec();
            changed[offset] = value;
            assert!(Package::decode(&changed).is_err());
        }
        let mut changed = bytes.to_vec();
        changed[50..58].fill(0);
        assert!(Package::decode(&changed).is_err());
        let key = DeliveryKey::generate().expect("ND1_TEST_DELIVERY_KEY");
        let c = context(Purpose::Note, 1, 1);
        let frame = seal(key.public_key(), &bytes, &c).expect("ND1_TEST_SEAL");
        assert_eq!(frame.len(), codec::NOTE_FRAME_LEN);
        assert!(codec::parse_frame(&frame, Purpose::Note).is_ok());
        assert!(codec::parse_frame(&frame, Purpose::LaterReference).is_err());
        for offset in [8, 9, 10, 12, 14, 16, 18] {
            let mut changed = frame.clone();
            changed[offset] ^= 0xff;
            assert!(codec::parse_frame(&changed, Purpose::Note).is_err());
        }
        let mut changed = frame.clone();
        changed[18..22].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(codec::parse_frame(&changed, Purpose::Note).is_err());
        let reference = Reference {
            tid: [8; 32],
            eid: p.eid,
            slot: p.slot,
        }
        .encode()
        .expect("ND1_TEST_REFERENCE");
        assert_eq!(reference.len(), 80);
        let frame = seal(
            key.public_key(),
            &reference,
            &context(Purpose::LaterReference, 1, 1),
        )
        .expect("ND1_TEST_REF_SEAL");
        assert_eq!(frame.len(), codec::REFERENCE_FRAME_LEN);
    }
    #[test]
    fn hpke_context_and_retained_generations() {
        let p = package();
        let bytes = p.encode().expect("ND1_TEST_PACKAGE");
        let key = DeliveryKey::generate().expect("ND1_TEST_KEY");
        let c = context(Purpose::Note, 1, 1);
        let frame = seal(key.public_key(), &bytes, &c).expect("ND1_TEST_SEAL");
        assert!(open(&key, &frame, &c).is_ok());
        let wrong = DeliveryKey::generate().expect("ND1_TEST_KEY");
        assert!(matches!(
            open(&wrong, &frame, &c),
            Err(Error::Authentication)
        ));
        let mut badtag = frame.clone();
        *badtag.last_mut().expect("ND1_TEST_FRAME") ^= 1;
        assert!(matches!(
            open(&key, &badtag, &c),
            Err(Error::Authentication)
        ));
        for field in 0..4 {
            let mut info = c.encode();
            info[18 + field * 32] ^= 1;
            let foreign = Context::decode(&info).expect("ND1_TEST_FOREIGN");
            assert!(matches!(
                open(&key, &frame, &foreign),
                Err(Error::Authentication)
            ));
        }
        assert!(matches!(
            open(&key, &frame, &context(Purpose::Note, 2, 1)),
            Err(Error::Authentication)
        ));
        assert!(matches!(
            open(&key, &frame, &context(Purpose::Note, 1, 2)),
            Err(Error::Authentication)
        ));
        assert!(open(&key, &frame, &context(Purpose::LaterReference, 1, 1)).is_err());
        let mut p2 = p.clone();
        p2.generation = 2;
        let c2 = context(Purpose::Note, 1, 2);
        let b2 = p2.encode().expect("ND1_TEST_PACKAGE2");
        let frame2 = seal(wrong.public_key(), &b2, &c2).expect("ND1_TEST_SEAL2");
        assert!(open(&wrong, &frame2, &c2).is_ok());
        let restored = DeliveryKey::from_seed(*key.seed()).expect("ND1_TEST_RESTORE");
        assert!(open(&restored, &frame, &c).is_ok());
        assert_ne!(
            frame,
            seal(key.public_key(), &bytes, &c).expect("ND1_TEST_REWRAP")
        );
    }
    #[test]
    fn response_binding_and_refusal_are_exact() {
        let c = context(Purpose::LaterReference, 1, 1);
        let plain = Reference {
            tid: [8; 32],
            eid: [9; 32],
            slot: 1,
        }
        .encode()
        .expect("ND1_TEST_REF");
        let response = codec::encode_response([3; 32], &plain).expect("ND1_TEST_RESPONSE");
        assert!(matches!(
            codec::decode_response(&response, &[3; 32], &c),
            Ok(codec::OpenResponse::Authenticated(_))
        ));
        assert!(codec::decode_response(&response, &[4; 32], &c).is_err());
        for n in [0, 14, 45, response.len() - 1] {
            assert!(codec::decode_response(&response[..n], &[3; 32], &c).is_err());
        }
        let mut extra = response.to_vec();
        extra.push(0);
        assert!(codec::decode_response(&extra, &[3; 32], &c).is_err());
        let refused = codec::encode_refusal([3; 32]);
        assert!(matches!(
            codec::decode_response(&refused, &[3; 32], &c),
            Ok(codec::OpenResponse::Refused)
        ));
        assert!(codec::decode_response(&refused, &[4; 32], &c).is_err());
    }
    #[test]
    fn fixture_public_key_only_seal() {
        let key = DeliveryKey::generate().expect("ND1_TEST_DELIVERY_KEY");
        let package = package().encode().expect("ND1_TEST_PACKAGE");
        let c = context(Purpose::Note, 1, 1);
        // The request carries exactly public1216 + info156 + package717. No
        // private key is passed into the fixture dispatch/seal operation.
        let mut request = Zeroizing::new(b"PNDRND1F\x01\x03".to_vec());
        request.extend(key.public_key());
        request.extend(c.encode().as_slice());
        request.extend(package.as_slice());
        assert_eq!(request.len(), 2099);
        let frame = fixture_output(&request).expect("ND1_TEST_PUBLIC_SEAL");
        assert_eq!(frame.len(), codec::NOTE_FRAME_LEN);
        assert!(open(&key, &frame, &c).is_ok());
        assert!(fixture_output(&request[..request.len() - 1]).is_err());
        request.push(0);
        assert!(fixture_output(&request).is_err());
    }
    #[test]
    fn seal_only_codec_worker_and_role_controls() {
        let key = DeliveryKey::generate().expect("SEAL_TEST_KEY");
        for (c, plain) in [
            (
                context(Purpose::Note, 1, 1),
                package().encode().expect("SEAL_TEST_PACKAGE"),
            ),
            (
                context(Purpose::LaterReference, 1, 1),
                Reference {
                    tid: [8; 32],
                    eid: [9; 32],
                    slot: 1,
                }
                .encode()
                .expect("SEAL_TEST_REFERENCE"),
            ),
        ] {
            let request = codec::SealRequest {
                association: [3; 32],
                context: c.clone(),
                public_key: key.public_key().try_into().expect("SEAL_TEST_PUBLIC"),
                plaintext: plain.clone(),
            }
            .encode()
            .expect("SEAL_TEST_REQUEST");
            let response = seal_worker_output(&request).expect("SEAL_TEST_WORKER");
            let binding = codec::request_binding(&request);
            let frame =
                codec::decode_seal_response(&response, &binding, &c).expect("SEAL_TEST_RESPONSE");
            let opened = open(&key, frame, &c).expect("SEAL_TEST_OPEN");
            assert!(opened.as_slice() == plain.as_slice(), "SEAL_TEST_PLAINTEXT");
            assert!(codec::decode_seal_response(&response, &[4; 32], &c).is_err());
            assert!(codec::OpenRequest::decode(&request).is_err());
            assert!(fixture_output(&request).is_err());
            for n in [0, 14, 46, request.len() - 1] {
                assert!(codec::SealRequest::decode(&request[..n]).is_err());
            }
            let mut extra = request.to_vec();
            extra.push(0);
            assert!(seal_worker_output(&extra).is_err());
            for n in [0, 14, 46, response.len() - 1] {
                assert!(codec::decode_seal_response(&response[..n], &binding, &c).is_err());
            }
            let mut extra = response.to_vec();
            extra.push(0);
            assert!(codec::decode_seal_response(&extra, &binding, &c).is_err());
            let open_request = codec::OpenRequest {
                association: [3; 32],
                context: c.clone(),
                seed: Zeroizing::new(*key.seed()),
                frame: frame.to_vec(),
            }
            .encode()
            .expect("SEAL_TEST_OPEN_REQUEST");
            assert!(seal_worker_output(&open_request).is_err());
            assert!(seal_worker_output(b"PNDRND1F\x01\x01").is_err());
            let wrong = codec::SealRequest {
                association: [3; 32],
                context: context(c.purpose(), 2, 2),
                public_key: key.public_key().try_into().expect("SEAL_TEST_PUBLIC"),
                plaintext: plain,
            }
            .encode();
            if c.purpose() == Purpose::Note {
                assert!(wrong.is_err());
            }
        }
    }
}
