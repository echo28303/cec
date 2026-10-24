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
    seal_with_policy(
        public_key,
        plaintext,
        context,
        codec::EnvelopePolicy::Legacy,
    )
}
pub fn seal_with_policy(
    public_key: &[u8],
    plaintext: &[u8],
    context: &Context,
    policy: codec::EnvelopePolicy,
) -> Result<Vec<u8>> {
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
    use cec_crypto::{FullViewingKey, Scope, SpendingKey, pndr_private as native};

    fn package() -> Package {
        let key =
            Option::<SpendingKey>::from(SpendingKey::from_bytes([7; 32])).expect("ND1_TEST_KEY");
        let address = FullViewingKey::from(&key).address_at(0_u32, Scope::External);
        let opening = (0..=255)
            .find_map(|n| {
                let opening = native::Opening {
                    version: 3,
                    cmx: [0; 32],
                    address: address.to_raw_address_bytes(),
                    value: 1000,
                    rho: [0; 32],
                    rseed: [n; 32],
                    memo: [0; 512],
                };
                native::canonical_opening(&opening).ok().map(|_| opening)
            })
            .expect("ND1_CANONICAL_OPENING");
        Package {
            role: 1,
            eid: [2; 32],
            slot: 0,
            generation: 1,
            opening,
        }
    }
    fn context(purpose: Purpose, role: u8, generation: u64) -> Context {
        Context::new(
            [1; 32], [2; 32], [3; 32], [4; 32], purpose, role, generation,
        )
        .expect("ND1_TEST_CONTEXT")
    }
    #[test]
    fn s24_policy_codec_and_hpke() {
        use codec::EnvelopePolicy::{Legacy, PaddedV2};
        let key = DeliveryKey::generate().expect("S24_KEY");
        let package = package().encode().expect("S24_PACKAGE");
        let reference = Reference {
            tid: [8; 32],
            eid: [2; 32],
            slot: 0,
        }
        .encode()
        .expect("S24_REFERENCE");
        for (purpose, plain) in [
            (Purpose::Note, package),
            (Purpose::LaterReference, reference),
        ] {
            let c = context(purpose, 1, 1);
            for policy in [Legacy, PaddedV2] {
                let request = codec::SealRequest {
                    association: [3; 32],
                    context: c.clone(),
                    public_key: key.public_key().try_into().unwrap(),
                    plaintext: plain.clone(),
                }
                .encode_for_policy(policy)
                .unwrap();
                let response = seal_worker_output(&request).expect("S24_SEAL_WORKER");
                let binding = codec::request_binding(&request);
                let frame = codec::decode_seal_response_for_policy(&response, &binding, &c, policy)
                    .unwrap();
                assert_eq!(frame.len(), policy.frame_len(purpose));
                assert!(open(&key, frame, &c).unwrap().as_slice() == plain.as_slice());
                let other = if policy == Legacy { PaddedV2 } else { Legacy };
                assert!(
                    codec::decode_seal_response_for_policy(&response, &binding, &c, other).is_err()
                );
                let open_request = codec::OpenRequest {
                    association: [1; 32],
                    context: c.clone(),
                    seed: Zeroizing::new(*key.seed()),
                    frame: frame.to_vec(),
                }
                .encode()
                .unwrap();
                assert!(codec::OpenRequest::decode(&open_request).is_ok());
                for n in [0, 15, codec::HEADER_LEN, frame.len() - 1] {
                    assert!(codec::parse_frame(&frame[..n], purpose).is_err());
                }
                let mut extra = frame.to_vec();
                extra.push(0);
                assert!(codec::parse_frame(&extra, purpose).is_err());
                let mut over = frame.to_vec();
                over[18..22].copy_from_slice(&u32::MAX.to_be_bytes());
                assert!(codec::parse_frame(&over, purpose).is_err());
                let mut bad = frame.to_vec();
                *bad.last_mut().unwrap() ^= 1;
                assert!(matches!(open(&key, &bad, &c), Err(Error::Authentication)));
                assert!(open(&key, frame, &context(purpose, 1, 2)).is_err());
                if policy == PaddedV2 {
                    assert!(codec::SealRequest::decode(&request).is_err());
                    let mut inner = policy.encode_plaintext(&plain, &c).unwrap();
                    inner[..4].copy_from_slice(&u32::MAX.to_be_bytes());
                    assert!(policy.decode_plaintext(&inner, &c).is_err());
                    let mut inner = policy.encode_plaintext(&plain, &c).unwrap();
                    *inner.last_mut().unwrap() = 1;
                    assert!(policy.decode_plaintext(&inner, &c).is_err());
                    for n in [0, 4, inner.len() - 1] {
                        assert!(policy.decode_plaintext(&inner[..n], &c).is_err());
                    }
                    inner.push(0);
                    assert!(policy.decode_plaintext(&inner, &c).is_err());
                }
            }
        }
    }

    /// One actual funded provider/retrieval composition. Executable pin and
    /// private capture are supplied by the primary; no financial keys or proofs.
    #[test]
    #[ignore = "requires pinned S24 mailbox test and private capture"]
    fn s24_service_roundtrip() {
        use crate::authority_vault::{Enrollment, OwnerDataPurpose, Route, SoftwareBackend};
        use std::{
            fs,
            io::Write,
            os::unix::fs::{MetadataExt, OpenOptionsExt},
            process::{Command, Stdio},
        };
        let root = std::path::PathBuf::from(std::env::var_os("PNDR_S24_ROOT").expect("S24_ROOT"));
        let meta = fs::symlink_metadata(&root).unwrap();
        assert!(
            meta.is_dir()
                && !meta.file_type().is_symlink()
                && meta.mode() & 0o777 == 0o700
                && meta.uid() == unsafe { libc::geteuid() }
        );
        let write = |name: &str, bytes: &[u8]| {
            let mut f = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(root.join(name))
                .unwrap();
            f.write_all(bytes).unwrap();
        };
        let key = DeliveryKey::generate().unwrap();
        let note = package().encode().unwrap();
        let reference = Reference {
            tid: [8; 32],
            eid: [2; 32],
            slot: 0,
        }
        .encode()
        .unwrap();
        let mut frames = Vec::new();
        let mut legacy = Vec::new();
        for (purpose, plain) in [
            (Purpose::Note, &note),
            (Purpose::LaterReference, &reference),
        ] {
            let c = context(purpose, 1, 1);
            let request = codec::SealRequest {
                association: [3; 32],
                context: c.clone(),
                public_key: key.public_key().try_into().unwrap(),
                plaintext: plain.clone(),
            }
            .encode_for_policy(codec::EnvelopePolicy::PaddedV2)
            .unwrap();
            let response = seal_worker_output(&request).unwrap();
            frames.push(
                codec::decode_seal_response_for_policy(
                    &response,
                    &codec::request_binding(&request),
                    &c,
                    codec::EnvelopePolicy::PaddedV2,
                )
                .unwrap()
                .to_vec(),
            );
            legacy.push(seal(key.public_key(), plain, &c).unwrap().len());
        }
        let mut ids = [[0; 32]; 5];
        for id in &mut ids {
            getrandom::fill(id).unwrap();
        }
        let backend = SoftwareBackend::enroll(
            Enrollment {
                network: ids[0],
                config: ids[1],
                profile: ids[2],
                genesis: ids[3],
                vault: ids[4],
            },
            Route::Recovery,
        )
        .unwrap();
        let mut recovery = Zeroizing::new(vec![0; 2048]);
        getrandom::fill(&mut recovery).unwrap();
        frames.push(
            backend
                .seal_owner_data(OwnerDataPurpose::DeliveryLineage, 0, &recovery)
                .unwrap(),
        );
        for (i, frame) in frames.iter().enumerate() {
            write(&format!("object{i}"), frame);
        }
        let executable =
            std::path::PathBuf::from(std::env::var_os("PNDR_S24_MAILBOX").expect("S24_EXECUTABLE"));
        let meta = fs::symlink_metadata(&executable).unwrap();
        assert!(meta.is_file() && !meta.file_type().is_symlink() && meta.mode() & 0o777 == 0o500);
        // The caller publishes/verifies this immutable object via cec_artifacts.
        let capture = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(root.join("service.log"))
            .unwrap();
        let status = Command::new(executable)
            .args([
                "s24_metadata_tests::s24_service",
                "--exact",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .stdin(Stdio::null())
            .stdout(capture.try_clone().unwrap())
            .stderr(capture)
            .status()
            .unwrap();
        write("service-exit", format!("{:?}\n", status.code()).as_bytes());
        assert!(status.success(), "S24_SERVICE_CHILD_FAILED");
        for (i, (purpose, plain)) in [
            (Purpose::Note, &note),
            (Purpose::LaterReference, &reference),
        ]
        .into_iter()
        .enumerate()
        {
            let received = fs::read(root.join(format!("received{i}"))).unwrap();
            assert!(received == frames[i], "S24_RETAINED_CIPHERTEXT");
            let c = context(purpose, 1, 1);
            let request = codec::OpenRequest {
                association: [1; 32],
                context: c.clone(),
                seed: Zeroizing::new(*key.seed()),
                frame: received,
            }
            .encode()
            .unwrap();
            let decoded = codec::OpenRequest::decode(&request).unwrap();
            assert!(
                open(&key, &decoded.frame, &decoded.context)
                    .unwrap()
                    .as_slice()
                    == plain.as_slice()
            );
        }
        let received = fs::read(root.join("received2")).unwrap();
        assert!(received == frames[2]);
        assert!(
            backend
                .open_owner_data(OwnerDataPurpose::DeliveryLineage, 0, &received)
                .unwrap()
                .as_slice()
                == recovery.as_slice()
        );
        write("envelope-sizes",format!("legacy_note={} legacy_reference={} padded_note={} padded_reference={} recovery_unchanged={}\n",legacy[0],legacy[1],frames[0].len(),frames[1].len(),frames[2].len()).as_bytes());
        println!("S24_ENCRYPTED_ROUNDTRIP_PASS objects=3");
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
