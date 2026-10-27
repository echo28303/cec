//! Current retained delivery-key HPKE and owner recovery support.
//! HPKE operation selection follows S05 as requalified under S06b's combined lock.
pub mod authority_vault;
pub mod contacts;
pub mod nd1;
pub mod payment_requests;
pub mod s13_enrollment;
pub mod s23_enrollment;
#[path = "../../../crates/cec-core/src/pndr_s28_capacity.rs"]
pub mod s28_capacity;
pub use s28_capacity as pndr_s28_capacity;
#[path = "../../../crates/cec-core/src/pndr_s28_grant.rs"]
pub mod s28_grant;
use cec_crypto::PaymentContext;
use hpke::{
    Deserializable, Kem, OpModeR, OpModeS, Serializable, aead::ChaCha20Poly1305, kdf::HkdfSha256,
    kem::XWing,
};
use std::{sync::Mutex, time::Instant};
use x_wing::{Decapsulator, KeyExport};
use zeroize::Zeroizing;

// Retained owner delivery-lineage challenge framing; S09 owns its remaining caller.
pub const PACKAGE_LEN: usize = 717;
pub const REFERENCE_LEN: usize = 80;
pub const INFO_LEN: usize = 156;
pub const HEADER_LEN: usize = 1142;
pub const NOTE_FRAME_LEN: usize = 1875;
pub const REFERENCE_FRAME_LEN: usize = 1238;
pub const FRAME_CAP: usize = 16384;
const FRAME_PREFIX: &[u8; 16] = b"PNDRS06E\x01\x00\x64\x7a\x00\x01\x00\x03";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reject {
    Role,
    Generation,
    FrameHeader,
    FrameLength,
    PurposeLength,
    Key,
    Random,
    SenderSetup,
    ReceiverSetup,
    Seal,
    Open,
    Authentication,
}
pub type Result<T> = std::result::Result<T, Reject>;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Purpose {
    Note = 1,
    LaterReference = 2,
}
impl Purpose {
    fn plaintext_len(self) -> usize {
        match self {
            Self::Note => PACKAGE_LEN,
            Self::LaterReference => REFERENCE_LEN,
        }
    }
}
/// Pre-decryption input, obtained from trusted public state and local policy.
/// There is no packet-selected key generation, EID, TID, slot, address or handle.
#[derive(Clone)]
pub struct Context {
    network: [u8; 32],
    config: [u8; 32],
    profile: [u8; 32],
    genesis: [u8; 32],
    purpose: Purpose,
    role: u8,
    generation: u64,
}
impl Context {
    pub fn new(
        context: &PaymentContext,
        genesis: [u8; 32],
        purpose: Purpose,
        role: u8,
        generation: u64,
    ) -> Result<Self> {
        if !(1..=2).contains(&role) {
            return Err(Reject::Role);
        }
        if generation == 0 {
            return Err(Reject::Generation);
        }
        Ok(Self {
            network: context.network_id,
            config: context.config_hash,
            profile: context.profile_id,
            genesis,
            purpose,
            role,
            generation,
        })
    }
    pub fn info(&self) -> Zeroizing<Vec<u8>> {
        let mut info = Zeroizing::new(b"CEC-PNDR-S06-INFO\x01".to_vec());
        for x in [&self.network, &self.config, &self.profile, &self.genesis] {
            info.extend_from_slice(x);
        }
        info.push(self.purpose as u8);
        info.push(self.role);
        info.extend_from_slice(&self.generation.to_le_bytes());
        info
    }
}

pub struct DeliveryKey {
    seed: Zeroizing<[u8; 32]>,
    public: Vec<u8>,
}
type PrivateKey = <XWing as Kem>::PrivateKey;
type PublicKey = <XWing as Kem>::PublicKey;
impl DeliveryKey {
    pub fn generate() -> Result<Self> {
        let mut seed = Zeroizing::new([0; 32]);
        getrandom::fill(seed.as_mut()).map_err(|_| Reject::Random)?;
        let raw = x_wing::DecapsulationKey::from(*seed);
        let public = raw.encapsulation_key().to_bytes().to_vec();
        // Public raw32 import, never arbitrary-IKM derivation or a custom RNG.
        let imported = PrivateKey::from_bytes(raw.as_bytes()).map_err(|_| Reject::Key)?;
        let pk = PublicKey::from_bytes(&public).map_err(|_| Reject::Key)?;
        if XWing::sk_to_pk(&imported) != pk {
            return Err(Reject::Key);
        }
        Ok(Self { seed, public })
    }
    pub fn public_key(&self) -> &[u8] {
        &self.public
    }
}

pub struct Frame<'a> {
    pub header: &'a [u8],
    pub encapsulation: &'a [u8],
    pub ciphertext: &'a [u8],
}
impl Frame<'_> {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.header.to_vec();
        out.extend_from_slice(self.ciphertext);
        out
    }
}
fn header(enc: &[u8], ct_len: usize) -> Vec<u8> {
    let mut out = FRAME_PREFIX.to_vec();
    out.extend_from_slice(&1120_u16.to_be_bytes());
    out.extend_from_slice(&(ct_len as u32).to_be_bytes());
    out.extend_from_slice(enc);
    out
}
/// Canonical framing only. Success is explicitly NOT authenticated opening.
pub fn parse_frame(bytes: &[u8]) -> Result<Frame<'_>> {
    if bytes.len() > FRAME_CAP || bytes.len() < HEADER_LEN + 16 {
        return Err(Reject::FrameLength);
    }
    if &bytes[..16] != FRAME_PREFIX {
        return Err(Reject::FrameHeader);
    }
    let enc_len =
        u16::from_be_bytes(bytes[16..18].try_into().map_err(|_| Reject::FrameLength)?) as usize;
    let ct_len =
        u32::from_be_bytes(bytes[18..22].try_into().map_err(|_| Reject::FrameLength)?) as usize;
    let len = 22_usize
        .checked_add(enc_len)
        .and_then(|n| n.checked_add(ct_len))
        .ok_or(Reject::FrameLength)?;
    if enc_len != 1120
        || len != bytes.len()
        || ![PACKAGE_LEN + 16, REFERENCE_LEN + 16].contains(&ct_len)
    {
        return Err(Reject::FrameLength);
    }
    Ok(Frame {
        header: &bytes[..HEADER_LEN],
        encapsulation: &bytes[22..HEADER_LEN],
        ciphertext: &bytes[HEADER_LEN..],
    })
}

#[derive(Clone, Copy, Default)]
pub struct Metrics {
    pub sender_setups: u64,
    pub sender_setup_ns: u64,
    pub seals: u64,
    pub seal_ns: u64,
    pub receiver_setups: u64,
    pub receiver_setup_ns: u64,
    pub opens: u64,
    pub open_ns: u64,
    pub authenticated_opens: u64,
    pub authentication_rejections: u64,
}
static METRICS: Mutex<Metrics> = Mutex::new(Metrics {
    sender_setups: 0,
    sender_setup_ns: 0,
    seals: 0,
    seal_ns: 0,
    receiver_setups: 0,
    receiver_setup_ns: 0,
    opens: 0,
    open_ns: 0,
    authenticated_opens: 0,
    authentication_rejections: 0,
});
pub fn metrics() -> Metrics {
    *METRICS.lock().expect("METRICS_LOCK")
}
fn observe(f: impl FnOnce(&mut Metrics)) {
    f(&mut METRICS.lock().expect("METRICS_LOCK"));
}
fn ns(t: Instant) -> u64 {
    t.elapsed().as_nanos() as u64
}

/// Every call has a fresh sender context and exactly one seal. Retransmission
/// means retaining the complete returned bytes; it must not call this function.
pub fn seal(public_key: &[u8], plaintext: &[u8], context: &Context) -> Result<Vec<u8>> {
    if plaintext.len() != context.purpose.plaintext_len() {
        return Err(Reject::PurposeLength);
    }
    let pk = PublicKey::from_bytes(public_key).map_err(|_| Reject::Key)?;
    let info = context.info();
    observe(|m| m.sender_setups += 1);
    let start = Instant::now();
    let setup =
        hpke::setup_sender::<ChaCha20Poly1305, HkdfSha256, XWing>(&OpModeS::Base, &pk, &info);
    observe(|m| m.sender_setup_ns += ns(start));
    let (enc, mut sender) = setup.map_err(|_| Reject::SenderSetup)?;
    let mut frame = header(&enc.to_bytes(), plaintext.len() + 16);
    observe(|m| m.seals += 1);
    let start = Instant::now();
    let ciphertext = sender.seal(plaintext, &frame);
    observe(|m| m.seal_ns += ns(start));
    frame.extend_from_slice(&ciphertext.map_err(|_| Reject::Seal)?);
    Ok(frame)
}
pub fn open(key: &DeliveryKey, bytes: &[u8], context: &Context) -> Result<Zeroizing<Vec<u8>>> {
    let frame = parse_frame(bytes)?;
    if frame.ciphertext.len() != context.purpose.plaintext_len() + 16 {
        return Err(Reject::PurposeLength);
    }
    let sk = PrivateKey::from_bytes(key.seed.as_ref()).map_err(|_| Reject::Key)?;
    let enc = <XWing as Kem>::EncappedKey::from_bytes(frame.encapsulation)
        .map_err(|_| Reject::FrameHeader)?;
    let info = context.info();
    observe(|m| m.receiver_setups += 1);
    let start = Instant::now();
    let setup = hpke::setup_receiver::<ChaCha20Poly1305, HkdfSha256, XWing>(
        &OpModeR::Base,
        &sk,
        &enc,
        &info,
    );
    observe(|m| m.receiver_setup_ns += ns(start));
    let mut receiver = setup.map_err(|_| Reject::ReceiverSetup)?;
    observe(|m| m.opens += 1);
    let start = Instant::now();
    let plaintext = receiver.open(frame.ciphertext, frame.header);
    observe(|m| m.open_ns += ns(start));
    match plaintext {
        Ok(p) => {
            observe(|m| m.authenticated_opens += 1);
            Ok(Zeroizing::new(p))
        }
        Err(hpke::HpkeError::OpenError) => {
            observe(|m| m.authentication_rejections += 1);
            Err(Reject::Authentication)
        }
        Err(_) => Err(Reject::Open),
    }
}

#[cfg(test)]
mod retained_context_tests {
    use super::*;
    #[test]
    fn retained_delivery_context_keeps_exact_info_and_hpke_bindings() {
        let payment = PaymentContext {
            network_id: [1; 32],
            config_hash: [2; 32],
            profile_id: [3; 32],
            fee: 0,
        };
        let context = Context::new(&payment, [4; 32], Purpose::Note, 1, 2).unwrap();
        let mut expected = b"CEC-PNDR-S06-INFO\x01".to_vec();
        for field in [[1; 32], [2; 32], [3; 32], [4; 32]] {
            expected.extend(field);
        }
        expected.extend([1, 1]);
        expected.extend(2_u64.to_le_bytes());
        assert_eq!(context.info().as_slice(), expected);
        assert_eq!(expected.len(), INFO_LEN);
        let key = DeliveryKey::generate().unwrap();
        let plaintext = [0x53; PACKAGE_LEN];
        let frame = seal(key.public_key(), &plaintext, &context).unwrap();
        assert_eq!(frame.len(), NOTE_FRAME_LEN);
        assert_eq!(open(&key, &frame, &context).unwrap().as_slice(), plaintext);
        assert!(
            open(
                &key,
                &frame,
                &Context::new(&payment, [4; 32], Purpose::Note, 1, 3).unwrap()
            )
            .is_err()
        );
        assert!(Context::new(&payment, [4; 32], Purpose::Note, 0, 2).is_err());
        assert!(Context::new(&payment, [4; 32], Purpose::Note, 1, 0).is_err());
    }
}
