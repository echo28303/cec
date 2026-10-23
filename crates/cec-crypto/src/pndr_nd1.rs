//! Explicit ND1 private delivery DATA. Parsing conveys no history or wallet authority.
//! Separate domain tags prevent reinterpretation of historical S03/S06 material.
use crate::pndr_private::{Opening, canonical_opening};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

pub const PACKAGE_LEN: usize = 717;
pub const REFERENCE_LEN: usize = 80;
pub const INFO_LEN: usize = 156;
pub const HEADER_LEN: usize = 1142;
pub const NOTE_FRAME_LEN: usize = 1875;
pub const REFERENCE_FRAME_LEN: usize = 1238;
pub const FRAME_CAP: usize = 16384;
pub const INPUT_CAP: usize = 32768;
pub const OUTPUT_CAP: usize = 8192;
pub const DIAGNOSTIC_CAP: usize = 65536;
pub const FRAME_PREFIX: &[u8; 16] = b"PNDRND1E\x01\x00\x64\x7a\x00\x01\x00\x03";
const PACKAGE_TAG: &[u8; 15] = b"CEC-PNDR-ND1-P\x01";
const REFERENCE_TAG: &[u8; 15] = b"CEC-PNDR-ND1-R\x01";
const INFO_PREFIX: &[u8; 18] = b"CEC-PNDR-ND1-INFO\x01";
const REQUEST_TAG: &[u8] = b"CEC-ND1-OPEN-Q\x01";
const RESPONSE_TAG: &[u8] = b"CEC-ND1-OPEN-R\x01";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reject {
    Length,
    Tag,
    Role,
    Slot,
    Version,
    Generation,
    Encoding,
    Frame,
    Context,
    Binding,
}
pub type Result<T> = std::result::Result<T, Reject>;

#[derive(Clone)]
pub struct Package {
    pub role: u8,
    pub eid: [u8; 32],
    pub slot: u8,
    pub generation: u64,
    pub opening: Opening,
}
impl Drop for Package {
    fn drop(&mut self) {
        self.role.zeroize();
        self.eid.zeroize();
        self.slot.zeroize();
        self.generation.zeroize();
    }
}
impl Package {
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>> {
        validate_role_generation(self.role, self.generation)?;
        if self.slot > 1 {
            return Err(Reject::Slot);
        }
        if self.opening.version != 3 {
            return Err(Reject::Version);
        }
        canonical_opening(&self.opening).map_err(|_| Reject::Encoding)?;
        let mut out = Zeroizing::new(Vec::with_capacity(PACKAGE_LEN));
        out.extend(PACKAGE_TAG);
        out.push(self.role);
        out.extend(self.eid);
        out.push(self.slot);
        out.push(self.opening.version);
        out.extend(self.generation.to_le_bytes());
        out.extend(self.opening.cmx);
        out.extend(self.opening.address);
        out.extend(self.opening.value.to_le_bytes());
        out.extend(self.opening.rho);
        out.extend(self.opening.rseed);
        out.extend(self.opening.memo);
        Ok(out)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != PACKAGE_LEN {
            return Err(Reject::Length);
        }
        let mut r = Reader::new(bytes);
        if r.array::<15>()? != *PACKAGE_TAG {
            return Err(Reject::Tag);
        }
        let role = r.byte()?;
        let eid = r.array()?;
        let slot = r.byte()?;
        if slot > 1 {
            return Err(Reject::Slot);
        }
        let version = r.byte()?;
        if version != 3 {
            return Err(Reject::Version);
        }
        let generation = u64::from_le_bytes(r.array()?);
        validate_role_generation(role, generation)?;
        let opening = Opening {
            version,
            cmx: r.array()?,
            address: r.array()?,
            value: u64::from_le_bytes(r.array()?),
            rho: r.array()?,
            rseed: r.array()?,
            memo: r.array()?,
        };
        r.end()?;
        canonical_opening(&opening).map_err(|_| Reject::Encoding)?;
        Ok(Self {
            role,
            eid,
            slot,
            generation,
            opening,
        })
    }
}

#[derive(Clone)]
pub struct Reference {
    pub tid: [u8; 32],
    pub eid: [u8; 32],
    pub slot: u8,
}
impl Drop for Reference {
    fn drop(&mut self) {
        self.tid.zeroize();
        self.eid.zeroize();
        self.slot.zeroize();
    }
}
impl Reference {
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>> {
        if self.slot > 1 {
            return Err(Reject::Slot);
        }
        let mut out = Zeroizing::new(Vec::with_capacity(REFERENCE_LEN));
        out.extend(REFERENCE_TAG);
        out.extend(self.tid);
        out.extend(self.eid);
        out.push(self.slot);
        Ok(out)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != REFERENCE_LEN {
            return Err(Reject::Length);
        }
        let mut r = Reader::new(bytes);
        if r.array::<15>()? != *REFERENCE_TAG {
            return Err(Reject::Tag);
        }
        let value = Self {
            tid: r.array()?,
            eid: r.array()?,
            slot: r.byte()?,
        };
        r.end()?;
        if value.slot > 1 {
            return Err(Reject::Slot);
        }
        Ok(value)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Purpose {
    Note = 1,
    LaterReference = 2,
}
impl Purpose {
    pub fn plaintext_len(self) -> usize {
        match self {
            Self::Note => PACKAGE_LEN,
            Self::LaterReference => REFERENCE_LEN,
        }
    }
    pub fn frame_len(self) -> usize {
        HEADER_LEN + self.plaintext_len() + 16
    }
}
/// Local policy input. It intentionally contains no hidden transaction locator.
#[derive(Clone, PartialEq, Eq)]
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
        network: [u8; 32],
        config: [u8; 32],
        profile: [u8; 32],
        genesis: [u8; 32],
        purpose: Purpose,
        role: u8,
        generation: u64,
    ) -> Result<Self> {
        validate_role_generation(role, generation)?;
        Ok(Self {
            network,
            config,
            profile,
            genesis,
            purpose,
            role,
            generation,
        })
    }
    pub fn network(&self) -> [u8; 32] {
        self.network
    }
    pub fn config(&self) -> [u8; 32] {
        self.config
    }
    pub fn profile(&self) -> [u8; 32] {
        self.profile
    }
    pub fn genesis(&self) -> [u8; 32] {
        self.genesis
    }
    pub fn purpose(&self) -> Purpose {
        self.purpose
    }
    pub fn role(&self) -> u8 {
        self.role
    }
    pub fn generation(&self) -> u64 {
        self.generation
    }
    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(INFO_LEN));
        out.extend(INFO_PREFIX);
        for field in [&self.network, &self.config, &self.profile, &self.genesis] {
            out.extend(field);
        }
        out.push(self.purpose as u8);
        out.push(self.role);
        out.extend(self.generation.to_le_bytes());
        out
    }
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != INFO_LEN {
            return Err(Reject::Length);
        }
        let mut r = Reader::new(bytes);
        if r.array::<18>()? != *INFO_PREFIX {
            return Err(Reject::Tag);
        }
        let network = r.array()?;
        let config = r.array()?;
        let profile = r.array()?;
        let genesis = r.array()?;
        let purpose = match r.byte()? {
            1 => Purpose::Note,
            2 => Purpose::LaterReference,
            _ => return Err(Reject::Context),
        };
        let role = r.byte()?;
        let generation = u64::from_le_bytes(r.array()?);
        r.end()?;
        Self::new(network, config, profile, genesis, purpose, role, generation)
    }
    pub fn validate_plaintext(&self, bytes: &[u8]) -> Result<()> {
        match self.purpose {
            Purpose::Note => {
                let p = Package::decode(bytes)?;
                if p.role != self.role || p.generation != self.generation {
                    return Err(Reject::Context);
                }
            }
            Purpose::LaterReference => {
                Reference::decode(bytes)?;
            }
        }
        Ok(())
    }
}
fn validate_role_generation(role: u8, generation: u64) -> Result<()> {
    if !(1..=2).contains(&role) {
        return Err(Reject::Role);
    }
    if generation == 0 {
        return Err(Reject::Generation);
    }
    Ok(())
}

/// Explicit sender policy. Legacy encodings are never resealed on retry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnvelopePolicy {
    Legacy,
    PaddedV2,
}
/// One measured class for the two ND1 shapes, including header and AEAD tag.
/// Recovery/control objects are outside this policy; their existing bounds apply.
pub const PADDED_FRAME_LEN: usize = 2048;
const PADDED_PLAIN_LEN: usize = PADDED_FRAME_LEN - HEADER_LEN - 16;
const PADDED_PREFIX: &[u8; 16] = b"PNDRND1E\x02\x00\x64\x7a\x00\x01\x00\x03";
impl EnvelopePolicy {
    pub fn frame_len(self, purpose: Purpose) -> usize {
        match self {
            Self::Legacy => purpose.frame_len(),
            Self::PaddedV2 => PADDED_FRAME_LEN,
        }
    }
    pub fn encode_plaintext(
        self,
        plaintext: &[u8],
        context: &Context,
    ) -> Result<Zeroizing<Vec<u8>>> {
        context.validate_plaintext(plaintext)?;
        if self == Self::Legacy {
            return Ok(Zeroizing::new(plaintext.to_vec()));
        }
        let end = 4usize.checked_add(plaintext.len()).ok_or(Reject::Length)?;
        if end > PADDED_PLAIN_LEN {
            return Err(Reject::Length);
        }
        let mut out = Zeroizing::new(vec![0; PADDED_PLAIN_LEN]);
        out[..4].copy_from_slice(&(plaintext.len() as u32).to_be_bytes());
        out[4..end].copy_from_slice(plaintext);
        Ok(out)
    }
    /// Called only after HPKE authentication. Length and canonical zero suffix
    /// are encrypted and authenticated; neither is provider-readable metadata.
    pub fn decode_plaintext<'a>(self, plaintext: &'a [u8], context: &Context) -> Result<&'a [u8]> {
        let raw = if self == Self::Legacy {
            plaintext
        } else {
            if plaintext.len() != PADDED_PLAIN_LEN {
                return Err(Reject::Length);
            }
            let n = u32::from_be_bytes(plaintext[..4].try_into().unwrap()) as usize;
            if n != context.purpose().plaintext_len() {
                return Err(Reject::Length);
            }
            let end = 4usize.checked_add(n).ok_or(Reject::Length)?;
            let raw = plaintext.get(4..end).ok_or(Reject::Length)?;
            if plaintext
                .get(end..)
                .ok_or(Reject::Length)?
                .iter()
                .any(|b| *b != 0)
            {
                return Err(Reject::Encoding);
            }
            raw
        };
        context.validate_plaintext(raw)?;
        Ok(raw)
    }
}

pub struct Frame<'a> {
    pub policy: EnvelopePolicy,
    pub header: &'a [u8],
    pub encapsulation: &'a [u8],
    pub ciphertext: &'a [u8],
}
pub fn frame_header(enc: &[u8], purpose: Purpose) -> Result<Vec<u8>> {
    frame_header_for_policy(enc, purpose, EnvelopePolicy::Legacy)
}
pub fn frame_header_for_policy(
    enc: &[u8],
    purpose: Purpose,
    policy: EnvelopePolicy,
) -> Result<Vec<u8>> {
    if enc.len() != 1120 {
        return Err(Reject::Frame);
    }
    let mut out = Vec::with_capacity(HEADER_LEN);
    out.extend(match policy {
        EnvelopePolicy::Legacy => FRAME_PREFIX,
        EnvelopePolicy::PaddedV2 => PADDED_PREFIX,
    });
    out.extend(1120u16.to_be_bytes());
    out.extend(((policy.frame_len(purpose) - HEADER_LEN) as u32).to_be_bytes());
    out.extend(enc);
    Ok(out)
}
/// All declarations and version/class bounds are checked before allocation or HPKE.
pub fn parse_frame(bytes: &[u8], purpose: Purpose) -> Result<Frame<'_>> {
    if bytes.len() > FRAME_CAP {
        return Err(Reject::Length);
    }
    let policy = match bytes.get(..16) {
        Some(p) if p == FRAME_PREFIX => EnvelopePolicy::Legacy,
        Some(p) if p == PADDED_PREFIX => EnvelopePolicy::PaddedV2,
        _ => return Err(Reject::Frame),
    };
    if bytes.len() != policy.frame_len(purpose) {
        return Err(Reject::Length);
    }
    let enc = u16::from_be_bytes(bytes[16..18].try_into().map_err(|_| Reject::Length)?) as usize;
    let ct = u32::from_be_bytes(bytes[18..22].try_into().map_err(|_| Reject::Length)?) as usize;
    if enc != 1120
        || ct != policy.frame_len(purpose) - HEADER_LEN
        || 22usize.checked_add(enc).and_then(|n| n.checked_add(ct)) != Some(bytes.len())
    {
        return Err(Reject::Frame);
    }
    Ok(Frame {
        policy,
        header: &bytes[..HEADER_LEN],
        encapsulation: &bytes[22..HEADER_LEN],
        ciphertext: &bytes[HEADER_LEN..],
    })
}

/// Narrow binary IPC DATA only. The native sealed caller owns trust in the worker.
pub struct OpenRequest {
    pub association: [u8; 32],
    pub context: Context,
    pub seed: Zeroizing<[u8; 32]>,
    pub frame: Vec<u8>,
}
impl OpenRequest {
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>> {
        parse_frame(&self.frame, self.context.purpose())?;
        let mut out = Zeroizing::new(REQUEST_TAG.to_vec());
        out.extend(self.association);
        out.extend(self.context.encode().as_slice());
        out.extend(self.seed.as_slice());
        out.extend((self.frame.len() as u32).to_be_bytes());
        out.extend(&self.frame);
        if out.len() > INPUT_CAP {
            return Err(Reject::Length);
        }
        Ok(out)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > INPUT_CAP {
            return Err(Reject::Length);
        }
        let mut r = Reader::new(bytes);
        if r.take(REQUEST_TAG.len())? != REQUEST_TAG {
            return Err(Reject::Tag);
        }
        let association = r.array()?;
        let context = Context::decode(r.take(INFO_LEN)?)?;
        let seed = Zeroizing::new(r.array()?);
        let n = u32::from_be_bytes(r.array()?) as usize;
        if n > FRAME_CAP {
            return Err(Reject::Length);
        }
        let frame = r.take(n)?;
        parse_frame(frame, context.purpose())?;
        let frame = frame.to_vec();
        r.end()?;
        Ok(Self {
            association,
            context,
            seed,
            frame,
        })
    }
}
pub fn request_binding(request: &[u8]) -> [u8; 32] {
    Sha256::digest(request).into()
}
pub fn encode_response(binding: [u8; 32], plaintext: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if ![PACKAGE_LEN, REFERENCE_LEN].contains(&plaintext.len()) {
        return Err(Reject::Length);
    }
    let mut out = Zeroizing::new(RESPONSE_TAG.to_vec());
    out.extend(binding);
    out.push(0);
    out.extend((plaintext.len() as u32).to_be_bytes());
    out.extend(plaintext);
    Ok(out)
}
pub enum OpenResponse<'a> {
    Authenticated(&'a [u8]),
    Refused,
}
pub fn encode_refusal(binding: [u8; 32]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(RESPONSE_TAG.to_vec());
    out.extend(binding);
    out.push(1);
    out.extend(0u32.to_be_bytes());
    out
}
/// Framing DATA only, with no authenticated authority. The sealed native caller
/// retains this exact returned association after full response validation.
pub fn response_request_binding(bytes: &[u8]) -> Result<[u8; 32]> {
    let mut r = Reader::new(bytes);
    if r.take(RESPONSE_TAG.len())? != RESPONSE_TAG {
        return Err(Reject::Tag);
    }
    r.array()
}
pub fn decode_response<'a>(
    bytes: &'a [u8],
    binding: &[u8; 32],
    context: &Context,
) -> Result<OpenResponse<'a>> {
    if bytes.len() > OUTPUT_CAP {
        return Err(Reject::Length);
    }
    let mut r = Reader::new(bytes);
    if r.take(RESPONSE_TAG.len())? != RESPONSE_TAG {
        return Err(Reject::Tag);
    }
    if &r.array::<32>()? != binding {
        return Err(Reject::Binding);
    }
    let status = r.byte()?;
    let n = u32::from_be_bytes(r.array()?) as usize;
    if status == 1 && n == 0 {
        r.end()?;
        return Ok(OpenResponse::Refused);
    }
    if status != 0 {
        return Err(Reject::Tag);
    }
    if n != context.purpose().plaintext_len() {
        return Err(Reject::Length);
    }
    let plaintext = r.take(n)?;
    r.end()?;
    context.validate_plaintext(plaintext)?;
    Ok(OpenResponse::Authenticated(plaintext))
}
/// S17 seal-only IPC. This role accepts a public delivery key, never a delivery
/// seed, wallet key, filesystem path, or an open operation. Existing ND1 wire
/// frames and the S16 open protocol retain their exact representations.
pub const DELIVERY_PUBLIC_KEY_LEN: usize = 1216;
const SEAL_REQUEST_TAG: &[u8] = b"CEC-ND1-SEAL-Q\x01";
const PADDED_SEAL_REQUEST_TAG: &[u8] = b"CEC-ND1-SEAL-Q\x02";
const SEAL_RESPONSE_TAG: &[u8] = b"CEC-ND1-SEAL-R\x01";
pub struct SealRequest {
    pub association: [u8; 32],
    pub context: Context,
    pub public_key: [u8; DELIVERY_PUBLIC_KEY_LEN],
    pub plaintext: Zeroizing<Vec<u8>>,
}
impl SealRequest {
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>> {
        self.encode_for_policy(EnvelopePolicy::Legacy)
    }
    pub fn encode_for_policy(&self, policy: EnvelopePolicy) -> Result<Zeroizing<Vec<u8>>> {
        self.context.validate_plaintext(&self.plaintext)?;
        let mut out = Zeroizing::new(
            match policy {
                EnvelopePolicy::Legacy => SEAL_REQUEST_TAG,
                EnvelopePolicy::PaddedV2 => PADDED_SEAL_REQUEST_TAG,
            }
            .to_vec(),
        );
        out.extend(self.association);
        out.extend(self.context.encode().as_slice());
        out.extend(self.public_key);
        out.extend((self.plaintext.len() as u32).to_be_bytes());
        out.extend(self.plaintext.as_slice());
        if out.len() > INPUT_CAP {
            return Err(Reject::Length);
        }
        Ok(out)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let (request, policy) = Self::decode_with_policy(bytes)?;
        if policy != EnvelopePolicy::Legacy {
            return Err(Reject::Version);
        }
        Ok(request)
    }
    pub fn decode_with_policy(bytes: &[u8]) -> Result<(Self, EnvelopePolicy)> {
        if bytes.len() > INPUT_CAP {
            return Err(Reject::Length);
        }
        let mut r = Reader::new(bytes);
        let policy = match r.take(SEAL_REQUEST_TAG.len())? {
            tag if tag == SEAL_REQUEST_TAG => EnvelopePolicy::Legacy,
            tag if tag == PADDED_SEAL_REQUEST_TAG => EnvelopePolicy::PaddedV2,
            _ => return Err(Reject::Tag),
        };
        let association = r.array()?;
        let context = Context::decode(r.take(INFO_LEN)?)?;
        let public_key = r.array()?;
        let n = u32::from_be_bytes(r.array()?) as usize;
        if n != context.purpose().plaintext_len() {
            return Err(Reject::Length);
        }
        let plaintext = r.take(n)?;
        r.end()?;
        context.validate_plaintext(plaintext)?;
        Ok((
            Self {
                association,
                context,
                public_key,
                plaintext: Zeroizing::new(plaintext.to_vec()),
            },
            policy,
        ))
    }
}
pub fn encode_seal_response(
    binding: [u8; 32],
    frame: &[u8],
    context: &Context,
) -> Result<Zeroizing<Vec<u8>>> {
    parse_frame(frame, context.purpose())?;
    let mut out = Zeroizing::new(SEAL_RESPONSE_TAG.to_vec());
    out.extend(binding);
    out.extend((frame.len() as u32).to_be_bytes());
    out.extend(frame);
    Ok(out)
}
/// Returns DATA only. Authority requires the native pinned caller's successful
/// child completion, full EOF, empty diagnostics, and exact request binding.
pub fn decode_seal_response<'a>(
    bytes: &'a [u8],
    binding: &[u8; 32],
    context: &Context,
) -> Result<&'a [u8]> {
    decode_seal_response_for_policy(bytes, binding, context, EnvelopePolicy::Legacy)
}
pub fn decode_seal_response_for_policy<'a>(
    bytes: &'a [u8],
    binding: &[u8; 32],
    context: &Context,
    policy: EnvelopePolicy,
) -> Result<&'a [u8]> {
    if bytes.len() > OUTPUT_CAP {
        return Err(Reject::Length);
    }
    let mut r = Reader::new(bytes);
    if r.take(SEAL_RESPONSE_TAG.len())? != SEAL_RESPONSE_TAG {
        return Err(Reject::Tag);
    }
    if &r.array::<32>()? != binding {
        return Err(Reject::Binding);
    }
    let n = u32::from_be_bytes(r.array()?) as usize;
    if n != policy.frame_len(context.purpose()) {
        return Err(Reject::Length);
    }
    let frame = r.take(n)?;
    r.end()?;
    if parse_frame(frame, context.purpose())?.policy != policy {
        return Err(Reject::Version);
    }
    Ok(frame)
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}
impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.pos.checked_add(n).ok_or(Reject::Length)?;
        let out = self.bytes.get(self.pos..end).ok_or(Reject::Length)?;
        self.pos = end;
        Ok(out)
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.take(N)?.try_into().map_err(|_| Reject::Length)
    }
    fn byte(&mut self) -> Result<u8> {
        Ok(self.array::<1>()?[0])
    }
    fn end(&self) -> Result<()> {
        if self.pos == self.bytes.len() {
            Ok(())
        } else {
            Err(Reject::Length)
        }
    }
}
