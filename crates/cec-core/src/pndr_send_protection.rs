//! Default-inactive S17 exact-byte escape records. A parsed record is DATA;
//! only a strict signature and independently retained intent authenticate it.
use crate::pndr_publication::{Id, Pair};
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};

const INTENT: &[u8] = b"PNDRS17I\x01";
const RECORD: &[u8] = b"PNDRS17E\x01";
pub const INTENT_LEN: usize = 9 + 32 * 9 + 16;
pub const RECORD_LEN: usize = 9 + INTENT_LEN + 32 + 8 + 64;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Encoding,
    Context,
    Signature,
    Bounds,
}
pub type Result<T> = std::result::Result<T, Error>;
/// Fixed before the first request. `obligation` hashes the immutable complete
/// archive/package dependency graph; `coverage` hashes the checked exact remote
/// records. Neither includes this escape record, so there is no receipt cycle.
#[derive(Clone, PartialEq, Eq)]
pub struct EscapeIntent {
    pub pair: Id,
    pub command: Id,
    pub candidate: Id,
    pub local_state: Id,
    pub native_head: Id,
    pub publication: Id,
    pub obligation: Id,
    pub coverage: Id,
    pub generation: u64,
    pub session: Id,
    pub until: u64,
}
impl EscapeIntent {
    pub fn encode(&self) -> Result<Vec<u8>> {
        let ids = [
            self.pair,
            self.command,
            self.candidate,
            self.local_state,
            self.native_head,
            self.publication,
            self.obligation,
            self.coverage,
            self.session,
        ];
        if ids.iter().any(|id| *id == [0; 32]) || self.generation == 0 || self.until == 0 {
            return Err(Error::Context);
        }
        let mut bytes = INTENT.to_vec();
        for id in ids {
            bytes.extend(id);
        }
        bytes.extend(self.generation.to_be_bytes());
        bytes.extend(self.until.to_be_bytes());
        Ok(bytes)
    }
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != 9 + 32 * 9 + 16 || !bytes.starts_with(INTENT) {
            return Err(Error::Encoding);
        }
        let mut at = 9;
        let mut id = || {
            let value = bytes[at..at + 32].try_into().unwrap();
            at += 32;
            value
        };
        let s = Self {
            pair: id(),
            command: id(),
            candidate: id(),
            local_state: id(),
            native_head: id(),
            publication: id(),
            obligation: id(),
            coverage: id(),
            session: id(),
            generation: u64::from_be_bytes(bytes[297..305].try_into().unwrap()),
            until: u64::from_be_bytes(bytes[305..313].try_into().unwrap()),
        };
        if s.encode()? != bytes {
            return Err(Error::Encoding);
        }
        Ok(s)
    }
    pub fn identity(&self) -> Result<Id> {
        Ok(digest(&self.encode()?))
    }
}
pub fn digest(bytes: &[u8]) -> Id {
    let mut h = Sha256::new();
    h.update(b"CEC-PNDR-S17-ESCAPE-v1\0");
    h.update((bytes.len() as u64).to_be_bytes());
    h.update(bytes);
    h.finalize().into()
}
pub fn signature_message(body: &[u8]) -> Vec<u8> {
    let mut v = b"CEC-PNDR-S17-ESCAPE-AUTH-v1\0".to_vec();
    v.extend((body.len() as u32).to_be_bytes());
    v.extend(body);
    v
}
pub fn record_body(intent: &EscapeIntent, service: Id, recorded_at: u64) -> Result<Vec<u8>> {
    if service == [0; 32] || recorded_at == 0 || recorded_at >= intent.until {
        return Err(Error::Context);
    }
    let mut v = RECORD.to_vec();
    v.extend(intent.encode()?);
    v.extend(service);
    v.extend(recorded_at.to_be_bytes());
    Ok(v)
}
/// Private fields prevent status deserialization or arbitrary receipt flags
/// from minting a decision; verification always compares the saved full intent.
#[derive(Clone)]
pub struct EscapeDecision {
    intent: EscapeIntent,
    bytes: Vec<u8>,
    recorded_at: u64,
}
impl EscapeDecision {
    pub fn verify(raw: &[u8], pair: &Pair, expected: &EscapeIntent) -> Result<Self> {
        let body_len = 9 + 313 + 32 + 8;
        if raw.len() != body_len + 64
            || !raw.starts_with(RECORD)
            || expected.pair != pair.identity().map_err(|_| Error::Context)?
        {
            return Err(Error::Context);
        }
        let intent = EscapeIntent::parse(&raw[9..322])?;
        let at = u64::from_be_bytes(raw[354..362].try_into().unwrap());
        if &intent != expected
            || record_body(expected, pair.domains[0].service, at)? != raw[..body_len]
        {
            return Err(Error::Context);
        }
        let key = VerifyingKey::from_bytes(&pair.domains[0].key).map_err(|_| Error::Signature)?;
        if key.is_weak()
            || !key.to_edwards().is_torsion_free()
            || key.to_edwards().compress().to_bytes() != key.to_bytes()
        {
            return Err(Error::Signature);
        }
        key.verify_strict(
            &signature_message(&raw[..body_len]),
            &Signature::from_bytes(&raw[body_len..].try_into().map_err(|_| Error::Encoding)?),
        )
        .map_err(|_| Error::Signature)?;
        Ok(Self {
            intent,
            bytes: raw.to_vec(),
            recorded_at: at,
        })
    }
    /// Authenticates historical DATA for conservative recovery, never a current
    /// writer permit. Lookup callers independently match durable command/bytes.
    pub fn authenticate(raw: &[u8], pair: &Pair) -> Result<Self> {
        let intent = EscapeIntent::parse(raw.get(9..9 + INTENT_LEN).ok_or(Error::Encoding)?)?;
        Self::verify(raw, pair, &intent)
    }
    pub fn intent(&self) -> &EscapeIntent {
        &self.intent
    }
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    pub fn recorded_at(&self) -> u64 {
        self.recorded_at
    }
}

/// Strict selected-service authentication shared by the S17 bridge.
pub fn verify_service_signature(
    key: Id,
    prefix: &[u8],
    kind: u8,
    body: &[u8],
    sig: &[u8],
) -> Result<()> {
    let k = VerifyingKey::from_bytes(&key).map_err(|_| Error::Signature)?;
    if k.is_weak()
        || !k.to_edwards().is_torsion_free()
        || k.to_edwards().compress().to_bytes() != key
    {
        return Err(Error::Signature);
    }
    let mut msg = prefix.to_vec();
    msg.push(kind);
    msg.extend((body.len() as u32).to_be_bytes());
    msg.extend(body);
    k.verify_strict(
        &msg,
        &Signature::from_bytes(&sig.try_into().map_err(|_| Error::Encoding)?),
    )
    .map_err(|_| Error::Signature)
}
