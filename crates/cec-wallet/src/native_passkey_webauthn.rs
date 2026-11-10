//! Bounded native WebAuthn verification for the single S04 ES256/none profile.
use super::*;
use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier};
use serde::Deserialize;

#[derive(Deserialize)]
struct ClientData {
    #[serde(rename = "type")]
    kind: String,
    challenge: String,
    origin: String,
    #[serde(rename = "crossOrigin", default)]
    cross_origin: bool,
}
// CollectedClientData is extensible (including Chrome GREASE). Validate its
// bounded JSON structure and decoded duplicate keys before reading known fields;
// unknown values never become authority or replace the exact signed raw bytes.
const MAX_CLIENT_DATA: usize = 4096;
const MAX_CLIENT_DEPTH: u8 = 8;
const MAX_CLIENT_CONTAINER: usize = 32;
const MAX_CLIENT_VALUES: usize = 128;
struct ClientJson<'a> {
    bytes: &'a [u8],
    position: usize,
    values: usize,
}
impl<'a> ClientJson<'a> {
    fn whitespace(&mut self) {
        while self
            .bytes
            .get(self.position)
            .is_some_and(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
        {
            self.position += 1;
        }
    }
    fn consume(&mut self, byte: u8) -> Result<()> {
        self.whitespace();
        if self.bytes.get(self.position) != Some(&byte) {
            return Err(Error::WrongCredential);
        }
        self.position += 1;
        Ok(())
    }
    fn string(&mut self) -> Result<String> {
        self.whitespace();
        let start = self.position;
        self.consume(b'"')?;
        loop {
            match self.bytes.get(self.position).copied() {
                Some(b'"') => {
                    self.position += 1;
                    return serde_json::from_slice(&self.bytes[start..self.position])
                        .map_err(|_| Error::WrongCredential);
                }
                Some(b'\\') => {
                    self.position += 1;
                    if self.bytes.get(self.position).is_none() {
                        return Err(Error::WrongCredential);
                    }
                    self.position += 1;
                }
                Some(byte) if byte >= 0x20 => self.position += 1,
                _ => return Err(Error::WrongCredential),
            }
        }
    }
    fn digits(&mut self) -> Result<()> {
        let start = self.position;
        while self
            .bytes
            .get(self.position)
            .is_some_and(u8::is_ascii_digit)
        {
            self.position += 1;
        }
        if self.position == start {
            return Err(Error::WrongCredential);
        }
        Ok(())
    }
    fn number(&mut self) -> Result<()> {
        if self.bytes.get(self.position) == Some(&b'-') {
            self.position += 1;
        }
        match self.bytes.get(self.position) {
            Some(b'0') => self.position += 1,
            Some(b'1'..=b'9') => self.digits()?,
            _ => return Err(Error::WrongCredential),
        }
        if self.bytes.get(self.position) == Some(&b'.') {
            self.position += 1;
            self.digits()?;
        }
        if self
            .bytes
            .get(self.position)
            .is_some_and(|b| matches!(b, b'e' | b'E'))
        {
            self.position += 1;
            if self
                .bytes
                .get(self.position)
                .is_some_and(|b| matches!(b, b'+' | b'-'))
            {
                self.position += 1;
            }
            self.digits()?;
        }
        Ok(())
    }
    fn value(&mut self, depth: u8) -> Result<()> {
        if depth > MAX_CLIENT_DEPTH || self.values >= MAX_CLIENT_VALUES {
            return Err(Error::WrongCredential);
        }
        self.values += 1;
        self.whitespace();
        match self.bytes.get(self.position).copied() {
            Some(b'{') => {
                self.position += 1;
                self.whitespace();
                if self.bytes.get(self.position) == Some(&b'}') {
                    self.position += 1;
                    return Ok(());
                }
                let mut keys = std::collections::BTreeSet::new();
                loop {
                    if keys.len() >= MAX_CLIENT_CONTAINER {
                        return Err(Error::WrongCredential);
                    }
                    let key = self.string()?;
                    // This slice permits top-level ceremonies only. Presence of
                    // topOrigin (including null) cannot silently become unknown.
                    if (depth == 0 && key == "topOrigin") || !keys.insert(key) {
                        return Err(Error::WrongCredential);
                    }
                    self.consume(b':')?;
                    self.value(depth + 1)?;
                    self.whitespace();
                    match self.bytes.get(self.position) {
                        Some(b'}') => {
                            self.position += 1;
                            break;
                        }
                        Some(b',') => self.position += 1,
                        _ => return Err(Error::WrongCredential),
                    }
                }
                Ok(())
            }
            Some(b'[') => {
                self.position += 1;
                self.whitespace();
                if self.bytes.get(self.position) == Some(&b']') {
                    self.position += 1;
                    return Ok(());
                }
                let mut count = 0;
                loop {
                    if count >= MAX_CLIENT_CONTAINER {
                        return Err(Error::WrongCredential);
                    }
                    count += 1;
                    self.value(depth + 1)?;
                    self.whitespace();
                    match self.bytes.get(self.position) {
                        Some(b']') => {
                            self.position += 1;
                            break;
                        }
                        Some(b',') => self.position += 1,
                        _ => return Err(Error::WrongCredential),
                    }
                }
                Ok(())
            }
            Some(b'"') => self.string().map(|_| ()),
            Some(b'-' | b'0'..=b'9') => self.number(),
            Some(first @ (b't' | b'f' | b'n')) => {
                let literal: &[u8] = match first {
                    b't' => b"true",
                    b'f' => b"false",
                    _ => b"null",
                };
                if self.bytes.get(self.position..self.position + literal.len()) != Some(literal) {
                    return Err(Error::WrongCredential);
                }
                self.position += literal.len();
                Ok(())
            }
            _ => Err(Error::WrongCredential),
        }
    }
    fn validate(bytes: &'a [u8]) -> Result<()> {
        if bytes.is_empty() || bytes.len() > MAX_CLIENT_DATA {
            return Err(Error::WrongCredential);
        }
        let mut parser = Self {
            bytes,
            position: 0,
            values: 0,
        };
        parser.whitespace();
        if parser.bytes.get(parser.position) != Some(&b'{') {
            return Err(Error::WrongCredential);
        }
        parser.value(0)?;
        parser.whitespace();
        if parser.position != bytes.len() {
            return Err(Error::WrongCredential);
        }
        Ok(())
    }
}
fn client_data(bytes: &[u8], kind: &str, challenge: &[u8; 32], origin: &str) -> Result<()> {
    ClientJson::validate(bytes)?;
    let c: ClientData = serde_json::from_slice(bytes).map_err(|_| Error::WrongCredential)?;
    if c.kind != kind
        || c.origin != origin
        || c.challenge != broker::b64(challenge)
        || c.cross_origin
    {
        return Err(Error::WrongCredential);
    }
    Ok(())
}

/// No general CBOR decoder is exposed. This parser accepts only definite,
/// minimally encoded, bounded WebAuthn maps and rejects duplicate keys/trailing
/// bytes before any registration metadata is trusted.
#[derive(Clone, PartialEq, Eq)]
enum Cbor<'a> {
    Int(i64),
    Bytes(&'a [u8]),
    Text(&'a str),
    Bool(bool),
    Array(Vec<Cbor<'a>>),
    Map(Vec<(Cbor<'a>, Cbor<'a>)>),
}
struct CborReader<'a>(&'a [u8]);
impl<'a> CborReader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let b = self.0.get(..n).ok_or(Error::Descriptor)?;
        self.0 = &self.0[n..];
        Ok(b)
    }
    fn value(&mut self, depth: u8) -> Result<Cbor<'a>> {
        if depth > 4 {
            return Err(Error::Descriptor);
        }
        let tag = self.take(1)?[0];
        let major = tag >> 5;
        let ai = tag & 31;
        let n = match ai {
            0..=23 => ai as u64,
            24 => {
                let x = self.take(1)?[0] as u64;
                if x < 24 {
                    return Err(Error::Descriptor);
                }
                x
            }
            25 => {
                let x = u16::from_be_bytes(self.take(2)?.try_into().unwrap()) as u64;
                if x <= 255 {
                    return Err(Error::Descriptor);
                }
                x
            }
            26 => {
                let x = u32::from_be_bytes(self.take(4)?.try_into().unwrap()) as u64;
                if x <= 65535 {
                    return Err(Error::Descriptor);
                }
                x
            }
            _ => return Err(Error::Descriptor),
        };
        match major {
            0 if n <= i64::MAX as u64 => Ok(Cbor::Int(n as i64)),
            1 if n < i64::MAX as u64 => Ok(Cbor::Int(-1 - n as i64)),
            2 if n <= 16384 => Ok(Cbor::Bytes(self.take(n as usize)?)),
            3 if n <= 128 => Ok(Cbor::Text(
                std::str::from_utf8(self.take(n as usize)?).map_err(|_| Error::Descriptor)?,
            )),
            4 if n <= 32 => {
                let mut a = Vec::new();
                for _ in 0..n {
                    a.push(self.value(depth + 1)?);
                }
                Ok(Cbor::Array(a))
            }
            5 if n <= 32 => {
                let mut m = Vec::new();
                for _ in 0..n {
                    let k = self.value(depth + 1)?;
                    if !matches!(k, Cbor::Int(_) | Cbor::Text(_))
                        || m.iter().any(|(key, _)| key == &k)
                    {
                        return Err(Error::Descriptor);
                    }
                    m.push((k, self.value(depth + 1)?));
                }
                Ok(Cbor::Map(m))
            }
            7 if ai == 20 || ai == 21 => Ok(Cbor::Bool(ai == 21)),
            _ => Err(Error::Descriptor),
        }
    }
}
fn map<'a>(v: &'a Cbor<'a>) -> Result<&'a [(Cbor<'a>, Cbor<'a>)]> {
    if let Cbor::Map(m) = v {
        Ok(m)
    } else {
        Err(Error::Descriptor)
    }
}
fn field<'a>(m: &'a [(Cbor<'a>, Cbor<'a>)], k: Cbor<'a>) -> Result<&'a Cbor<'a>> {
    m.iter()
        .find(|(key, _)| key == &k)
        .map(|(_, v)| v)
        .ok_or(Error::Descriptor)
}
fn bytes<'a>(v: &'a Cbor<'a>) -> Result<&'a [u8]> {
    if let Cbor::Bytes(b) = v {
        Ok(b)
    } else {
        Err(Error::Descriptor)
    }
}

struct AuthData<'a> {
    tail: &'a [u8],
    backup_eligible: bool,
    observation: AssertionObservation,
}
fn auth_data(bytes: &[u8], registration: bool) -> Result<AuthData<'_>> {
    if bytes.len() < 37 || bytes.len() > 16384 || bytes[..32] != Sha256::digest(RP.as_bytes())[..] {
        return Err(Error::WrongCredential);
    }
    let flags = bytes[32];
    if flags & 0x05 != 0x05
        || flags & 0x22 != 0
        || (flags & 0x10 != 0 && flags & 0x08 == 0)
        || (flags & 0x40 != 0) != registration
    {
        return Err(Error::WrongCredential);
    }
    if !registration {
        let mut r = CborReader(&bytes[37..]);
        if flags & 0x80 != 0 {
            let ext = r.value(0)?;
            map(&ext)?;
        }
        if !r.0.is_empty() {
            return Err(Error::WrongCredential);
        }
    }
    Ok(AuthData {
        tail: &bytes[37..],
        backup_eligible: flags & 0x08 != 0,
        observation: AssertionObservation {
            backup_state: flags & 0x10 != 0,
            sign_count: u32::from_be_bytes(bytes[33..37].try_into().unwrap()),
        },
    })
}

pub(super) fn registration(
    credential: &[u8],
    client: &[u8],
    attestation: &[u8],
    challenge: &[u8; 32],
    origin: &str,
    mut descriptor: PasskeyDescriptor,
) -> Result<(PasskeyDescriptor, [u8; 16])> {
    client_data(client, "webauthn.create", challenge, origin)?;
    if credential.is_empty() || credential.len() > MAX_CREDENTIAL_ID || attestation.len() > 16384 {
        return Err(Error::Descriptor);
    }
    let mut r = CborReader(attestation);
    let value = r.value(0)?;
    if !r.0.is_empty() {
        return Err(Error::Descriptor);
    }
    let m = map(&value)?;
    if m.len() != 3
        || field(m, Cbor::Text("fmt"))? != &Cbor::Text("none")
        || !map(field(m, Cbor::Text("attStmt"))?)?.is_empty()
    {
        return Err(Error::Descriptor);
    }
    let auth = bytes(field(m, Cbor::Text("authData"))?)?;
    let a = auth_data(auth, true)?;
    if a.tail.len() < 18 {
        return Err(Error::Descriptor);
    }
    // AAGUID is public metadata only, never evidence of GPM identity.
    let n = u16::from_be_bytes(a.tail[16..18].try_into().unwrap()) as usize;
    if n != credential.len() || a.tail.get(18..18 + n) != Some(credential) {
        return Err(Error::WrongCredential);
    }
    let mut r = CborReader(&a.tail[18 + n..]);
    let key = r.value(0)?;
    let k = map(&key)?;
    if k.len() != 5
        || field(k, Cbor::Int(1))? != &Cbor::Int(2)
        || field(k, Cbor::Int(3))? != &Cbor::Int(-7)
        || field(k, Cbor::Int(-1))? != &Cbor::Int(1)
    {
        return Err(Error::Descriptor);
    }
    let x = bytes(field(k, Cbor::Int(-2))?)?;
    let y = bytes(field(k, Cbor::Int(-3))?)?;
    if x.len() != 32 || y.len() != 32 {
        return Err(Error::Descriptor);
    }
    if auth[32] & 0x80 != 0 {
        let ext = r.value(0)?;
        map(&ext)?;
    }
    if !r.0.is_empty() {
        return Err(Error::Descriptor);
    }
    let mut public_key = [0; 65];
    public_key[0] = 4;
    public_key[1..33].copy_from_slice(x);
    public_key[33..].copy_from_slice(y);
    VerifyingKey::from_sec1_bytes(&public_key).map_err(|_| Error::Descriptor)?;
    descriptor.credential = credential.to_vec();
    descriptor.public_key = public_key;
    descriptor.backup_eligible = a.backup_eligible;
    Ok((
        PasskeyDescriptor::decode(&descriptor.encode())?,
        a.tail[..16].try_into().map_err(|_| Error::Descriptor)?,
    ))
}

pub(super) fn assertion(
    descriptor: &PasskeyDescriptor,
    credential: &[u8],
    user: &[u8],
    client: &[u8],
    auth: &[u8],
    signature: &[u8],
    challenge: &[u8; 32],
    origin: &str,
    prior: Option<AssertionObservation>,
) -> Result<AssertionObservation> {
    assertion_for_identity(
        &PasskeyAssertionIdentity::local(descriptor),
        credential,
        user,
        client,
        auth,
        signature,
        challenge,
        origin,
        prior,
    )
}
pub(super) fn assertion_for_identity(
    descriptor: &PasskeyAssertionIdentity<'_>,
    credential: &[u8],
    user: &[u8],
    client: &[u8],
    auth: &[u8],
    signature: &[u8],
    challenge: &[u8; 32],
    origin: &str,
    prior: Option<AssertionObservation>,
) -> Result<AssertionObservation> {
    if credential != descriptor.credential || user != descriptor.user || signature.len() > 80 {
        return Err(Error::WrongCredential);
    }
    client_data(client, "webauthn.get", challenge, origin)?;
    let a = auth_data(auth, false)?;
    if a.backup_eligible != descriptor.backup_eligible {
        return Err(Error::WrongCredential);
    }
    if let Some(p) = prior {
        if p.sign_count != 0 && a.observation.sign_count <= p.sign_count {
            return Err(Error::CounterAnomaly);
        }
    }
    let signature = Signature::from_der(signature).map_err(|_| Error::WrongCredential)?;
    let key =
        VerifyingKey::from_sec1_bytes(descriptor.public_key).map_err(|_| Error::Descriptor)?;
    let mut signed = Vec::with_capacity(auth.len() + 32);
    signed.extend_from_slice(auth);
    signed.extend_from_slice(&Sha256::digest(client));
    key.verify(&signed, &signature)
        .map_err(|_| Error::WrongCredential)?;
    // Qualification records public signed observations only, after signature
    // verification. No credential, user handle, assertion bytes or PRF is logged.
    #[cfg(test)]
    eprintln!(
        "S04 assertion observation be={} bs={} counter={}",
        a.backup_eligible, a.observation.backup_state, a.observation.sign_count
    );
    Ok(a.observation)
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::signature::Signer;
    fn cbor_bytes(b: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        if b.len() < 24 {
            out.push(0x40 + b.len() as u8);
        } else if b.len() < 256 {
            out.extend_from_slice(&[0x58, b.len() as u8]);
        } else {
            out.push(0x59);
            out.extend_from_slice(&(b.len() as u16).to_be_bytes());
        }
        out.extend_from_slice(b);
        out
    }
    fn client(kind: &str, challenge: &[u8; 32]) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({"type":kind,"challenge":broker::b64(challenge),"origin":"http://localhost:43210","crossOrigin":false})).unwrap()
    }
    fn extensible_client(kind: &str, challenge: &[u8; 32]) -> Vec<u8> {
        format!(r#"{{"origin":"http://localhost:43210","other_keys_can_be_added_here":"browser extensibility exercise","future":{{"nested":[true,null,{{"label":"value","number":1e400}}]}},"crossOrigin":false,"challenge":"{}","type":"{kind}"}}"#,broker::b64(challenge)).into_bytes()
    }
    fn signed_auth(
        key: &p256::ecdsa::SigningKey,
        client: &[u8],
        flags: u8,
        count: u32,
    ) -> (Vec<u8>, Vec<u8>) {
        let mut auth = Sha256::digest(RP.as_bytes()).to_vec();
        auth.push(flags);
        auth.extend_from_slice(&count.to_be_bytes());
        let mut signed = auth.clone();
        signed.extend_from_slice(&Sha256::digest(client));
        let signature: Signature = key.sign(&signed);
        (auth, signature.to_der().as_bytes().to_vec())
    }
    #[test]
    fn genuine_es256_none_registration_and_fresh_assertion_positive_and_refusals() {
        let key = p256::ecdsa::SigningKey::from_bytes((&[1; 32]).into()).unwrap();
        let d = PasskeyDescriptor::test_fixture([1; 32], [2; 16], 3);
        let challenge = [4; 32];
        let point = key.verifying_key().to_encoded_point(false);
        let p = point.as_bytes();
        let mut cose = vec![0xa5, 1, 2, 3, 0x26, 0x20, 1, 0x21];
        cose.extend(cbor_bytes(&p[1..33]));
        cose.push(0x22);
        cose.extend(cbor_bytes(&p[33..]));
        let mut auth = Sha256::digest(RP.as_bytes()).to_vec();
        auth.push(0x4d);
        auth.extend_from_slice(&0u32.to_be_bytes());
        auth.extend_from_slice(&[0; 16]);
        auth.extend_from_slice(&(d.credential.len() as u16).to_be_bytes());
        auth.extend_from_slice(&d.credential);
        auth.extend(cose);
        let mut attestation = b"\xa3\x63fmt\x64none\x68authData".to_vec();
        attestation.extend(cbor_bytes(&auth));
        attestation.extend_from_slice(b"\x67attStmt\xa0");
        let (created, aaguid) = registration(
            &d.credential,
            &extensible_client("webauthn.create", &challenge),
            &attestation,
            &challenge,
            "http://localhost:43210",
            d.clone(),
        )
        .unwrap();
        assert!(created == d);
        assert_eq!(aaguid, [0; 16]);
        auth[37] = 5;
        let mut changed_observation = b"\xa3\x63fmt\x64none\x68authData".to_vec();
        changed_observation.extend(cbor_bytes(&auth));
        changed_observation.extend_from_slice(b"\x67attStmt\xa0");
        let (same_descriptor, observed_aaguid) = registration(
            &d.credential,
            &client("webauthn.create", &challenge),
            &changed_observation,
            &challenge,
            "http://localhost:43210",
            d.clone(),
        )
        .unwrap();
        assert!(same_descriptor == created);
        assert_eq!(observed_aaguid[0], 5);
        let get = client("webauthn.get", &challenge);
        let (auth, signature) = signed_auth(&key, &get, 0x1d, 1);
        let verify = |auth: &[u8], sig: &[u8], prior| {
            assertion(
                &created,
                &d.credential,
                &d.user,
                &get,
                auth,
                sig,
                &challenge,
                "http://localhost:43210",
                prior,
            )
        };
        let observation = verify(&auth, &signature, None).unwrap();
        assert_eq!(observation.sign_count, 1);
        assert!(observation.backup_state);
        assert!(verify(&auth, &signature, Some(observation)).is_err());
        let (zero, zero_signature) = signed_auth(&key, &get, 0x1d, 0);
        assert!(verify(&zero, &zero_signature, Some(observation)).is_err());
        assert!(verify(&zero, &zero_signature, None).is_ok());
        let (no_uv, no_uv_signature) = signed_auth(&key, &get, 0x19, 2);
        assert!(verify(&no_uv, &no_uv_signature, None).is_err());
        let (changed_be, changed_be_signature) = signed_auth(&key, &get, 0x05, 2);
        assert!(verify(&changed_be, &changed_be_signature, None).is_err());
        let mut bad_signature = signature.clone();
        let last = bad_signature.len() - 1;
        bad_signature[last] ^= 1;
        assert!(verify(&auth, &bad_signature, None).is_err());
        assert!(
            assertion(
                &created,
                &[9],
                &d.user,
                &get,
                &auth,
                &signature,
                &challenge,
                "http://localhost:43210",
                None
            )
            .is_err()
        );
        assert!(
            assertion(
                &created,
                &d.credential,
                &[9; 32],
                &get,
                &auth,
                &signature,
                &challenge,
                "http://localhost:43210",
                None
            )
            .is_err()
        );
        assert!(
            assertion(
                &created,
                &d.credential,
                &d.user,
                &get,
                &auth,
                &signature,
                &[5; 32],
                "http://localhost:43210",
                None
            )
            .is_err()
        );
    }
    #[test]
    fn bounded_cbor_rejects_duplicates_indefinite_and_trailing() {
        assert!(CborReader(&[0xa2, 1, 2, 1, 3]).value(0).is_err());
        assert!(CborReader(&[0xbf, 0xff]).value(0).is_err());
        assert!(CborReader(&[0x18, 1]).value(0).is_err());
    }
    #[test]
    fn extensible_client_data_real_signature_covers_original_grease_nested_and_reordering() {
        let key = p256::ecdsa::SigningKey::from_bytes((&[1; 32]).into()).unwrap();
        let descriptor = PasskeyDescriptor::test_fixture([1; 32], [2; 16], 3);
        let challenge = [4; 32];
        let bytes = extensible_client("webauthn.get", &challenge);
        let (auth, signature) = signed_auth(&key, &bytes, 0x1d, 1);
        assert!(
            assertion(
                &descriptor,
                &descriptor.credential,
                &descriptor.user,
                &bytes,
                &auth,
                &signature,
                &challenge,
                "http://localhost:43210",
                None
            )
            .is_ok()
        );
        // Identical known fields cannot excuse a different signed transcript.
        let changed = String::from_utf8(bytes.clone())
            .unwrap()
            .replace("value", "different");
        assert!(
            client_data(
                changed.as_bytes(),
                "webauthn.get",
                &challenge,
                "http://localhost:43210"
            )
            .is_ok()
        );
        assert!(
            assertion(
                &descriptor,
                &descriptor.credential,
                &descriptor.user,
                changed.as_bytes(),
                &auth,
                &signature,
                &challenge,
                "http://localhost:43210",
                None
            )
            .is_err()
        );
        let reordered = client("webauthn.get", &challenge);
        assert!(
            assertion(
                &descriptor,
                &descriptor.credential,
                &descriptor.user,
                &reordered,
                &auth,
                &signature,
                &challenge,
                "http://localhost:43210",
                None
            )
            .is_err()
        );
    }
    #[test]
    fn extensible_client_data_rejects_duplicates_context_trailing_and_explicit_limits() {
        let challenge = [4; 32];
        let base = String::from_utf8(client("webauthn.get", &challenge)).unwrap();
        let prefix = base.strip_suffix('}').unwrap();
        let accepts = |bytes: &[u8]| {
            client_data(bytes, "webauthn.get", &challenge, "http://localhost:43210").is_ok()
        };
        let positional = serde_json::to_vec(&serde_json::json!([
            "webauthn.get",
            broker::b64(&challenge),
            "http://localhost:43210",
            false
        ]))
        .unwrap();
        assert!(!accepts(&positional));
        for extra in [
            r#""type":"webauthn.get""#,
            r#""\u0074ype":"webauthn.get""#,
            r#""unknown":1,"unknown":2"#,
            r#""future":{"a":1,"\u0061":2}"#,
            r#""topOrigin":null"#,
            r#""topOrigin":"http://localhost:43210""#,
        ] {
            assert!(!accepts(format!("{prefix},{extra}}}").as_bytes()));
        }
        let good = extensible_client("webauthn.get", &challenge);
        assert!(accepts(&good));
        for changed in [
            String::from_utf8(good.clone())
                .unwrap()
                .replace("\"crossOrigin\":false", "\"crossOrigin\":true"),
            String::from_utf8(good.clone())
                .unwrap()
                .replace("http://localhost:43210", "http://localhost:43211"),
            String::from_utf8(good.clone())
                .unwrap()
                .replace("webauthn.get", "webauthn.create"),
        ] {
            assert!(!accepts(changed.as_bytes()));
        }
        assert!(!accepts(format!("{base}{{}}").as_bytes()));
        let mut exact = base.as_bytes().to_vec();
        exact.resize(MAX_CLIENT_DATA, b' ');
        assert!(accepts(&exact));
        exact.push(b' ');
        assert!(!accepts(&exact));
        let too_deep = format!(
            "{}null{}",
            "[".repeat(MAX_CLIENT_DEPTH as usize),
            "]".repeat(MAX_CLIENT_DEPTH as usize)
        );
        assert!(!accepts(
            format!("{prefix},\"future\":{too_deep}}}").as_bytes()
        ));
        let too_many = std::iter::repeat_n("null", MAX_CLIENT_CONTAINER + 1)
            .collect::<Vec<_>>()
            .join(",");
        assert!(!accepts(
            format!("{prefix},\"future\":[{too_many}]}}").as_bytes()
        ));
        let members = (0..MAX_CLIENT_CONTAINER + 1)
            .map(|n| format!("\"k{n}\":null"))
            .collect::<Vec<_>>()
            .join(",");
        assert!(!accepts(
            format!("{prefix},\"future\":{{{members}}}}}").as_bytes()
        ));
        let row = std::iter::repeat_n("null", MAX_CLIENT_CONTAINER)
            .collect::<Vec<_>>()
            .join(",");
        let many_values = std::iter::repeat_n(format!("[{row}]"), 4)
            .collect::<Vec<_>>()
            .join(",");
        assert!(!accepts(
            format!("{prefix},\"future\":[{many_values}]}}").as_bytes()
        ));
    }
    #[test]
    fn client_context_rejects_cross_origin_duplicate_and_wrong_challenge() {
        let challenge = [7; 32];
        let s = format!(
            "{{\"type\":\"webauthn.get\",\"origin\":\"http://localhost:1234\",\"challenge\":\"{}\",\"crossOrigin\":false}}",
            broker::b64(&challenge)
        );
        assert!(
            client_data(
                s.as_bytes(),
                "webauthn.get",
                &challenge,
                "http://localhost:1234"
            )
            .is_ok()
        );
        assert!(
            client_data(
                s.as_bytes(),
                "webauthn.get",
                &challenge,
                "http://localhost:1235"
            )
            .is_err()
        );
        assert!(
            client_data(
                s.replace("false", "true").as_bytes(),
                "webauthn.get",
                &challenge,
                "http://localhost:1234"
            )
            .is_err()
        );
        assert!(
            client_data(
                s.replace(
                    "\"crossOrigin\":false",
                    "\"crossOrigin\":false,\"crossOrigin\":false"
                )
                .as_bytes(),
                "webauthn.get",
                &challenge,
                "http://localhost:1234"
            )
            .is_err()
        );
    }
}
