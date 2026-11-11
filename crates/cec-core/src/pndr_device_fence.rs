//! Exact same-pair device FENCE request and dispatch authentication.
use super::{Committed, Error, FENCE, Id, PUBLISH, Reader, Result, Statement, digest, verify};

const TAG: &[u8] = b"CEC-PNDR-DEVICE-FENCE-v1\0";
pub const OPERATION: u8 = 47;
pub const RECONCILE_OPERATION: u8 = 48;

/// The native coordinator authenticates the account relationship, both
/// custody endpoints and the staged state before computing `destination`.
/// The existing signed Statement.request commits all these fields together.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceFenceRequest {
    pub pair: Id,
    pub operation: Id,
    pub destination: Id,
    pub predecessor: Id,
    pub generation: u64,
    pub session: Id,
    pub head: Id,
    pub next_session: Id,
    pub next_grants: [Id; 2],
}

impl DeviceFenceRequest {
    const BYTES: usize = TAG.len() + 8 + 9 * 32;
    pub const SIGNED_BYTES: usize = Self::BYTES + 64;

    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.generation == 0
            || self.generation.checked_add(1).is_none()
            || self.session == self.next_session
            || self.next_grants[0] == self.next_grants[1]
        {
            return Err(Error::Context);
        }
        let mut raw = Vec::with_capacity(Self::BYTES);
        raw.extend(TAG);
        raw.extend(self.generation.to_be_bytes());
        for value in [
            self.pair,
            self.operation,
            self.destination,
            self.predecessor,
            self.session,
            self.head,
            self.next_session,
            self.next_grants[0],
            self.next_grants[1],
        ] {
            if value == [0; 32] {
                return Err(Error::Context);
            }
            raw.extend(value);
        }
        Ok(raw)
    }

    pub fn parse(raw: &[u8]) -> Result<Self> {
        let mut r = Reader::new(raw);
        r.tag(TAG)?;
        let request = Self {
            generation: r.u64()?,
            pair: r.array()?,
            operation: r.array()?,
            destination: r.array()?,
            predecessor: r.array()?,
            session: r.array()?,
            head: r.array()?,
            next_session: r.array()?,
            next_grants: [r.array()?, r.array()?],
        };
        r.end()?;
        request.encode()?;
        Ok(request)
    }

    /// Raw canonical request followed by a signature over
    /// `pndr_publication::signature_message(&request.encode()?)`.
    pub fn authenticate(raw: &[u8], key: Id) -> Result<Self> {
        if raw.len() != Self::SIGNED_BYTES {
            return Err(Error::Encoding);
        }
        let (body, signature) = raw.split_at(Self::BYTES);
        verify(key, body, signature)?;
        Self::parse(body)
    }

    pub fn commitment(&self) -> Result<Id> {
        Ok(digest(&self.encode()?))
    }

    pub fn check_predecessor(&self, proof: &Committed) -> Result<()> {
        let previous = proof.statement();
        let (generation, session) = match previous.kind {
            PUBLISH => (previous.generation, previous.session),
            FENCE => (
                previous.generation.checked_add(1).ok_or(Error::Context)?,
                previous.next_session,
            ),
            _ => return Err(Error::Context),
        };
        if previous.pair != self.pair
            || previous.identity()? != self.predecessor
            || previous.native.head != self.head
            || generation != self.generation
            || session != self.session
        {
            return Err(Error::Conflict);
        }
        Ok(())
    }

    pub fn check_statement(&self, statement: &Statement) -> Result<()> {
        if statement.kind != FENCE
            || statement.pair != self.pair
            || statement.request != self.commitment()?
            || statement.generation != self.generation
            || statement.session != self.session
            || statement.native.head != self.head
            || statement.native.parent != self.head
            || statement.next_session != self.next_session
            || statement.next_grants != self.next_grants
        {
            return Err(Error::Conflict);
        }
        Ok(())
    }

    pub fn check_candidate(&self, previous: &Committed, statement: &Statement) -> Result<()> {
        self.check_predecessor(previous)?;
        self.check_statement(statement)?;
        let previous = previous.statement();
        let mut native = previous.native.clone();
        native.parent = native.head;
        if statement.capacity != previous.capacity
            || statement.native != native
            || (0..2).any(|i| {
                let before = &previous.closure[i];
                let after = &statement.closure[i];
                before.root != after.root
                    || after.members.split_last().map(|(new, kept)| (new, kept))
                        != Some((&statement.intents[i], before.members.as_slice()))
                    || after.sets.split_last().map(|(_, kept)| kept) != Some(before.sets.as_slice())
            })
        {
            return Err(Error::Conflict);
        }
        Ok(())
    }

    pub fn check_transition(&self, previous: &Committed, fence: &Committed) -> Result<()> {
        self.check_candidate(previous, fence.statement())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    #[test]
    fn exact_device_fence_dispatch_authenticates_all_fields() {
        let request = DeviceFenceRequest {
            pair: [1; 32],
            operation: [2; 32],
            destination: [3; 32],
            predecessor: [4; 32],
            generation: 5,
            session: [6; 32],
            head: [7; 32],
            next_session: [8; 32],
            next_grants: [[9; 32], [10; 32]],
        };
        let signer = SigningKey::from_bytes(&[11; 32]);
        let key = signer.verifying_key().to_bytes();
        let mut raw = request.encode().unwrap();
        let signature = signer.sign(&super::super::signature_message(&raw));
        raw.extend(signature.to_bytes());
        assert_eq!(DeviceFenceRequest::authenticate(&raw, key), Ok(request));
        for offset in 0..raw.len() {
            raw[offset] ^= 1;
            assert!(DeviceFenceRequest::authenticate(&raw, key).is_err());
            raw[offset] ^= 1;
        }
        assert!(DeviceFenceRequest::authenticate(&raw, [12; 32]).is_err());
        raw.push(0);
        assert!(DeviceFenceRequest::authenticate(&raw, key).is_err());
        let mut changed = request;
        changed.destination = [13; 32];
        assert_ne!(changed.commitment(), request.commitment());
        changed.next_session = changed.session;
        assert!(changed.encode().is_err());
    }
}
