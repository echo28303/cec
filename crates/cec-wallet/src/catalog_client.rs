//! Native Catalog byte client. Provider zero performs the atomic CAS; local
//! current observations only authenticate state and never substitute for it.
use crate::{Result, WalletError};
use cec_core::pndr_catalog_authority::{
    self as a, Current, Enrollment, Floor, Reply, Request, VerifiedDecision,
};
use ed25519_dalek::{Signer, SigningKey};
use rand_core::{OsRng, RngCore};
use std::{
    io::{Read, Write},
    os::unix::net::UnixStream,
    path::PathBuf,
    time::Duration,
};

pub(crate) fn refused<T>(_: T) -> WalletError {
    WalletError::RecoveryGuarded
}
pub(crate) fn random() -> Result<a::Id> {
    let mut n = [0; 32];
    OsRng.try_fill_bytes(&mut n).map_err(refused)?;
    if n == [0; 32] {
        return Err(WalletError::Entropy);
    }
    Ok(n)
}
pub(crate) fn sign(key: &SigningKey, mut body: Vec<u8>) -> Vec<u8> {
    let signature = key.sign(&a::signing_message(&body));
    body.extend(signature.to_bytes());
    body
}
/// Only trusted native code may implement a transport. The public route uses
/// this bounded Unix adapter and verifies all provider signatures itself.
pub(crate) trait Transport {
    fn exchange(&self, provider: usize, frame: &[u8]) -> Result<Vec<u8>>;
}
pub(crate) struct UnixTransport {
    pub(crate) endpoints: [PathBuf; 2],
}
impl Transport for UnixTransport {
    fn exchange(&self, provider: usize, frame: &[u8]) -> Result<Vec<u8>> {
        let path = self
            .endpoints
            .get(provider)
            .ok_or(WalletError::RecoveryGuarded)?;
        if !path.is_absolute() {
            return Err(WalletError::Permissions);
        }
        let mut socket = UnixStream::connect(path).map_err(|_| WalletError::Io)?;
        socket
            .set_read_timeout(Some(Duration::from_secs(15)))
            .map_err(|_| WalletError::Io)?;
        socket
            .set_write_timeout(Some(Duration::from_secs(15)))
            .map_err(|_| WalletError::Io)?;
        socket.write_all(frame).map_err(|_| WalletError::Io)?;
        let mut length = [0; 4];
        socket
            .read_exact(&mut length)
            .map_err(|_| WalletError::Io)?;
        let n = u32::from_be_bytes(length) as usize;
        if n > a::MAX_FRAME {
            return Err(WalletError::Limit);
        }
        let mut raw = vec![0; n + 4];
        raw[..4].copy_from_slice(&length);
        socket
            .read_exact(&mut raw[4..])
            .map_err(|_| WalletError::Io)?;
        Ok(raw)
    }
}
pub(crate) struct CatalogClient<T> {
    pub(crate) transport: T,
}
impl<T: Transport> CatalogClient<T> {
    fn call(&self, provider: usize, request: Request) -> Result<Reply> {
        Reply::parse(
            &self
                .transport
                .exchange(provider, &request.encode().map_err(refused)?)?,
        )
        .map_err(refused)
    }
    fn query(
        &self,
        provider: usize,
        e: &Enrollment,
        key: &SigningKey,
        challenge: a::Id,
        request: a::Id,
    ) -> Result<Reply> {
        self.call(
            provider,
            Request {
                op: a::QUERY,
                capability: vec![],
                authorization: sign(
                    key,
                    a::query_body(
                        e.identity().map_err(refused)?,
                        challenge,
                        request,
                        key.verifying_key().to_bytes(),
                    )
                    .map_err(refused)?,
                ),
                records: vec![],
                payload: vec![],
            },
        )
    }
    pub(crate) fn lookup(
        &self,
        e: &Enrollment,
        key: &SigningKey,
        request: a::Id,
    ) -> Result<VerifiedDecision> {
        let reply = self.query(0, e, key, random()?, request)?;
        let d = VerifiedDecision::verify(e, &reply.records, &reply.payload).map_err(refused)?;
        if d.change().map(|c| c.request) != Some(request) {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(d)
    }
    pub(crate) fn replicate(
        &self,
        signed: &[u8],
        e: &Enrollment,
        key: &SigningKey,
        selected: &VerifiedDecision,
        capability: &[u8],
    ) -> Result<()> {
        let authorization = if selected.records().len() == 1 {
            signed.to_vec()
        } else {
            a::Record::parse(
                selected
                    .records()
                    .last()
                    .ok_or(WalletError::RecoveryGuarded)?,
                e,
            )
            .map_err(refused)?
            .authorization
        };
        self.call(
            1,
            Request {
                op: a::REPLICATE,
                capability: capability.to_vec(),
                authorization,
                records: selected.records().to_vec(),
                payload: selected.payload().to_vec(),
            },
        )?;
        Ok(())
    }
    pub(crate) fn enroll(
        &self,
        signed: &[u8],
        payload: &[u8],
        capabilities: &[Vec<u8>; 2],
        key: &SigningKey,
    ) -> Result<VerifiedDecision> {
        let e = Enrollment::authenticate(signed).map_err(refused)?;
        let reply = self.call(
            0,
            Request {
                op: a::ENROLL,
                capability: capabilities[0].clone(),
                authorization: signed.to_vec(),
                records: vec![],
                payload: payload.to_vec(),
            },
        )?;
        let d = VerifiedDecision::verify(&e, &reply.records, &reply.payload).map_err(refused)?;
        self.replicate(signed, &e, key, &d, &capabilities[1])?;
        Ok(d)
    }
    pub(crate) fn decide(
        &self,
        signed: &[u8],
        e: &Enrollment,
        key: &SigningKey,
        authorization: &[u8],
        payload: &[u8],
    ) -> Result<VerifiedDecision> {
        let reply = self.call(
            0,
            Request {
                op: a::DECIDE,
                capability: vec![],
                authorization: authorization.to_vec(),
                records: vec![],
                payload: payload.to_vec(),
            },
        )?;
        let d = VerifiedDecision::verify(e, &reply.records, &reply.payload).map_err(refused)?;
        if d.records().last().is_none_or(|raw| {
            a::Record::parse(raw, e).map_or(true, |r| r.authorization != authorization)
        }) {
            return Err(WalletError::RecoveryGuarded);
        }
        self.replicate(signed, e, key, &d, &[])?;
        Ok(d)
    }
    pub(crate) fn current(
        &self,
        e: &Enrollment,
        key: &SigningKey,
        floor: Option<Floor>,
    ) -> Result<Current> {
        self.current_with_recovery(e, key, floor, None)
    }
    pub(crate) fn current_with_recovery(
        &self,
        e: &Enrollment,
        key: &SigningKey,
        floor: Option<Floor>,
        recovery: Option<&SigningKey>,
    ) -> Result<Current> {
        let challenge = random()?;
        let primary = self.query(0, e, key, challenge, [0; 32])?;
        let replica = self.query(1, e, key, challenge, [0; 32]).or_else(|error| {
            if let Some(recovery) = recovery {
                self.query(1, e, recovery, challenge, [0; 32])
            } else {
                Err(error)
            }
        })?;
        VerifiedDecision::verify(e, &primary.records, &primary.payload).map_err(refused)?;
        VerifiedDecision::verify(e, &replica.records, &replica.payload).map_err(refused)?;
        if replica.records.len() > primary.records.len()
            || primary.records[..replica.records.len()] != replica.records
        {
            return Err(WalletError::RecoveryGuarded);
        }
        // Repair only authenticated exact contiguous decisions. Each missing
        // payload is queried by its original request; no successor is invented.
        for index in replica.records.len()..primary.records.len() {
            let record = a::Record::parse(&primary.records[index], e).map_err(refused)?;
            let n = record
                .authorization
                .len()
                .checked_sub(64)
                .ok_or(WalletError::RecoveryGuarded)?;
            let change = a::Change::parse(&record.authorization[..n]).map_err(refused)?;
            let selected = self.lookup(e, key, change.request)?;
            if selected.records() != &primary.records[..=index] {
                return Err(WalletError::RecoveryGuarded);
            }
            self.replicate(&[], e, key, &selected, &[])?;
        }
        let challenge = random()?;
        let one = self.query(0, e, key, challenge, [0; 32])?;
        let two = self.query(1, e, key, challenge, [0; 32])?;
        if one.records != two.records || one.payload != two.payload {
            return Err(WalletError::RecoveryGuarded);
        }
        Current::verify(
            e,
            floor,
            challenge,
            [&one.observation, &two.observation],
            &one.records,
            &one.payload,
        )
        .map_err(refused)
    }
}
