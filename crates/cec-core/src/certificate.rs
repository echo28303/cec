//! Strict individual Ed25519 certificates (document 05). No batch/legacy path.
use crate::certificate_cache::CertificateCache;
use crate::{
    Error, Id, Result,
    wire::{Context, HEADER_SIZE, Phase, Reader, hash, put_bytes},
};
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, atomic::Ordering},
};

fn timed_strict_verify(
    key: &VerifyingKey,
    message: &[u8],
    signature: &Signature,
    elapsed: &std::sync::atomic::AtomicU64,
) -> std::result::Result<(), ed25519_dalek::SignatureError> {
    let started = std::time::Instant::now();
    let result = key.verify_strict(message, signature);
    elapsed.fetch_add(
        started.elapsed().as_nanos().min(u128::from(u64::MAX)) as u64,
        Ordering::Relaxed,
    );
    result
}

#[derive(Clone, Debug)]
pub struct Roster {
    keys: Arc<Vec<VerifyingKey>>,
    cache: Arc<CertificateCache>,
    q: usize,
    f: usize,
    powers: Arc<Vec<u64>>,
    authority: Option<AuthorityTag>,
}

/// Immutable authenticated staking snapshot selection, not caller authority.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
#[serde(deny_unknown_fields)]
pub struct AuthorityTag {
    pub effective_height: u64,
    pub identity: Id,
}
impl AuthorityTag {
    pub const SIZE: usize = 40;
    pub fn encode(self) -> [u8; Self::SIZE] {
        let mut out = [0; Self::SIZE];
        out[..8].copy_from_slice(&self.effective_height.to_le_bytes());
        out[8..].copy_from_slice(&self.identity);
        out
    }
    pub fn decode(raw: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(raw, Self::SIZE)?;
        let tag = Self {
            effective_height: reader.u64()?,
            identity: reader.fixed()?,
        };
        reader.finish()?;
        if tag.effective_height == 0 || tag.identity == [0; 32] {
            return Err(Error::InvalidRoster);
        }
        Ok(tag)
    }
}

impl Roster {
    pub fn from_keys(keys: &[[u8; 32]]) -> Result<Self> {
        if keys.is_empty() || keys.len() > u32::MAX as usize {
            return Err(Error::InvalidRoster);
        }
        let mut seen = BTreeSet::new();
        let keys = keys
            .iter()
            .map(|bytes| {
                let key = VerifyingKey::from_bytes(bytes).map_err(|_| Error::InvalidRoster)?;
                if key.is_weak()
                    || key.to_edwards().compress().to_bytes() != *bytes
                    || !seen.insert(*bytes)
                {
                    return Err(Error::InvalidRoster);
                }
                Ok(key)
            })
            .collect::<Result<Vec<_>>>()?;
        let n = keys.len();
        let f = (n - 1) / 3;
        let q = n.checked_mul(2).ok_or(Error::InvalidRoster)? / 3 + 1;
        if q != n - f || 2 * q - n <= f {
            return Err(Error::InvalidRoster);
        }
        Ok(Self {
            keys: Arc::new(keys),
            q,
            f,
            cache: Arc::new(CertificateCache::default()),
            powers: Arc::new(vec![1; n]),
            authority: None,
        })
    }
    /// Keys retain descriptor order, including zero-power inactive members.
    /// The caller must derive all inputs from the authenticated historical state.
    pub fn from_weighted_keys(
        keys: &[(Id, u64)],
        effective_height: u64,
        snapshot: Id,
    ) -> Result<Self> {
        if effective_height == 0 || snapshot == [0; 32] || keys.iter().all(|(_, power)| *power == 0)
        {
            return Err(Error::InvalidRoster);
        }
        let mut roster = Self::from_keys(&keys.iter().map(|(key, _)| *key).collect::<Vec<_>>())?;
        let mut digest = Sha256::new();
        digest.update(b"CEC-DPOS-WEIGHTED-AUTHORITY-v1\0");
        digest.update(effective_height.to_le_bytes());
        digest.update(snapshot);
        digest.update((keys.len() as u64).to_le_bytes());
        for (key, power) in keys {
            digest.update(key);
            digest.update(power.to_le_bytes());
        }
        roster.powers = Arc::new(keys.iter().map(|(_, power)| *power).collect());
        roster.authority = Some(AuthorityTag {
            effective_height,
            identity: digest.finalize().into(),
        });
        let mut powers = roster.powers.as_ref().clone();
        powers.sort_unstable_by(|a, b| b.cmp(a));
        let total = powers.iter().map(|power| u128::from(*power)).sum::<u128>();
        let mut accumulated = 0u128;
        roster.q = powers
            .iter()
            .position(|power| {
                accumulated += u128::from(*power);
                accumulated * 3 > total * 2
            })
            .ok_or(Error::InvalidRoster)?
            + 1;
        Ok(roster)
    }
    pub fn authority_tag(&self) -> Option<AuthorityTag> {
        self.authority
    }
    pub fn power(&self, signer: u32) -> u64 {
        self.powers.get(signer as usize).copied().unwrap_or(0)
    }
    pub fn has_quorum(&self, signers: impl IntoIterator<Item = u32>) -> bool {
        let mut seen = BTreeSet::new();
        let mut signed = 0u128;
        for signer in signers {
            let power = self.power(signer);
            if power == 0 || !seen.insert(signer) {
                return false;
            }
            signed += u128::from(power);
        }
        let total = self
            .powers
            .iter()
            .map(|power| u128::from(*power))
            .sum::<u128>();
        signed * 3 > total * 2
    }
    pub fn statement(&self, context: &Context, phase: Phase, tx: Id) -> Vec<u8> {
        let mut statement = context.statement(phase, tx).to_vec();
        if let Some(authority) = self.authority {
            statement.extend(b"CEC-DPOS-AUTHORITY-v1\0");
            statement.extend(authority.encode());
        }
        statement
    }
    pub fn verification_metrics(&self) -> serde_json::Value {
        self.cache.snapshot()
    }
    pub fn len(&self) -> usize {
        self.keys.len()
    }
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }
    pub fn quorum(&self) -> usize {
        self.q
    }
    pub fn faults(&self) -> usize {
        self.f
    }
    pub fn keys(&self) -> impl Iterator<Item = [u8; 32]> + '_ {
        self.keys.iter().map(VerifyingKey::to_bytes)
    }
    pub fn possession_statement(challenge: Id, key: Id) -> Result<Id> {
        hash("KEY-POSSESSION", &[&challenge, &key])
    }
    /// Required by roster generation; re-reading a trusted immutable roster
    /// need not solicit new proof-of-possession signatures.
    pub fn verify_possession(&self, challenge: Id, signatures: &[[u8; 64]]) -> Result<()> {
        if signatures.len() != self.len() {
            return Err(Error::InvalidRoster);
        }
        for (key, sig) in self.keys.iter().zip(signatures) {
            let statement = Self::possession_statement(challenge, key.to_bytes())?;
            self.cache.signatures.fetch_add(1, Ordering::Relaxed);
            timed_strict_verify(
                key,
                &statement,
                &Signature::from_bytes(sig),
                &self.cache.signature_ns,
            )
            .map_err(|_| Error::InvalidRoster)?;
        }
        Ok(())
    }
    pub fn verify_vote(&self, context: &Context, vote: &Vote) -> Result<()> {
        if self.power(vote.signer) == 0 {
            return Err(Error::InvalidCertificate);
        }
        let key = self
            .keys
            .get(vote.signer as usize)
            .ok_or(Error::InvalidCertificate)?;
        self.cache.signatures.fetch_add(1, Ordering::Relaxed);
        timed_strict_verify(
            key,
            &self.statement(context, vote.phase, vote.tx),
            &Signature::from_bytes(&vote.signature),
            &self.cache.signature_ns,
        )
        .map_err(|_| Error::InvalidCertificate)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Vote {
    pub phase: Phase,
    pub tx: Id,
    pub signer: u32,
    pub signature: [u8; 64],
}
impl Vote {
    pub const SIZE: usize = 101;
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::SIZE);
        out.push(self.phase as u8);
        out.extend(self.tx);
        out.extend(self.signer.to_le_bytes());
        out.extend(self.signature);
        out
    }
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes, Self::SIZE)?;
        let vote = Self {
            phase: r.u8()?.try_into()?,
            tx: r.fixed()?,
            signer: r.u32()?,
            signature: r.fixed()?,
        };
        r.finish()?;
        Ok(vote)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Certificate {
    authority: Option<AuthorityTag>,
    phase: Phase,
    tx: Id,
    bitmap: Vec<u8>,
    signatures: Vec<[u8; 64]>,
}

/// Only `Certificate::verify` can construct this token. It authenticates the
/// validator statement, never the monetary validity of a native payment.
#[derive(Clone)]
pub struct VerifiedCertificate {
    data: Arc<VerifiedCertificateData>,
}

struct VerifiedCertificateData {
    certificate: Certificate,
    context: Context,
    roster_keys: Vec<Id>,
}

impl std::fmt::Debug for VerifiedCertificate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifiedCertificate")
            .field("certificate", &self.data.certificate)
            .field("context", &self.data.context)
            .field("roster_keys", &self.data.roster_keys)
            .finish()
    }
}

impl VerifiedCertificate {
    pub fn authority_tag(&self) -> Option<AuthorityTag> {
        self.data.certificate.authority
    }
    pub fn phase(&self) -> Phase {
        self.data.certificate.phase
    }
    pub fn tx_id(&self) -> Id {
        self.data.certificate.tx
    }
    pub fn context(&self) -> Context {
        self.data.context
    }
    pub fn certificate(&self) -> &Certificate {
        &self.data.certificate
    }
    pub(crate) fn roster_keys(&self) -> &[Id] {
        &self.data.roster_keys
    }
}

impl Certificate {
    pub fn authority_tag(&self) -> Option<AuthorityTag> {
        self.authority
    }
    /// Structural lookup only. The selected original roster must still verify.
    pub fn authority_tag_from_bytes(raw: &[u8]) -> Result<Option<AuthorityTag>> {
        let phase = *raw.first().ok_or(Error::Malformed)?;
        Phase::try_from(phase & 0x7f)?;
        if phase & 0x80 == 0 {
            return Ok(None);
        }
        Ok(Some(AuthorityTag::decode(
            raw.get(1..1 + AuthorityTag::SIZE).ok_or(Error::Malformed)?,
        )?))
    }
    pub fn signature_count(&self) -> usize {
        self.signatures.len()
    }
    pub fn max_size(roster: &Roster) -> Result<usize> {
        (41usize
            + if roster.authority.is_some() {
                AuthorityTag::SIZE
            } else {
                0
            })
        .checked_add(roster.len().div_ceil(8))
        .and_then(|x| x.checked_add(roster.len().checked_mul(64)?))
        .ok_or(Error::LimitExceeded)
    }
    pub fn phase(&self) -> Phase {
        self.phase
    }
    pub fn tx_id(&self) -> Id {
        self.tx
    }
    pub fn collect(
        context: &Context,
        roster: &Roster,
        phase: Phase,
        tx: Id,
        votes: &[Vote],
    ) -> Result<Self> {
        if votes.len() < roster.quorum() || votes.len() > roster.len() {
            return Err(Error::InvalidCertificate);
        }
        let mut sorted = BTreeMap::new();
        for vote in votes {
            if vote.phase != phase
                || vote.tx != tx
                || sorted.insert(vote.signer, vote.signature).is_some()
            {
                return Err(Error::InvalidCertificate);
            }
            roster.verify_vote(context, vote)?;
        }
        if !roster.has_quorum(sorted.keys().copied()) {
            return Err(Error::InvalidCertificate);
        }
        let mut bitmap = vec![0; roster.len().div_ceil(8)];
        let mut signatures = Vec::with_capacity(votes.len());
        for (i, sig) in sorted {
            bitmap[i as usize / 8] |= 1 << (i % 8);
            signatures.push(sig);
        }
        Ok(Self {
            authority: roster.authority,
            phase,
            tx,
            bitmap,
            signatures,
        })
    }
    fn shape(&self, roster: &Roster) -> Result<()> {
        if self.authority != roster.authority
            || self.bitmap.len() != roster.len().div_ceil(8)
            || self.signatures.len() < roster.quorum()
            || self.signatures.len() > roster.len()
        {
            return Err(Error::InvalidCertificate);
        }
        let remaining = roster.len() % 8;
        if remaining != 0 && self.bitmap.last().is_some_and(|b| *b >> remaining != 0) {
            return Err(Error::InvalidCertificate);
        }
        if self
            .bitmap
            .iter()
            .map(|x| x.count_ones() as usize)
            .sum::<usize>()
            != self.signatures.len()
        {
            return Err(Error::InvalidCertificate);
        }
        if !roster.has_quorum(
            (0..roster.len())
                .filter(|i| self.bitmap[*i / 8] & (1 << (*i % 8)) != 0)
                .map(|i| i as u32),
        ) {
            return Err(Error::InvalidCertificate);
        }
        Ok(())
    }
    pub fn verify(&self, context: &Context, roster: &Roster) -> Result<VerifiedCertificate> {
        self.shape(roster)?;
        let raw = self.encode()?;
        let cache_key = CertificateCache::key(context, roster.authority, &raw);
        if let Some(verified) = roster.cache.get(cache_key, context, &raw) {
            return Ok(verified);
        }
        let statement = roster.statement(context, self.phase, self.tx);
        let mut sigs = self.signatures.iter();
        for (i, key) in roster.keys.iter().enumerate() {
            if self.bitmap[i / 8] & (1 << (i % 8)) != 0 {
                let sig = sigs.next().ok_or(Error::InvalidCertificate)?;
                roster.cache.signatures.fetch_add(1, Ordering::Relaxed);
                timed_strict_verify(
                    key,
                    &statement,
                    &Signature::from_bytes(sig),
                    &roster.cache.signature_ns,
                )
                .map_err(|_| Error::InvalidCertificate)?;
            }
        }
        let verified = VerifiedCertificate {
            data: Arc::new(VerifiedCertificateData {
                certificate: self.clone(),
                context: *context,
                roster_keys: roster.keys().collect(),
            }),
        };
        roster
            .cache
            .insert(cache_key, *context, raw, verified.clone(), roster.len());
        Ok(verified)
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = vec![self.phase as u8 | if self.authority.is_some() { 0x80 } else { 0 }];
        if let Some(authority) = self.authority {
            out.extend(authority.encode());
        }
        out.extend(self.tx);
        put_bytes(&mut out, &self.bitmap)?;
        out.extend(
            u32::try_from(self.signatures.len())
                .map_err(|_| Error::LimitExceeded)?
                .to_le_bytes(),
        );
        for signature in &self.signatures {
            out.extend(signature);
        }
        Ok(out)
    }
    pub fn decode(raw: &[u8], roster: &Roster) -> Result<Self> {
        let mut r = Reader::new(raw, Self::max_size(roster)?)?;
        let phase_byte = r.u8()?;
        let phase = (phase_byte & 0x7f).try_into()?;
        let authority = if phase_byte & 0x80 != 0 {
            Some(AuthorityTag::decode(r.take(AuthorityTag::SIZE)?)?)
        } else {
            None
        };
        if authority != roster.authority {
            return Err(Error::InvalidCertificate);
        }
        let tx = r.fixed()?;
        let bitmap = r.bytes(roster.len().div_ceil(8))?.to_vec();
        let count = r.u32()? as usize;
        if count < roster.quorum() || count > roster.len() {
            return Err(Error::InvalidCertificate);
        }
        // Check all remaining bytes exist before allocating a signature vector.
        let raw_sigs = r.take(count.checked_mul(64).ok_or(Error::LimitExceeded)?)?;
        r.finish()?;
        let signatures = raw_sigs.as_chunks::<64>().0.to_vec();
        let cert = Self {
            authority,
            phase,
            tx,
            bitmap,
            signatures,
        };
        cert.shape(roster)?;
        Ok(cert)
    }
}

/// This is certificate/framing validation only. The native adapter must also
/// validate `payment` before an application reports a final receipt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReceiptProfile {
    Nam,
    Legacy,
    #[cfg(feature = "pndr-ledger-candidate")]
    PndrPublic,
}

pub struct Receipt<'a> {
    pub payment: &'a [u8],
    pub reserve: VerifiedCertificate,
    pub publish: VerifiedCertificate,
}
impl<'a> Receipt<'a> {
    pub fn decode(
        raw: &'a [u8],
        context: &Context,
        roster: &Roster,
        max_payment: usize,
    ) -> Result<Self> {
        Self::decode_selected(raw, context, roster, max_payment, ReceiptProfile::Legacy)
    }

    /// The trusted descriptor selects the format; bytes never trigger fallback.
    /// This authenticates certificates and framing only, not monetary validity.
    pub fn decode_selected(
        raw: &'a [u8],
        context: &Context,
        roster: &Roster,
        max_payment: usize,
        profile: ReceiptProfile,
    ) -> Result<Self> {
        Self::decode_selected_resolved(raw, context, roster, max_payment, profile, |tag| {
            if roster.authority_tag() == Some(tag) {
                Ok(roster.clone())
            } else {
                Err(Error::InvalidCertificate)
            }
        })
    }

    /// Resolve each explicit certificate tag against its original authenticated
    /// staking snapshot. Untagged certificates require an ordinary baseline.
    pub fn decode_selected_resolved(
        raw: &'a [u8],
        context: &Context,
        roster: &Roster,
        max_payment: usize,
        profile: ReceiptProfile,
        mut resolve: impl FnMut(AuthorityTag) -> Result<Roster>,
    ) -> Result<Self> {
        let max_cert = Certificate::max_size(roster)?
            .checked_add(if roster.authority_tag().is_none() {
                AuthorityTag::SIZE
            } else {
                0
            })
            .ok_or(Error::LimitExceeded)?;
        let mut verify = |bytes: &[u8]| -> Result<VerifiedCertificate> {
            let selected = match Certificate::authority_tag_from_bytes(bytes)? {
                Some(tag) => resolve(tag)?,
                None if roster.authority_tag().is_none() => roster.clone(),
                None => return Err(Error::InvalidCertificate),
            };
            Certificate::decode(bytes, &selected)?.verify(context, &selected)
        };
        let max = max_payment
            .checked_add(max_cert.checked_mul(2).ok_or(Error::LimitExceeded)?)
            .and_then(|n| n.checked_add(12))
            .ok_or(Error::LimitExceeded)?;
        let mut r = Reader::new(raw, max)?;
        let payment = r.bytes(max_payment)?;
        let (reserve, publish, id, kind) = match profile {
            ReceiptProfile::Nam => {
                let candidate =
                    cec_nam::operation::Candidate::decode(payment).map_err(|_| Error::Malformed)?;
                if !matches!(
                    candidate.body.kind,
                    cec_nam::operation::Kind::Transfer
                        | cec_nam::operation::Kind::DposClaim { .. }
                        | cec_nam::operation::Kind::Register { .. }
                        | cec_nam::operation::Kind::Mint { .. }
                        | cec_nam::operation::Kind::Burn { .. }
                        | cec_nam::operation::Kind::Rotate { .. }
                ) {
                    return Err(Error::InvalidState);
                }
                if candidate.body.context.proof != context.profile {
                    return Err(Error::WrongProfile);
                }
                let id = candidate.identity().map_err(|_| Error::Malformed)?;
                let reserve = verify(r.bytes(max_cert)?)?;
                let publish = verify(r.bytes(max_cert)?)?;
                r.finish()?;
                (reserve, publish, id, 1)
            }
            ReceiptProfile::Legacy => {
                // Preserve established legacy parsing/error precedence.
                let reserve = verify(r.bytes(max_cert)?)?;
                let publish = verify(r.bytes(max_cert)?)?;
                r.finish()?;
                (
                    reserve,
                    publish,
                    hash("TX-ID", &[payment])?,
                    *payment.get(HEADER_SIZE - 1).ok_or(Error::Malformed)?,
                )
            }
            #[cfg(feature = "pndr-ledger-candidate")]
            ReceiptProfile::PndrPublic => {
                let reserve_bytes = r.bytes(max_cert)?;
                let publish_bytes = r.bytes(max_cert)?;
                r.finish()?;
                // Fail exact framing before certificate crypto/cache work.
                let id = crate::pndr_public_framing::receipt_identity(payment, context)?;
                let reserve = verify(reserve_bytes)?;
                let publish = verify(publish_bytes)?;
                (reserve, publish, id, 1)
            }
        };
        let phases_valid = match kind {
            1 => reserve.phase() == Phase::Reserve && publish.phase() == Phase::Publish,
            2 => {
                reserve.phase() == Phase::Recover
                    && publish.phase() == Phase::Recover
                    && reserve.certificate() == publish.certificate()
            }
            _ => false,
        };
        if !phases_valid || reserve.tx_id() != id || publish.tx_id() != id {
            return Err(Error::InvalidCertificate);
        }
        Ok(Self {
            payment,
            reserve,
            publish,
        })
    }
    pub fn encode(payment: &[u8], reserve: &Certificate, publish: &Certificate) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        put_bytes(&mut out, payment)?;
        put_bytes(&mut out, &reserve.encode()?)?;
        put_bytes(&mut out, &publish.encode()?)?;
        Ok(out)
    }
    /// Encode the selected current framing. NAM's variable shape and complete
    /// candidate identity are checked before producing a receipt carrier.
    pub fn encode_selected(
        payment: &[u8],
        reserve: &Certificate,
        publish: &Certificate,
        profile: ReceiptProfile,
    ) -> Result<Vec<u8>> {
        if profile == ReceiptProfile::Nam {
            let candidate =
                cec_nam::operation::Candidate::decode(payment).map_err(|_| Error::Malformed)?;
            if !matches!(
                candidate.body.kind,
                cec_nam::operation::Kind::Transfer
                    | cec_nam::operation::Kind::DposClaim { .. }
                    | cec_nam::operation::Kind::Register { .. }
                    | cec_nam::operation::Kind::Mint { .. }
                    | cec_nam::operation::Kind::Burn { .. }
                    | cec_nam::operation::Kind::Rotate { .. }
            ) {
                return Err(Error::InvalidState);
            }
            let id = candidate.identity().map_err(|_| Error::Malformed)?;
            if reserve.phase != Phase::Reserve
                || publish.phase != Phase::Publish
                || reserve.tx != id
                || publish.tx != id
            {
                return Err(Error::InvalidCertificate);
            }
        }
        Self::encode(payment, reserve, publish)
    }
    /// Keep the established two-slot framing, with exactly the same recovery
    /// certificate in both slots. Different signer variants cannot be mixed.
    pub fn encode_recovery(payment: &[u8], recovery: &Certificate) -> Result<Vec<u8>> {
        if payment.get(HEADER_SIZE - 1) != Some(&2)
            || recovery.phase() != Phase::Recover
            || recovery.tx_id() != hash("TX-ID", &[payment])?
        {
            return Err(Error::InvalidCertificate);
        }
        Self::encode(payment, recovery, recovery)
    }
    pub fn is_recovery(&self) -> bool {
        self.reserve.phase() == Phase::Recover
    }
}

#[cfg(test)]
#[path = "certificate_cache_tests.rs"]
mod cache_tests;
