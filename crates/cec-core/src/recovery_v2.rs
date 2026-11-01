//! Canonical, authenticated framing for experimental recovery convergence v2.
//!
//! This module confers no signing or monetary authority. Native verification,
//! committed seal membership, candidate eligibility, deterministic selection,
//! fees, and work terminality belong to the application. Ordinary wire domains
//! and certificate encodings are unchanged.
use crate::{
    Error, Id, Result,
    certificate::{Certificate, Roster},
    protocol::MAX_INPUT_NULLIFIERS,
    wire::{Context, HEADER_SIZE, Phase, Reader, hash, put_bytes},
};
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

pub const ENTRY_PREFIX: &[u8] = b"CEC-RCV2-ENTRY-v2\0";
pub const SEAL_ID_PREFIX: &[u8] = b"CEC-RCV2-SEAL-v2\0";
pub const RESOLVE_ID_PREFIX: &[u8] = b"CEC-RCV2-RESOLVE-v2\0";
pub const REPORT_PREFIX: &[u8] = b"CEC-RCV2-REPORT-v2\0";
pub const MIN_REPORT_BYTES: usize = 274;
pub const MAX_REPORT_BYTES: usize = 434;
const EPOCH: [u8; 16] = [0; 16];

/// All bounds include the checkpoint entry's outer u32 length field.
pub fn max_seal_entry_bytes(max_payment_bytes: usize) -> Result<usize> {
    max_payment_bytes
        .checked_add(139)
        .ok_or(Error::LimitExceeded)
}

/// Conservative bound: q maximum reports, 3q candidates and three selected IDs.
pub fn max_resolve_entry_bytes(roster: &Roster, max_payment_bytes: usize) -> Result<usize> {
    if roster.authority_tag().is_some() {
        return Err(Error::InvalidRoster);
    }
    let candidate = max_payment_bytes
        .checked_add(Certificate::max_size(roster)?)
        .and_then(|n| n.checked_add(40))
        .ok_or(Error::LimitExceeded)?;
    let reports = roster
        .quorum()
        .checked_mul(MAX_REPORT_BYTES + 4)
        .ok_or(Error::LimitExceeded)?;
    roster
        .quorum()
        .checked_mul(MAX_INPUT_NULLIFIERS)
        .and_then(|n| n.checked_mul(candidate))
        .and_then(|n| n.checked_add(reports))
        .and_then(|n| n.checked_add(276))
        .ok_or(Error::LimitExceeded)
}

/// Excludes the enclosing u32 report length in a Resolve body.
pub const fn max_report_bytes() -> usize {
    MAX_REPORT_BYTES
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Disposition {
    OrdinarySelected = 1,
    RecoverySelected = 2,
    AlreadyConsumed = 3,
    Superseded = 4,
}

impl TryFrom<u8> for Disposition {
    type Error = Error;
    fn try_from(value: u8) -> Result<Self> {
        match value {
            1 => Ok(Self::OrdinarySelected),
            2 => Ok(Self::RecoverySelected),
            3 => Ok(Self::AlreadyConsumed),
            4 => Ok(Self::Superseded),
            _ => Err(Error::Malformed),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Seal {
    pub context: Context,
    pub payment: Vec<u8>,
}

impl Seal {
    fn body(&self) -> Result<Vec<u8>> {
        check_payment_header(&self.payment, &self.context, 2)?;
        let mut body = entry_header(1, &self.context);
        put_bytes(&mut body, &self.payment)?;
        Ok(body)
    }

    pub fn encode_entry(&self) -> Result<Vec<u8>> {
        frame(&self.body()?)
    }

    pub fn id(&self) -> Result<Id> {
        Ok(domain_id(SEAL_ID_PREFIX, &self.body()?))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    pub context: Context,
    pub seal_id: Id,
    pub seal_height: u64,
    /// Strict increasing order; no real/dummy distinction is encoded.
    pub scope: Vec<Id>,
    pub signer: u32,
    /// Complete candidate IDs, in strictly increasing order (at most the complete input bound).
    pub candidates: Vec<Id>,
    pub signature: [u8; 64],
}

impl Report {
    fn check(&self) -> Result<()> {
        if self.scope.is_empty()
            || self.scope.len() > MAX_INPUT_NULLIFIERS
            || self.scope.windows(2).any(|pair| pair[0] >= pair[1])
            || self.seal_height == 0
        {
            return Err(Error::Malformed);
        }
        if self.candidates.len() > self.scope.len() {
            return Err(Error::LimitExceeded);
        }
        check_order(&self.candidates)
    }

    /// Exact new-domain statement. Epoch and completeness have only one value.
    pub fn statement(&self) -> Result<Vec<u8>> {
        self.check()?;
        let mut out = Vec::with_capacity(MAX_REPORT_BYTES - 64);
        out.extend_from_slice(REPORT_PREFIX);
        put_context(&mut out, &self.context);
        out.extend_from_slice(&EPOCH);
        out.extend_from_slice(&self.seal_id);
        out.extend_from_slice(&self.seal_height.to_le_bytes());
        out.push(u8::try_from(self.scope.len()).map_err(|_| Error::LimitExceeded)?);
        for nf in &self.scope {
            out.extend_from_slice(nf);
        }
        out.extend_from_slice(&self.signer.to_le_bytes());
        out.push(1); // Complete; there is no successful partial-report encoding.
        out.push(u8::try_from(self.candidates.len()).map_err(|_| Error::LimitExceeded)?);
        for candidate in &self.candidates {
            out.extend_from_slice(candidate);
        }
        Ok(out)
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = self.statement()?;
        out.extend_from_slice(&self.signature);
        Ok(out)
    }

    /// Decode canonical bytes; `verify` separately authenticates the signature.
    pub fn decode(raw: &[u8], expected: &Context) -> Result<Self> {
        let mut r = Reader::new(raw, MAX_REPORT_BYTES)?;
        check_prefix(&mut r, REPORT_PREFIX)?;
        let context = read_context(&mut r, expected)?;
        check_epoch(&mut r)?;
        let seal_id = r.fixed()?;
        let seal_height = r.u64()?;
        let scope_count = usize::from(r.u8()?);
        if scope_count == 0 || scope_count > MAX_INPUT_NULLIFIERS {
            return Err(Error::LimitExceeded);
        }
        let scope = r
            .take(scope_count.checked_mul(32).ok_or(Error::LimitExceeded)?)?
            .as_chunks::<32>()
            .0
            .to_vec();
        let signer = r.u32()?;
        if r.u8()? != 1 {
            return Err(Error::Malformed);
        }
        let count = usize::from(r.u8()?);
        if count > scope_count {
            return Err(Error::LimitExceeded);
        }
        let ids = r.take(count.checked_mul(32).ok_or(Error::LimitExceeded)?)?;
        let candidates = ids.as_chunks::<32>().0.to_vec();
        let signature = r.fixed()?;
        r.finish()?;
        let report = Self {
            context,
            seal_id,
            seal_height,
            scope,
            signer,
            candidates,
            signature,
        };
        report.check()?;
        Ok(report)
    }

    pub fn verify(&self, expected: &Context, roster: &Roster) -> Result<()> {
        // I5's owner restore does not enable an untagged CEC report protocol.
        if roster.authority_tag().is_some() {
            return Err(Error::InvalidCertificate);
        }
        check_context(&self.context, expected)?;
        let statement = self.statement()?;
        let key = roster
            .keys()
            .nth(self.signer as usize)
            .ok_or(Error::InvalidCertificate)?;
        VerifyingKey::from_bytes(&key)
            .map_err(|_| Error::InvalidCertificate)?
            .verify_strict(&statement, &Signature::from_bytes(&self.signature))
            .map_err(|_| Error::InvalidCertificate)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Candidate {
    pub id: Id,
    pub payment: Vec<u8>,
    pub reserve: Certificate,
}

impl Candidate {
    fn check(&self, context: &Context) -> Result<()> {
        check_payment_header(&self.payment, context, 1)?;
        if self.id != hash("TX-ID", &[&self.payment])?
            || self.reserve.phase() != Phase::Reserve
            || self.reserve.tx_id() != self.id
        {
            return Err(Error::InvalidCertificate);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resolve {
    pub context: Context,
    pub seal_id: Id,
    pub reports: Vec<Report>,
    pub candidates: Vec<Candidate>,
    /// Ordinary IDs or the one recovery payment ID; empty for nonmonetary outcomes.
    pub selected: Vec<Id>,
    pub disposition: Disposition,
}

impl Resolve {
    fn check(&self) -> Result<()> {
        if self.reports.is_empty() {
            return Err(Error::InvalidCertificate);
        }
        if self.candidates.len()
            > self
                .reports
                .len()
                .checked_mul(MAX_INPUT_NULLIFIERS)
                .ok_or(Error::LimitExceeded)?
            || self.selected.len() > MAX_INPUT_NULLIFIERS
        {
            return Err(Error::LimitExceeded);
        }
        let first = &self.reports[0];
        let mut previous_signer = None;
        let mut references = BTreeSet::new();
        for report in &self.reports {
            report.check()?;
            check_context(&report.context, &self.context)?;
            if report.seal_id != self.seal_id
                || report.seal_height != first.seal_height
                || report.scope != first.scope
                || previous_signer.is_some_and(|signer| signer >= report.signer)
            {
                return Err(Error::InvalidCertificate);
            }
            previous_signer = Some(report.signer);
            references.extend(report.candidates.iter().copied());
        }
        let mut previous_id = None;
        for candidate in &self.candidates {
            candidate.check(&self.context)?;
            if previous_id.is_some_and(|id| id >= candidate.id) || !references.remove(&candidate.id)
            {
                return Err(Error::InvalidCertificate);
            }
            previous_id = Some(candidate.id);
        }
        if !references.is_empty() {
            return Err(Error::InvalidCertificate);
        }
        check_order(&self.selected)?;
        match self.disposition {
            Disposition::OrdinarySelected => {
                if self.selected.is_empty()
                    || self
                        .selected
                        .iter()
                        .any(|id| self.candidates.binary_search_by_key(id, |c| c.id).is_err())
                {
                    return Err(Error::InvalidCertificate);
                }
            }
            Disposition::RecoverySelected => {
                if self.selected.len() != 1 {
                    return Err(Error::Malformed);
                }
            }
            Disposition::AlreadyConsumed | Disposition::Superseded => {
                if !self.selected.is_empty() {
                    return Err(Error::Malformed);
                }
            }
        }
        // Eligibility, scope intersection and exact selected outcome need the
        // committed ledger and native adapter, and are deliberately not inferred.
        Ok(())
    }

    fn body(&self) -> Result<Vec<u8>> {
        self.check()?;
        let mut body = entry_header(2, &self.context);
        body.extend_from_slice(&self.seal_id);
        put_count(&mut body, self.reports.len())?;
        for report in &self.reports {
            put_bytes(&mut body, &report.encode()?)?;
        }
        put_count(&mut body, self.candidates.len())?;
        for candidate in &self.candidates {
            body.extend_from_slice(&candidate.id);
            put_bytes(&mut body, &candidate.payment)?;
            put_bytes(&mut body, &candidate.reserve.encode()?)?;
        }
        put_count(&mut body, self.selected.len())?;
        for id in &self.selected {
            body.extend_from_slice(id);
        }
        body.push(self.disposition as u8);
        Ok(body)
    }

    pub fn encode_entry(&self) -> Result<Vec<u8>> {
        frame(&self.body()?)
    }

    pub fn id(&self) -> Result<Id> {
        Ok(domain_id(RESOLVE_ID_PREFIX, &self.body()?))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Control {
    Seal(Seal),
    Resolve(Resolve),
}

impl Control {
    /// `max_entry_bytes` includes the outer u32 length field. Authentication
    /// succeeds only for exactly q complete report signers and genuine RCs.
    pub fn decode_entry(
        raw: &[u8],
        expected: &Context,
        roster: &Roster,
        max_payment_bytes: usize,
        max_entry_bytes: usize,
    ) -> Result<Self> {
        if roster.authority_tag().is_some() {
            return Err(Error::InvalidRoster);
        }
        let mut outer = Reader::new(raw, max_entry_bytes)?;
        let body = outer.bytes(max_entry_bytes.checked_sub(4).ok_or(Error::LimitExceeded)?)?;
        outer.finish()?;
        let mut r = Reader::new(body, max_entry_bytes)?;
        check_prefix(&mut r, ENTRY_PREFIX)?;
        let kind = r.u8()?;
        check_epoch(&mut r)?;
        let context = read_context(&mut r, expected)?;
        match kind {
            1 => {
                if raw.len() > max_seal_entry_bytes(max_payment_bytes)? {
                    return Err(Error::LimitExceeded);
                }
                let payment = r.bytes(max_payment_bytes)?.to_vec();
                r.finish()?;
                check_payment_header(&payment, &context, 2)?;
                Ok(Self::Seal(Seal { context, payment }))
            }
            2 => {
                if raw.len() > max_resolve_entry_bytes(roster, max_payment_bytes)? {
                    return Err(Error::LimitExceeded);
                }
                let seal_id = r.fixed()?;
                let report_count = r.u32()? as usize;
                if report_count != roster.quorum() {
                    return Err(Error::InvalidCertificate);
                }
                let mut reports = Vec::with_capacity(report_count);
                for _ in 0..report_count {
                    let report = Report::decode(r.bytes(MAX_REPORT_BYTES)?, &context)?;
                    report.verify(&context, roster)?;
                    reports.push(report);
                }
                let candidate_count = r.u32()? as usize;
                if candidate_count
                    > roster
                        .quorum()
                        .checked_mul(MAX_INPUT_NULLIFIERS)
                        .ok_or(Error::LimitExceeded)?
                {
                    return Err(Error::LimitExceeded);
                }
                let max_certificate = Certificate::max_size(roster)?;
                let mut candidates = Vec::with_capacity(candidate_count);
                for _ in 0..candidate_count {
                    let id = r.fixed()?;
                    let payment = r.bytes(max_payment_bytes)?.to_vec();
                    check_payment_header(&payment, &context, 1)?;
                    let reserve = Certificate::decode(r.bytes(max_certificate)?, roster)?;
                    reserve.verify(&context, roster)?;
                    let candidate = Candidate {
                        id,
                        payment,
                        reserve,
                    };
                    candidate.check(&context)?;
                    candidates.push(candidate);
                }
                let selected_count = r.u32()? as usize;
                if selected_count > MAX_INPUT_NULLIFIERS {
                    return Err(Error::LimitExceeded);
                }
                let selected = r
                    .take(selected_count.checked_mul(32).ok_or(Error::LimitExceeded)?)?
                    .as_chunks::<32>()
                    .0
                    .to_vec();
                let disposition = r.u8()?.try_into()?;
                r.finish()?;
                let resolve = Resolve {
                    context,
                    seal_id,
                    reports,
                    candidates,
                    selected,
                    disposition,
                };
                resolve.check()?;
                Ok(Self::Resolve(resolve))
            }
            _ => Err(Error::Malformed),
        }
    }
}

fn check_order(ids: &[Id]) -> Result<()> {
    if ids.windows(2).any(|pair| pair[0] >= pair[1]) {
        Err(Error::Malformed)
    } else {
        Ok(())
    }
}

fn check_context(actual: &Context, expected: &Context) -> Result<()> {
    if actual.network != expected.network || actual.config != expected.config {
        Err(Error::WrongNetwork)
    } else if actual.profile != expected.profile {
        Err(Error::WrongProfile)
    } else {
        Ok(())
    }
}

fn put_context(out: &mut Vec<u8>, context: &Context) {
    out.extend_from_slice(&context.network);
    out.extend_from_slice(&context.config);
    out.extend_from_slice(&context.profile);
}

fn read_context(r: &mut Reader<'_>, expected: &Context) -> Result<Context> {
    let context = Context {
        network: r.fixed()?,
        config: r.fixed()?,
        profile: r.fixed()?,
    };
    check_context(&context, expected)?;
    Ok(context)
}

fn check_epoch(r: &mut Reader<'_>) -> Result<()> {
    if r.fixed::<16>()? != EPOCH {
        Err(Error::WrongEpoch)
    } else {
        Ok(())
    }
}

fn check_prefix(r: &mut Reader<'_>, prefix: &[u8]) -> Result<()> {
    if r.take(prefix.len())? != prefix {
        Err(Error::Malformed)
    } else {
        Ok(())
    }
}

fn entry_header(kind: u8, context: &Context) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(ENTRY_PREFIX);
    out.push(kind);
    out.extend_from_slice(&EPOCH);
    put_context(&mut out, context);
    out
}

/// Authenticate framing identities before passing a native body to its adapter.
/// The fee is parsed but its policy and all monetary facts remain external.
fn check_payment_header(payment: &[u8], context: &Context, expected_kind: u8) -> Result<()> {
    let header = payment.get(..HEADER_SIZE).ok_or(Error::Malformed)?;
    let mut r = Reader::new(header, HEADER_SIZE)?;
    if r.u16()? != 0 {
        return Err(Error::Malformed);
    }
    read_context(&mut r, context)?;
    if r.u64()? != 0 {
        return Err(Error::WrongEpoch);
    }
    r.u64()?; // Fixed monetary fee is checked by native/application validation.
    if r.u8()? != expected_kind {
        return Err(Error::Malformed);
    }
    r.finish()
}

fn put_count(out: &mut Vec<u8>, count: usize) -> Result<()> {
    out.extend_from_slice(
        &u32::try_from(count)
            .map_err(|_| Error::LimitExceeded)?
            .to_le_bytes(),
    );
    Ok(())
}

fn frame(body: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    put_bytes(&mut out, body)?;
    Ok(out)
}

fn domain_id(prefix: &[u8], body: &[u8]) -> Id {
    let mut hasher = Sha256::new();
    hasher.update(prefix);
    hasher.update(body);
    hasher.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::certificate::Vote;
    use ed25519_dalek::{Signer, SigningKey};

    // Disposable public framing fixtures. These never authorize native money.
    fn setup(n: u8) -> (Context, Vec<SigningKey>, Roster) {
        let keys = (1..=n)
            .map(|i| SigningKey::from_bytes(&[i; 32]))
            .collect::<Vec<_>>();
        let roster = Roster::from_keys(
            &keys
                .iter()
                .map(|k| k.verifying_key().to_bytes())
                .collect::<Vec<_>>(),
        )
        .unwrap();
        (
            Context {
                network: [91; 32],
                config: [92; 32],
                profile: [93; 32],
            },
            keys,
            roster,
        )
    }

    fn payment(context: &Context, kind: u8, salt: u8, bytes: usize) -> Vec<u8> {
        let mut raw = context.header(7).to_vec();
        raw[HEADER_SIZE - 1] = kind;
        raw.resize(bytes, salt);
        raw
    }

    fn candidate(
        context: &Context,
        keys: &[SigningKey],
        roster: &Roster,
        salt: u8,
        bytes: usize,
    ) -> Candidate {
        let payment = payment(context, 1, salt, bytes);
        let id = hash("TX-ID", &[&payment]).unwrap();
        let votes = keys
            .iter()
            .enumerate()
            .map(|(signer, key)| Vote {
                phase: Phase::Reserve,
                tx: id,
                signer: signer as u32,
                signature: key.sign(&context.statement(Phase::Reserve, id)).to_bytes(),
            })
            .collect::<Vec<_>>();
        let reserve = Certificate::collect(context, roster, Phase::Reserve, id, &votes).unwrap();
        Candidate {
            id,
            payment,
            reserve,
        }
    }

    fn sign(report: &mut Report, keys: &[SigningKey]) {
        report.signature = keys[report.signer as usize]
            .sign(&report.statement().unwrap())
            .to_bytes();
    }

    fn fixture(n: u8) -> (Vec<SigningKey>, Roster, Seal, Resolve) {
        let (context, keys, roster) = setup(n);
        let seal = Seal {
            context,
            payment: payment(&context, 2, 200, 160),
        };
        let seal_id = seal.id().unwrap();
        let mut candidates = (0..MAX_INPUT_NULLIFIERS * roster.quorum())
            .map(|i| candidate(&context, &keys, &roster, i as u8, 160))
            .collect::<Vec<_>>();
        candidates.sort_by_key(|c| c.id);
        let reports = (0..roster.quorum())
            .map(|i| {
                let mut report = Report {
                    context,
                    seal_id,
                    seal_height: 1,
                    scope: vec![[10; 32], [11; 32], [12; 32]],
                    signer: i as u32,
                    candidates: candidates[3 * i..3 * i + 3].iter().map(|c| c.id).collect(),
                    signature: [0; 64],
                };
                sign(&mut report, &keys);
                report
            })
            .collect();
        let selected = candidates[..3].iter().map(|c| c.id).collect();
        let resolve = Resolve {
            context,
            seal_id,
            reports,
            candidates,
            selected,
            disposition: Disposition::OrdinarySelected,
        };
        (keys, roster, seal, resolve)
    }

    fn decode(raw: &[u8], context: &Context, roster: &Roster) -> Result<Control> {
        Control::decode_entry(
            raw,
            context,
            roster,
            160,
            max_resolve_entry_bytes(roster, 160).unwrap(),
        )
    }

    fn report_offset() -> usize {
        4 + ENTRY_PREFIX.len() + 1 + 16 + 96 + 32 + 4 + 4
    }

    /// Construct adversarial envelopes without the production encoder's checks.
    fn malformed_entry(resolve: &Resolve) -> Vec<u8> {
        let mut body = entry_header(2, &resolve.context);
        body.extend_from_slice(&resolve.seal_id);
        put_count(&mut body, resolve.reports.len()).unwrap();
        for report in &resolve.reports {
            put_bytes(&mut body, &report.encode().unwrap()).unwrap();
        }
        put_count(&mut body, resolve.candidates.len()).unwrap();
        for candidate in &resolve.candidates {
            body.extend_from_slice(&candidate.id);
            put_bytes(&mut body, &candidate.payment).unwrap();
            put_bytes(&mut body, &candidate.reserve.encode().unwrap()).unwrap();
        }
        put_count(&mut body, resolve.selected.len()).unwrap();
        for selected in &resolve.selected {
            body.extend_from_slice(selected);
        }
        body.push(resolve.disposition as u8);
        frame(&body).unwrap()
    }

    fn assert_resolve_refused(resolve: &Resolve, roster: &Roster) {
        assert!(resolve.encode_entry().is_err());
        assert!(decode(&malformed_entry(resolve), &resolve.context, roster).is_err());
    }

    #[test]
    fn n4_n9_exact_maxima_roundtrip_and_domain_ids() {
        for n in [4, 9] {
            let (_, roster, seal, resolve) = fixture(n);
            let seal_raw = seal.encode_entry().unwrap();
            let resolve_raw = resolve.encode_entry().unwrap();
            assert_eq!(seal_raw.len(), max_seal_entry_bytes(160).unwrap());
            assert_eq!(
                resolve_raw.len(),
                max_resolve_entry_bytes(&roster, 160).unwrap()
            );
            assert_eq!(
                decode(&seal_raw, &seal.context, &roster).unwrap(),
                Control::Seal(seal.clone())
            );
            assert_eq!(
                decode(&resolve_raw, &seal.context, &roster).unwrap(),
                Control::Resolve(resolve.clone())
            );
            assert_eq!(
                seal.id().unwrap(),
                domain_id(SEAL_ID_PREFIX, &seal_raw[4..])
            );
            assert_eq!(
                resolve.id().unwrap(),
                domain_id(RESOLVE_ID_PREFIX, &resolve_raw[4..])
            );
            assert_ne!(seal.id().unwrap(), hash("TX-ID", &[&seal.payment]).unwrap());
            assert_ne!(
                domain_id(SEAL_ID_PREFIX, &seal_raw[4..]),
                domain_id(RESOLVE_ID_PREFIX, &seal_raw[4..])
            );
            for report in &resolve.reports {
                let raw = report.encode().unwrap();
                assert_eq!(raw.len(), max_report_bytes());
                let parsed = Report::decode(&raw, &seal.context).unwrap();
                parsed.verify(&seal.context, &roster).unwrap();
                assert_eq!(&parsed, report);
            }
        }
        assert_eq!(max_seal_entry_bytes(usize::MAX), Err(Error::LimitExceeded));
        let (_, _, roster) = setup(4);
        assert_eq!(
            max_resolve_entry_bytes(&roster, usize::MAX),
            Err(Error::LimitExceeded)
        );
    }

    #[test]
    fn empty_reports_and_every_disposition_are_framed() {
        let (keys, roster, seal, mut resolve) = fixture(4);
        resolve.candidates.clear();
        for report in &mut resolve.reports {
            report.candidates.clear();
            report.scope.truncate(1);
            sign(report, &keys);
            assert_eq!(report.encode().unwrap().len(), MIN_REPORT_BYTES);
        }
        for disposition in [
            Disposition::RecoverySelected,
            Disposition::AlreadyConsumed,
            Disposition::Superseded,
        ] {
            resolve.disposition = disposition;
            resolve.selected = if disposition == Disposition::RecoverySelected {
                vec![hash("TX-ID", &[&seal.payment]).unwrap()]
            } else {
                Vec::new()
            };
            assert_eq!(
                decode(&resolve.encode_entry().unwrap(), &seal.context, &roster).unwrap(),
                Control::Resolve(resolve.clone())
            );
        }
        resolve.disposition = Disposition::OrdinarySelected;
        assert_resolve_refused(&resolve, &roster);
        resolve.disposition = Disposition::RecoverySelected;
        assert_resolve_refused(&resolve, &roster);
    }

    #[test]
    fn bad_context_epoch_version_type_and_trailing_bytes_refuse() {
        let (_, roster, seal, resolve) = fixture(4);
        let raw = seal.encode_entry().unwrap();
        for field in [0, 1, 2] {
            let mut expected = seal.context;
            match field {
                0 => expected.network[0] ^= 1,
                1 => expected.config[0] ^= 1,
                _ => expected.profile[0] ^= 1,
            }
            assert!(decode(&raw, &expected, &roster).is_err());
            assert!(decode(&resolve.encode_entry().unwrap(), &expected, &roster).is_err());
        }
        for offset in [
            4,
            4 + ENTRY_PREFIX.len() - 2,
            4 + ENTRY_PREFIX.len(),
            4 + ENTRY_PREFIX.len() + 1,
        ] {
            let mut bad = raw.clone();
            bad[offset] ^= 128;
            assert!(decode(&bad, &seal.context, &roster).is_err());
        }
        let mut bad = raw.clone();
        bad.push(0);
        assert!(decode(&bad, &seal.context, &roster).is_err());
        let length = (bad.len() - 4) as u32;
        bad[..4].copy_from_slice(&length.to_le_bytes());
        assert!(decode(&bad, &seal.context, &roster).is_err());
        assert!(decode(&raw[..raw.len() - 1], &seal.context, &roster).is_err());
        assert!(Control::decode_entry(&raw, &seal.context, &roster, 159, raw.len()).is_err());
        assert!(Control::decode_entry(&raw, &seal.context, &roster, 160, raw.len() - 1).is_err());
        let ordinary = Seal {
            context: seal.context,
            payment: payment(&seal.context, 1, 1, 160),
        };
        assert!(ordinary.encode_entry().is_err());
        let mut native_epoch = seal.clone();
        native_epoch.payment[98] = 1;
        assert_eq!(native_epoch.encode_entry(), Err(Error::WrongEpoch));
        for native_offset in [0, 2, 34, 66, 98, HEADER_SIZE - 1] {
            let mut bad = raw.clone();
            bad[139 + native_offset] ^= 1;
            assert!(decode(&bad, &seal.context, &roster).is_err());
        }
    }

    #[test]
    fn malformed_report_completeness_scope_count_signature_and_context_refuse() {
        let (_, roster, seal, resolve) = fixture(4);
        let report = &resolve.reports[0];
        let raw = report.encode().unwrap();
        let count_offset = REPORT_PREFIX.len() + 96 + 16 + 32 + 8 + 1 + 96 + 4 + 1;
        for offset in [
            0,
            REPORT_PREFIX.len() - 2,
            REPORT_PREFIX.len() + 96,
            count_offset - 1,
            count_offset,
        ] {
            let mut bad = raw.clone();
            bad[offset] = 4;
            assert!(Report::decode(&bad, &seal.context).is_err());
        }
        let mut bad = raw.clone();
        bad.push(0);
        assert!(Report::decode(&bad, &seal.context).is_err());
        let mut bad_report = report.clone();
        bad_report.signature[0] ^= 1;
        assert_eq!(
            bad_report.verify(&seal.context, &roster),
            Err(Error::InvalidCertificate)
        );
        bad_report = report.clone();
        bad_report.signer = roster.len() as u32;
        assert_eq!(
            bad_report.verify(&seal.context, &roster),
            Err(Error::InvalidCertificate)
        );
        bad_report = report.clone();
        bad_report.scope.swap(0, 1);
        assert!(bad_report.encode().is_err());
        bad_report = report.clone();
        bad_report.candidates.swap(0, 1);
        assert!(bad_report.encode().is_err());
        bad_report = report.clone();
        bad_report.candidates[1] = bad_report.candidates[0];
        assert!(bad_report.encode().is_err());
        let mut foreign = seal.context;
        foreign.config[0] ^= 1;
        assert_eq!(report.verify(&foreign, &roster), Err(Error::WrongNetwork));
        assert!(Report::decode(&raw, &foreign).is_err());
    }

    #[test]
    fn quorum_signer_order_and_report_substitution_refuse() {
        for n in [4, 9] {
            let (keys, roster, seal, resolve) = fixture(n);
            let raw = resolve.encode_entry().unwrap();
            let count_offset = report_offset() - 8;
            for count in [roster.quorum() - 1, roster.quorum() + 1] {
                let mut bad = raw.clone();
                bad[count_offset..count_offset + 4].copy_from_slice(&(count as u32).to_le_bytes());
                assert!(decode(&bad, &seal.context, &roster).is_err());
            }
            let mut bad = resolve.clone();
            bad.reports.swap(0, 1);
            assert_resolve_refused(&bad, &roster);
            bad = resolve.clone();
            bad.reports[1] = bad.reports[0].clone();
            assert_resolve_refused(&bad, &roster);
            for field in [0, 1, 2] {
                let mut bad_raw = raw.clone();
                let offset = match field {
                    0 => REPORT_PREFIX.len() + 96 + 16,
                    1 => REPORT_PREFIX.len() + 96 + 16 + 32,
                    _ => REPORT_PREFIX.len() + 96 + 16 + 32 + 8,
                };
                bad_raw[report_offset() + offset] ^= 1;
                assert!(decode(&bad_raw, &seal.context, &roster).is_err());
            }
            // A valid signature still cannot substitute another Seal or scope.
            let mut bad = resolve.clone();
            bad.reports[0].seal_id[0] ^= 1;
            sign(&mut bad.reports[0], &keys);
            assert_resolve_refused(&bad, &roster);
            bad = resolve.clone();
            bad.reports[0].seal_height += 1;
            sign(&mut bad.reports[0], &keys);
            assert_resolve_refused(&bad, &roster);
            bad = resolve.clone();
            bad.reports[0].scope[0][0] ^= 1;
            sign(&mut bad.reports[0], &keys);
            assert_resolve_refused(&bad, &roster);
            let mut bad_raw = raw.clone();
            let signer_offset = report_offset() + REPORT_PREFIX.len() + 96 + 16 + 32 + 8 + 64;
            bad_raw[signer_offset..signer_offset + 4]
                .copy_from_slice(&(roster.len() as u32).to_le_bytes());
            assert!(decode(&bad_raw, &seal.context, &roster).is_err());
        }
    }

    #[test]
    fn candidate_table_missing_unreferenced_order_substitution_and_rc_refuse() {
        let (keys, roster, seal, resolve) = fixture(4);
        let mut bad = resolve.clone();
        bad.candidates.pop();
        assert_resolve_refused(&bad, &roster);
        bad = resolve.clone();
        bad.reports[0].candidates.pop();
        sign(&mut bad.reports[0], &keys);
        assert_resolve_refused(&bad, &roster);
        bad = resolve.clone();
        bad.candidates.swap(0, 1);
        assert_resolve_refused(&bad, &roster);
        bad = resolve.clone();
        bad.candidates[1] = bad.candidates[0].clone();
        assert_resolve_refused(&bad, &roster);
        bad = resolve.clone();
        bad.candidates[0].payment[159] ^= 1;
        assert_resolve_refused(&bad, &roster);
        bad = resolve.clone();
        bad.candidates[0].reserve = bad.candidates[1].reserve.clone();
        assert_resolve_refused(&bad, &roster);
        bad = resolve.clone();
        bad.selected.swap(0, 1);
        assert_resolve_refused(&bad, &roster);
        bad = resolve.clone();
        bad.selected[0] = [0; 32];
        assert_resolve_refused(&bad, &roster);
        let raw = resolve.encode_entry().unwrap();
        let table_count_offset = report_offset() - 4 + roster.quorum() * (4 + MAX_REPORT_BYTES);
        let table_offset = table_count_offset + 4;
        let rc_offset = table_offset + 32 + 4 + 160 + 4;
        for offset in [
            table_offset,
            table_offset + 32 + 4 + 159,
            rc_offset,
            rc_offset + 33 + 4 + 1 + 4,
        ] {
            let mut bad_raw = raw.clone();
            bad_raw[offset] ^= 1;
            assert!(decode(&bad_raw, &seal.context, &roster).is_err());
        }
        let mut bad_raw = raw.clone();
        bad_raw[table_count_offset..table_count_offset + 4]
            .copy_from_slice(&((2 * roster.quorum() + 1) as u32).to_le_bytes());
        assert!(decode(&bad_raw, &seal.context, &roster).is_err());
        let mut bad_raw = raw.clone();
        *bad_raw.last_mut().unwrap() = 0;
        assert!(decode(&bad_raw, &seal.context, &roster).is_err());
        let mut bad_raw = raw.clone();
        let selected_count_offset = raw.len() - 1 - 64 - 4;
        bad_raw[selected_count_offset..selected_count_offset + 4]
            .copy_from_slice(&3_u32.to_le_bytes());
        assert!(decode(&bad_raw, &seal.context, &roster).is_err());
    }

    #[test]
    fn foreign_keys_and_old_phase_signatures_have_no_report_authority() {
        let (keys, roster, seal, resolve) = fixture(4);
        let mut report = resolve.reports[0].clone();
        report.signature = SigningKey::from_bytes(&[240; 32])
            .sign(&report.statement().unwrap())
            .to_bytes();
        assert_eq!(
            report.verify(&seal.context, &roster),
            Err(Error::InvalidCertificate)
        );
        report.signature = keys[0]
            .sign(&seal.context.statement(Phase::Recover, seal.id().unwrap()))
            .to_bytes();
        assert_eq!(
            report.verify(&seal.context, &roster),
            Err(Error::InvalidCertificate)
        );

        let mut foreign_context = seal.context;
        foreign_context.network[0] ^= 1;
        let id = resolve.candidates[0].id;
        let votes = keys
            .iter()
            .enumerate()
            .map(|(signer, key)| Vote {
                phase: Phase::Reserve,
                tx: id,
                signer: signer as u32,
                signature: key
                    .sign(&foreign_context.statement(Phase::Reserve, id))
                    .to_bytes(),
            })
            .collect::<Vec<_>>();
        let mut bad = resolve.clone();
        bad.candidates[0].reserve =
            Certificate::collect(&foreign_context, &roster, Phase::Reserve, id, &votes).unwrap();
        assert!(decode(&bad.encode_entry().unwrap(), &seal.context, &roster).is_err());
    }
}
