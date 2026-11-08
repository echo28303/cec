//! Descriptor-pinned independent provider reader and offline evidence verifier.
use crate::{
    account_reader_wire as wire, account_view::ValidatedAccountView, account_view_wire,
    bounded_worker as process,
};
use std::{
    path::Path,
    time::{Duration, Instant},
};
pub use wire::{Endpoint, Evidence, Floor, Limits, Object, Outcome, ScopeReport};
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Encoding,
    Helper,
    Binding,
    Deadline,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ACCOUNT_READER_{self:?}")
    }
}
impl std::error::Error for Error {}
impl From<wire::Encoding> for Error {
    fn from(_: wire::Encoding) -> Self {
        Self::Encoding
    }
}
/// Opaque native authentication verdict. Reconstructed on every cache reopen.
pub struct AuthenticatedRead {
    report: wire::Report,
}
impl AuthenticatedRead {
    pub fn scopes(&self) -> &[ScopeReport] {
        &self.report.scopes
    }
    pub fn request_digest(&self) -> [u8; 32] {
        self.report.request_digest
    }
    pub fn evidence_digest(&self) -> [u8; 32] {
        self.report.evidence_digest
    }
}
pub struct PinnedReader {
    worker: process::PinnedSealWorker,
}
impl PinnedReader {
    pub fn pin(path: &Path, digest: [u8; 32]) -> Result<Self, Error> {
        Ok(Self {
            worker: process::PinnedSealWorker::pin(path, digest).map_err(|_| Error::Helper)?,
        })
    }
    /// Takes exact seed-free scope bytes from an already validated package.
    /// Caller supplies fresh random identity and independently approved mappings.
    pub fn request(
        view: &ValidatedAccountView,
        identity: [u8; 32],
        endpoints: Vec<Endpoint>,
        floors: Vec<Option<Floor>>,
        limits: Limits,
    ) -> Result<wire::Request, Error> {
        let scopes =
            account_view_wire::encode_scopes(view.read_scopes()).map_err(|_| Error::Encoding)?;
        let q = wire::Request {
            identity,
            scopes,
            endpoints,
            floors,
            limits,
        };
        wire::encode_request(&q)?;
        Ok(q)
    }
    fn call(
        &self,
        raw: &[u8],
        mode: &str,
        deadline: Instant,
        input: usize,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>, Error> {
        process::exchange(
            &self.worker,
            raw,
            deadline,
            process::Limits {
                input,
                output: wire::MAX_WIRE,
                diagnostic: 4096,
            },
            &[mode],
        )
        .map(|r| r.into_stdout())
        .map_err(|_| Error::Helper)
    }
    /// Explicit finite network budget (up to120s) clipped by enclosing poll/run.
    /// Pure S04 helpers retain their separate30-second limit.
    pub fn poll(
        &self,
        q: &wire::Request,
        enclosing_deadline: Instant,
    ) -> Result<(Evidence, AuthenticatedRead), Error> {
        let now = Instant::now();
        let left = enclosing_deadline
            .checked_duration_since(now)
            .ok_or(Error::Deadline)?;
        // Leave a bounded local verification interval after network evidence capture.
        if left <= Duration::from_secs(1) {
            return Err(Error::Deadline);
        }
        let request = wire::encode_request(q)?;
        let budget = Duration::from_millis(q.limits.milliseconds as u64).min(left);
        let deadline = now.checked_add(budget).ok_or(Error::Deadline)?;
        let raw = self.call(&request, "read", deadline, 65536)?;
        let e = wire::decode_evidence(&raw)?;
        let report = self.reverify(q, &e, enclosing_deadline)?;
        Ok((e, report))
    }
    /// Retained source evidence is rechecked by actual catalog/GET verifiers;
    /// unsigned cached reports never reconstruct this type.
    pub fn reverify(
        &self,
        q: &wire::Request,
        e: &Evidence,
        enclosing_deadline: Instant,
    ) -> Result<AuthenticatedRead, Error> {
        let raw = wire::encode_verify(q, e)?;
        let deadline = enclosing_deadline.min(Instant::now() + Duration::from_secs(30));
        if deadline <= Instant::now() {
            return Err(Error::Deadline);
        }
        let response = self.call(&raw, "verify", deadline, wire::MAX_WIRE)?;
        let report = wire::decode_report(&response)?;
        if report.request_digest != wire::request_digest(q)?
            || report.evidence_digest != wire::evidence_digest(e)?
        {
            return Err(Error::Binding);
        }
        Ok(AuthenticatedRead { report })
    }
}
