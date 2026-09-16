//! Optional public stage observations. These never participate in verification,
//! RNG selection, authorization, or payment encoding.
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
pub enum NativeBuildStage {
    Started,
    UnsignedStarted,
    UnsignedComplete,
    ProofStarted,
    ProofComplete,
    AuthorizationStarted,
    AuthorizationComplete,
    Complete,
}
impl NativeBuildStage {
    const ALL: [Self; 8] = [
        Self::Started,
        Self::UnsignedStarted,
        Self::UnsignedComplete,
        Self::ProofStarted,
        Self::ProofComplete,
        Self::AuthorizationStarted,
        Self::AuthorizationComplete,
        Self::Complete,
    ];
    pub fn name(self) -> &'static str {
        match self {
            Self::Started => "native_build_started",
            Self::UnsignedStarted => "native_unsigned_started",
            Self::UnsignedComplete => "native_unsigned_complete",
            Self::ProofStarted => "native_proof_started",
            Self::ProofComplete => "native_proof_complete",
            Self::AuthorizationStarted => "native_authorization_started",
            Self::AuthorizationComplete => "native_authorization_complete",
            Self::Complete => "native_build_complete",
        }
    }
}

/// One attempt, measured against a caller's in-process monotonic origin. The
/// observed API resets this recorder before starting; failed attempts retain all
/// reached stages. None means unreached, not zero duration. No private data is held.
#[derive(Clone, Debug)]
pub struct NativeBuildTimings {
    origin: Instant,
    offsets: [Option<Duration>; 8],
}
impl NativeBuildTimings {
    pub fn new(origin: Instant) -> Self {
        Self {
            origin,
            offsets: [None; 8],
        }
    }
    pub fn offset(&self, stage: NativeBuildStage) -> Option<Duration> {
        self.offsets[stage as usize]
    }
    pub fn stages(&self) -> impl Iterator<Item = (NativeBuildStage, Option<Duration>)> + '_ {
        NativeBuildStage::ALL
            .into_iter()
            .map(|stage| (stage, self.offset(stage)))
    }
    pub(crate) fn begin(&mut self) {
        self.offsets = [None; 8];
        self.mark(NativeBuildStage::Started);
    }
    pub(crate) fn mark(&mut self, stage: NativeBuildStage) {
        self.offsets[stage as usize] = Some(self.origin.elapsed());
    }
}

pub(crate) fn mark(timings: &mut Option<&mut NativeBuildTimings>, stage: NativeBuildStage) {
    if let Some(timings) = timings {
        timings.mark(stage);
    }
}
