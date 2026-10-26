//! Consensus authenticated block time, never a local wall clock.
use crate::{Error, Id, Result};
use serde::{Deserialize, Serialize};
/// Largest canonical protobuf Timestamp second (9999-12-31T23:59:59Z).
pub const MAX_CONSENSUS_SECONDS: u64 = 253_402_300_799;
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(deny_unknown_fields)]
pub struct ConsensusTime {
    pub seconds: i64,
    pub nanos: u32,
}
impl ConsensusTime {
    pub fn validate(self) -> Result<Self> {
        if self.seconds < 0
            || self.seconds > MAX_CONSENSUS_SECONDS as i64
            || self.nanos >= 1_000_000_000
        {
            return Err(Error::Malformed);
        }
        Ok(self)
    }
    pub fn before_second(self, second: u64) -> bool {
        (self.seconds as u64, self.nanos) < (second, 0)
    }
    pub fn at_or_before_second(self, second: u64) -> bool {
        (self.seconds as u64, self.nanos) <= (second, 0)
    }
    pub fn encode(self) -> Result<[u8; 12]> {
        self.validate()?;
        let mut out = [0; 12];
        out[..8].copy_from_slice(&self.seconds.to_le_bytes());
        out[8..].copy_from_slice(&self.nanos.to_le_bytes());
        Ok(out)
    }
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BlockContext {
    pub height: u64,
    /// Authenticated consensus block identity when the engine has constructed it.
    pub engine_hash: Option<Id>,
    pub time: Option<ConsensusTime>,
}
impl BlockContext {
    pub fn legacy(height: u64) -> Self {
        Self {
            height,
            engine_hash: None,
            time: None,
        }
    }
}
