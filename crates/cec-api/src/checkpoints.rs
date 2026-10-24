//! Negotiated checkpoint DATA. Neither representation authenticates native files.
use crate::{Code, Request, Response, Result};
use bytes::Bytes;
use serde::Deserialize;
use serde_json::{Value, json};

pub const MEDIA_TYPE: &str = "application/vnd.cec.checkpoints.v1+octet-stream";
pub const ACCEPT: &str = "application/vnd.cec.checkpoints.v1+octet-stream, application/json;q=0.5";
pub const MAX_BODY: usize = 64 * 1024 * 1024;
pub const MAX_BLOCK: usize = 48 * 1024 * 1024;
pub const MAX_COMMIT: usize = 4 * 1024 * 1024;
const MAGIC: &[u8; 8] = b"CECCHK1\0";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operation {
    Get { height: u64 },
    Stream { from_height: u64, limit: u16 },
}
impl Operation {
    pub fn from_request(request: &Request) -> Option<Self> {
        match *request {
            Request::GetCheckpoint { height } => Some(Self::Get { height }),
            Request::StreamCheckpoints { from_height, limit } => {
                Some(Self::Stream { from_height, limit })
            }
            _ => None,
        }
    }
    pub fn validate(self) -> Result<()> {
        match self {
            Self::Get { height } if height > 0 => Ok(()),
            Self::Stream { from_height, limit } if from_height > 0 && (1..=16).contains(&limit) => {
                Ok(())
            }
            _ => Err(Code::Malformed),
        }
    }
    fn kind(self) -> u8 {
        match self {
            Self::Get { .. } => 1,
            Self::Stream { .. } => 2,
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Replay {
    pub state_hash: [u8; 32],
    pub root: [u8; 32],
    pub tree_size: u64,
    pub engine_block_hash: [u8; 32],
}
impl Replay {
    pub fn json(&self) -> Value {
        json!({"state_hash_hex":hex::encode(self.state_hash),"root_hex":hex::encode(self.root),"tree_size":self.tree_size,"engine_block_hash_hex":hex::encode(self.engine_block_hash)})
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    pub height: u64,
    pub block: Bytes,
    pub commit: Bytes,
    // Engine's public pre-replay JSON facade and legacy fixtures may omit this.
    // Binary encoding always requires the serving node's replay metadata.
    pub replay: Option<Replay>,
}
impl Checkpoint {
    pub fn into_json(self) -> Value {
        let mut value = json!({"height":self.height,"block_json_b64":crate::encode(&self.block),"commit_json_b64":crate::encode(&self.commit)});
        if let Some(replay) = self.replay {
            value["replay"] = replay.json();
        }
        value
    }
}
#[derive(Debug, PartialEq, Eq)]
pub struct Page {
    pub checkpoints: Vec<Checkpoint>,
    pub next_height: u64,
    pub tip_height: u64,
}
impl Page {
    pub fn get(checkpoint: Checkpoint) -> Self {
        Self {
            checkpoints: vec![checkpoint],
            next_height: 0,
            tip_height: 0,
        }
    }
    pub fn into_json(self, operation: Operation) -> Result<Value> {
        validate_page(&self, operation)?;
        Ok(match operation {
            Operation::Get { .. } => self
                .checkpoints
                .into_iter()
                .next()
                .ok_or(Code::Malformed)?
                .into_json(),
            Operation::Stream { .. } => {
                json!({"checkpoints":self.checkpoints.into_iter().map(Checkpoint::into_json).collect::<Vec<_>>(),"next_height":self.next_height,"tip_height":self.tip_height})
            }
        })
    }
}
fn validate_page(page: &Page, operation: Operation) -> Result<()> {
    operation.validate()?;
    match operation {
        Operation::Get { height } => {
            if page.checkpoints.len() != 1
                || page.checkpoints[0].height != height
                || page.next_height != 0
                || page.tip_height != 0
            {
                return Err(Code::Malformed);
            }
        }
        Operation::Stream { from_height, limit } => {
            if page.checkpoints.len() > usize::from(limit) {
                return Err(Code::Malformed);
            }
            let mut expected = from_height;
            for checkpoint in &page.checkpoints {
                if checkpoint.height != expected || checkpoint.height > page.tip_height {
                    return Err(Code::Malformed);
                }
                expected = expected.checked_add(1).ok_or(Code::Malformed)?;
            }
            if page.next_height != expected
                || (page.checkpoints.is_empty() && from_height <= page.tip_height)
            {
                return Err(Code::Malformed);
            }
        }
    }
    Ok(())
}

pub fn encode(operation: Operation, response: Result<Page>) -> Result<Vec<u8>> {
    let (status, code, count, next, tip, size) = match &response {
        Err(code) => (1, *code as u16, 0, 0, 0, 32),
        Ok(page) => {
            validate_page(page, operation)?;
            let mut size = 32usize;
            for record in &page.checkpoints {
                if record.replay.is_none() {
                    return Err(Code::Malformed);
                }
                size = size
                    .checked_add(120)
                    .and_then(|n| n.checked_add(record.block.len()))
                    .and_then(|n| n.checked_add(record.commit.len()))
                    .filter(|n| *n <= MAX_BODY)
                    .ok_or(Code::Busy)?;
            }
            (
                0,
                0,
                u16::try_from(page.checkpoints.len()).map_err(|_| Code::Malformed)?,
                page.next_height,
                page.tip_height,
                size,
            )
        }
    };
    let mut out = Vec::with_capacity(size);
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&[operation.kind(), status]);
    out.extend_from_slice(&count.to_be_bytes());
    out.extend_from_slice(&code.to_be_bytes());
    out.extend_from_slice(&[0; 2]);
    out.extend_from_slice(&next.to_be_bytes());
    out.extend_from_slice(&tip.to_be_bytes());
    if let Ok(page) = response {
        for record in page.checkpoints {
            let replay = record.replay.ok_or(Code::Malformed)?;
            out.extend_from_slice(&record.height.to_be_bytes());
            out.extend_from_slice(
                &u32::try_from(record.block.len())
                    .map_err(|_| Code::Malformed)?
                    .to_be_bytes(),
            );
            out.extend_from_slice(
                &u32::try_from(record.commit.len())
                    .map_err(|_| Code::Malformed)?
                    .to_be_bytes(),
            );
            out.extend_from_slice(&replay.state_hash);
            out.extend_from_slice(&replay.root);
            out.extend_from_slice(&replay.tree_size.to_be_bytes());
            out.extend_from_slice(&replay.engine_block_hash);
            out.extend_from_slice(&record.block);
            out.extend_from_slice(&record.commit);
        }
    }
    debug_assert_eq!(out.len(), size);
    Ok(out)
}

// Outer error is malformed representation; inner error is a decoded API Code.
pub fn decode(raw: Bytes, operation: Operation) -> Result<Result<Page>> {
    if raw.len() < 32
        || raw.len() > MAX_BODY
        || &raw[..8] != MAGIC
        || raw[8] != operation.kind()
        || raw[14..16] != [0; 2]
    {
        return Err(Code::Malformed);
    }
    let u16_at = |p| u16::from_be_bytes(raw[p..p + 2].try_into().unwrap());
    let u64_at = |p| u64::from_be_bytes(raw[p..p + 8].try_into().unwrap());
    let count = usize::from(u16_at(10));
    let code = u16_at(12);
    let next = u64_at(16);
    let tip = u64_at(24);
    if raw[9] == 1 {
        if count != 0 || next != 0 || tip != 0 || raw.len() != 32 {
            return Err(Code::Malformed);
        }
        return Ok(Err(Code::try_from(code)?));
    }
    operation.validate()?;
    if raw[9] != 0 || code != 0 || count > 16 || count > (raw.len() - 32) / 120 {
        return Err(Code::Malformed);
    }
    match operation {
        Operation::Get { .. } if count != 1 || next != 0 || tip != 0 => {
            return Err(Code::Malformed);
        }
        Operation::Stream { limit, .. } if count > usize::from(limit) => {
            return Err(Code::Malformed);
        }
        _ => {}
    }
    let mut checkpoints = Vec::with_capacity(count);
    let mut position = 32usize;
    for _ in 0..count {
        let end = position
            .checked_add(120)
            .filter(|n| *n <= raw.len())
            .ok_or(Code::Malformed)?;
        let prefix = &raw[position..end];
        let block_len = u32::from_be_bytes(prefix[8..12].try_into().unwrap()) as usize;
        let commit_len = u32::from_be_bytes(prefix[12..16].try_into().unwrap()) as usize;
        if block_len > MAX_BLOCK || commit_len > MAX_COMMIT {
            return Err(Code::Malformed);
        }
        let block_end = end
            .checked_add(block_len)
            .filter(|n| *n <= raw.len())
            .ok_or(Code::Malformed)?;
        let commit_end = block_end
            .checked_add(commit_len)
            .filter(|n| *n <= raw.len())
            .ok_or(Code::Malformed)?;
        checkpoints.push(Checkpoint {
            height: u64::from_be_bytes(prefix[..8].try_into().unwrap()),
            block: raw.slice(end..block_end),
            commit: raw.slice(block_end..commit_end),
            replay: Some(Replay {
                state_hash: prefix[16..48].try_into().unwrap(),
                root: prefix[48..80].try_into().unwrap(),
                tree_size: u64::from_be_bytes(prefix[80..88].try_into().unwrap()),
                engine_block_hash: prefix[88..120].try_into().unwrap(),
            }),
        });
        position = commit_end;
    }
    if position != raw.len() {
        return Err(Code::Malformed);
    }
    let page = Page {
        checkpoints,
        next_height: next,
        tip_height: tip,
    };
    validate_page(&page, operation)?;
    Ok(Ok(page))
}

#[derive(Deserialize)]
struct LegacyReplay {
    state_hash_hex: String,
    root_hex: String,
    tree_size: u64,
    engine_block_hash_hex: String,
}
#[derive(Deserialize)]
struct LegacyCheckpoint {
    height: u64,
    block_json_b64: String,
    commit_json_b64: String,
    replay: Option<LegacyReplay>,
}
#[derive(Deserialize)]
struct LegacyPage {
    checkpoints: Vec<LegacyCheckpoint>,
    next_height: u64,
    tip_height: u64,
}
fn from_legacy(record: LegacyCheckpoint) -> Result<Checkpoint> {
    Ok(Checkpoint {
        height: record.height,
        block: crate::decode(&record.block_json_b64, MAX_BLOCK)?.into(),
        commit: crate::decode(&record.commit_json_b64, MAX_COMMIT)?.into(),
        replay: record
            .replay
            .map(|r| {
                Ok(Replay {
                    state_hash: crate::id(&r.state_hash_hex)?,
                    root: crate::id(&r.root_hex)?,
                    tree_size: r.tree_size,
                    engine_block_hash: crate::id(&r.engine_block_hash_hex)?,
                })
            })
            .transpose()?,
    })
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Representation {
    Json,
    Binary,
}
#[derive(Debug)]
pub struct Decoded {
    pub result: Result<Page>,
    pub representation: Representation,
    pub binary_body_bytes: usize,
    pub legacy_data_json_bytes: usize,
}
#[derive(Debug)]
pub struct DecodeFailure {
    pub code: Code,
    /// Preserve legacy data observations made before malformed page refusal.
    pub legacy_data_json_bytes: usize,
}
pub type DecodeOutcome = std::result::Result<Decoded, DecodeFailure>;
/// Decode exactly one already bounded response according to validated headers.
pub fn decode_response(
    raw: Bytes,
    representation: Representation,
    operation: Operation,
    require_binary: bool,
) -> DecodeOutcome {
    let mut legacy_data_json_bytes = 0;
    let decoded = (|| -> Result<Decoded> {
        if raw.len() > MAX_BODY || (require_binary && representation != Representation::Binary) {
            return Err(Code::Malformed);
        }
        let result = match representation {
            Representation::Binary => decode(raw.clone(), operation)?,
            Representation::Json => {
                let response: Response =
                    serde_json::from_slice(&raw).map_err(|_| Code::Malformed)?;
                match (response.ok, response.code, response.data) {
                    (false, Some(code), None) => Err(code),
                    (true, None, Some(data)) => {
                        // Existing legacy metric: compact data JSON, never HTTP bytes.
                        legacy_data_json_bytes = serde_json::to_vec(&data)
                            .map_err(|_| Code::Malformed)?
                            .len();
                        let page = match operation {
                            Operation::Get { .. } => Page::get(from_legacy(
                                serde_json::from_value(data).map_err(|_| Code::Malformed)?,
                            )?),
                            Operation::Stream { .. } => {
                                let legacy: LegacyPage =
                                    serde_json::from_value(data).map_err(|_| Code::Malformed)?;
                                if legacy.checkpoints.len() > 16 {
                                    return Err(Code::Malformed);
                                }
                                Page {
                                    checkpoints: legacy
                                        .checkpoints
                                        .into_iter()
                                        .map(from_legacy)
                                        .collect::<Result<_>>()?,
                                    next_height: legacy.next_height,
                                    tip_height: legacy.tip_height,
                                }
                            }
                        };
                        validate_page(&page, operation)?;
                        Ok(page)
                    }
                    _ => return Err(Code::Malformed),
                }
            }
        };
        Ok(Decoded {
            result,
            representation,
            binary_body_bytes: if representation == Representation::Binary {
                raw.len()
            } else {
                0
            },
            legacy_data_json_bytes,
        })
    })();
    decoded.map_err(|code| DecodeFailure {
        code,
        legacy_data_json_bytes,
    })
}

pub(crate) fn response_representation(headers: &hyper::HeaderMap) -> Result<Representation> {
    let mut values = headers.get_all(hyper::header::CONTENT_TYPE).iter();
    let content = values
        .next()
        .ok_or(Code::Malformed)?
        .to_str()
        .map_err(|_| Code::Malformed)?;
    if values.next().is_some() {
        return Err(Code::Malformed);
    }
    for encoding in headers.get_all(hyper::header::CONTENT_ENCODING) {
        if !encoding
            .to_str()
            .map_err(|_| Code::Malformed)?
            .trim()
            .eq_ignore_ascii_case("identity")
        {
            return Err(Code::Malformed);
        }
    }
    let mut parts = content.split(';');
    let media = parts.next().unwrap().trim();
    if media.eq_ignore_ascii_case(MEDIA_TYPE) {
        if parts.next().is_some() {
            return Err(Code::Malformed);
        }
        return Ok(Representation::Binary);
    }
    if !media.eq_ignore_ascii_case("application/json") {
        return Err(Code::Malformed);
    }
    if let Some(parameter) = parts.next() {
        let (name, value) = parameter.trim().split_once('=').ok_or(Code::Malformed)?;
        if !name.trim().eq_ignore_ascii_case("charset")
            || !value.trim().eq_ignore_ascii_case("utf-8")
            || parts.next().is_some()
        {
            return Err(Code::Malformed);
        }
    }
    Ok(Representation::Json)
}
fn quality(value: &str) -> Option<u16> {
    let (whole, fraction) = value.split_once('.').unwrap_or((value, ""));
    if fraction.len() > 3 || !fraction.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let tail = if fraction.is_empty() {
        0
    } else {
        fraction.parse::<u16>().ok()? * 10u16.pow(3 - fraction.len() as u32)
    };
    match whole {
        "0" => Some(tail),
        "1" if tail == 0 => Some(1000),
        _ => None,
    }
}
/// Wildcards never opt in. Malformed/ambiguous binary preferences stay JSON.
pub(crate) fn negotiate(headers: &hyper::HeaderMap) -> Representation {
    let mut binary = None;
    let mut json_quality = None;
    for header in headers.get_all(hyper::header::ACCEPT) {
        let Ok(value) = header.to_str() else {
            return Representation::Json;
        };
        for item in value.split(',') {
            let mut parts = item.trim().split(';');
            let media = parts.next().unwrap().trim();
            if !media.eq_ignore_ascii_case(MEDIA_TYPE)
                && !media.eq_ignore_ascii_case("application/json")
            {
                continue;
            }
            let mut q = 1000;
            let mut seen = false;
            for parameter in parts {
                let Some((name, value)) = parameter.trim().split_once('=') else {
                    return Representation::Json;
                };
                if seen || !name.trim().eq_ignore_ascii_case("q") {
                    return Representation::Json;
                }
                let Some(parsed) = quality(value.trim()) else {
                    return Representation::Json;
                };
                q = parsed;
                seen = true;
            }
            let slot = if media.eq_ignore_ascii_case(MEDIA_TYPE) {
                &mut binary
            } else {
                &mut json_quality
            };
            if slot.replace(q).is_some() {
                return Representation::Json;
            }
        }
    }
    if binary.is_some_and(|q| q > 0 && q >= json_quality.unwrap_or(0)) {
        Representation::Binary
    } else {
        Representation::Json
    }
}

#[cfg(test)]
#[path = "checkpoints_tests.rs"]
mod tests;
