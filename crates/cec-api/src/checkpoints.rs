//! Current checkpoint DATA. Native files still require independent authentication.
use crate::{Code, Request, Result};
use bytes::Bytes;

pub const MEDIA_TYPE: &str = "application/vnd.cec.checkpoints.v1+octet-stream";
pub const MAX_BODY: usize = 64 * 1024 * 1024;
pub const MAX_BLOCK: usize = 48 * 1024 * 1024;
pub const MAX_COMMIT: usize = 4 * 1024 * 1024;
pub const HEADER_BYTES: usize = 32;
pub const RECORD_BYTES: usize = 120;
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
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    pub height: u64,
    pub block: Bytes,
    pub commit: Bytes,
    pub replay: Replay,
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

/// Exact current page admission, shared by serving and bounded serialization.
pub fn checked_page_len(current: usize, block: usize, commit: usize) -> Result<usize> {
    if block > MAX_BLOCK || commit > MAX_COMMIT {
        return Err(Code::Busy);
    }
    current
        .checked_add(RECORD_BYTES)
        .and_then(|n| n.checked_add(block))
        .and_then(|n| n.checked_add(commit))
        .filter(|n| *n <= MAX_BODY)
        .ok_or(Code::Busy)
}

pub fn encode(operation: Operation, response: Result<Page>) -> Result<Vec<u8>> {
    let (status, code, count, next, tip, size) = match &response {
        Err(code) => (1, *code as u16, 0, 0, 0, 32),
        Ok(page) => {
            validate_page(page, operation)?;
            let mut size = 32usize;
            for record in &page.checkpoints {
                size = checked_page_len(size, record.block.len(), record.commit.len())?;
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
            let replay = record.replay;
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
            replay: Replay {
                state_hash: prefix[16..48].try_into().unwrap(),
                root: prefix[48..80].try_into().unwrap(),
                tree_size: u64::from_be_bytes(prefix[80..88].try_into().unwrap()),
                engine_block_hash: prefix[88..120].try_into().unwrap(),
            },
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

/// Counts only fully decoded current responses, including application errors.
#[derive(Debug)]
pub struct Decoded {
    pub result: Result<Page>,
    pub body_bytes: usize,
}
pub fn decode_response(raw: Bytes, operation: Operation) -> Result<Decoded> {
    let body_bytes = raw.len();
    let result = decode(raw, operation)?;
    Ok(Decoded { result, body_bytes })
}
pub(crate) fn validate_response_headers(headers: &hyper::HeaderMap) -> Result<()> {
    let mut values = headers.get_all(hyper::header::CONTENT_TYPE).iter();
    let content = values
        .next()
        .ok_or(Code::Malformed)?
        .to_str()
        .map_err(|_| Code::Malformed)?;
    if values.next().is_some() || !content.trim().eq_ignore_ascii_case(MEDIA_TYPE) {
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
    Ok(())
}

#[cfg(test)]
#[path = "checkpoints_tests.rs"]
mod tests;
