//! Exact legacy prefix bytes with bounded scratch and resumable hash work.
//!
//! This borrowed reader cannot outlive or mutate its canonical source. It does
//! not authenticate an archive, replace the state codec, or bound total query
//! work. The owning external decoder still validates the complete source.
use super::retained_blocks::HistoryRecords;
use super::{scheduler::BlockRecord, *};
use sha2::{Digest, Sha256};
use std::iter::Peekable;

pub(super) const PREFIX_STEP_ROWS: usize = 64;
#[derive(Clone, Copy)]
pub(super) enum PrefixKind {
    Credit { after_reward: bool },
    Reserve,
}

/// Exact bytes formerly concatenated by the two production origin consumers.
/// One row is fixed-size except the presence of one fixed-size allocation.
fn row_bytes(height: u64, b: &BlockRecord, pool: Id, through: u64, kind: PrefixKind) -> Vec<u8> {
    let mut row = Vec::with_capacity(256);
    row.extend(height.to_le_bytes());
    if !matches!(kind, PrefixKind::Credit { after_reward: true }) || height < through {
        row.extend(b.block);
    }
    row.extend(b.reward_atoms.to_le_bytes());
    row.extend(b.fee_atoms.to_le_bytes());
    row.extend(b.authority);
    row.push(u8::from(b.allocations.contains_key(&pool)));
    if let Some(a) = b.allocations.get(&pool) {
        row.extend(a.allocation_atoms.to_le_bytes());
        for u in [
            a.quote_backing,
            a.quote_supply,
            a.reserve_before,
            a.commission,
            a.minted,
            a.cost,
        ] {
            row.extend(u.encode());
        }
        row.extend(a.rate_carry.to_le_bytes());
    } else if matches!(kind, PrefixKind::Credit { .. }) {
        row.extend(0u64.to_le_bytes());
    }
    row
}

/// SHA256's length-framed last part requires its full length before hashing any
/// bytes. Count in bounded steps, then replay the same immutable borrowed range.
/// No serialized trusted flag or cross-generation cached identity is accepted.
pub(super) struct PrefixCursor<'a> {
    source: HistoryRecords<'a>,
    rows: Peekable<HistoryRecords<'a>>,
    pool: Id,
    through: u64,
    kind: PrefixKind,
    bytes: u64,
    counting: bool,
    complete: bool,
    tail_remaining: u64,
    hash: Sha256,
    scheduled: bool,
}
impl<'a> PrefixCursor<'a> {
    pub(super) fn new(
        source: HistoryRecords<'a>,
        pool: Id,
        through: u64,
        kind: PrefixKind,
        domain: &[u8],
        parts: &[&[u8]],
        tail_bytes: u64,
    ) -> Self {
        let mut hash = Sha256::new();
        hash.update((domain.len() as u64).to_le_bytes());
        hash.update(domain);
        for part in parts {
            hash.update((part.len() as u64).to_le_bytes());
            hash.update(part);
        }
        Self {
            rows: source.clone().peekable(),
            source,
            pool,
            through,
            kind,
            bytes: tail_bytes,
            counting: true,
            complete: false,
            tail_remaining: tail_bytes,
            hash,
            scheduled: false,
        }
    }
    pub(super) fn scheduled(mut self, scheduled: bool) -> Self {
        self.scheduled = scheduled;
        self
    }
    /// At most `budget` source rows are visited. `true` means rows are hashed;
    /// any declared tail must still be supplied before taking the final digest.
    pub(super) fn step(&mut self, budget: usize) -> Result<bool> {
        if budget == 0 || budget > PREFIX_STEP_ROWS {
            return Err(Reject::Bounds);
        }
        if self.complete {
            return Ok(true);
        }
        if self.scheduled {
            crate::history_work::checkpoint()?;
        }
        let mut exhausted = false;
        for _ in 0..budget {
            let Some(record) = self.rows.next() else {
                exhausted = true;
                break;
            };
            let (height, record) = record?;
            let row = row_bytes(height, &record, self.pool, self.through, self.kind);
            if self.counting {
                self.bytes = self
                    .bytes
                    .checked_add(row.len() as u64)
                    .ok_or(Reject::Bounds)?;
            } else {
                self.hash.update(&row);
            }
        }
        if exhausted {
            if self.counting {
                self.hash.update(self.bytes.to_le_bytes());
                self.rows = self.source.clone().peekable();
                self.counting = false;
            } else {
                self.complete = true;
            }
        }
        Ok(self.complete)
    }
    pub(super) fn tail(&mut self, bytes: &[u8]) -> Result<()> {
        if !self.complete {
            return Err(Reject::Context);
        }
        self.tail_remaining = self
            .tail_remaining
            .checked_sub(bytes.len() as u64)
            .ok_or(Reject::Bounds)?;
        self.hash.update(bytes);
        Ok(())
    }
    pub(super) fn finish(self) -> Result<Id> {
        if !self.complete || self.tail_remaining != 0 {
            return Err(Reject::Context);
        }
        Ok(self.hash.finalize().into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn records() -> BTreeMap<u64, BlockRecord> {
        (1..=129)
            .map(|height| {
                let allocations = if height % 3 == 0 {
                    BTreeMap::new()
                } else {
                    BTreeMap::from([(
                        [7; 32],
                        scheduler::PoolAccrual {
                            allocation_atoms: height * 100,
                            quote_backing: Units::new(height + 9).unwrap(),
                            quote_supply: Units::new(height + 8).unwrap(),
                            reserve_before: Units::new(height + 7).unwrap(),
                            commission: Units::new(height + 6).unwrap(),
                            minted: Units::new(height + 5).unwrap(),
                            cost: Units::new(height + 4).unwrap(),
                            rate_carry: height as u32,
                        },
                    )])
                };
                (
                    height,
                    BlockRecord {
                        seconds: height * 12,
                        nanos: 0,
                        block: [height as u8; 32],
                        evidence_hash: [1; 32],
                        reward_atoms: height * 20,
                        fee_atoms: height,
                        authority: [9; 32],
                        allocations,
                    },
                )
            })
            .collect()
    }
    // Independent retained pre-change serializer: detects order, absent-row,
    // terminal after-reward, framing, and generation-tail differences.
    fn legacy(
        records: &BTreeMap<u64, BlockRecord>,
        pool: Id,
        through: u64,
        kind: PrefixKind,
        tail: &[u8],
    ) -> Vec<u8> {
        let mut bytes = Vec::new();
        for (height, b) in records.range(..=through) {
            bytes.extend(height.to_le_bytes());
            match kind {
                PrefixKind::Credit { after_reward } if *height == through && after_reward => (),
                _ => bytes.extend(b.block),
            }
            bytes.extend(b.reward_atoms.to_le_bytes());
            bytes.extend(b.fee_atoms.to_le_bytes());
            bytes.extend(b.authority);
            if let Some(a) = b.allocations.get(&pool) {
                bytes.push(1);
                bytes.extend(a.allocation_atoms.to_le_bytes());
                bytes.extend(a.quote_backing.encode());
                bytes.extend(a.quote_supply.encode());
                bytes.extend(a.reserve_before.encode());
                bytes.extend(a.commission.encode());
                bytes.extend(a.minted.encode());
                bytes.extend(a.cost.encode());
                bytes.extend(a.rate_carry.to_le_bytes());
            } else {
                bytes.push(0);
                if matches!(kind, PrefixKind::Credit { .. }) {
                    bytes.extend(0u64.to_le_bytes());
                }
            }
        }
        bytes.extend(tail);
        bytes
    }
    #[test]
    fn exact_prefix_cursor_resumes_and_preserves_legacy_framing() {
        let records = records();
        for through in [0, 1, 3, 64, 65, 129] {
            for pool in [[7; 32], [8; 32]] {
                for kind in [
                    PrefixKind::Credit {
                        after_reward: false,
                    },
                    PrefixKind::Credit { after_reward: true },
                    PrefixKind::Reserve,
                ] {
                    let tail = match kind {
                        PrefixKind::Reserve => vec![23; 80],
                        _ => Vec::new(),
                    };
                    let bytes = legacy(&records, pool, through, kind, &tail);
                    let expected = digest(b"test-framing", &[&[5; 32], &bytes]);
                    for budget in [1, 3, PREFIX_STEP_ROWS] {
                        let mut c = PrefixCursor::new(
                            HistoryRecords::new(None, &records, 1, through),
                            pool,
                            through,
                            kind,
                            b"test-framing",
                            &[&[5; 32]],
                            tail.len() as u64,
                        );
                        while !c.step(budget).unwrap() {}
                        for chunk in tail.chunks(7) {
                            c.tail(chunk).unwrap();
                        }
                        assert_eq!(c.finish().unwrap(), expected);
                    }
                }
            }
        }
    }
    #[test]
    fn exact_prefix_cursor_rejects_bad_budget_and_incomplete_tail() {
        let records = records();
        let make = || {
            PrefixCursor::new(
                HistoryRecords::new(None, &records, 1, 129),
                [7; 32],
                129,
                PrefixKind::Reserve,
                b"test",
                &[],
                1,
            )
        };
        assert!(make().finish().is_err());
        let mut c = make();
        assert!(c.step(0).is_err());
        assert!(c.step(PREFIX_STEP_ROWS + 1).is_err());
        assert!(c.tail(&[0]).is_err());
        assert!(!c.step(1).unwrap());
        assert_eq!(c.rows.clone().count(), 128);
        while !c.step(1).unwrap() {}
        assert!(c.finish().is_err());
        let mut c = make();
        while !c.step(PREFIX_STEP_ROWS).unwrap() {}
        assert!(c.tail(&[0, 0]).is_err());
    }
}
