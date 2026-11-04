//! Authenticated S12 publication-prefix DATA for the opt-in S13 migration layer.
//!
//! This classifier creates no writer, currentness claim, or migration permit.
//! A later successor verifier must bind the independently retained starting
//! floors, the survivor's durable barrier, and the complete frozen obligations.
//! In particular, B PREPARED never reveals the absent A's decision.
use super::pndr_publication::{
    self as wire, Error, Id, NativeBinding, Pair, Record, Result, Statement,
};

const MAX_RECORDS: usize = 5;
const RECORD_BYTES_V1: usize = 243;

/// A publication-ledger position independently retained before this prefix.
/// This is not `Statement.expected`, which encodes a different P3 position.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TerminalFloor {
    pub revision: u64,
    pub cut: Id,
}
impl TerminalFloor {
    /// Use only for an actual publication ledger's original genesis position.
    pub fn genesis(pair: &Pair) -> Result<Self> {
        Ok(Self {
            revision: 0,
            cut: pair.identity()?,
        })
    }
    fn valid(self, pair: Id) -> bool {
        self.cut != [0; 32] && (self.revision != 0 || self.cut == pair)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TerminalPhase {
    PreparedA,
    PreparedBoth,
    CommitDecided,
    CommitResolved,
    CommitSettled,
    AbortDecided,
    AbortResolved,
    AbortSettled,
}

/// Exact authenticated records in protocol order, without a currentness token.
pub struct TerminalPrefix {
    statement: Statement,
    records: Vec<Record>,
    phase: TerminalPhase,
    starting_floors: [TerminalFloor; 2],
    ending_floors: [TerminalFloor; 2],
}
impl TerminalPrefix {
    /// Verify a complete prefix beginning with A PREPARED. Unknown/missing
    /// records cannot be skipped. ABORT may occur before or after B PREPARED.
    /// Every first local record must extend the supplied independent floor.
    pub fn verify(
        pair: &Pair,
        statement: Statement,
        floors: [TerminalFloor; 2],
        raw: &[&[u8]],
    ) -> Result<Self> {
        let pair_id = pair.identity()?;
        statement.encode()?;
        if statement.pair != pair_id || floors.iter().any(|f| !f.valid(pair_id)) {
            return Err(Error::Context);
        }
        if raw.is_empty() || raw.len() > MAX_RECORDS {
            return Err(Error::Bounds);
        }
        let mut records = Vec::with_capacity(raw.len());
        let mut ending_floors = floors;
        for bytes in raw {
            if bytes.len() != RECORD_BYTES_V1 {
                return Err(Error::Encoding);
            }
            let record = Record::parse(bytes, pair)?;
            let f = record.fields();
            record.matches(&statement, f.phase)?;
            let floor = &mut ending_floors[f.domain as usize];
            if floor.revision.checked_add(1) != Some(f.revision) || floor.cut != f.previous {
                return Err(Error::Conflict);
            }
            *floor = TerminalFloor {
                revision: f.revision,
                cut: record.identity(),
            };
            records.push(record);
        }
        let phases: Vec<u8> = records.iter().map(|r| r.fields().phase).collect();
        let phase = match phases.as_slice() {
            [wire::PREPARED_A] => TerminalPhase::PreparedA,
            [wire::PREPARED_A, wire::PREPARED_B] => TerminalPhase::PreparedBoth,
            [wire::PREPARED_A, wire::PREPARED_B, wire::COMMIT] => TerminalPhase::CommitDecided,
            [
                wire::PREPARED_A,
                wire::PREPARED_B,
                wire::COMMIT,
                wire::RESOLVED_COMMIT,
            ] => TerminalPhase::CommitResolved,
            [
                wire::PREPARED_A,
                wire::PREPARED_B,
                wire::COMMIT,
                wire::RESOLVED_COMMIT,
                wire::SETTLED_COMMIT,
            ] => TerminalPhase::CommitSettled,
            [wire::PREPARED_A, wire::ABORT] | [wire::PREPARED_A, wire::PREPARED_B, wire::ABORT] => {
                TerminalPhase::AbortDecided
            }
            [wire::PREPARED_A, wire::ABORT, wire::RESOLVED_ABORT]
            | [
                wire::PREPARED_A,
                wire::PREPARED_B,
                wire::ABORT,
                wire::RESOLVED_ABORT,
            ] => TerminalPhase::AbortResolved,
            [
                wire::PREPARED_A,
                wire::ABORT,
                wire::RESOLVED_ABORT,
                wire::SETTLED_ABORT,
            ]
            | [
                wire::PREPARED_A,
                wire::PREPARED_B,
                wire::ABORT,
                wire::RESOLVED_ABORT,
                wire::SETTLED_ABORT,
            ] => TerminalPhase::AbortSettled,
            _ => return Err(Error::Conflict),
        };
        for (i, record) in records.iter().enumerate().skip(1) {
            // ABORT always links A PREPARED, even when B already prepared.
            let peer = if record.fields().phase == wire::ABORT {
                records[0].identity()
            } else {
                records[i - 1].identity()
            };
            if record.fields().peer_record != peer {
                return Err(Error::Conflict);
            }
        }
        Ok(Self {
            statement,
            records,
            phase,
            starting_floors: floors,
            ending_floors,
        })
    }
    pub fn statement(&self) -> &Statement {
        &self.statement
    }
    pub fn records(&self) -> &[Record] {
        &self.records
    }
    pub fn phase(&self) -> TerminalPhase {
        self.phase
    }
    pub fn starting_floors(&self) -> [TerminalFloor; 2] {
        self.starting_floors
    }
    pub fn ending_floors(&self) -> [TerminalFloor; 2] {
        self.ending_floors
    }
    /// Historical selected-effect DATA only after an authentic A COMMIT.
    /// FENCE commits retain the same native head. This does not establish
    /// native validity, current protection, a completed settlement, or a writer.
    pub fn committed_native(&self) -> Option<&NativeBinding> {
        match self.phase {
            TerminalPhase::CommitDecided
            | TerminalPhase::CommitResolved
            | TerminalPhase::CommitSettled => Some(&self.statement.native),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn fixture() -> (Pair, Statement, [SigningKey; 2]) {
        let keys = [
            SigningKey::from_bytes(&[11; 32]),
            SigningKey::from_bytes(&[12; 32]),
        ];
        let pair = Pair {
            capacity: wire::Capacity::S28LocalV1,
            original: [13; 160],
            domains: std::array::from_fn(|i| wire::Domain {
                service: [i as u8 + 21; 32],
                key: keys[i].verifying_key().to_bytes(),
                enrollment: [i as u8 + 31; 32],
            }),
        };
        let intents = [[41; wire::MEMBER_BYTES], [42; wire::MEMBER_BYTES]];
        let statement = Statement {
            capacity: wire::Capacity::S28LocalV1,
            pair: pair.identity().unwrap(),
            request: [51; 32],
            kind: wire::PUBLISH,
            generation: 1,
            session: [52; 32],
            native: NativeBinding {
                parent: [53; 32],
                head: [54; 32],
                private_manifest: [55; 32],
                public_record: [56; 32],
                command: [57; 32],
                command_kind: 1,
                archive_digest: [58; 32],
                archive_length: 123,
            },
            intents,
            closure: std::array::from_fn(|i| wire::Closure {
                root: [i as u8 + 61; wire::MEMBER_BYTES],
                members: vec![[i as u8 + 61; wire::MEMBER_BYTES], intents[i]],
                sets: vec![[i as u8 + 71; 64]],
            }),
            expected: [[0; 112]; 2],
            next_session: [0; 32],
            next_grants: [[0; 32]; 2],
        };
        (pair, statement, keys)
    }
    fn sign(f: &wire::RecordFields, key: &SigningKey) -> Vec<u8> {
        let mut body = f.body().unwrap();
        let signature = key.sign(&wire::signature_message(&body));
        body.extend(signature.to_bytes());
        body
    }
    fn records(
        pair: &Pair,
        s: &Statement,
        keys: &[SigningKey; 2],
        phases: &[u8],
        floors: [TerminalFloor; 2],
    ) -> Vec<Vec<u8>> {
        let mut positions = floors;
        let mut out: Vec<Vec<u8>> = Vec::new();
        for &phase in phases {
            let domain = usize::from(matches!(
                phase,
                wire::PREPARED_B | wire::RESOLVED_COMMIT | wire::RESOLVED_ABORT
            ));
            let peer_record = if phase == wire::PREPARED_A {
                [0; 32]
            } else if phase == wire::ABORT {
                wire::digest(&out[0])
            } else {
                wire::digest(out.last().unwrap())
            };
            let f = wire::RecordFields {
                pair: pair.identity().unwrap(),
                request: s.request,
                statement: s.identity().unwrap(),
                revision: positions[domain].revision + 1,
                previous: positions[domain].cut,
                peer_record,
                phase,
                domain: domain as u8,
            };
            let raw = sign(&f, &keys[domain]);
            positions[domain] = TerminalFloor {
                revision: f.revision,
                cut: wire::digest(&raw),
            };
            out.push(raw);
        }
        out
    }
    fn verify(
        pair: &Pair,
        s: &Statement,
        floors: [TerminalFloor; 2],
        raw: &[Vec<u8>],
    ) -> Result<TerminalPrefix> {
        TerminalPrefix::verify(
            pair,
            s.clone(),
            floors,
            &raw.iter().map(Vec::as_slice).collect::<Vec<_>>(),
        )
    }
    #[test]
    fn authentic_commit_prefixes_preserve_exact_bytes_and_unknown_preparation() {
        let (pair, s, keys) = fixture();
        let floors = [TerminalFloor::genesis(&pair).unwrap(); 2];
        let raw = records(
            &pair,
            &s,
            &keys,
            &[
                wire::PREPARED_A,
                wire::PREPARED_B,
                wire::COMMIT,
                wire::RESOLVED_COMMIT,
                wire::SETTLED_COMMIT,
            ],
            floors,
        );
        for (n, expected) in [
            TerminalPhase::PreparedA,
            TerminalPhase::PreparedBoth,
            TerminalPhase::CommitDecided,
            TerminalPhase::CommitResolved,
            TerminalPhase::CommitSettled,
        ]
        .into_iter()
        .enumerate()
        {
            let result = verify(&pair, &s, floors, &raw[..n + 1]).unwrap();
            assert_eq!(result.phase(), expected);
            assert!(result.statement() == &s);
            for (record, bytes) in result.records().iter().zip(&raw) {
                assert_eq!(record.bytes(), bytes);
            }
            assert_eq!(result.committed_native().is_some(), n >= 2);
        }
    }
    #[test]
    fn authentic_abort_before_and_after_b_preparation() {
        let (pair, s, keys) = fixture();
        let floors = [TerminalFloor::genesis(&pair).unwrap(); 2];
        for with_b in [false, true] {
            let mut phases = vec![wire::PREPARED_A];
            if with_b {
                phases.push(wire::PREPARED_B);
            }
            let start = phases.len();
            phases.extend([wire::ABORT, wire::RESOLVED_ABORT, wire::SETTLED_ABORT]);
            let raw = records(&pair, &s, &keys, &phases, floors);
            for (i, expected) in [
                TerminalPhase::AbortDecided,
                TerminalPhase::AbortResolved,
                TerminalPhase::AbortSettled,
            ]
            .into_iter()
            .enumerate()
            {
                let result = verify(&pair, &s, floors, &raw[..start + i + 1]).unwrap();
                assert_eq!(result.phase(), expected);
                assert!(result.committed_native().is_none());
            }
        }
    }
    #[test]
    fn independent_non_genesis_floors_are_required() {
        let (pair, s, keys) = fixture();
        let floors = [
            TerminalFloor {
                revision: 7,
                cut: [81; 32],
            },
            TerminalFloor {
                revision: 9,
                cut: [82; 32],
            },
        ];
        let raw = records(
            &pair,
            &s,
            &keys,
            &[
                wire::PREPARED_A,
                wire::PREPARED_B,
                wire::COMMIT,
                wire::RESOLVED_COMMIT,
            ],
            floors,
        );
        let result = verify(&pair, &s, floors, &raw).unwrap();
        assert_eq!(result.starting_floors(), floors);
        assert_eq!(result.ending_floors()[0].revision, 9);
        assert_eq!(result.ending_floors()[1].revision, 11);
        assert!(verify(&pair, &s, [TerminalFloor::genesis(&pair).unwrap(); 2], &raw).is_err());
    }
    #[test]
    fn mismatched_forked_corrupt_duplicated_cross_pair_and_incomplete_refuse() {
        let (pair, s, keys) = fixture();
        let floors = [TerminalFloor::genesis(&pair).unwrap(); 2];
        let raw = records(
            &pair,
            &s,
            &keys,
            &[
                wire::PREPARED_A,
                wire::PREPARED_B,
                wire::COMMIT,
                wire::RESOLVED_COMMIT,
                wire::SETTLED_COMMIT,
            ],
            floors,
        );
        let mut changed = s.clone();
        changed.request = [91; 32];
        assert!(verify(&pair, &changed, floors, &raw).is_err());
        let mut other = pair.clone();
        other.original[0] ^= 1;
        assert!(verify(&other, &s, floors, &raw).is_err());
        let mut corrupt = raw.clone();
        corrupt[2][242] ^= 1;
        assert!(verify(&pair, &s, floors, &corrupt).is_err());
        let mut wrong_signer = raw.clone();
        let fields = Record::parse(&raw[0], &pair).unwrap().fields().clone();
        wrong_signer[0] = sign(&fields, &keys[1]);
        assert!(verify(&pair, &s, floors, &wrong_signer[..1]).is_err());
        let mut duplicate = raw.clone();
        duplicate[1] = raw[0].clone();
        assert!(verify(&pair, &s, floors, &duplicate).is_err());
        let missing = vec![raw[0].clone(), raw[2].clone()];
        assert!(verify(&pair, &s, floors, &missing).is_err());
        assert!(verify(&pair, &s, floors, &raw[1..2]).is_err());
        assert!(verify(&pair, &s, floors, &[]).is_err());
        let mut excess = raw.clone();
        excess.push(raw[4].clone());
        assert!(verify(&pair, &s, floors, &excess).is_err());
        for (index, change_peer) in [(1, false), (2, true), (3, true), (4, false)] {
            let mut fork = raw.clone();
            let parsed = Record::parse(&fork[index], &pair).unwrap();
            let mut fields = parsed.fields().clone();
            if change_peer {
                fields.peer_record = [92; 32];
            } else {
                fields.previous = [93; 32];
            }
            fork[index] = sign(&fields, &keys[fields.domain as usize]);
            assert!(verify(&pair, &s, floors, &fork[..index + 1]).is_err());
        }
    }
    #[test]
    fn abort_after_b_links_a_preparation_and_never_the_b_record() {
        let (pair, s, keys) = fixture();
        let floors = [TerminalFloor::genesis(&pair).unwrap(); 2];
        let mut raw = records(
            &pair,
            &s,
            &keys,
            &[wire::PREPARED_A, wire::PREPARED_B, wire::ABORT],
            floors,
        );
        assert!(verify(&pair, &s, floors, &raw).is_ok());
        let mut fields = Record::parse(&raw[2], &pair).unwrap().fields().clone();
        fields.peer_record = wire::digest(&raw[1]);
        raw[2] = sign(&fields, &keys[0]);
        assert!(verify(&pair, &s, floors, &raw).is_err());
    }
}
