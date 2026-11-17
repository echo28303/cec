//! Exact typed journal events. They are private storage bytes, never signed
//! transaction encoding. Native payments/certificates retain their exact bytes.
use crate::{
    StoreError,
    codec::{self, MAX_RECORD_BYTES},
};
use cec_core::{
    Id,
    block_context::ConsensusTime,
    certificate::AuthorityTag,
    wire::{Phase, Reader},
};
#[derive(Clone, PartialEq, Eq)]
pub(crate) enum Event {
    Initialize(Vec<u8>),
    RetainedSegment(crate::guard::SegmentSelection),
    B04LocalCapacity {
        supplement: Vec<u8>,
        candidate: Vec<u8>,
    },
    OperationalExtension {
        permit: Vec<u8>,
        additional_credit: u64,
        selection: Id,
        clock: Vec<u8>,
    },
    OperationalEffectLease {
        permit_identity: Id,
        selection: Id,
        clock: Vec<u8>,
    },
    Reserve(Vec<u8>),
    LearnReservation {
        payment: Vec<u8>,
        rc: Vec<u8>,
    },
    Publish {
        payment: Vec<u8>,
        rc: Vec<u8>,
    },
    ConditionalPublish {
        target: Vec<u8>,
        payment: Vec<u8>,
        rc: Vec<u8>,
        binding: cec_core::conditional::ConditionalBinding,
        authority: Option<AuthorityTag>,
    },
    FeeGroup(Vec<u8>),
    Receipt(Vec<u8>),
    Signed(Vec<u8>),
    Delivered(u64),
    FinancialSeal(Vec<u8>),
    FinancialReport(Vec<u8>),
    FinancialInstall(Vec<u8>),
    FinancialAck(Vec<u8>),
    FinancialRelease(Vec<u8>),
    FinancialObserveCompletion(Vec<u8>),
    FinancialHistoryImport(Vec<u8>),
    FinancialJoin(Vec<u8>),
    Continue {
        authority: AuthorityTag,
        phase: Phase,
        payment: Vec<u8>,
        rc: Vec<u8>,
    },
    ContinuationSigned {
        authority: AuthorityTag,
        vote: Vec<u8>,
    },
    Stage {
        height: u64,
        time: Option<ConsensusTime>,
        input_hash: Id,
        previous_hash: Id,
        state_hash: Id,
        root: Id,
        history: Id,
        tree_size: u64,
        engine_block_hash: Id,
        native_input: Option<cec_ledger::NativeBlockInput>,
        validator_update: Option<Vec<cec_ledger::staking::Power>>,
        entries: Vec<Vec<u8>>,
    },
    Activate {
        height: u64,
        input_hash: Id,
    },
    Halt {
        reason: u8,
        evidence: Vec<u8>,
    },
}
impl Event {
    pub fn encode(&self) -> Result<Vec<u8>, StoreError> {
        let mut b = vec![1];
        match self {
            Self::RetainedSegment(s) => {
                b.push(31);
                b.extend(s.encode());
            }
            Self::B04LocalCapacity {
                supplement,
                candidate,
            } => {
                // Append after retained FinancialJoin=28 and ObserveCompletion=29.
                b.push(30);
                codec::bytes(&mut b, supplement)?;
                codec::bytes(&mut b, candidate)?;
            }
            Self::OperationalExtension {
                permit,
                additional_credit,
                selection,
                clock,
            } => {
                b.push(26);
                codec::bytes(&mut b, permit)?;
                b.extend(additional_credit.to_le_bytes());
                b.extend(selection);
                codec::bytes(&mut b, clock)?;
            }
            Self::OperationalEffectLease {
                permit_identity,
                selection,
                clock,
            } => {
                b.push(27);
                b.extend(permit_identity);
                b.extend(selection);
                codec::bytes(&mut b, clock)?;
            }
            Self::Initialize(v) => {
                b.push(0);
                codec::bytes(&mut b, v)?;
            }
            Self::Reserve(v) => {
                b.push(1);
                codec::bytes(&mut b, v)?;
            }
            Self::LearnReservation { payment, rc } => {
                b.push(25);
                codec::bytes(&mut b, payment)?;
                codec::bytes(&mut b, rc)?;
            }
            Self::Publish { payment, rc } => {
                b.push(2);
                codec::bytes(&mut b, payment)?;
                codec::bytes(&mut b, rc)?;
            }
            Self::ConditionalPublish {
                target,
                payment,
                rc,
                binding,
                authority,
            } => {
                b.push(23);
                codec::bytes(&mut b, target)?;
                codec::bytes(&mut b, payment)?;
                codec::bytes(&mut b, rc)?;
                b.extend(binding.encode()?);
                b.push(u8::from(authority.is_some()));
                if let Some(tag) = authority {
                    b.extend(tag.encode());
                }
            }
            Self::FeeGroup(v) => {
                b.push(24);
                codec::bytes(&mut b, v)?;
            }
            Self::Receipt(v) => {
                b.push(3);
                codec::bytes(&mut b, v)?;
            }
            Self::Signed(v) => {
                b.push(4);
                codec::bytes(&mut b, v)?;
            }
            Self::FinancialSeal(raw)
            | Self::FinancialReport(raw)
            | Self::FinancialInstall(raw)
            | Self::FinancialAck(raw)
            | Self::FinancialRelease(raw)
            | Self::FinancialObserveCompletion(raw)
            | Self::FinancialHistoryImport(raw)
            | Self::FinancialJoin(raw) => {
                b.push(match self {
                    Self::FinancialSeal(_) => 16,
                    Self::FinancialReport(_) => 17,
                    Self::FinancialInstall(_) => 18,
                    Self::FinancialAck(_) => 19,
                    Self::FinancialRelease(_) => 20,
                    Self::FinancialObserveCompletion(_) => 29,
                    Self::FinancialHistoryImport(_) => 32,
                    Self::FinancialJoin(_) => 28,
                    _ => unreachable!(),
                });
                codec::bytes(&mut b, raw)?;
            }
            Self::Continue {
                authority,
                phase,
                payment,
                rc,
            } => {
                b.push(21);
                b.extend(authority.encode());
                b.push(*phase as u8);
                codec::bytes(&mut b, payment)?;
                codec::bytes(&mut b, rc)?;
            }
            Self::ContinuationSigned { authority, vote } => {
                b.push(22);
                b.extend(authority.encode());
                codec::bytes(&mut b, vote)?;
            }
            Self::Delivered(id) => {
                b.push(5);
                b.extend(id.to_le_bytes());
            }
            Self::Stage {
                height,
                time,
                input_hash,
                previous_hash,
                state_hash,
                root,
                history,
                tree_size,
                engine_block_hash,
                native_input,
                validator_update,
                entries,
            } => {
                if (native_input.is_some() && time.is_none())
                    || (validator_update.is_some() && native_input.is_none())
                {
                    return Err(StoreError::Integrity);
                }
                b.push(if native_input.is_some() {
                    15
                } else if time.is_some() {
                    13
                } else {
                    6
                });
                b.extend(height.to_le_bytes());
                if let Some(time) = time {
                    time.validate()?;
                    b.extend(time.seconds.to_le_bytes());
                    b.extend(time.nanos.to_le_bytes());
                }
                b.extend(input_hash);
                b.extend(previous_hash);
                b.extend(state_hash);
                b.extend(root);
                b.extend(history);
                b.extend(tree_size.to_le_bytes());
                b.extend(engine_block_hash);
                if let Some(input) = native_input {
                    codec::bytes(&mut b, &input.encode()?)?;
                    b.push(u8::from(validator_update.is_some()));
                    if let Some(updates) = validator_update {
                        validate_updates(updates)?;
                        b.push(u8::try_from(updates.len()).map_err(|_| StoreError::Limit)?);
                        for update in updates {
                            b.extend(update.pool);
                            b.extend(update.consensus);
                            b.extend(update.power.to_le_bytes());
                        }
                    }
                }
                b.extend(
                    u32::try_from(entries.len())
                        .map_err(|_| StoreError::Limit)?
                        .to_le_bytes(),
                );
                for entry in entries {
                    codec::bytes(&mut b, entry)?;
                }
            }
            Self::Activate { height, input_hash } => {
                b.push(7);
                b.extend(height.to_le_bytes());
                b.extend(input_hash);
            }
            Self::Halt { reason, evidence } => {
                b.push(8);
                b.push(*reason);
                codec::bytes(&mut b, evidence)?;
            }
        }
        if b.len() > MAX_RECORD_BYTES {
            return Err(StoreError::Limit);
        }
        Ok(b)
    }
    pub fn decode(raw: &[u8]) -> Result<Self, StoreError> {
        let mut r = Reader::new(raw, MAX_RECORD_BYTES)?;
        if r.u8()? != 1 {
            return Err(StoreError::Integrity);
        }
        let tag = r.u8()?;
        let e = match tag {
            31 => Self::RetainedSegment(crate::guard::SegmentSelection::decode(
                r.take(crate::guard::SegmentSelection::SIZE)?,
            )?),
            27 => Self::OperationalEffectLease {
                permit_identity: r.fixed()?,
                selection: r.fixed()?,
                clock: r
                    .bytes(cec_core::pndr_swaps_s08_extension::MAX_PERMIT_BYTES)?
                    .to_vec(),
            },
            26 => Self::OperationalExtension {
                permit: r
                    .bytes(cec_core::pndr_swaps_s08_extension::MAX_PERMIT_BYTES)?
                    .to_vec(),
                additional_credit: r.u64()?,
                selection: r.fixed()?,
                clock: r
                    .bytes(cec_core::pndr_swaps_s08_extension::MAX_PERMIT_BYTES)?
                    .to_vec(),
            },
            30 => Self::B04LocalCapacity {
                supplement: r
                    .bytes(cec_core::pndr_dpos_b04_capacity::MAX_BYTES)?
                    .to_vec(),
                candidate: r.bytes(cec_nam::operation::MAX_CANDIDATE)?.to_vec(),
            },
            0 => Self::Initialize(r.bytes(MAX_RECORD_BYTES)?.to_vec()),
            1 => Self::Reserve(r.bytes(MAX_RECORD_BYTES)?.to_vec()),
            25 => Self::LearnReservation {
                payment: r.bytes(MAX_RECORD_BYTES)?.to_vec(),
                rc: r.bytes(MAX_RECORD_BYTES)?.to_vec(),
            },
            2 => Self::Publish {
                payment: r.bytes(MAX_RECORD_BYTES)?.to_vec(),
                rc: r.bytes(MAX_RECORD_BYTES)?.to_vec(),
            },
            3 => Self::Receipt(r.bytes(MAX_RECORD_BYTES)?.to_vec()),
            4 => Self::Signed(r.bytes(cec_core::certificate::Vote::SIZE)?.to_vec()),
            5 => Self::Delivered(r.u64()?),
            6 | 13 | 15 => {
                let height = r.u64()?;
                let time = if matches!(tag, 13 | 15) {
                    Some(
                        ConsensusTime {
                            seconds: i64::from_le_bytes(r.fixed()?),
                            nanos: r.u32()?,
                        }
                        .validate()?,
                    )
                } else {
                    None
                };
                let input_hash = r.fixed()?;
                let previous_hash = r.fixed()?;
                let state_hash = r.fixed()?;
                let root = r.fixed()?;
                let history = r.fixed()?;
                let tree_size = r.u64()?;
                let engine_block_hash = r.fixed()?;
                let native_input = if tag == 15 {
                    Some(cec_ledger::NativeBlockInput::decode(
                        r.bytes(MAX_RECORD_BYTES)?,
                    )?)
                } else {
                    None
                };
                let validator_update = if tag == 15 {
                    match r.u8()? {
                        0 => None,
                        1 => {
                            let count = usize::from(r.u8()?);
                            if !(1..=32).contains(&count) {
                                return Err(StoreError::Limit);
                            }
                            let mut updates = Vec::with_capacity(count);
                            for _ in 0..count {
                                updates.push(cec_ledger::staking::Power {
                                    pool: r.fixed()?,
                                    consensus: r.fixed()?,
                                    power: r.u64()?,
                                });
                            }
                            validate_updates(&updates)?;
                            Some(updates)
                        }
                        _ => return Err(StoreError::Integrity),
                    }
                } else {
                    None
                };
                let count = r.u32()? as usize;
                if count > crate::codec::MAX_BATCH_ITEMS || count > raw.len() / 4 {
                    return Err(StoreError::Limit);
                }
                let mut entries = Vec::with_capacity(count);
                for _ in 0..count {
                    entries.push(r.bytes(MAX_RECORD_BYTES)?.to_vec());
                }
                Self::Stage {
                    height,
                    time,
                    input_hash,
                    previous_hash,
                    state_hash,
                    root,
                    history,
                    tree_size,
                    engine_block_hash,
                    native_input,
                    validator_update,
                    entries,
                }
            }
            7 => Self::Activate {
                height: r.u64()?,
                input_hash: r.fixed()?,
            },
            8 => Self::Halt {
                reason: r.u8()?,
                evidence: r.bytes(MAX_RECORD_BYTES)?.to_vec(),
            },
            16 => Self::FinancialSeal(r.bytes(MAX_RECORD_BYTES)?.to_vec()),
            17 => Self::FinancialReport(r.bytes(MAX_RECORD_BYTES)?.to_vec()),
            18 => Self::FinancialInstall(r.bytes(MAX_RECORD_BYTES)?.to_vec()),
            19 => Self::FinancialAck(r.bytes(MAX_RECORD_BYTES)?.to_vec()),
            20 => Self::FinancialRelease(r.bytes(MAX_RECORD_BYTES)?.to_vec()),
            29 => Self::FinancialObserveCompletion(r.bytes(MAX_RECORD_BYTES)?.to_vec()),
            32 => Self::FinancialHistoryImport(r.bytes(MAX_RECORD_BYTES)?.to_vec()),
            28 => Self::FinancialJoin(r.bytes(MAX_RECORD_BYTES)?.to_vec()),
            21 => Self::Continue {
                authority: AuthorityTag::decode(r.take(AuthorityTag::SIZE)?)?,
                phase: Phase::try_from(r.u8()?)?,
                payment: r.bytes(MAX_RECORD_BYTES)?.to_vec(),
                rc: r.bytes(MAX_RECORD_BYTES)?.to_vec(),
            },
            22 => Self::ContinuationSigned {
                authority: AuthorityTag::decode(r.take(AuthorityTag::SIZE)?)?,
                vote: r.bytes(cec_core::certificate::Vote::SIZE)?.to_vec(),
            },
            24 => Self::FeeGroup(r.bytes(MAX_RECORD_BYTES)?.to_vec()),
            23 => Self::ConditionalPublish {
                target: r.bytes(MAX_RECORD_BYTES)?.to_vec(),
                payment: r.bytes(MAX_RECORD_BYTES)?.to_vec(),
                rc: r.bytes(MAX_RECORD_BYTES)?.to_vec(),
                binding: cec_core::conditional::ConditionalBinding::decode(
                    r.take(cec_core::conditional::ConditionalBinding::SIZE)?,
                )?,
                authority: match r.u8()? {
                    0 => None,
                    1 => Some(AuthorityTag::decode(r.take(AuthorityTag::SIZE)?)?),
                    _ => return Err(StoreError::Integrity),
                },
            },
            _ => return Err(StoreError::Integrity),
        };
        r.finish()?;
        Ok(e)
    }
}

#[cfg(test)]
mod consensus_time_tests {
    use super::*;
    fn stage(time: Option<ConsensusTime>) -> Event {
        Event::Stage {
            height: 7,
            time,
            input_hash: [1; 32],
            previous_hash: [2; 32],
            state_hash: [3; 32],
            root: [4; 32],
            history: [5; 32],
            tree_size: 8,
            engine_block_hash: [6; 32],
            native_input: None,
            validator_update: None,
            entries: vec![vec![7, 8, 9]],
        }
    }
    #[test]
    fn b04_local_capacity_event_retains_exact_supplement_and_original_candidate() {
        let event = Event::B04LocalCapacity {
            supplement: vec![1, 2, 3],
            candidate: vec![4, 5, 6],
        };
        let raw = event.encode().unwrap();
        assert_eq!(&raw[..2], &[1, 30]);
        let history = Event::FinancialHistoryImport(vec![12, 13]);
        assert_eq!(history.encode().unwrap(), vec![1, 32, 2, 0, 0, 0, 12, 13]);
        assert!(Event::decode(&history.encode().unwrap()).unwrap() == history);
        let join = Event::FinancialJoin(vec![7, 8, 9]);
        let observe = Event::FinancialObserveCompletion(vec![10, 11]);
        // Golden retained bytes ensure no existing journal domain is relabeled.
        assert_eq!(join.encode().unwrap(), vec![1, 28, 3, 0, 0, 0, 7, 8, 9]);
        assert_eq!(observe.encode().unwrap(), vec![1, 29, 2, 0, 0, 0, 10, 11]);
        assert!(Event::decode(&join.encode().unwrap()).unwrap() == join);
        assert!(Event::decode(&observe.encode().unwrap()).unwrap() == observe);
        assert!(Event::decode(&raw).unwrap() == event);
        let mut truncated = raw.clone();
        truncated.pop();
        assert!(Event::decode(&truncated).is_err());
    }
    #[test]
    fn consensus_time_event_is_versioned_and_exact() {
        let legacy = stage(None).encode().unwrap();
        // Removed pre-NAM monetary recovery/report tags are unsupported bytes,
        // not journal transitions that can restore signing authority.
        for tag in 9..=12 {
            assert!(Event::decode(&[1, tag, 0, 0, 0, 0]).is_err());
        }

        assert_eq!(legacy[0..2], [1, 6]);
        let time = ConsensusTime {
            seconds: 123,
            nanos: 456,
        };
        let timed = stage(Some(time)).encode().unwrap();
        assert_eq!(timed[0..2], [1, 13]);
        assert_eq!(timed.len(), legacy.len() + 12);
        assert_eq!(&timed[10..18], &123i64.to_le_bytes());
        assert_eq!(&timed[18..22], &456u32.to_le_bytes());
        assert!(Event::decode(&timed).unwrap() == stage(Some(time)));
        assert!(Event::decode(&legacy).unwrap() == stage(None));
        assert_ne!(
            timed,
            stage(Some(ConsensusTime { nanos: 457, ..time }))
                .encode()
                .unwrap()
        );
        let mut malformed = timed.clone();
        malformed[18..22].copy_from_slice(&1_000_000_000u32.to_le_bytes());
        assert!(Event::decode(&malformed).is_err());
        assert!(
            stage(Some(ConsensusTime {
                seconds: -1,
                nanos: 0
            }))
            .encode()
            .is_err()
        );
        assert!(Event::decode(&timed[..timed.len() - 1]).is_err());
    }
    #[test]
    fn native_stage_retains_complete_input_and_original_validator_update() {
        let input = cec_ledger::NativeBlockInput {
            current: vec![cec_ledger::NativePower {
                consensus: [8; 32],
                power: 40,
            }],
            next: vec![cec_ledger::NativePower {
                consensus: [8; 32],
                power: 40,
            }],
            evidence_hash: [9; 32],
            evidence: vec![],
        };
        let update = cec_ledger::staking::Power {
            pool: [7; 32],
            consensus: [8; 32],
            power: 31,
        };
        let mut event = stage(Some(ConsensusTime {
            seconds: 123,
            nanos: 456,
        }));
        if let Event::Stage {
            native_input,
            validator_update,
            ..
        } = &mut event
        {
            *native_input = Some(input);
            *validator_update = Some(vec![update]);
        }
        let encoded = event.encode().unwrap();
        assert_eq!(&encoded[..2], &[1, 15]);
        assert!(Event::decode(&encoded).unwrap() == event);
        let mut old = encoded.clone();
        old[1] = 14;
        assert!(Event::decode(&old).is_err());
        if let Event::Stage {
            validator_update, ..
        } = &mut event
        {
            let second = cec_ledger::staking::Power {
                pool: [10; 32],
                consensus: [11; 32],
                power: 17,
            };
            *validator_update = Some(vec![update, second]);
            let mut bad = vec![update, second];
            bad[1].consensus = update.consensus;
            assert!(validate_updates(&bad).is_err());
            bad = vec![second, update];
            assert!(validate_updates(&bad).is_err());
            bad = vec![cec_ledger::staking::Power {
                power: u64::MAX,
                ..update
            }];
            assert!(validate_updates(&bad).is_err());
        }
        let vector = event.encode().unwrap();
        assert!(Event::decode(&vector).unwrap() == event);
        let mut trailing = encoded.clone();
        trailing.push(0);
        assert!(Event::decode(&trailing).is_err());
        assert!(Event::decode(&encoded[..encoded.len() - 1]).is_err());
        if let Event::Stage { time, .. } = &mut event {
            *time = None;
        }
        assert!(event.encode().is_err());
        if let Event::Stage {
            time, native_input, ..
        } = &mut event
        {
            *time = Some(ConsensusTime {
                seconds: 123,
                nanos: 456,
            });
            *native_input = None;
        }
        assert!(event.encode().is_err());
    }
}

// Full effective rosters use stable pool order. Native removal entries are not
// admitted by this core format; the native I5 adapters refuse the P2 profile.
fn validate_updates(updates: &[cec_ledger::staking::Power]) -> Result<(), StoreError> {
    if !(1..=32).contains(&updates.len()) {
        return Err(StoreError::Limit);
    }
    let mut consensus = std::collections::BTreeSet::new();
    let mut total = 0u64;
    for (index, update) in updates.iter().enumerate() {
        if update.pool == [0; 32]
            || update.consensus == [0; 32]
            || update.power == 0
            || (index > 0 && updates[index - 1].pool >= update.pool)
            || !consensus.insert(update.consensus)
        {
            return Err(StoreError::Integrity);
        }
        total = total.checked_add(update.power).ok_or(StoreError::Limit)?;
        if total > i64::MAX as u64 / 8 {
            return Err(StoreError::Limit);
        }
    }
    Ok(())
}

#[cfg(test)]
mod operational_extension_tests {
    use super::*;
    #[test]
    fn s08_operational_activation_event_exact_roundtrip() {
        let event = Event::OperationalExtension {
            permit: cec_core::pndr_swaps_s08_extension::approved_permit_bytes().unwrap(),
            additional_credit: 12_345,
            selection: [1; 32],
            clock: b"clock-data".to_vec(),
        };
        let lease = Event::OperationalEffectLease {
            permit_identity: [2; 32],
            selection: [3; 32],
            clock: b"lease-data".to_vec(),
        };
        // These domains must remain distinct across the main/DPoS merge.
        let observe = Event::FinancialObserveCompletion(b"observation-data".to_vec());
        let join = Event::FinancialJoin(b"join-data".to_vec());
        assert_eq!(lease.encode().unwrap()[1], 27);
        assert_eq!(join.encode().unwrap()[1], 28);
        assert_eq!(observe.encode().unwrap()[1], 29);
        let capacity = Event::B04LocalCapacity {
            supplement: vec![1, 2],
            candidate: vec![3, 4],
        };
        assert_eq!(event.encode().unwrap()[1], 26);
        assert_eq!(capacity.encode().unwrap()[1], 30);
        for event in [event, lease, observe, join, capacity] {
            let raw = event.encode().unwrap();
            assert!(Event::decode(&raw).unwrap() == event);
            let mut truncated = raw.clone();
            truncated.pop();
            assert!(Event::decode(&truncated).is_err());
            let mut trailing = raw;
            trailing.push(0);
            assert!(Event::decode(&trailing).is_err());
        }
    }
}
