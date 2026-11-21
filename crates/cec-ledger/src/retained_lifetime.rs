//! Exact, repeatable public retained-segment selection. Bytes are DATA until
//! authenticated native evaluation and durable activation select them.
use crate::{Context, Id, Ledger, LedgerError, NativeBlockInput, Result};
use cec_core::{
    pndr_dpos_b10_a1_binding as a1,
    wire::{Reader, put_bytes},
};

pub const TAG: &[u8; 8] = b"CECRSG01";
pub const BODY_BYTES: usize = 384;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transition {
    pub context: Context,
    pub genesis: Id,
    pub engine_genesis: Id,
    pub generation: u64,
    pub predecessor: Id,
    pub predecessor_end: u64,
    pub cut_height: u64,
    pub cut_state: Id,
    pub cut_block: Id,
    pub history_root: Id,
    pub native_input: Id,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SelectedSegment {
    pub transition: Transition,
    pub selecting_block: Id,
}

impl Transition {
    pub fn prepare(ledger: &Ledger, native: &NativeBlockInput) -> Result<Self> {
        let state = ledger.staking().ok_or(LedgerError::UnsupportedKind)?;
        let previous = state.retained_selection();
        let predecessor_end = state.max_native_height();
        let value = Self {
            context: ledger.context(),
            genesis: ledger.genesis_hash(),
            engine_genesis: ledger
                .descriptor()
                .native_genesis_sha()
                .ok_or(LedgerError::Genesis)?,
            generation: previous.map_or(Ok(1), |s| {
                s.transition
                    .generation
                    .checked_add(1)
                    .ok_or(LedgerError::Capacity)
            })?,
            predecessor: previous
                .map(|s| s.transition.identity())
                .transpose()?
                .unwrap_or([0; 32]),
            predecessor_end,
            cut_height: state.height(),
            cut_state: ledger.state_hash(),
            cut_block: state
                .committed_native_context(state.height())
                .map_err(LedgerError::Staking)?
                .engine_hash
                .ok_or(LedgerError::Height)?,
            history_root: state
                .retained_history_root()
                .ok_or(LedgerError::Descriptor)?,
            native_input: Self::native_binding(ledger.descriptor(), native)?,
        };
        value.check(
            ledger.context(),
            ledger.genesis_hash(),
            ledger.descriptor().native_genesis_sha(),
            ledger.state_hash(),
            state,
        )?;
        Ok(value)
    }
    pub(crate) fn native_binding(
        descriptor: &crate::NetworkDescriptor,
        native: &NativeBlockInput,
    ) -> Result<Id> {
        if descriptor.dpos_synthetic_candidate() {
            // Prepare and Process do not have the finalized evidence bytes.
            // Finalization checks the complete input and records the selecting
            // block and its verified evidence in authenticated retained history.
            native.retained_candidate_authority_identity()
        } else {
            native.identity()
        }
    }
    pub fn successor_end(&self) -> Result<u64> {
        self.predecessor_end
            .checked_add(a1::SEGMENT_BLOCKS)
            .ok_or(LedgerError::Capacity)
    }
    pub fn selection_height(&self) -> Result<u64> {
        self.cut_height.checked_add(1).ok_or(LedgerError::Capacity)
    }
    pub fn body(&self) -> Result<Vec<u8>> {
        self.check_shape()?;
        let mut bytes = TAG.to_vec();
        bytes.extend(a1::profile());
        for id in [
            self.context.network,
            self.context.config,
            self.context.profile,
            self.genesis,
            self.engine_genesis,
        ] {
            bytes.extend(id);
        }
        bytes.extend(self.generation.to_le_bytes());
        bytes.extend(self.predecessor);
        bytes.extend(self.predecessor_end.to_le_bytes());
        bytes.extend(self.cut_height.to_le_bytes());
        for id in [
            self.cut_state,
            self.cut_block,
            self.history_root,
            self.native_input,
        ] {
            bytes.extend(id);
        }
        debug_assert_eq!(bytes.len(), BODY_BYTES);
        Ok(bytes)
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut entry = Vec::new();
        put_bytes(&mut entry, &self.body()?)?;
        Ok(entry)
    }
    pub fn decode_body(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes, BODY_BYTES)?;
        if r.take(8)? != TAG || r.fixed::<32>()? != a1::profile() {
            return Err(LedgerError::Descriptor);
        }
        let value = Self {
            context: Context {
                network: r.fixed()?,
                config: r.fixed()?,
                profile: r.fixed()?,
            },
            genesis: r.fixed()?,
            engine_genesis: r.fixed()?,
            generation: r.u64()?,
            predecessor: r.fixed()?,
            predecessor_end: r.u64()?,
            cut_height: r.u64()?,
            cut_state: r.fixed()?,
            cut_block: r.fixed()?,
            history_root: r.fixed()?,
            native_input: r.fixed()?,
        };
        r.finish()?;
        value.check_shape()?;
        Ok(value)
    }
    pub fn identity(&self) -> Result<Id> {
        Ok(cec_nam::digest(
            b"CEC/retained-history-segment-selection/v1",
            &[&self.body()?],
        ))
    }
    fn check_shape(&self) -> Result<()> {
        if self.predecessor_end < a1::SEGMENT_BLOCKS
            || self.predecessor_end % a1::SEGMENT_BLOCKS != 0
            || self.generation != self.predecessor_end / a1::SEGMENT_BLOCKS
            || (self.generation == 1) != (self.predecessor == [0; 32])
            || self.cut_height.checked_add(2) != Some(self.predecessor_end)
            || self.successor_end().is_err()
            || [
                self.context.network,
                self.context.config,
                self.context.profile,
                self.genesis,
                self.engine_genesis,
                self.cut_state,
                self.cut_block,
                self.history_root,
                self.native_input,
            ]
            .contains(&[0; 32])
        {
            return Err(LedgerError::Descriptor);
        }
        Ok(())
    }
    pub(crate) fn check(
        &self,
        context: Context,
        genesis: Id,
        engine: Option<Id>,
        state_hash: Id,
        state: &crate::staking::State,
    ) -> Result<()> {
        self.check_shape()?;
        let previous = state.retained_selection();
        if !state.config().retained_history()
            || self.context != context
            || self.genesis != genesis
            || Some(self.engine_genesis) != engine
            || self.cut_height != state.height()
            || self.cut_state != state_hash
            || self.predecessor_end != state.max_native_height()
            || self.generation
                != previous.map_or(Ok(1), |s| {
                    s.transition
                        .generation
                        .checked_add(1)
                        .ok_or(LedgerError::Capacity)
                })?
            || self.predecessor
                != previous
                    .map(|s| s.transition.identity())
                    .transpose()?
                    .unwrap_or([0; 32])
            || state.retained_history_root() != Some(self.history_root)
            || state
                .committed_native_context(self.cut_height)
                .map_err(LedgerError::Staking)?
                .engine_hash
                != Some(self.cut_block)
        {
            return Err(LedgerError::Height);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn s01_interval_binding_preserves_selected_authority_across_evidence() {
        let power = |n| crate::NativePower {
            consensus: [n; 32],
            power: u64::from(n),
        };
        let proposed = NativeBlockInput {
            current: vec![power(1), power(2)],
            next: vec![power(1), power(2)],
            evidence_hash: [6; 32],
            evidence: vec![],
        };
        let mut actual = proposed.clone();
        actual.evidence_hash = [7; 32];
        actual.evidence.push(crate::staking::ObservedEvidence {
            identity: [8; 32],
            validator: Some([2; 32]),
            offense_height: 17,
            offense_seconds: 204,
            offense_nanos: 0,
            finalized_height: 19,
            finalized_seconds: 228,
            finalized_nanos: 0,
            kind: 1,
        });
        let committed_authority = proposed.retained_candidate_authority_identity().unwrap();
        assert_eq!(
            committed_authority,
            actual.retained_candidate_authority_identity().unwrap()
        );
        assert_ne!(proposed.identity().unwrap(), actual.identity().unwrap());
        actual.next[1].power += 1;
        assert_ne!(
            committed_authority,
            actual.retained_candidate_authority_identity().unwrap()
        );
    }

    #[test]
    fn retained_selection_codec_binds_predecessor_and_checked_coordinates() {
        let mut transition = Transition {
            context: Context {
                network: [1; 32],
                config: [2; 32],
                profile: [3; 32],
            },
            genesis: [4; 32],
            engine_genesis: [5; 32],
            generation: 1,
            predecessor: [0; 32],
            predecessor_end: a1::SEGMENT_BLOCKS,
            cut_height: a1::SEGMENT_BLOCKS - 2,
            cut_state: [6; 32],
            cut_block: [7; 32],
            history_root: [8; 32],
            native_input: [9; 32],
        };
        let bytes = transition.body().unwrap();
        assert_eq!(Transition::decode_body(&bytes).unwrap(), transition);
        assert_eq!(transition.successor_end().unwrap(), 2 * a1::SEGMENT_BLOCKS);
        transition.predecessor = transition.identity().unwrap();
        transition.generation = 2;
        transition.predecessor_end = 2 * a1::SEGMENT_BLOCKS;
        transition.cut_height = transition.predecessor_end - 2;
        assert_eq!(transition.successor_end().unwrap(), 3 * a1::SEGMENT_BLOCKS);
        assert!(Transition::decode_body(&transition.body().unwrap()).is_ok());
        transition.predecessor = [0; 32];
        assert!(transition.body().is_err());
        transition.predecessor = [1; 32];
        transition.cut_height = transition.predecessor_end - 1;
        assert!(transition.body().is_err());
        transition.predecessor_end = u64::MAX - 15;
        transition.cut_height = u64::MAX - 17;
        transition.generation = transition.predecessor_end / a1::SEGMENT_BLOCKS;
        assert!(transition.body().is_err());
        for end in 0..bytes.len() {
            assert!(Transition::decode_body(&bytes[..end]).is_err());
        }
        let mut wrong_version = bytes;
        wrong_version[8] ^= 1;
        assert!(Transition::decode_body(&wrong_version).is_err());
    }
}
