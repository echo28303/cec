//! One predeclared public continuation. Decoded bytes are DATA: only ordinary
//! native evaluation and durable checkpoint activation select the successor.
use crate::{Context, Id, Ledger, LedgerError, NativeBlockInput, Result};
use cec_core::{
    pndr_dpos_b10_p7_binding as p7,
    wire::{Reader, put_bytes},
};

pub const TAG: &[u8; 8] = b"CECLIF01";
pub const BODY_BYTES: usize = 304;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transition {
    pub context: Context,
    pub genesis: Id,
    pub engine_genesis: Id,
    pub cut_height: u64,
    pub cut_state: Id,
    pub cut_block: Id,
    pub schedule: Id,
    pub native_input: Id,
}

/// Public selected content, never a private-signing-history substitute. The
/// selecting native block is known only after its bytes have been signed; it
/// is deliberately outside the entry to avoid a self-hash dependency.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SelectedContinuation {
    pub transition: Transition,
    pub selecting_block: Id,
}

impl Transition {
    /// Prepare bounded DATA from an already authenticated current ledger. This
    /// grants no permission and cannot change the committed ledger or writer.
    pub fn prepare(ledger: &Ledger, native: &NativeBlockInput) -> Result<Self> {
        let state = ledger.staking().ok_or(LedgerError::UnsupportedKind)?;
        let transition = Self {
            context: ledger.context(),
            genesis: ledger.genesis_hash(),
            engine_genesis: ledger
                .descriptor()
                .native_genesis_sha()
                .ok_or(LedgerError::Genesis)?,
            cut_height: state.height(),
            cut_state: ledger.state_hash(),
            cut_block: state
                .committed_native_context(state.height())
                .map_err(LedgerError::Staking)?
                .engine_hash
                .ok_or(LedgerError::Height)?,
            schedule: p7::profile(),
            native_input: native.identity()?,
        };
        transition.check(
            ledger.context(),
            ledger.genesis_hash(),
            ledger.descriptor().native_genesis_sha(),
            ledger.state_hash(),
            &state,
        )?;
        Ok(transition)
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut entry = Vec::new();
        put_bytes(&mut entry, &self.body()?)?;
        Ok(entry)
    }

    pub fn body(&self) -> Result<Vec<u8>> {
        self.check_shape()?;
        let mut b = TAG.to_vec();
        for id in [
            self.context.network,
            self.context.config,
            self.context.profile,
            self.genesis,
            self.engine_genesis,
        ] {
            b.extend(id);
        }
        b.extend(self.cut_height.to_le_bytes());
        for id in [
            self.cut_state,
            self.cut_block,
            self.schedule,
            self.native_input,
        ] {
            b.extend(id);
        }
        debug_assert_eq!(b.len(), BODY_BYTES);
        Ok(b)
    }

    pub fn decode_body(body: &[u8]) -> Result<Self> {
        let mut r = Reader::new(body, BODY_BYTES)?;
        if r.take(8)? != TAG {
            return Err(LedgerError::UnsupportedKind);
        }
        let context = Context {
            network: r.fixed()?,
            config: r.fixed()?,
            profile: r.fixed()?,
        };
        let value = Self {
            context,
            genesis: r.fixed()?,
            engine_genesis: r.fixed()?,
            cut_height: r.u64()?,
            cut_state: r.fixed()?,
            cut_block: r.fixed()?,
            schedule: r.fixed()?,
            native_input: r.fixed()?,
        };
        r.finish()?;
        value.check_shape()?;
        Ok(value)
    }

    pub fn identity(&self) -> Result<Id> {
        Ok(cec_nam::digest(
            b"CEC/finite-lifetime-selection/v1",
            &[&self.body()?],
        ))
    }

    fn check_shape(&self) -> Result<()> {
        if self.cut_height != p7::STATE_CUT_HEIGHT
            || self.schedule != p7::profile()
            || [
                self.context.network,
                self.context.config,
                self.context.profile,
                self.genesis,
                self.engine_genesis,
                self.cut_state,
                self.cut_block,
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
        if !state.config().bounded_lifetime()
            || state.height() != self.cut_height
            || state.lifetime_selection().is_some()
            || self.context != context
            || self.genesis != genesis
            || Some(self.engine_genesis) != engine
            || self.cut_state != state_hash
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
