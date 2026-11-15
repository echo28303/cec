//! The selected public transition is part of the same canonical staking state.
use super::*;
use crate::lifetime::{SelectedContinuation, Transition};
use cec_core::pndr_dpos_b10_p7_binding as p7;

impl State {
    pub(crate) fn select_lifetime_continuation(
        &mut self,
        transition: &Transition,
        native: &crate::NativeBlockInput,
        block: Id,
    ) -> Result<()> {
        if !self.config.bounded_lifetime()
            || self.height != p7::TRANSITION_ENTRY_HEIGHT
            || self.in_progress.is_none()
            || self.lifetime_selection.is_some()
            || transition.cut_height != p7::STATE_CUT_HEIGHT
            || transition.schedule != p7::profile()
            || transition.native_input != native.identity().map_err(|_| Reject::Context)?
            || block == [0; 32]
            || self
                .blocks
                .get(&self.height)
                .is_none_or(|b| b.block != block)
            || self
                .blocks
                .get(&transition.cut_height)
                .is_none_or(|b| b.block != transition.cut_block)
        {
            return Err(Reject::Authorization);
        }
        self.lifetime_selection = Some(SelectedContinuation {
            transition: transition.clone(),
            selecting_block: block,
        });
        Ok(())
    }
    pub(super) fn validate_lifetime_selection(&self) -> Result<()> {
        let Some(selected) = &self.lifetime_selection else {
            return if self.config.bounded_lifetime() && self.height > p7::FIRST_WINDOW_MAX_HEIGHT {
                Err(Reject::State)
            } else {
                Ok(())
            };
        };
        if !self.config.bounded_lifetime()
            || self.height < p7::TRANSITION_ENTRY_HEIGHT
            || selected.transition.body().is_err()
            || selected.transition.context.network != self.genesis.allocations().bootstrap().network
            || selected.transition.context.profile != self.genesis.context().proof
            || selected.transition.genesis != self.genesis.context().genesis
            || self
                .finalized_native_input(p7::TRANSITION_ENTRY_HEIGHT)?
                .identity()
                .map_err(|_| Reject::State)?
                != selected.transition.native_input
            || self
                .blocks
                .get(&p7::STATE_CUT_HEIGHT)
                .is_none_or(|b| b.block != selected.transition.cut_block)
            || self
                .blocks
                .get(&p7::TRANSITION_ENTRY_HEIGHT)
                .is_none_or(|b| b.block != selected.selecting_block)
        {
            return Err(Reject::State);
        }
        Ok(())
    }
}
