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

impl State {
    pub(super) fn validate_retained_selection(&self) -> Result<()> {
        if !self.config.retained_history() {
            return if self.retained_blocks.is_none()
                && self.retained_authority.is_none()
                && self.retained_selected_end == 0
                && self.retained_selected_generation == 0
                && self.retained_selected_segment.is_none()
                && self.retained_funded_subsidy == 0
                && self.retained_funded_fees == 0
            {
                Ok(())
            } else {
                Err(Reject::State)
            };
        }
        let history = self.retained_blocks.as_ref().ok_or(Reject::State)?;
        let authority = self.retained_authority.as_ref().ok_or(Reject::State)?;
        if self.history.len() > 2 {
            return Err(Reject::State);
        }
        for (height, powers) in &self.history {
            if authority.floor(*height)?.as_ref() != Some(&(*height, powers.clone())) {
                return Err(Reject::State);
            }
        }
        if self.blocks.len() > 2
            || self.height > self.retained_selected_end
            || (self.height >= self.config.initial_height
                && self.in_progress.is_none()
                && !self.blocks.contains_key(&self.height))
        {
            return Err(Reject::State);
        }
        if let Some(selected) = &self.retained_selected_segment {
            let transition = &selected.transition;
            if transition.body().is_err()
                || self.retained_selected_generation != transition.generation
                || self.retained_selected_end
                    != transition.successor_end().map_err(|_| Reject::Bounds)?
                || self.height < transition.selection_height().map_err(|_| Reject::Bounds)?
                || self
                    .history_record(transition.selection_height().map_err(|_| Reject::Bounds)?)?
                    .is_none_or(|row| row.block != selected.selecting_block)
            {
                return Err(Reject::State);
            }
        } else if self.retained_selected_generation != 0
            || self.retained_selected_end != cec_core::pndr_dpos_b10_a1_binding::SEGMENT_BLOCKS
        {
            return Err(Reject::State);
        }
        let end = self
            .config
            .initial_height
            .checked_add(history.count())
            .ok_or(Reject::Bounds)?;
        for (height, row) in &self.blocks {
            if *height < end && history.get(*height)?.as_ref() != Some(row) {
                return Err(Reject::State);
            }
        }
        Ok(())
    }
}
