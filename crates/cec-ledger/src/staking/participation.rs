//! Read-only participation observations. Callers authenticate every canonical
//! signature and effective-height duty before supplying a slot. These counters
//! cannot prove accountable downtime or authorize jail, slash, or unjail.
use super::{Reject, Result};
use std::collections::VecDeque;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParticipationSlot {
    Commit,
    Nil,
    Absent,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ParticipationWindow {
    height: Option<u64>,
    slots: VecDeque<ParticipationSlot>,
}

impl ParticipationWindow {
    pub const ELIGIBLE_BLOCKS: usize = 1000;
    pub const REQUIRED_SIGNATURES: usize = 950;

    /// `None` is no effective signing duty, including bootstrap. Inactivity
    /// resets the observation period; wall-clock passage never adds samples.
    /// After the first observation, every height must be supplied explicitly:
    /// missing history is neither an absent signature nor authenticated inactivity.
    pub fn observe(&mut self, height: u64, slot: Option<ParticipationSlot>) -> Result<()> {
        if height == 0
            || self
                .height
                .is_some_and(|old| old.checked_add(1) != Some(height))
        {
            return Err(Reject::Context);
        }
        self.height = Some(height);
        match slot {
            None => self.slots.clear(),
            Some(slot) => {
                if self.slots.len() == Self::ELIGIBLE_BLOCKS {
                    self.slots.pop_front();
                }
                self.slots.push_back(slot);
            }
        }
        Ok(())
    }

    /// Separate commit, signed-nil and absent observations; an omitted slot is
    /// never upgraded into proof that the validator was offline.
    pub fn counts(&self) -> (usize, usize, usize) {
        self.slots
            .iter()
            .fold((0, 0, 0), |(commit, nil, absent), slot| match slot {
                ParticipationSlot::Commit => (commit + 1, nil, absent),
                ParticipationSlot::Nil => (commit, nil + 1, absent),
                ParticipationSlot::Absent => (commit, nil, absent + 1),
            })
    }

    pub fn meets_observed_participation(&self) -> Option<bool> {
        if self.slots.len() != Self::ELIGIBLE_BLOCKS {
            return None;
        }
        let (commit, nil, _) = self.counts();
        Some(commit + nil >= Self::REQUIRED_SIGNATURES)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn s07_participation_949_950_951_is_observation_only() {
        for signatures in [949, 950, 951] {
            let mut window = ParticipationWindow::default();
            for height in 1..=1000 {
                let slot = if height <= signatures {
                    ParticipationSlot::Commit
                } else {
                    ParticipationSlot::Absent
                };
                window.observe(height, Some(slot)).unwrap();
                if height < 1000 {
                    assert_eq!(window.meets_observed_participation(), None);
                }
            }
            assert_eq!(
                window.meets_observed_participation(),
                Some(signatures >= 950)
            );
            assert_eq!(
                window.counts(),
                (signatures as usize, 0, 1000 - signatures as usize)
            );
        }
    }
    #[test]
    fn s07_participation_missing_history_refuses_without_mutation() {
        let mut window = ParticipationWindow::default();
        window.observe(7, Some(ParticipationSlot::Commit)).unwrap();
        let saved = window.clone();
        // A skipped height may hide an active duty or an inactivity reset.
        for height in [0, 6, 7, 9] {
            assert_eq!(
                window.observe(height, Some(ParticipationSlot::Absent)),
                Err(Reject::Context)
            );
            assert_eq!(window, saved);
        }
        window.observe(8, Some(ParticipationSlot::Nil)).unwrap();
        assert_eq!(window.counts(), (1, 1, 0));
        window.observe(9, None).unwrap();
        window.observe(10, Some(ParticipationSlot::Absent)).unwrap();
        assert_eq!(window.counts(), (0, 0, 1));
        assert_eq!(window.meets_observed_participation(), None);

        let mut exhausted = ParticipationWindow::default();
        exhausted
            .observe(u64::MAX, Some(ParticipationSlot::Commit))
            .unwrap();
        let saved = exhausted.clone();
        for height in [0, 1, u64::MAX] {
            assert_eq!(exhausted.observe(height, None), Err(Reject::Context));
            assert_eq!(exhausted, saved);
        }
    }
    #[test]
    fn s07_participation_bootstrap_nil_halt_and_reactivation() {
        let mut window = ParticipationWindow::default();
        window.observe(1, None).unwrap();
        assert_eq!(window.counts(), (0, 0, 0));
        for height in 2..=1001 {
            window
                .observe(height, Some(ParticipationSlot::Nil))
                .unwrap();
        }
        assert_eq!(window.counts(), (0, 1000, 0));
        assert_eq!(window.meets_observed_participation(), Some(true));
        let saved = window.clone(); // no new finalized block: no clock operation
        assert_eq!(window, saved);
        assert_eq!(
            window.observe(1001, Some(ParticipationSlot::Absent)),
            Err(Reject::Context)
        );
        assert_eq!(window, saved);
        window
            .observe(1002, Some(ParticipationSlot::Absent))
            .unwrap();
        assert_eq!(window.counts(), (0, 999, 1));
        window.observe(1003, None).unwrap();
        window
            .observe(1004, Some(ParticipationSlot::Commit))
            .unwrap();
        assert_eq!(window.counts(), (1, 0, 0));
        assert_eq!(window.meets_observed_participation(), None);
    }
}
