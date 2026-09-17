//! Bounded operational scheduling for unknown anchors. No monetary state,
//! transaction bytes, signing history, network I/O or wall clock is held here.
//! Callers supply elapsed monotonic time and independently committed heights.

use std::{collections::VecDeque, time::Duration};

pub type Root = [u8; 32];

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub roots: usize,
    pub sources: usize,
    pub http_calls: usize,
    pub observations: usize,
    pub observed_height_advance: u64,
    pub cycle: Duration,
    pub poll_interval: Duration,
    pub cycle_cooldown: Duration,
    pub restart_cooldown: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            roots: 32,
            sources: 2,
            http_calls: 4,
            observations: 121,
            observed_height_advance: 16,
            cycle: Duration::from_secs(60),
            poll_interval: Duration::from_millis(500),
            cycle_cooldown: Duration::from_secs(60),
            restart_cooldown: Duration::from_secs(60),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    InvalidLimits,
    ClockWentBackwards,
    TimeOverflow,
    NoCycle,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Enqueue {
    Inserted,
    Coalesced,
    Full,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stop {
    AllRootsCommitted,
    Deadline,
    ObservedHeightAdvance,
    HeightWentBackwards,
    ObservationLimit,
    SourcesUnavailable,
    ControlRefused,
    Shutdown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Poll {
    Wait(Duration),
    ReadCommittedRoots,
    Stop(Stop),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Restart {
    Claimed,
    AlreadyAttempted,
    Cooldown,
    Expired,
}

#[derive(Clone, Debug)]
struct Cycle {
    deadline: Duration,
    initial_height: u64,
    last_height: u64,
    next_poll: Duration,
    observations: usize,
    http_calls: usize,
    sources: VecDeque<usize>,
    restart_attempted: bool,
}

pub struct Schedule {
    limits: Limits,
    roots: VecDeque<Root>,
    active: Option<Cycle>,
    source_cursor: usize,
    cycle_not_before: Duration,
    restart_not_before: Duration,
    last_now: Duration,
}

impl Schedule {
    pub fn new(limits: Limits) -> Result<Self, Error> {
        if !(1..=32).contains(&limits.roots)
            || !(1..=2).contains(&limits.sources)
            || !(1..=4).contains(&limits.http_calls)
            || !(1..=121).contains(&limits.observations)
            || !(1..=16).contains(&limits.observed_height_advance)
            || limits.cycle.is_zero()
            || limits.cycle > Duration::from_secs(60)
            || limits.poll_interval.is_zero()
            || limits.cycle_cooldown < limits.cycle
            || limits.restart_cooldown < Duration::from_secs(60)
        {
            return Err(Error::InvalidLimits);
        }
        Ok(Self {
            limits,
            roots: VecDeque::new(),
            active: None,
            source_cursor: 0,
            cycle_not_before: Duration::ZERO,
            restart_not_before: Duration::ZERO,
            last_now: Duration::ZERO,
        })
    }

    fn clock(&mut self, now: Duration) -> Result<(), Error> {
        if now < self.last_now {
            return Err(Error::ClockWentBackwards);
        }
        self.last_now = now;
        Ok(())
    }

    /// Only a real UNKNOWN_ANCHOR rejection may supply a hint. The hint is
    /// deliberately not evidence that the payment or this root is valid.
    pub fn enqueue(&mut self, root: Root) -> Enqueue {
        if self.roots.contains(&root) {
            Enqueue::Coalesced
        } else if self.roots.len() == self.limits.roots {
            Enqueue::Full
        } else {
            self.roots.push_back(root);
            Enqueue::Inserted
        }
    }

    pub fn roots(&self) -> impl Iterator<Item = &Root> {
        self.roots.iter()
    }

    /// Membership comes only from a fresh committed writer snapshot. No
    /// remote header, status reply or negative cache can supply this predicate.
    pub fn remove_committed(&mut self, mut committed: impl FnMut(&Root) -> bool) {
        self.roots.retain(|root| !committed(root));
    }

    /// A cycle processes the whole bounded hint set. One node-wide cooldown
    /// also limits bogus-root and unavailable-source traffic before any restart.
    pub fn can_begin(&mut self, now: Duration, peer_count: usize) -> Result<bool, Error> {
        self.clock(now)?;
        Ok(self.active.is_none()
            && !self.roots.is_empty()
            && now >= self.cycle_not_before
            && peer_count != 0)
    }

    pub fn begin(&mut self, now: Duration, height: u64, peer_count: usize) -> Result<bool, Error> {
        if !self.can_begin(now, peer_count)? {
            return Ok(false);
        }
        let deadline = now
            .checked_add(self.limits.cycle)
            .ok_or(Error::TimeOverflow)?;
        let not_before = now
            .checked_add(self.limits.cycle_cooldown)
            .ok_or(Error::TimeOverflow)?;
        let first = self.source_cursor % peer_count;
        let mut source = first;
        let mut sources = VecDeque::new();
        for _ in 0..self.limits.sources.min(peer_count) {
            sources.push_back(source);
            source = if source == peer_count - 1 {
                0
            } else {
                source + 1
            };
        }
        self.source_cursor = if first == peer_count - 1 {
            0
        } else {
            first + 1
        };
        self.cycle_not_before = not_before;
        self.active = Some(Cycle {
            deadline,
            initial_height: height,
            last_height: height,
            next_poll: now,
            observations: 0,
            http_calls: 0,
            sources,
            restart_attempted: false,
        });
        Ok(true)
    }

    pub fn next_source(&mut self, now: Duration) -> Result<Option<usize>, Error> {
        self.clock(now)?;
        let cycle = self.active.as_mut().ok_or(Error::NoCycle)?;
        Ok(if now < cycle.deadline {
            cycle.sources.pop_front()
        } else {
            None
        })
    }

    /// Claim before starting each HTTP operation, including a failed one.
    pub fn claim_http(&mut self, now: Duration) -> Result<bool, Error> {
        self.clock(now)?;
        let cycle = self.active.as_mut().ok_or(Error::NoCycle)?;
        if now >= cycle.deadline || cycle.http_calls >= self.limits.http_calls {
            return Ok(false);
        }
        cycle.http_calls += 1;
        Ok(true)
    }

    /// Clamp the complete HTTP/control exchange, including connection setup,
    /// to this value as well as its individual deadline. Starting a bounded
    /// operation alone does not ensure it finishes before the cycle deadline.
    pub fn remaining(&mut self, now: Duration) -> Result<Duration, Error> {
        self.clock(now)?;
        let cycle = self.active.as_ref().ok_or(Error::NoCycle)?;
        Ok(cycle.deadline.saturating_sub(now))
    }

    /// Claim before sending the restart request. EOF, timeout, session change
    /// and an uncertain response never refund this global cooldown or permit.
    /// This only schedules a request; native signed-header verification is
    /// still required before the engine can accept it.
    pub fn claim_restart(&mut self, now: Duration) -> Result<Restart, Error> {
        self.clock(now)?;
        let cycle = self.active.as_mut().ok_or(Error::NoCycle)?;
        if now >= cycle.deadline {
            return Ok(Restart::Expired);
        }
        if cycle.restart_attempted {
            return Ok(Restart::AlreadyAttempted);
        }
        if now < self.restart_not_before {
            return Ok(Restart::Cooldown);
        }
        let not_before = now
            .checked_add(self.limits.restart_cooldown)
            .ok_or(Error::TimeOverflow)?;
        cycle.restart_attempted = true;
        self.restart_not_before = not_before;
        Ok(Restart::Claimed)
    }

    pub fn poll(&mut self, now: Duration, height: u64) -> Result<Poll, Error> {
        self.clock(now)?;
        let cycle = self.active.as_mut().ok_or(Error::NoCycle)?;
        if self.roots.is_empty() {
            return Ok(Poll::Stop(Stop::AllRootsCommitted));
        }
        if now >= cycle.deadline {
            return Ok(Poll::Stop(Stop::Deadline));
        }
        if height < cycle.last_height {
            return Ok(Poll::Stop(Stop::HeightWentBackwards));
        }
        cycle.last_height = height;
        // A sampled head may jump by more than this amount. This stops added
        // observation work; it neither caps nor stops normal native block sync.
        if height - cycle.initial_height >= self.limits.observed_height_advance {
            return Ok(Poll::Stop(Stop::ObservedHeightAdvance));
        }
        if now < cycle.next_poll {
            return Ok(Poll::Wait(
                (cycle.next_poll - now).min(cycle.deadline - now),
            ));
        }
        if cycle.observations >= self.limits.observations {
            return Ok(Poll::Stop(Stop::ObservationLimit));
        }
        cycle.next_poll = now
            .checked_add(self.limits.poll_interval)
            .ok_or(Error::TimeOverflow)?;
        cycle.observations += 1;
        Ok(Poll::ReadCommittedRoots)
    }

    /// No retry is scheduled by finishing. More work requires a later normal
    /// request; only time-based cooldowns and the fixed-source cursor survive.
    pub fn finish(&mut self, _reason: Stop) {
        self.active = None;
        self.roots.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seconds(n: u64) -> Duration {
        Duration::from_secs(n)
    }
    fn schedule() -> Schedule {
        Schedule::new(Limits::default()).unwrap()
    }

    #[test]
    fn distinct_roots_are_capped_across_the_active_cycle_and_duplicates_coalesce() {
        let mut s = schedule();
        for i in 0..32 {
            assert_eq!(s.enqueue([i; 32]), Enqueue::Inserted);
        }
        assert!(s.begin(seconds(0), 7, 3).unwrap());
        assert_eq!(s.enqueue([0; 32]), Enqueue::Coalesced);
        assert_eq!(s.enqueue([32; 32]), Enqueue::Full);
        assert_eq!(s.roots().count(), 32);
        assert!(!s.begin(seconds(0), 7, 3).unwrap());
        s.remove_committed(|root| root == &[0; 32]);
        assert_eq!(s.enqueue([32; 32]), Enqueue::Inserted);
        assert_eq!(s.roots().count(), 32);
    }

    #[test]
    fn committed_roots_drop_out_without_remote_work_or_negative_cache() {
        let mut s = schedule();
        s.enqueue([1; 32]);
        s.remove_committed(|_| true);
        assert!(!s.begin(seconds(0), 7, 3).unwrap());
        s.enqueue([2; 32]);
        assert!(s.begin(seconds(0), 7, 3).unwrap());
        s.remove_committed(|_| true);
        assert_eq!(
            s.poll(seconds(0), 7).unwrap(),
            Poll::Stop(Stop::AllRootsCommitted)
        );
    }

    #[test]
    fn eligibility_skips_cooldown_and_preflight_time_is_inside_cycle_deadline() {
        let mut s = schedule();
        assert!(!s.can_begin(seconds(0), 3).unwrap());
        s.enqueue([1; 32]);
        assert!(!s.can_begin(seconds(0), 0).unwrap());
        assert!(s.can_begin(seconds(0), 3).unwrap());
        // A caller spends two seconds obtaining its initial committed view,
        // then begins using the captured start instant, not a fresh instant.
        assert!(s.begin(seconds(0), 7, 3).unwrap());
        assert_eq!(s.remaining(seconds(2)).unwrap(), seconds(58));
        s.finish(Stop::SourcesUnavailable);
        s.enqueue([2; 32]);
        assert!(!s.can_begin(seconds(2), 3).unwrap());
        assert!(s.can_begin(seconds(60), 3).unwrap());
    }

    #[test]
    fn repeated_unknowns_cannot_schedule_an_automatic_retry() {
        let mut s = schedule();
        s.enqueue([1; 32]);
        assert!(s.begin(seconds(0), 7, 3).unwrap());
        s.enqueue([2; 32]);
        s.finish(Stop::SourcesUnavailable);
        assert!(!s.begin(seconds(60), 7, 3).unwrap());
        s.enqueue([1; 32]);
        assert!(s.begin(seconds(60), 7, 3).unwrap());
    }

    #[test]
    fn failed_cycles_obey_global_cooldown_and_first_source_rotates() {
        let mut s = schedule();
        for (round, expected) in [[0, 1], [1, 2], [2, 0], [0, 1]].into_iter().enumerate() {
            let now = seconds(round as u64 * 60);
            s.enqueue([1; 32]);
            assert!(s.begin(now, 7, 3).unwrap());
            for source in expected {
                assert_eq!(s.next_source(now).unwrap(), Some(source));
            }
            assert_eq!(s.next_source(now).unwrap(), None);
            s.finish(Stop::SourcesUnavailable);
            s.enqueue([2; 32]);
            assert!(!s.begin(now + seconds(59), 7, 3).unwrap());
        }
    }

    #[test]
    fn no_peer_means_no_restart_cycle_and_a_single_peer_is_not_duplicated() {
        let mut s = schedule();
        s.enqueue([1; 32]);
        assert!(!s.begin(seconds(0), 0, 0).unwrap());
        assert!(s.begin(seconds(0), 0, 1).unwrap());
        assert_eq!(s.next_source(seconds(0)).unwrap(), Some(0));
        assert_eq!(s.next_source(seconds(0)).unwrap(), None);
    }

    #[test]
    fn failed_requests_consume_http_budget_and_deadline_closes_all_work() {
        let mut s = schedule();
        s.enqueue([1; 32]);
        s.begin(seconds(0), 7, 3).unwrap();
        for _ in 0..4 {
            assert!(s.claim_http(seconds(0)).unwrap());
        }
        assert!(!s.claim_http(seconds(0)).unwrap());
        assert_eq!(s.next_source(seconds(60)).unwrap(), None);
        assert!(!s.claim_http(seconds(60)).unwrap());
        assert_eq!(s.claim_restart(seconds(60)).unwrap(), Restart::Expired);
        assert_eq!(s.poll(seconds(60), 7).unwrap(), Poll::Stop(Stop::Deadline));
    }

    #[test]
    fn lost_restart_reply_does_not_refund_permit_or_node_wide_cooldown() {
        let mut s = schedule();
        s.enqueue([1; 32]);
        s.begin(seconds(0), 7, 3).unwrap();
        assert_eq!(s.claim_restart(seconds(50)).unwrap(), Restart::Claimed);
        assert_eq!(
            s.claim_restart(seconds(51)).unwrap(),
            Restart::AlreadyAttempted
        );
        s.finish(Stop::ControlRefused);
        s.enqueue([2; 32]);
        assert!(s.begin(seconds(60), 8, 3).unwrap());
        assert_eq!(s.claim_restart(seconds(60)).unwrap(), Restart::Cooldown);
        assert_eq!(s.claim_restart(seconds(110)).unwrap(), Restart::Claimed);
    }

    #[test]
    fn observations_are_spaced_and_not_caught_up_in_a_burst() {
        let mut s = schedule();
        s.enqueue([1; 32]);
        s.begin(seconds(0), 7, 3).unwrap();
        assert_eq!(s.poll(seconds(0), 7).unwrap(), Poll::ReadCommittedRoots);
        assert_eq!(
            s.poll(seconds(0), 7).unwrap(),
            Poll::Wait(Duration::from_millis(500))
        );
        assert_eq!(s.poll(seconds(20), 8).unwrap(), Poll::ReadCommittedRoots);
        assert_eq!(
            s.poll(seconds(20), 8).unwrap(),
            Poll::Wait(Duration::from_millis(500))
        );
    }

    #[test]
    fn observation_count_stops_even_when_no_height_advances() {
        let mut s = Schedule::new(Limits {
            observations: 2,
            ..Limits::default()
        })
        .unwrap();
        s.enqueue([1; 32]);
        s.begin(seconds(0), 7, 3).unwrap();
        assert_eq!(s.poll(seconds(0), 7).unwrap(), Poll::ReadCommittedRoots);
        assert_eq!(s.poll(seconds(1), 7).unwrap(), Poll::ReadCommittedRoots);
        assert_eq!(
            s.poll(seconds(2), 7).unwrap(),
            Poll::Stop(Stop::ObservationLimit)
        );
    }

    #[test]
    fn sampled_height_jump_stops_added_work_without_claiming_a_native_cap() {
        let mut s = schedule();
        s.enqueue([1; 32]);
        s.begin(seconds(0), 7, 3).unwrap();
        assert_eq!(
            s.poll(seconds(1), 40).unwrap(),
            Poll::Stop(Stop::ObservedHeightAdvance)
        );
    }

    #[test]
    fn polling_wait_and_call_budget_stop_at_the_absolute_deadline() {
        let mut s = schedule();
        s.enqueue([1; 32]);
        s.begin(seconds(0), 7, 3).unwrap();
        let near = Duration::from_millis(59_900);
        assert_eq!(s.poll(near, 7).unwrap(), Poll::ReadCommittedRoots);
        assert_eq!(
            s.poll(near, 7).unwrap(),
            Poll::Wait(Duration::from_millis(100))
        );
        assert_eq!(s.remaining(near).unwrap(), Duration::from_millis(100));
        assert_eq!(s.remaining(seconds(60)).unwrap(), Duration::ZERO);
        assert_eq!(s.poll(seconds(60), 7).unwrap(), Poll::Stop(Stop::Deadline));
    }

    #[test]
    fn regression_and_time_overflow_fail_closed() {
        let mut s = schedule();
        s.enqueue([1; 32]);
        s.begin(seconds(1), 7, 3).unwrap();
        assert_eq!(s.poll(seconds(2), 8).unwrap(), Poll::ReadCommittedRoots);
        assert_eq!(
            s.poll(seconds(3), 7).unwrap(),
            Poll::Stop(Stop::HeightWentBackwards)
        );
        assert_eq!(s.claim_http(seconds(2)), Err(Error::ClockWentBackwards));
        s.finish(Stop::Shutdown);
        s.enqueue([1; 32]);
        assert_eq!(s.begin(Duration::MAX, 7, 3), Err(Error::TimeOverflow));
        assert_eq!(s.claim_http(Duration::MAX), Err(Error::NoCycle));
    }

    #[test]
    fn operational_limits_cannot_disable_bounds_or_restart_cooldown() {
        for limits in [
            Limits {
                roots: 33,
                ..Limits::default()
            },
            Limits {
                sources: 3,
                ..Limits::default()
            },
            Limits {
                http_calls: 5,
                ..Limits::default()
            },
            Limits {
                observations: 122,
                ..Limits::default()
            },
            Limits {
                observed_height_advance: 0,
                ..Limits::default()
            },
            Limits {
                cycle: seconds(61),
                ..Limits::default()
            },
            Limits {
                poll_interval: Duration::ZERO,
                ..Limits::default()
            },
            Limits {
                cycle_cooldown: seconds(59),
                ..Limits::default()
            },
            Limits {
                restart_cooldown: seconds(59),
                ..Limits::default()
            },
        ] {
            assert!(matches!(Schedule::new(limits), Err(Error::InvalidLimits)));
        }
    }
}
