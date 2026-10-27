//! One cumulative I/O allowance, extended only by synchronous authorization.
//! This never extends the caller's absolute parent or detaches a callback.
use super::*;
use std::sync::Mutex;

struct State {
    parent: Option<Instant>,
    end: Option<Instant>,
}
impl State {
    fn check(&self, now: Instant) -> Result<Instant> {
        let end = self.end.ok_or(Code::Unavailable)?;
        let end = self.parent.map_or(end, |parent| end.min(parent));
        if now >= end {
            return Err(Code::Unavailable);
        }
        Ok(end)
    }
    fn start(&mut self, now: Instant, allowance: Duration) -> Result<()> {
        let end = now.checked_add(allowance).ok_or(Code::Unavailable)?;
        if self.end.is_some()
            || allowance.is_zero()
            || self.parent.is_some_and(|parent| end > parent)
        {
            return Err(Code::Unavailable);
        }
        self.end = Some(end);
        self.check(now).map(|_| ())
    }
    fn finish_guard(&mut self, start: Instant, end: Instant) -> Result<()> {
        // A guard cannot revive an already expired I/O allowance.
        let previous = self.check(start)?;
        let elapsed = end.checked_duration_since(start).ok_or(Code::Unavailable)?;
        let extended = previous.checked_add(elapsed).ok_or(Code::Unavailable)?;
        self.end = Some(self.parent.map_or(extended, |parent| extended.min(parent)));
        // Never dispatch by truncating the unspent I/O allowance after a guard.
        if self.parent.is_some_and(|parent| extended > parent) {
            return Err(Code::Unavailable);
        }
        self.check(end).map(|_| ())
    }
}

#[derive(Clone)]
pub(super) struct Budget(Arc<Mutex<State>>);
impl Budget {
    pub(super) fn with_deadline(end: Instant) -> Result<Self> {
        let state = State {
            parent: Some(end),
            end: Some(end),
        };
        state.check(Instant::now())?;
        Ok(Self(Arc::new(Mutex::new(state))))
    }
    pub(super) fn new(parent: Instant) -> Self {
        Self(Arc::new(Mutex::new(State {
            parent: Some(parent),
            end: None,
        })))
    }
    pub(super) fn without_parent() -> Self {
        Self(Arc::new(Mutex::new(State {
            parent: None,
            end: None,
        })))
    }
    pub(super) fn start(&self, allowance: Duration) -> Result<()> {
        self.0
            .lock()
            .map_err(|_| Code::Unavailable)?
            .start(Instant::now(), allowance)
    }
    pub(super) fn deadline(&self) -> Result<Instant> {
        self.0
            .lock()
            .map_err(|_| Code::Unavailable)?
            .check(Instant::now())
    }
    // Observation only: None includes an unstarted or unavailable budget.
    pub(super) fn remaining_ms(&self) -> Option<u128> {
        let state = self.0.lock().ok()?;
        let end = state.end?;
        Some(
            state
                .parent
                .map_or(end, |parent| end.min(parent))
                .saturating_duration_since(Instant::now())
                .as_millis(),
        )
    }
    pub(super) fn check(&self) -> Result<()> {
        self.deadline().map(|_| ())
    }
    pub(super) fn limit(&self, allowance: Duration) -> Result<()> {
        let now = Instant::now();
        let mut state = self.0.lock().map_err(|_| Code::Unavailable)?;
        let previous = state.check(now)?;
        state.end = Some(previous.min(now.checked_add(allowance).ok_or(Code::Unavailable)?));
        state.check(now).map(|_| ())
    }
    pub(super) fn guard<F: FnMut() -> Result<()>>(&self, guard: &mut F) -> Result<()> {
        self.check()?;
        let start = Instant::now();
        let result = guard();
        let end = Instant::now();
        // Account only the callback itself, including a failed callback. No
        // state lock is held across authorization or any nested owner IPC.
        self.0
            .lock()
            .map_err(|_| Code::Unavailable)?
            .finish_guard(start, end)?;
        result
    }
}

pub(super) async fn run<T>(budget: &Budget, task: impl Future<Output = Result<T>>) -> Result<T> {
    let mut task = std::pin::pin!(task);
    let mut sleep = Box::pin(tokio::time::sleep_until(budget.deadline()?.into()));
    std::future::poll_fn(|cx| {
        // Check before polling even if the task would immediately return Ready.
        let end = match budget.deadline() {
            Ok(end) => end,
            Err(error) => return Poll::Ready(Err(error)),
        };
        sleep.as_mut().reset(end.into());
        let result = task.as_mut().poll(cx);
        // Synchronous authorization may have moved the I/O end. Conversely,
        // socket/read/decode work may have exhausted it during this very poll.
        let end = match budget.deadline() {
            Ok(end) => end,
            Err(error) => return Poll::Ready(Err(error)),
        };
        sleep.as_mut().reset(end.into());
        if let Poll::Ready(result) = result {
            return Poll::Ready(result);
        }
        if sleep.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(Code::Unavailable));
        }
        Poll::Pending
    })
    .await
}

/// Checks the budget at actual I/O boundaries, after any outer write guard and
/// again after the inner poll. A late result never authorizes another write.
pub(super) struct BudgetIo<S> {
    pub(super) stream: S,
    pub(super) budget: Option<Budget>,
}
impl<S: Unpin> BudgetIo<S> {
    fn poll_checked<T>(
        &mut self,
        cx: &mut Context<'_>,
        poll: impl FnOnce(Pin<&mut S>, &mut Context<'_>) -> Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        let check = |budget: &Option<Budget>| {
            if let Some(budget) = budget {
                budget
                    .check()
                    .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?;
            }
            Ok::<_, io::Error>(())
        };
        if let Err(error) = check(&self.budget) {
            return Poll::Ready(Err(error));
        }
        let result = poll(Pin::new(&mut self.stream), cx);
        if let Err(error) = check(&self.budget) {
            return Poll::Ready(Err(error));
        }
        result
    }
}
impl<S: AsyncRead + Unpin> AsyncRead for BudgetIo<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.get_mut()
            .poll_checked(cx, |stream, cx| stream.poll_read(cx, buf))
    }
}
impl<S: AsyncWrite + Unpin> AsyncWrite for BudgetIo<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.get_mut()
            .poll_checked(cx, |stream, cx| stream.poll_write(cx, buf))
    }
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.get_mut()
            .poll_checked(cx, |stream, cx| stream.poll_write_vectored(cx, bufs))
    }
    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut()
            .poll_checked(cx, |stream, cx| stream.poll_flush(cx))
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut()
            .poll_checked(cx, |stream, cx| stream.poll_shutdown(cx))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cumulative_io_budget_excludes_only_guard_intervals() {
        let base = Instant::now();
        let mut state = State {
            parent: Some(base + Duration::from_secs(100)),
            end: None,
        };
        state.start(base, Duration::from_secs(30)).unwrap();
        state
            .finish_guard(
                base + Duration::from_secs(4),
                base + Duration::from_secs(10),
            )
            .unwrap();
        assert_eq!(
            state.check(base + Duration::from_secs(10)).unwrap(),
            base + Duration::from_secs(36)
        );
        state
            .finish_guard(
                base + Duration::from_secs(20),
                base + Duration::from_secs(27),
            )
            .unwrap();
        assert_eq!(
            state.check(base + Duration::from_secs(27)).unwrap(),
            base + Duration::from_secs(43)
        );
        // The 14 seconds outside the guards were charged, not reset per write.
        assert!(state.check(base + Duration::from_secs(43)).is_err());
    }

    #[test]
    fn parent_expiry_during_guard_cannot_extend_or_revive_budget() {
        let base = Instant::now();
        let mut state = State {
            parent: Some(base + Duration::from_secs(35)),
            end: None,
        };
        state.start(base, Duration::from_secs(30)).unwrap();
        assert!(
            state
                .finish_guard(
                    base + Duration::from_secs(4),
                    base + Duration::from_secs(36)
                )
                .is_err()
        );
        assert!(state.check(base + Duration::from_secs(36)).is_err());
        let mut state = State {
            parent: Some(base + Duration::from_secs(100)),
            end: None,
        };
        state.start(base, Duration::from_secs(30)).unwrap();
        assert!(
            state
                .finish_guard(
                    base + Duration::from_secs(31),
                    base + Duration::from_secs(32)
                )
                .is_err()
        );
    }

    #[test]
    fn positive_parent_remainder_must_fit_unspent_cumulative_io() {
        let base = Instant::now();
        let mut state = State {
            parent: Some(base + Duration::from_secs(40)),
            end: None,
        };
        state.start(base, Duration::from_secs(30)).unwrap();
        // Twenty seconds remain in the parent, but twenty-five I/O seconds are
        // unspent. A guard cannot authorize a write with that shortened reply.
        assert!(
            state
                .finish_guard(
                    base + Duration::from_secs(5),
                    base + Duration::from_secs(20)
                )
                .is_err()
        );
    }

    #[tokio::test]
    async fn expired_budget_refuses_scalar_and_vectored_writes_after_guard() {
        use tokio::io::AsyncWriteExt;
        for vectored in [false, true] {
            let (stream, mut reader) = tokio::io::duplex(64);
            let budget = Budget::new(Instant::now() + Duration::from_secs(10));
            budget.start(Duration::from_secs(2)).unwrap();
            let guard_budget = budget.clone();
            let mut writer = super::super::GuardedIo {
                #[cfg(feature = "local-fault-tests")]
                first_payment_write: false,
                stream: BudgetIo {
                    stream,
                    budget: Some(budget.clone()),
                },
                guard: Box::new(move || {
                    // Deterministically expire the parent inside authorization.
                    guard_budget.0.lock().unwrap().parent = Some(Instant::now());
                    Ok(())
                }),
            };
            let error = if vectored {
                writer
                    .write_vectored(&[io::IoSlice::new(b"secret")])
                    .await
                    .unwrap_err()
            } else {
                writer.write(b"secret").await.unwrap_err()
            };
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
            drop(writer);
            let mut bytes = Vec::new();
            tokio::io::AsyncReadExt::read_to_end(&mut reader, &mut bytes)
                .await
                .unwrap();
            assert!(bytes.is_empty());
        }
    }

    #[tokio::test]
    async fn budget_checks_after_inner_ready_and_before_task_poll() {
        let budget = Budget::new(Instant::now() + Duration::from_secs(10));
        budget.start(Duration::from_secs(2)).unwrap();
        let inner_budget = budget.clone();
        assert!(
            run(&budget, async move {
                inner_budget.0.lock().unwrap().parent = Some(Instant::now());
                Ok(())
            })
            .await
            .is_err()
        );
        let mut polled = false;
        assert!(
            run(&budget, async {
                polled = true;
                Ok(())
            })
            .await
            .is_err()
        );
        assert!(!polled);
    }

    #[tokio::test]
    async fn stream_poll_cannot_return_late_success() {
        use tokio::io::AsyncWriteExt;
        struct ExpiresOnWrite(Budget);
        impl AsyncWrite for ExpiresOnWrite {
            fn poll_write(
                self: Pin<&mut Self>,
                _: &mut Context<'_>,
                bytes: &[u8],
            ) -> Poll<io::Result<usize>> {
                self.0.0.lock().unwrap().parent = Some(Instant::now());
                Poll::Ready(Ok(bytes.len()))
            }
            fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        let budget = Budget::new(Instant::now() + Duration::from_secs(10));
        budget.start(Duration::from_secs(2)).unwrap();
        let mut stream = BudgetIo {
            stream: ExpiresOnWrite(budget.clone()),
            budget: Some(budget),
        };
        assert_eq!(
            stream.write(b"x").await.unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
    }

    #[tokio::test]
    async fn guard_extension_rearms_sleep_without_renewing_io_allowance() {
        let budget = Budget::new(Instant::now() + Duration::from_secs(2));
        budget.start(Duration::from_millis(40)).unwrap();
        let guarded = budget.clone();
        run(&budget, async move {
            guarded.guard(&mut || {
                std::thread::sleep(Duration::from_millis(80));
                Ok(())
            })?;
            // Force another poll after the original, unextended timer expired.
            tokio::task::yield_now().await;
            Ok(())
        })
        .await
        .unwrap();
    }

    #[test]
    fn response_budget_only_shortens_the_accepted_connection_cap() {
        let cap =
            Instant::now() + Duration::from_secs(super::super::GUARDED_LOCAL_CONNECTION_SECONDS);
        let budget = Budget::with_deadline(cap).unwrap();
        budget.limit(Duration::from_secs(30)).unwrap();
        let response_end = budget.deadline().unwrap();
        assert!(response_end < cap);
        budget.limit(Duration::from_secs(60)).unwrap();
        assert_eq!(budget.deadline().unwrap(), response_end);
    }
}
