//! One native opening, created before prompts. Lock cannot be undone by a late
//! successful factor check or provider response.
use super::*;
use crate::native_session::{LifecycleEvent, SessionTimers};
use std::sync::{
    Mutex, Weak,
    atomic::{AtomicU16, Ordering},
};
struct OpeningState {
    revoked: bool,
    target: Option<Weak<InteractiveAuthority>>,
    closed: Option<Weak<AtomicBool>>,
}
struct Shared {
    state: Mutex<OpeningState>,
    windows: AtomicU16,
}
#[derive(Clone)]
pub struct CatalogLifecycle(Arc<Shared>);
impl CatalogLifecycle {
    pub(crate) fn check_pending(&self) -> Result<()> {
        if self.0.state.lock().map_err(refused)?.revoked {
            Err(WalletError::RecoveryGuarded)
        } else {
            Ok(())
        }
    }
    pub fn notify(&self, event: LifecycleEvent) -> Result<bool> {
        let revoke = match event {
            LifecycleEvent::ManualLock
            | LifecycleEvent::ScreenLock
            | LifecycleEvent::SessionSwitch
            | LifecycleEvent::Sleep
            | LifecycleEvent::Hibernate
            | LifecycleEvent::Restart => true,
            LifecycleEvent::WindowOpened => {
                self.0
                    .windows
                    .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                        n.checked_add(1).filter(|v| *v <= 64)
                    })
                    .map_err(refused)?;
                false
            }
            LifecycleEvent::WindowClosed => {
                self.0
                    .windows
                    .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                        Some(n.saturating_sub(1))
                    })
                    .map_err(refused)?
                    <= 1
            }
            LifecycleEvent::Minimize
            | LifecycleEvent::ApplicationSwitch
            | LifecycleEvent::ScreenUnlock => false,
        };
        if revoke {
            let target = {
                let mut state = self.0.state.lock().map_err(refused)?;
                state.revoked = true;
                if let Some(closed) = state.closed.as_ref().and_then(Weak::upgrade) {
                    closed.store(true, Ordering::Release);
                }
                state.target.as_ref().and_then(Weak::upgrade)
            };
            if let Some(gate) = target {
                gate.revoke();
            }
        }
        Ok(revoke)
    }
}
pub struct CatalogOpening {
    lifecycle: CatalogLifecycle,
    completed: bool,
}
impl CatalogOpening {
    pub fn lifecycle_handle(&self) -> CatalogLifecycle {
        self.lifecycle.clone()
    }
    pub fn timers(&self) -> SessionTimers {
        SessionTimers::default()
    }
    pub fn check_pending(&self) -> Result<()> {
        if self.lifecycle.0.state.lock().map_err(refused)?.revoked {
            Err(WalletError::RecoveryGuarded)
        } else {
            Ok(())
        }
    }
    pub(super) fn finish(
        mut self,
        work: impl FnOnce() -> Result<(NativeCatalog, Session)>,
    ) -> Result<(NativeCatalog, Session)> {
        self.check_pending()?;
        let (native, session) = work()?;
        let mut state = self.lifecycle.0.state.lock().map_err(refused)?;
        if state.revoked {
            native.gate.revoke();
            return Err(WalletError::RecoveryGuarded);
        }
        state.target = Some(Arc::downgrade(&native.gate));
        state.closed = Some(Arc::downgrade(&native.closed));
        native
            .gate
            .publish_session(&session, || ())
            .map_err(refused)?;
        self.completed = true;
        drop(state);
        Ok((native, session))
    }
    pub fn open_source(
        self,
        directory: &Path,
        id: Id,
        current: Credential<'_>,
        endpoints: [PathBuf; 2],
    ) -> Result<(NativeCatalog, Session)> {
        self.finish(|| NativeCatalog::open_source(directory, id, current, endpoints))
    }
    pub fn open_source_resume(
        self,
        directory: &Path,
        id: Id,
        current: Credential<'_>,
        endpoints: [PathBuf; 2],
    ) -> Result<(NativeCatalog, Session)> {
        self.finish(|| NativeCatalog::open_source_resume(directory, id, current, endpoints))
    }
    pub fn open_recovered(
        self,
        directory: &Path,
        id: Id,
        current: Credential<'_>,
        endpoints: [PathBuf; 2],
    ) -> Result<(NativeCatalog, Session)> {
        self.finish(|| NativeCatalog::open_recovered(directory, id, current, endpoints))
    }
    pub fn begin_recovery(
        self,
        inactive: crate::wallet_recovery_package::portable::InactiveImport,
        companion: &Path,
        identity: &age::x25519::Identity,
        directory: &Path,
        id: Id,
        endpoints: [PathBuf; 2],
        method: Protection<'_>,
    ) -> Result<(NativeCatalog, Session)> {
        self.finish(|| {
            NativeCatalog::begin_recovery(
                inactive, companion, identity, directory, id, endpoints, method,
            )
        })
    }
    pub fn resume_recovery_staging(
        self,
        inactive: crate::wallet_recovery_package::portable::InactiveImport,
        companion: &Path,
        identity: &age::x25519::Identity,
        directory: &Path,
        id: Id,
        endpoints: [PathBuf; 2],
        current: Credential<'_>,
    ) -> Result<(NativeCatalog, Session)> {
        self.finish(|| {
            NativeCatalog::resume_recovery_staging(
                inactive, companion, identity, directory, id, endpoints, current,
            )
        })
    }
}
impl Drop for CatalogOpening {
    fn drop(&mut self) {
        if !self.completed {
            if let Ok(mut state) = self.lifecycle.0.state.lock() {
                state.revoked = true;
            }
        }
    }
}
impl NativeCatalog {
    pub fn begin_opening() -> CatalogOpening {
        CatalogOpening {
            lifecycle: CatalogLifecycle(Arc::new(Shared {
                state: Mutex::new(OpeningState {
                    revoked: false,
                    target: None,
                    closed: None,
                }),
                windows: AtomicU16::new(1),
            })),
            completed: false,
        }
    }
    pub fn lifecycle_handle(&self) -> CatalogLifecycle {
        CatalogLifecycle(Arc::new(Shared {
            state: Mutex::new(OpeningState {
                revoked: false,
                target: Some(Arc::downgrade(&self.gate)),
                closed: Some(Arc::downgrade(&self.closed)),
            }),
            windows: AtomicU16::new(1),
        }))
    }
    pub fn timers(&self) -> SessionTimers {
        SessionTimers::default()
    }
}
