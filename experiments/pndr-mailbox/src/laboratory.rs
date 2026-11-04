//! Owner-local S12h composition. Private binary files keep authority out of argv.
use super::{
    Error, Metrics, Result, admission as a, catalog as c, journal as j, protocol as p,
    publication as v,
    store::{Limits, Store},
};
use std::{
    io::{Read, Write},
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;
pub const PRIVATE: &str = "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S12h/attempt-01";
pub const PRIVATE_S17: &str = "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S17/attempt-01";
pub const PRIVATE_S17_RESUMPTION: &str =
    "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S17/resumption-01";
pub const PRIVATE_S18: &str = "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S18/attempt-01";
pub const PRIVATE_S18_NEXT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S18/attempt-02";
pub const PRIVATE_S19: &str = "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S19/attempt-01";
pub const PRIVATE_S23: &str = "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S23/attempt-01";
pub const PRIVATE_S25: &str =
    "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S25/attempt-01/offline";
pub const PRIVATE_S26: &str = "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S26/attempt-01";
pub const PRIVATE_NAM_S07: &str = "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-NAM/S07/run-03";
pub const PRIVATE_NAM_S08: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-s08-dpos-i1-source/.local/CEC-NAM/S08/integration-run-01";
pub const PRIVATE_NAM_S08_SECOND: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-s08-dpos-i1-source/.local/CEC-NAM/S08/integration-run-02";
pub const PRIVATE_NAM_S09: &str = "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-NAM/S09/run-01";
pub const PRIVATE_NAM_S10_PREFLIGHT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-NAM/S10/preflight-03";
pub const PRIVATE_NAM_S10: &str = "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-NAM/S10/run-01";
pub const PRIVATE_DPOS_I5: &str =
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/CEC-DPoS/S04-I5/run-r3-01";
pub const PRIVATE_DPOS_P6: &str =
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/CEC-DPoS/S05-P6/run-01";
pub const PRIVATE_DPOS_P7: &str =
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/CEC-DPoS/S05-P7/run-01";
pub const PRIVATE_DPOS_P10: &str =
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/CEC-DPoS/S05-P10/run-04";
pub const PRIVATE_DPOS_P11: &str =
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/CEC-DPoS/S05-P11/run-01";
pub const PRIVATE_DPOS_P9: &str =
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/CEC-DPoS/S05-P9/run-01";
pub const PRIVATE_S28: &str = "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S28/run-01";
pub const PRIVATE_S29: &str = "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S29/run-01";
pub const PRIVATE_S30: &str = "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S30/run-01";
pub const PRIVATE_S29_SECOND: &str =
    "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S29/run-02";

pub fn is_current_nam_root(path: &Path) -> bool {
    [
        PRIVATE_NAM_S07,
        PRIVATE_NAM_S08,
        PRIVATE_NAM_S08_SECOND,
        PRIVATE_NAM_S09,
        PRIVATE_NAM_S10_PREFLIGHT,
        PRIVATE_NAM_S10,
    ]
    .into_iter()
    .any(|root| path.as_os_str() == Path::new(root).as_os_str())
}

/// The two closed S10 fixtures select the existing finite DPoS DATA capacity.
/// This routing predicate grants no enrollment, signer or service authority.
pub fn is_nam_s10_root(path: &Path) -> bool {
    [PRIVATE_NAM_S10_PREFLIGHT, PRIVATE_NAM_S10]
        .into_iter()
        .any(|root| path.as_os_str() == Path::new(root).as_os_str())
}

pub fn is_dpos_p6_root(path: &Path) -> bool {
    path.as_os_str() == Path::new(PRIVATE_DPOS_P6).as_os_str()
}
pub fn is_dpos_p7_root(path: &Path) -> bool {
    path.as_os_str() == Path::new(PRIVATE_DPOS_P7).as_os_str()
}
pub fn is_dpos_p9_root(path: &Path) -> bool {
    path.as_os_str() == Path::new(PRIVATE_DPOS_P9).as_os_str()
}
pub fn is_dpos_p10_root(path: &Path) -> bool {
    path.as_os_str() == Path::new(PRIVATE_DPOS_P10).as_os_str()
}
pub fn is_dpos_p11_root(path: &Path) -> bool {
    path.as_os_str() == Path::new(PRIVATE_DPOS_P11).as_os_str()
}
/// Routing only: both profiles independently authenticate the original pair,
/// kit/enrollment and signed writer ancestry before recovery authority opens.
pub fn is_dpos_same_pair_recovery_root(path: &Path) -> bool {
    is_dpos_p10_root(path) || is_dpos_p11_root(path)
}
pub fn is_dpos_original_operator_root(path: &Path) -> bool {
    is_dpos_p7_root(path) || is_dpos_p9_root(path) || is_dpos_same_pair_recovery_root(path)
}
/// Existing finite 4096 DATA envelope. Original authority is checked separately.
pub fn uses_dpos_local_capacity(path: &Path) -> bool {
    is_nam_s10_root(path)
        || is_dpos_i5_root(path)
        || is_dpos_p6_root(path)
        || is_dpos_original_operator_root(path)
}
pub fn is_dpos_i5_root(path: &Path) -> bool {
    path.as_os_str() == Path::new(PRIVATE_DPOS_I5).as_os_str()
}

fn is_dpos_p6_path(path: &Path) -> bool {
    path.to_str().is_some_and(|text| {
        (text == PRIVATE_DPOS_P6
            || text
                .strip_prefix(PRIVATE_DPOS_P6)
                .is_some_and(|tail| tail.starts_with('/')))
            && text
                .split('/')
                .skip(1)
                .all(|part| !matches!(part, "" | "." | ".."))
    })
}
fn is_dpos_p7_path(path: &Path) -> bool {
    path.to_str().is_some_and(|text| {
        (text == PRIVATE_DPOS_P7
            || text
                .strip_prefix(PRIVATE_DPOS_P7)
                .is_some_and(|tail| tail.starts_with('/')))
            && text
                .split('/')
                .skip(1)
                .all(|part| !matches!(part, "" | "." | ".."))
    })
}
fn is_dpos_p9_path(path: &Path) -> bool {
    path.to_str().is_some_and(|text| {
        (text == PRIVATE_DPOS_P9
            || text
                .strip_prefix(PRIVATE_DPOS_P9)
                .is_some_and(|tail| tail.starts_with('/')))
            && text
                .split('/')
                .skip(1)
                .all(|part| !matches!(part, "" | "." | ".."))
    })
}
fn is_dpos_recovery_path(path: &Path, root: &Path) -> bool {
    path.to_str()
        .zip(root.to_str())
        .is_some_and(|(text, root)| {
            (text == root
                || text
                    .strip_prefix(root)
                    .is_some_and(|tail| tail.starts_with('/')))
                && text
                    .split('/')
                    .skip(1)
                    .all(|part| !matches!(part, "" | "." | ".."))
        })
}
fn is_dpos_i5_path(path: &Path) -> bool {
    path.to_str().is_some_and(|text| {
        (text == PRIVATE_DPOS_I5
            || text
                .strip_prefix(PRIVATE_DPOS_I5)
                .is_some_and(|tail| tail.starts_with('/')))
            && text
                .split('/')
                .skip(1)
                .all(|part| !matches!(part, "" | "." | ".."))
    })
}

/// Storage allocation only. Original enrollment and the selected native
/// descriptor/permit must independently agree on the distinct I5 profile.
pub fn is_current_local_owner_root(path: &Path) -> bool {
    is_current_nam_root(path) || uses_dpos_local_capacity(path)
}

/// Finite fresh-fixture delivery grant selection. Existing signed grants are
/// never expanded or converted on reopen.
pub fn delivery_object_allowance(path: &Path) -> u32 {
    if current_local_root(path).is_some_and(|run| is_current_local_owner_root(&run)) {
        8
    } else {
        3
    }
}

/// Current fresh local lifecycle allocation; no historical state is admitted.
pub fn current_local_root(path: &Path) -> Option<PathBuf> {
    if !path.is_absolute()
        || !path.components().all(|part| {
            matches!(
                part,
                std::path::Component::Normal(_) | std::path::Component::RootDir
            )
        })
    {
        return None;
    }
    let parent = Path::new(PRIVATE_S28).parent()?;
    [
        "run-01",
        "run-02",
        "run-03",
        "run-04",
        "capacity-recovery-01/offline",
    ]
    .into_iter()
    .map(|name| parent.join(name))
    .chain([
        PathBuf::from(PRIVATE_NAM_S07),
        PathBuf::from(PRIVATE_NAM_S08),
        PathBuf::from(PRIVATE_NAM_S08_SECOND),
        PathBuf::from(PRIVATE_NAM_S09),
        PathBuf::from(PRIVATE_NAM_S10_PREFLIGHT),
        PathBuf::from(PRIVATE_NAM_S10),
        PathBuf::from(PRIVATE_DPOS_I5),
        PathBuf::from(PRIVATE_DPOS_P6),
        PathBuf::from(PRIVATE_DPOS_P7),
        PathBuf::from(PRIVATE_DPOS_P9),
        PathBuf::from(PRIVATE_DPOS_P10),
        PathBuf::from(PRIVATE_DPOS_P11),
        PathBuf::from(PRIVATE_S29),
        PathBuf::from(PRIVATE_S29_SECOND),
        PathBuf::from(PRIVATE_S30),
        PathBuf::from("/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S30/check-b-absent-02"),
        PathBuf::from("/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S30/check-r2-01"),
    ])
    .find(|root| {
        path.starts_with(root)
            && (!is_nam_s10_root(root) || is_dpos_recovery_path(path, root))
            && (!is_dpos_i5_root(root) || is_dpos_i5_path(path))
            && (!is_dpos_p6_root(root) || is_dpos_p6_path(path))
            && (!is_dpos_p7_root(root) || is_dpos_p7_path(path))
            && (!is_dpos_p9_root(root) || is_dpos_p9_path(path))
            && (!is_dpos_same_pair_recovery_root(root) || is_dpos_recovery_path(path, root))
    })
}
pub fn is_s28_capacity_path(path: &Path) -> bool {
    let parent = Path::new(PRIVATE_S28).parent().expect("fixed root");
    path.is_absolute()
        && [
            PathBuf::from(PRIVATE_NAM_S07),
            PathBuf::from(PRIVATE_NAM_S08),
            PathBuf::from(PRIVATE_NAM_S08_SECOND),
            PathBuf::from(PRIVATE_NAM_S09),
            PathBuf::from(PRIVATE_NAM_S10_PREFLIGHT),
            PathBuf::from(PRIVATE_NAM_S10),
            PathBuf::from(PRIVATE_DPOS_I5),
            PathBuf::from(PRIVATE_DPOS_P6),
            PathBuf::from(PRIVATE_DPOS_P7),
            PathBuf::from(PRIVATE_DPOS_P9),
            PathBuf::from(PRIVATE_DPOS_P10),
            PathBuf::from(PRIVATE_DPOS_P11),
            parent.join("run-03"),
            parent.join("run-04"),
            parent.join("capacity-recovery-01/offline"),
            PathBuf::from(PRIVATE_S29),
            PathBuf::from(PRIVATE_S29_SECOND),
            PathBuf::from(PRIVATE_S30),
            PathBuf::from(
                "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S30/check-b-absent-02",
            ),
            PathBuf::from("/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S30/check-r2-01"),
        ]
        .iter()
        .any(|root| {
            path.starts_with(root)
                && (!is_nam_s10_root(root) || is_dpos_recovery_path(path, root))
                && (!is_dpos_i5_root(root) || is_dpos_i5_path(path))
                && (!is_dpos_p6_root(root) || is_dpos_p6_path(path))
                && (!is_dpos_p7_root(root) || is_dpos_p7_path(path))
                && (!is_dpos_p9_root(root) || is_dpos_p9_path(path))
                && (!is_dpos_same_pair_recovery_root(root) || is_dpos_recovery_path(path, root))
        })
        && path.components().all(|part| {
            matches!(
                part,
                std::path::Component::Normal(_) | std::path::Component::RootDir
            )
        })
}
pub fn is_s28_path(path: &Path) -> bool {
    path.is_absolute()
        && current_local_root(path).is_some()
        && path.components().all(|part| {
            matches!(
                part,
                std::path::Component::Normal(_) | std::path::Component::RootDir
            )
        })
}

thread_local! {
    static S23_REQUEST_DEADLINE: std::cell::Cell<Option<Instant>> = const { std::cell::Cell::new(None) };
}
/// The synchronous S23 coordinator owns this scope; nested work cannot widen it.
pub struct S23RequestScope(Option<Instant>, std::marker::PhantomData<std::rc::Rc<()>>);
impl Drop for S23RequestScope {
    fn drop(&mut self) {
        S23_REQUEST_DEADLINE.set(self.0);
    }
}
pub fn s23_request_scope(deadline: Instant) -> S23RequestScope {
    let previous = S23_REQUEST_DEADLINE.get();
    S23_REQUEST_DEADLINE.set(Some(previous.map_or(deadline, |old| old.min(deadline))));
    S23RequestScope(previous, std::marker::PhantomData)
}
pub fn s23_scoped_deadline(deadline: Instant) -> Instant {
    S23_REQUEST_DEADLINE
        .get()
        .map_or(deadline, |parent| parent.min(deadline))
}
pub fn s23_coordinator_budget(op: u8) -> Duration {
    Duration::from_secs(match op {
        // Whole archive publication includes both finite uploads and the
        // signed reconciliation tail inside this one unchanged request.
        3 | 32 => 900,
        1 | 2 | 17..=21 | 23 | 32..=34 => 600,
        _ => 120,
    })
}
/// The caller selects the retained financial P or original-only cold S listener.
/// Probe listeners (including j3) retain their independently measured budgets.
pub fn s23_selected_coordinator_budget(
    op: u8,
    retained_financial: bool,
    retained_cold: bool,
) -> Duration {
    if retained_financial && matches!(op, 3 | 17 | 21) || retained_cold && matches!(op, 32 | 33) {
        Duration::from_secs(1800)
    } else {
        s23_coordinator_budget(op)
    }
}
// Best-effort unit diagnostics; never format the I/O error's arbitrary text.
fn exchange_failure(stage: &'static str, class: Error, error: Option<&std::io::Error>) -> Error {
    let _ = writeln!(
        std::io::stderr().lock(),
        "PNDR_LOCAL_EXCHANGE_FAILURE stage={stage} class={class:?} kind={:?} errno={:?}",
        error.map(std::io::Error::kind),
        error.and_then(std::io::Error::raw_os_error),
    );
    class
}
/// The gateway framing carries no deadline. Admit its unchanged full allowance
/// before dispatch, rather than cancel a child still permitted to send bytes.
pub(crate) fn s23_admit_gateway(endpoint: &Path) -> Result<()> {
    if let (Some(parent), Some(response)) = (
        S23_REQUEST_DEADLINE.get(),
        s23_gateway_response_budget(endpoint),
    ) {
        let required = response + Duration::from_secs(10);
        if parent
            .checked_duration_since(Instant::now())
            .is_none_or(|left| left < required)
        {
            return Err(exchange_failure(
                "ADMISSION",
                Error::PersistenceUncertain,
                None,
            ));
        }
    }
    Ok(())
}
pub(crate) fn write_exchange_request(stream: &mut UnixStream, mut request: &[u8]) -> Result<()> {
    if S23_REQUEST_DEADLINE.get().is_none() {
        return stream.write_all(request).map_err(|error| {
            exchange_failure("WRITE_REQUEST", Error::PersistenceUncertain, Some(&error))
        });
    }
    let deadline = s23_scoped_deadline(Instant::now() + Duration::from_secs(10));
    use std::os::fd::AsRawFd;
    let fd = stream.as_raw_fd();
    while !request.is_empty() {
        deadline
            .checked_duration_since(Instant::now())
            .filter(|left| !left.is_zero())
            .ok_or_else(|| exchange_failure("WRITE_DEADLINE", Error::PersistenceUncertain, None))?;
        // SO_SNDTIMEO does not bound a large blocking write when a peer keeps
        // making progress. Per-call nonblocking send preserves this socket's
        // mode and the exact unsent suffix; no application mutation is replayed.
        let sent = unsafe {
            libc::send(
                fd,
                request.as_ptr().cast(),
                request.len(),
                libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
            )
        };
        if sent > 0 {
            request = &request[sent as usize..];
            continue;
        }
        if sent == 0 {
            return Err(exchange_failure(
                "WRITE_ZERO",
                Error::PersistenceUncertain,
                None,
            ));
        }
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        if error.kind() != std::io::ErrorKind::WouldBlock {
            return Err(exchange_failure(
                "WRITE_REQUEST",
                Error::PersistenceUncertain,
                Some(&error),
            ));
        }
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .filter(|left| !left.is_zero())
            .ok_or_else(|| exchange_failure("WRITE_DEADLINE", Error::PersistenceUncertain, None))?;
        let millis = remaining
            .as_millis()
            .saturating_add(1)
            .min(i32::MAX as u128) as i32;
        let mut descriptor = libc::pollfd {
            fd,
            events: libc::POLLOUT,
            revents: 0,
        };
        let ready = unsafe { libc::poll(&mut descriptor, 1, millis) };
        if ready < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(exchange_failure(
                "WRITE_POLL",
                Error::PersistenceUncertain,
                Some(&error),
            ));
        }
        if descriptor.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
            return Err(exchange_failure(
                "WRITE_POLL_EVENTS",
                Error::PersistenceUncertain,
                None,
            ));
        }
    }
    deadline
        .checked_duration_since(Instant::now())
        .filter(|left| !left.is_zero())
        .map(|_| ())
        .ok_or_else(|| exchange_failure("WRITE_DEADLINE", Error::PersistenceUncertain, None))
}
pub const PRIVATE_S21: &str = "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S21/attempt-01";
pub const PRIVATE_S20: &str = "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S20/attempt-01";
pub const PRIVATE_S13: &str = "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S13/attempt-01";
pub fn is_s17_path(path: &Path) -> bool {
    path.is_absolute()
        && [PRIVATE_S17, PRIVATE_S17_RESUMPTION]
            .iter()
            .any(|root| path.starts_with(root))
        && path.components().all(|part| {
            matches!(
                part,
                std::path::Component::Normal(_) | std::path::Component::RootDir
            )
        })
}
/// Owner-authorized disposable recovery closure topology. Exact fresh names;
/// this does not admit any original S23 runtime or change signed grant limits.
pub fn is_recovery_closure_fixture(path: &Path) -> bool {
    [
        "i23c02", "i23c03", "i23c04", "i23c05", "i23c06", "i23c07", "i23c10", "i23c11", "i23c12",
        "i23c13", "i23c14",
    ]
    .iter()
    .any(|name| {
        let root = Path::new(PRIVATE_S17_RESUMPTION).join(name).join("f");
        path == root
            || ["sa", "ra", "sb", "rb", "clock"]
                .iter()
                .any(|leaf| path == root.join(leaf))
    }) && path.components().all(|part| {
        matches!(
            part,
            std::path::Component::Normal(_) | std::path::Component::RootDir
        )
    })
}
pub fn is_s18_path(path: &Path) -> bool {
    path.is_absolute()
        && [PRIVATE_S18, PRIVATE_S18_NEXT]
            .iter()
            .any(|root| path.starts_with(root))
        && path.components().all(|part| {
            matches!(
                part,
                std::path::Component::Normal(_) | std::path::Component::RootDir
            )
        })
}
pub fn is_s21_path(path: &Path) -> bool {
    path.is_absolute()
        && path.starts_with(PRIVATE_S21)
        && path.components().all(|part| {
            matches!(
                part,
                std::path::Component::Normal(_) | std::path::Component::RootDir
            )
        })
}
/// Fresh-enrollment choice; service capabilities and the owner envelope independently bind it.
pub fn s13_capacity(path: &Path) -> v::wire::Capacity {
    if is_s21_path(path) {
        v::wire::Capacity::S18LabV1
    } else {
        v::wire::Capacity::Legacy
    }
}
pub fn is_s19_path(path: &Path) -> bool {
    path.is_absolute()
        && path.starts_with(PRIVATE_S19)
        && path.components().all(|part| {
            matches!(
                part,
                std::path::Component::Normal(_) | std::path::Component::RootDir
            )
        })
}
pub fn is_s23_path(path: &Path) -> bool {
    path.is_absolute()
        && path.starts_with(PRIVATE_S23)
        && path.components().all(|part| {
            matches!(
                part,
                std::path::Component::Normal(_) | std::path::Component::RootDir
            )
        })
}
/// One fresh S25 offline fixture; no original S23 runtime or authority is selected.
pub fn is_s25_path(path: &Path) -> bool {
    path.is_absolute()
        && path.starts_with(PRIVATE_S25)
        && path.components().all(|part| {
            matches!(
                part,
                std::path::Component::Normal(_) | std::path::Component::RootDir
            )
        })
}
/// Prospectively authorized S26 local enrollment, disjoint from retained slices.
pub fn is_s26_path(path: &Path) -> bool {
    path.is_absolute()
        && path.starts_with(PRIVATE_S26)
        && path.components().all(|part| {
            matches!(
                part,
                std::path::Component::Normal(_) | std::path::Component::RootDir
            )
        })
}
/// Only original S23 connector aliases receive the explicit whole-response
/// allowance: configured 90s SOCKS + 90s remote I/O + 10s finite local margin.
/// This selects a timeout, never transport/authentication authority or a retry.
/// Callers still validate the private socket and its actual same-UID peer.
pub(crate) fn s23_gateway_response_budget(endpoint: &Path) -> Option<Duration> {
    let canonical = endpoint.to_str().is_some_and(|text| {
        text.split('/')
            .skip(1)
            .all(|part| !matches!(part, "" | "." | ".."))
    });
    (is_s23_path(endpoint)
        && canonical
        && endpoint.as_os_str().len() <= 100
        && endpoint.file_name().is_some_and(|name| name == "m.sock")
        && endpoint
            .parent()
            .and_then(Path::file_name)
            .is_some_and(|name| matches!(name.to_str(), Some("g0" | "g1" | "g2" | "g3"))))
    .then_some(Duration::from_secs(190))
}
#[cfg(test)]
mod s17_scope_tests {
    use super::*;
    #[test]
    fn s21_service_policy_requires_fresh_scope_and_matching_capacity() {
        let policy = service_policy(
            Path::new(PRIVATE_S21),
            true,
            v::wire::Capacity::S18LabV1,
            [1; 32],
            [2; 32],
        )
        .unwrap();
        assert!(policy.is_s21_laboratory());
        assert!(
            service_policy(
                Path::new(PRIVATE_S21),
                true,
                v::wire::Capacity::Legacy,
                [1; 32],
                [2; 32]
            )
            .is_err()
        );
        assert!(
            service_policy(
                Path::new(PRIVATE_S20),
                true,
                v::wire::Capacity::S18LabV1,
                [1; 32],
                [2; 32]
            )
            .is_err()
        );
        assert!(
            !service_policy(
                Path::new(PRIVATE_S20),
                true,
                v::wire::Capacity::Legacy,
                [1; 32],
                [2; 32]
            )
            .unwrap()
            .is_s21_laboratory()
        );
        // The original native-owner carrier remains independent Legacy data.
        assert!(
            !service_policy(
                Path::new(PRIVATE_S21),
                false,
                v::wire::Capacity::Legacy,
                [1; 32],
                [2; 32]
            )
            .unwrap()
            .is_s21_laboratory()
        );
    }
    #[test]
    #[ignore = "explicit fresh S21 service provisioning component; no native financial fixture"]
    fn s21_funded_service_provisions_and_reopens() {
        fn run() -> Result<()> {
            use std::os::unix::fs::DirBuilderExt;
            let parent =
                PathBuf::from(std::env::var_os("PNDR_S13_PRIVATE_DIR").ok_or(Error::Invalid)?);
            need(is_s21_path(&parent))?;
            super::super::private_root(&parent)?;
            let nonce = random()?[..4]
                .iter()
                .map(|v| format!("{v:02x}"))
                .collect::<String>();
            let root = parent.join(format!("funding-{nonce}"));
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&root)
                .map_err(|_| Error::StorageUnavailable)?;
            let clock = root.join("t");
            write(&clock, &101u64.to_be_bytes())?;
            let original = provision_s13_domain(&root.join("a"), random()?, random()?, &clock)?;
            need(
                original.puts.len() == 3
                    && original
                        .puts
                        .iter()
                        .all(|cap| cap.grant().capacity == v::wire::Capacity::S18LabV1),
            )?;
            let reopened = Store::open_with_clock(
                &original.root,
                Arc::new(Metrics::default()),
                Arc::new(LogicalClock(clock)),
            )?;
            reopened.audit()?;
            need(
                reopened.funded()
                    && reopened.enrollment12()?.identity(&Metrics::default())
                        == original.enrollment.identity(&Metrics::default()),
            )
        }
        assert!(run().is_ok(), "S21_FUNDED_SERVICE_PROVISION_FAILED");
    }
    #[test]
    fn s21_three_archive_profile_is_explicit_and_bounded() {
        assert_eq!(
            s13_capacity(Path::new(PRIVATE_S20)),
            v::wire::Capacity::Legacy
        );
        assert_eq!(
            s13_capacity(Path::new(PRIVATE_S21)),
            v::wire::Capacity::S18LabV1
        );
        assert!(!is_s21_path(Path::new(&format!("{PRIVATE_S21}-other"))));
        assert!(!is_s21_path(Path::new(&format!(
            "{PRIVATE_S21}/../outside"
        ))));
        let modest = vec![vec![30000; 24]; 2];
        assert!(cumulative_preflight(&modest, &[30000]).is_ok());
        let three = vec![vec![64000; 24]; 3];
        assert!(cumulative_preflight(&three, &[30000]).is_err());
        assert!(
            cumulative_preflight_for_capacity(&three, &[61129; 6], v::wire::Capacity::S18LabV1)
                .is_ok()
        );
        let four = vec![vec![30000; 24]; 4];
        assert!(
            cumulative_preflight_for_capacity(&four, &[30000], v::wire::Capacity::S18LabV1)
                .is_err()
        );
        assert!(
            cumulative_preflight_for_capacity(&three, &[61130], v::wire::Capacity::S18LabV1)
                .is_err()
        );
        assert!(
            cumulative_preflight_for_capacity(&three, &[30000; 7], v::wire::Capacity::S18LabV1)
                .is_err()
        );
    }
    #[test]
    fn only_explicit_attempt_and_resumption_roots_are_s17_paths() {
        for root in [PRIVATE_S17, PRIVATE_S17_RESUMPTION] {
            assert!(is_s17_path(Path::new(root)));
            assert!(is_s17_path(&Path::new(root).join("runtime/fresh")));
            assert!(!is_s17_path(Path::new(&format!("{root}-other/runtime"))));
            assert!(!is_s17_path(Path::new(&format!("{root}/../outside"))));
        }
        assert!(!is_s17_path(Path::new("/tmp/s17")));
        assert!(!is_s17_path(Path::new(PRIVATE_S13)));
        assert!(!is_s17_path(Path::new(PRIVATE_S18)));
    }
    #[test]
    fn s18_is_a_separate_exact_scope() {
        assert!(is_s18_path(Path::new(PRIVATE_S18)));
        assert!(is_s18_path(&Path::new(PRIVATE_S18).join("hop-0/send")));
        assert!(is_s18_path(Path::new(PRIVATE_S18_NEXT)));
        assert!(is_s18_path(&Path::new(PRIVATE_S18_NEXT).join("hop-0/send")));
        assert!(!is_s18_path(Path::new(&format!(
            "{PRIVATE_S18_NEXT}-other"
        ))));
        assert!(!is_s18_path(Path::new(&format!(
            "{PRIVATE_S18_NEXT}/../outside"
        ))));
        assert!(!is_s18_path(Path::new(PRIVATE_S17)));
        assert!(!is_s18_path(Path::new(&format!("{PRIVATE_S18}-other"))));
        assert!(!is_s18_path(Path::new(&format!(
            "{PRIVATE_S18}/../outside"
        ))));
    }
}
pub fn need(b: bool) -> Result<()> {
    if b { Ok(()) } else { Err(Error::Invalid) }
}
pub fn random() -> Result<p::Id> {
    let mut id = [0; 32];
    getrandom::fill(&mut id).map_err(|_| Error::StorageUnavailable)?;
    Ok(id)
}
pub fn inside(path: &Path) -> Result<()> {
    need(
        path.is_absolute()
            && (path.starts_with(PRIVATE)
                || path.starts_with(PRIVATE_S13)
                || path.starts_with(PRIVATE_S20)
                || is_s21_path(path)
                || is_s17_path(path)
                || is_s18_path(path)
                || is_s19_path(path)
                || is_s23_path(path)
                || is_s25_path(path)
                || is_s26_path(path)
                || is_s28_path(path))
            && path.components().all(|c| {
                matches!(
                    c,
                    std::path::Component::Normal(_) | std::path::Component::RootDir
                )
            }),
    )
}
pub fn read(path: &Path, max: usize) -> Result<Zeroizing<Vec<u8>>> {
    inside(path)?;
    super::private_read(
        path.parent().ok_or(Error::Denied)?,
        path.file_name()
            .and_then(|n| n.to_str())
            .ok_or(Error::Denied)?,
        max,
    )
}
pub fn write(path: &Path, bytes: &[u8]) -> Result<()> {
    inside(path)?;
    super::private_write(
        path.parent().ok_or(Error::Denied)?,
        path.file_name()
            .and_then(|n| n.to_str())
            .ok_or(Error::Denied)?,
        bytes,
        &Metrics::default(),
    )
}

/// Exact, nonfinancial S23 terminal-cache action. The controller separately
/// reserves the action before any retained Store is opened.
pub const S23_TERMINAL_RETENTION_TAG: &[u8] = b"PNDRS23TERM\x01";
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct S23TerminalRetention {
    pub attempt_index: u32,
    pub pins: [p::Id; 8],
    pub allow_already_exact: bool,
}
impl S23TerminalRetention {
    pub fn parse(raw: &[u8]) -> Result<Self> {
        let mut r = Cursor::new(raw);
        r.tag(S23_TERMINAL_RETENTION_TAG)?;
        let attempt_index = u32::from_be_bytes(r.array()?);
        let mut pins = [[0; 32]; 8];
        for pin in &mut pins {
            *pin = r.array()?;
        }
        let allow_already_exact = match r.byte()? {
            0 => false,
            1 => true,
            _ => return Err(Error::Invalid),
        };
        r.end()?;
        need(attempt_index > 0 && pins.iter().all(|pin| *pin != [0; 32]))?;
        Ok(Self {
            attempt_index,
            pins,
            allow_already_exact,
        })
    }
}
pub fn s23_terminal_sha256(raw: &[u8]) -> p::Id {
    use sha2::{Digest, Sha256};
    Sha256::digest(raw).into()
}

/// Authenticate the full retained native6 certificate and canonical CURRENTs.
/// A signed four-record prefix remains partial evidence; only A's five-record
/// certificate is passed to the existing retention API.
pub fn s23_terminal_precheck(
    pair: &v::wire::Pair,
    descriptor: &S23TerminalRetention,
    retained: &[u8],
    current_a: &[u8],
    current_b: &[u8],
) -> Result<bool> {
    need(s23_terminal_sha256(retained) == descriptor.pins[3] && current_a == retained)?;
    let tx = v::Transaction::parse(retained, pair)?;
    need(tx.records.len() == 5 && tx.encode()?.as_slice() == retained)?;
    let statement = tx.statement.encode().map_err(|_| Error::Invalid)?;
    need(
        s23_terminal_sha256(&statement) == descriptor.pins[2]
            && tx.statement.kind == v::wire::PUBLISH
            && tx.statement.native.command_kind == 2,
    )?;
    v::wire::Committed::verify(
        pair,
        tx.statement.clone(),
        std::array::from_fn(|index| tx.records[index].bytes()),
    )
    .map_err(|_| Error::IntegrityFailure)?;
    let prefix = v::Transaction {
        statement: tx.statement.clone(),
        records: tx.records[..4].to_vec(),
    }
    .encode()?;
    need(s23_terminal_sha256(&prefix) == descriptor.pins[4])?;
    // Parsing verifies each signature and statement binding independently.
    let b = v::Transaction::parse(current_b, pair)?;
    need(b.encode()?.as_slice() == current_b)?;
    if current_b == retained {
        need(descriptor.allow_already_exact)?;
        Ok(true)
    } else {
        need(current_b == prefix)?;
        Ok(false)
    }
}

/// No signing or Store mutation. The one-shot role exclusively owns these
/// stopped Stores; audit precedes this bounded funding/state projection.
pub fn s23_terminal_state(store: &Store, recovery: &j::Capability12) -> Result<Vec<u8>> {
    store.publication_terminal_retention_projection(recovery)
}

/// The sole mutable action receipt. Ordinary laboratory::write remains
/// exclusive-create; replacing this fixed receipt is atomic and directory-synced.
pub fn s23_terminal_receipt_write(path: &Path, raw: &[u8]) -> Result<()> {
    inside(path)?;
    terminal_receipt_replace(path, raw)
}
fn terminal_receipt_replace(path: &Path, raw: &[u8]) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let parent = path.parent().ok_or(Error::Invalid)?;
    need(
        path.file_name().and_then(|name| name.to_str()) == Some("terminal-retention.json")
            && !raw.is_empty()
            && raw.len() <= 4096,
    )?;
    super::private_root(parent)?;
    match std::fs::symlink_metadata(path) {
        Ok(meta) => need(
            meta.is_file()
                && meta.uid() == unsafe { libc::geteuid() }
                && meta.mode() & 0o777 == 0o600
                && meta.nlink() == 1,
        )?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
        Err(_) => return Err(Error::StorageUnavailable),
    }
    let temporary = format!(
        ".terminal-retention-{}",
        super::s23_provider_observer::hex(&random()?)
    );
    super::private_write(parent, &temporary, raw, &Metrics::default())?;
    let temporary = parent.join(temporary);
    if std::fs::rename(&temporary, path).is_err() {
        let _ = std::fs::remove_file(&temporary);
        return Err(Error::PersistenceUncertain);
    }
    std::fs::File::open(parent)
        .and_then(|directory| directory.sync_all())
        .map_err(|_| Error::PersistenceUncertain)
}

#[cfg(test)]
mod terminal_retention_receipt_tests {
    use super::*;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

    #[test]
    fn terminal_receipt_replacement_is_durable_private_and_refuses_aliases() -> Result<()> {
        let root = std::env::temp_dir().join(format!(
            "s23-terminal-receipt-{}",
            super::super::s23_provider_observer::hex(&random()?)
        ));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .map_err(|_| Error::StorageUnavailable)?;
        struct Temporary(PathBuf);
        impl Drop for Temporary {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _temporary = Temporary(root.clone());
        let path = root.join("terminal-retention.json");
        terminal_receipt_replace(&path, b"NOT_STARTED")?;
        terminal_receipt_replace(&path, b"UNKNOWN")?;
        need(std::fs::read(&path).map_err(|_| Error::StorageUnavailable)? == b"UNKNOWN")?;
        terminal_receipt_replace(&path, b"APPLIED")?;
        need(std::fs::read(&path).map_err(|_| Error::StorageUnavailable)? == b"APPLIED")?;
        let alias = root.join("alias");
        std::fs::hard_link(&path, &alias).map_err(|_| Error::StorageUnavailable)?;
        need(terminal_receipt_replace(&path, b"changed").is_err())?;
        std::fs::remove_file(alias).map_err(|_| Error::StorageUnavailable)?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))
            .map_err(|_| Error::StorageUnavailable)?;
        need(terminal_receipt_replace(&path, b"changed").is_err())?;
        std::fs::remove_file(&path).map_err(|_| Error::StorageUnavailable)?;
        std::os::unix::fs::symlink(root.join("absent"), &path)
            .map_err(|_| Error::StorageUnavailable)?;
        need(terminal_receipt_replace(&path, b"changed").is_err())?;
        need(terminal_receipt_replace(&root.join("other"), b"changed").is_err())?;
        Ok(())
    }
}
pub fn blob(v: &mut Vec<u8>, b: &[u8]) -> Result<()> {
    v.extend(
        u32::try_from(b.len())
            .map_err(|_| Error::Invalid)?
            .to_be_bytes(),
    );
    v.extend(b);
    Ok(())
}
pub struct Cursor<'a> {
    b: &'a [u8],
    at: usize,
}
impl<'a> Cursor<'a> {
    pub fn new(b: &'a [u8]) -> Self {
        Self { b, at: 0 }
    }
    pub fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.at.checked_add(n).ok_or(Error::Invalid)?;
        let b = self.b.get(self.at..end).ok_or(Error::Invalid)?;
        self.at = end;
        Ok(b)
    }
    pub fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.take(N)?.try_into().map_err(|_| Error::Invalid)
    }
    pub fn byte(&mut self) -> Result<u8> {
        Ok(self.array::<1>()?[0])
    }
    pub fn blob(&mut self, max: usize) -> Result<&'a [u8]> {
        let n = u32::from_be_bytes(self.array()?) as usize;
        need(n <= max)?;
        self.take(n)
    }
    pub fn path(&mut self) -> Result<PathBuf> {
        let p = PathBuf::from(std::str::from_utf8(self.blob(1000)?).map_err(|_| Error::Invalid)?);
        inside(&p)?;
        Ok(p)
    }
    pub fn tag(&mut self, b: &[u8]) -> Result<()> {
        need(self.take(b.len())? == b)
    }
    pub fn end(&self) -> Result<()> {
        need(self.at == self.b.len())
    }
}
pub struct LogicalClock(pub PathBuf);
impl a::Clock for LogicalClock {
    fn seconds(&self) -> Result<u64> {
        let b = read(&self.0, 8)?;
        Ok(u64::from_be_bytes(
            b.as_slice().try_into().map_err(|_| Error::Invalid)?,
        ))
    }
}
pub struct Original {
    pub root: PathBuf,
    pub catalog: c::Enrollment,
    pub enrollment: j::Enrollment,
    pub credentials: j::Credentials,
    pub puts: Vec<p::Capability>,
    pub permissions: Vec<a::Permission>,
}
pub(crate) fn catalog_from_config(
    root: &Path,
    policy: &a::Policy,
    pin: p::Pin,
    read: p::Capability,
    m: &Metrics,
) -> Result<c::Enrollment> {
    let raw = read_config(root)?;
    let mut outer = Cursor::new(&raw);
    outer.tag(b"PNDRJ12F\x01")?;
    let mut base = Cursor::new(outer.blob(j::MAX_CONFIG12)?);
    base.tag(b"PNDRS11N\x01")?;
    base.blob(j::MAX_CONFIG12)?;
    base.blob(j::MAX_CONFIG12)?;
    let mut cat = Cursor::new(base.blob(j::MAX_CONFIG12)?);
    cat.tag(b"PNDRS11F\x01")?;
    let id = cat.array()?;
    let max = u64::from_be_bytes(cat.array()?);
    let _reserved = cat.array::<8>()?;
    let discover = c::Discover::parse(cat.take(243)?, &pin, m)?;
    cat.end()?;
    c::Enrollment::new(
        pin,
        read.grant().namespace,
        id,
        p::hash(&raw, m),
        max,
        policy.account,
        policy.id,
        policy.generation,
        discover,
        read,
        m,
    )
}
fn read_config(root: &Path) -> Result<Zeroizing<Vec<u8>>> {
    super::private_read(root, "config", j::MAX_CONFIG12)
}
/// Authenticate existing finite funding from the exact original signed catalog
/// digest. This opens only the public configuration; no database or seed.
pub fn original_funding_policy(root: &Path, original: &c::Enrollment) -> Result<a::Policy> {
    need(is_s23_path(root) || is_s25_path(root) || is_s26_path(root) || is_s28_path(root))?;
    let raw = read_config(root)?;
    let policy = original_funding_policy_bytes(&raw, original)?;
    need(read_config(root)?.as_slice() == raw.as_slice())?;
    Ok(policy)
}
/// Recover only signed catalog/read authority from the exact retained service
/// configuration and its independently retained PNDRS17CV projection. This
/// never opens a Store, signing seed, ledger or mutable database.
pub fn retained_s23_catalog(root: &Path, projection: &[u8]) -> Result<c::Enrollment> {
    need(
        root.parent() == Some(Path::new(PRIVATE_S23).join("rescue-01/q").as_path())
            && root
                .file_name()
                .is_some_and(|name| matches!(name.to_str(), Some("sa" | "ra" | "sb" | "rb"))),
    )?;
    let mut expected = Cursor::new(projection);
    let network = expected.array()?;
    let service = expected.array::<32>()?;
    let key = expected.array()?;
    expected.array::<32>()?; // Retained declared failure domain, not a credential.
    let namespace = expected.array()?;
    let account = expected.array::<32>()?;
    let policy = expected.array::<32>()?;
    let catalog_id = expected.array::<32>()?;
    let digest = expected.array::<32>()?;
    let max_events = u64::from_be_bytes(expected.array()?);
    expected.end()?;
    let metrics = Metrics::default();
    let pin = p::Pin::new(network, key, &metrics)?;
    need(*pin.service() == service)?;
    let raw = read_config(root)?;
    need(p::hash(&raw, &metrics) == digest)?;
    let (base11, _) = j::config_sections(&raw)?;
    let (base, funding, _) = c::config_sections(base11)?;
    let (capacity, offset) = super::store::namespace_config_capacity(base)?;
    need(capacity == v::wire::Capacity::S18LabV1)?;
    let mut reader = Cursor::new(&base[offset..]);
    need(
        reader.array::<32>()? == network
            && reader.array::<32>()? == namespace
            && reader.array::<32>()? == key,
    )?;
    let limits = Limits {
        objects: u32::from_be_bytes(reader.array()?),
        bytes: u64::from_be_bytes(reader.array()?),
    };
    limits.validate_for_capacity(capacity)?;
    let count = usize::from(reader.byte()?);
    need((2..=8).contains(&count))?;
    let mut grants = Vec::new();
    for _ in 0..count {
        let grant =
            p::Capability::parse_for_capacity(reader.take(p::CAP_LEN)?, &pin, &metrics, capacity)?;
        need(grant.grant().namespace == namespace)?;
        grants.push(grant);
    }
    reader.end()?;
    let funded = a::FundedConfig::parse_with_pin(funding, &pin, &grants, limits, &metrics)?;
    let read = grants
        .iter()
        .find(|grant| grant.grant().right == 2)
        .ok_or(Error::Invalid)?
        .clone();
    let catalog = catalog_from_config(root, &funded.policy, pin, read, &metrics)?;
    need(
        *catalog.config_digest() == digest
            && *catalog.namespace() == namespace
            && *catalog.account() == account
            && *catalog.policy() == policy
            && *catalog.catalog() == catalog_id
            && catalog.max_events() == max_events,
    )?;
    original_funding_policy_bytes(&raw, &catalog)?;
    need(read_config(root)?.as_slice() == raw.as_slice())?;
    Ok(catalog)
}
pub(crate) fn original_funding_policy_bytes(
    raw: &[u8],
    original: &c::Enrollment,
) -> Result<a::Policy> {
    Ok(original_funded_config_bytes(raw, original)?.policy)
}
fn original_funded_config_bytes(raw: &[u8], original: &c::Enrollment) -> Result<a::FundedConfig> {
    let m = Metrics::default();
    need(p::hash(raw, &m) == *original.config_digest())?;
    let base11 = if raw.starts_with(b"PNDRJ12F\x01") {
        j::config_sections(raw)?.0
    } else {
        raw
    };
    original_funded_base_bytes(base11, original)
}
/// Current replacement funding DATA, authenticated by the original signed
/// journal enrollment and scoped READ capability, without a provider WRITER.
pub fn s30_original_funding_policy(
    base11: &[u8],
    original: &c::Enrollment,
    enrollment: &j::Enrollment,
    read: &j::Capability12,
) -> Result<a::Policy> {
    let m = Metrics::default();
    let checked = j::Enrollment::parse(&enrollment.encode(), original.pin(), &m)?;
    let cap = j::Capability12::parse(read.bytes(), original.pin(), &m)?;
    let fields = cap.fields();
    need(
        checked.namespace == *original.namespace()
            && checked.account == *original.account()
            && checked.policy == *original.policy()
            && fields.namespace == checked.namespace
            && fields.account == checked.account
            && fields.policy == checked.policy
            && fields.lane == checked.lane.lane
            && fields.config == checked.lane.config
            && fields.grant == checked.lane.read_grant
            && fields.right == j::READ
            && fields.generation == 0
            && fields.session == [0; 32],
    )?;
    let mut framed = b"CEC-PNDR-S12E-HASH\x01".to_vec();
    framed.push(3);
    framed.extend((base11.len() as u32).to_be_bytes());
    framed.extend(base11);
    need(p::hash(&framed, &m) == checked.base_digest)?;
    Ok(original_funded_base_bytes(base11, original)?.policy)
}
/// Export only the original public funding base. Delivery namespaces have one
/// PUT grant and must not pass through the native archive's three-PUT codec.
/// The signed enrollment and READ capability independently bind this base;
/// the exported bytes contain no journal WRITER or owner RECOVERY capability.
pub fn s30_public_funding_base(
    raw: &[u8],
    original: &c::Enrollment,
    enrollment: &j::Enrollment,
    read: &j::Capability12,
) -> Result<Vec<u8>> {
    need(p::hash(raw, &Metrics::default()) == *original.config_digest())?;
    let (base, journal) = j::config_sections(raw)?;
    need(
        journal.len() == 444 + 3 * j::CAP_LEN12
            && journal[..444] == enrollment.encode()
            && journal[444 + j::CAP_LEN12..444 + 2 * j::CAP_LEN12] == *read.bytes(),
    )?;
    s30_original_funding_policy(base, original, enrollment, read)?;
    Ok(base.to_vec())
}
fn original_funded_base_bytes(base11: &[u8], original: &c::Enrollment) -> Result<a::FundedConfig> {
    let m = Metrics::default();
    let (base, funding, _) = c::config_sections(base11)?;
    let (capacity, offset) = super::store::namespace_config_capacity(base)?;
    need(capacity == original.read().grant().capacity)?;
    let mut r = Cursor::new(&base[offset..]);
    need(r.array::<32>()? == *original.pin().network())?;
    need(r.array::<32>()? == *original.namespace())?;
    need(r.array::<32>()? == *original.pin().public_key())?;
    let limits = Limits {
        objects: u32::from_be_bytes(r.array()?),
        bytes: u64::from_be_bytes(r.array()?),
    };
    limits.validate_for_capacity(capacity)?;
    let count = usize::from(r.byte()?);
    need((2..=8).contains(&count))?;
    let mut grants = Vec::new();
    for _ in 0..count {
        let grant =
            p::Capability::parse_for_capacity(r.take(p::CAP_LEN)?, original.pin(), &m, capacity)?;
        need(grant.grant().namespace == *original.namespace())?;
        grants.push(grant);
    }
    r.end()?;
    let funded = a::FundedConfig::parse_with_pin(funding, original.pin(), &grants, limits, &m)?;
    need(
        funded.encode() == funding
            && funded.policy.capacity == capacity
            && funded.policy.account == *original.account()
            && funded.policy.id == *original.policy(),
    )?;
    Ok(funded)
}
/// Offline typed renewal-authority audit. Reads authenticated configuration,
/// never opens the provider DB or issuer seed and exports only scalar counts.
pub fn original_renewal_match_counts(
    root: &Path,
    original: &c::Enrollment,
    set_requests: &[p::Id],
) -> Result<(u64, u64)> {
    need(is_s28_path(root))?;
    let raw = read_config(root)?;
    let funded = original_funded_config_bytes(&raw, original)?;
    let grants: Vec<_> = funded
        .permissions
        .iter()
        .filter(|permission| permission.fields().right == 3)
        .collect();
    let matching = set_requests
        .iter()
        .filter(|request| {
            grants
                .iter()
                .any(|grant| grant.fields().set_request == **request)
        })
        .count();
    need(read_config(root)?.as_slice() == raw.as_slice())?;
    Ok((grants.len() as u64, matching as u64))
}
fn service_policy(
    root: &Path,
    s13: bool,
    capacity: v::wire::Capacity,
    account: p::Id,
    id: p::Id,
) -> Result<a::Policy> {
    // Current local enrollment selects the existing longer finite signed funding
    // horizon; its migration metadata reserve remains unused. Storage caps do not change.
    if is_s28_capacity_path(root) {
        return Err(Error::Invalid);
    } // provisioning supplies fresh clock explicitly
    let s21 = (s13 && is_s21_path(root)) || is_s28_path(root);
    need(!s21 || capacity == v::wire::Capacity::S18LabV1)?;
    need(!s13 || capacity == v::wire::Capacity::Legacy || s21)?;
    Ok(if s21 {
        a::Policy::s21_laboratory(account, id)
    } else if capacity == v::wire::Capacity::S18LabV1 {
        a::Policy::s18_laboratory(account, id)
    } else {
        a::Policy::laboratory(account, id)
    })
}
fn provision_domain(
    root: &Path,
    network: p::Id,
    session: p::Id,
    m: Arc<Metrics>,
    clock: Arc<LogicalClock>,
    s13: bool,
    service_seed: Option<&[u8; 32]>,
    delivery_only: bool,
    capacity: v::wire::Capacity,
) -> Result<Original> {
    inside(root)?;
    let i5 = current_local_root(root).is_some_and(|run| uses_dpos_local_capacity(&run));
    need(i5 == (capacity == v::wire::Capacity::DposI5LocalV1))?;
    let current = capacity.is_extended_local();
    let delivery_objects = delivery_object_allowance(root);
    let expanded = capacity != v::wire::Capacity::Legacy;
    need(
        !expanded
            || root.starts_with(PRIVATE_S18_NEXT)
            || is_s19_path(root)
            || is_s21_path(root)
            || is_s23_path(root)
            || is_s25_path(root)
            || is_s26_path(root)
            || is_s28_path(root)
            || is_recovery_closure_fixture(root),
    )?;
    let namespace = random()?;
    let stages = [random()?, random()?, random()?];
    let mut grants = Vec::new();
    let stage_count = if current && delivery_only { 1 } else { 3 };
    for (slot, stage) in stages[..stage_count].iter().copied().enumerate() {
        grants.push(p::Grant {
            capacity,
            namespace,
            id: stage,
            right: 1,
            max_object: if current && !delivery_only {
                capacity.max_object() as u32
            } else {
                65536
            },
            max_bytes: if current && !delivery_only {
                v::wire::S28Local::PUT_BYTES[slot]
            } else if delivery_only {
                u64::from(delivery_objects) * 65536
            } else if expanded {
                if slot == 2 { 1048576 } else { 8 * 1048576 }
            } else {
                1048576
            },
            max_objects: if current && !delivery_only {
                v::wire::S28Local::PUT_OBJECTS[slot]
            } else if delivery_only {
                delivery_objects
            } else if expanded {
                if slot == 2 { 16 } else { 128 }
            } else {
                64
            },
            generation: 1,
        });
    }
    grants.push(p::Grant {
        capacity,
        namespace,
        id: random()?,
        right: 2,
        max_object: if current && !delivery_only {
            capacity.max_object() as u32
        } else {
            65536
        },
        max_bytes: if current && delivery_only {
            u64::from(delivery_objects) * 65536
        } else if current {
            v::wire::S28Local::NAMESPACE_BYTES
        } else if expanded {
            17 * 1048576
        } else {
            1048576
        },
        max_objects: if current && delivery_only {
            delivery_objects
        } else if current {
            v::wire::S28Local::NAMESPACE_OBJECTS
        } else if expanded {
            256
        } else {
            64
        },
        generation: 1,
    });
    let mut policy = if current {
        need(is_s28_capacity_path(root))?;
        {
            let run = current_local_root(root).ok_or(Error::Denied)?;
            let path = run.join("funding-origin");
            if !path.exists() {
                write(&path, &a::Clock::seconds(clock.as_ref())?.to_be_bytes())?;
            }
            let raw = read(&path, 8)?;
            let origin = u64::from_be_bytes(raw.as_slice().try_into().map_err(|_| Error::Invalid)?);
            need(origin > 0 && origin <= a::Clock::seconds(clock.as_ref())?)?;
            if i5 {
                a::Policy::dpos_i5_local(random()?, random()?, origin)?
            } else {
                a::Policy::s28_local(random()?, random()?, origin)?
            }
        }
    } else {
        service_policy(root, s13, capacity, random()?, random()?)?
    };
    let s21 = policy.is_s21_laboratory();
    if !s21 && !current {
        policy.prepaid = if expanded { 32000000 } else { 16000000 };
    }
    if s13 && !s21 && !current {
        // Explicit finite operator-sponsored profile. The two possible imports
        // reserve all proof/control bytes through the unchanged policy horizon;
        // legacy S12 funding and all payload/storage quotas are untouched.
        let units = 1u64
            .checked_add((super::migration::FINITE_METADATA_BYTES as u64).div_ceil(1024))
            .and_then(|n| n.checked_add(256 + 4096))
            .ok_or(Error::Invalid)?;
        let reservation = a::cost(units, 1, policy.max_funded_until)?;
        policy.prepaid = policy
            .prepaid
            .checked_add(reservation.checked_mul(2).ok_or(Error::Invalid)?)
            .ok_or(Error::Invalid)?;
    }
    if !current {
        policy.stage_bytes = 524288;
        policy.lifetime_reservations = if expanded { 160 } else { 128 };
        policy.protected_sets = 32;
        policy.protected_members = if expanded { 160 } else { 240 };
        policy.protected_bytes = if expanded { 10 * 1048576 } else { 3145728 };
        policy.completion_records = 64;
        policy.completion_objects = 8;
        policy.completion_bytes = 524288;
    }
    let mut fields = Vec::new();
    for right in [1, 2] {
        for stage in stages[..stage_count].iter().copied() {
            fields.push(a::PermissionFields {
                namespace,
                grant: if right == 1 { stage } else { random()? },
                account: policy.account,
                policy: policy.id,
                stage,
                set_request: [0; 32],
                generation: 1,
                right,
            });
        }
    }
    fields.push(a::PermissionFields {
        namespace,
        grant: random()?,
        account: policy.account,
        policy: policy.id,
        stage: stages[stage_count - 1],
        set_request: random()?,
        generation: 1,
        right: 3,
    });
    let discover = c::DiscoverFields::new(namespace, random()?, random()?, 1, 2)?;
    let lane_id = random()?;
    let lane = j::LaneFields {
        lane: lane_id,
        config: if expanded {
            capacity.config_binding(namespace, policy.account, policy.id, lane_id)
        } else {
            random()?
        },
        writer_generation: 1,
        writer_session: session,
        writer_grant: random()?,
        read_grant: random()?,
        recovery_grant: random()?,
    };
    let (funded, enrollment, credentials) = Store::provision_journal_service(
        root,
        network,
        namespace,
        Limits {
            objects: if current {
                v::wire::S28Local::NAMESPACE_OBJECTS
            } else {
                256
            },
            bytes: if current {
                v::wire::S28Local::NAMESPACE_BYTES
            } else if expanded {
                17 * 1048576
            } else {
                4194304
            },
        },
        grants,
        policy.clone(),
        fields,
        discover,
        c::reserved_metadata(&policy)?,
        lane,
        service_seed,
        m.clone(),
    )?;
    let readcap = funded
        .legacy
        .capabilities
        .iter()
        .find(|c| c.grant().right == 2)
        .ok_or(Error::Invalid)?
        .clone();
    let catalog = catalog_from_config(root, &policy, funded.legacy.pin.clone(), readcap, &m)?;
    let s = Store::open_with_clock(root, m, clock)?;
    s.authorize_catalog_access(catalog.discover().bytes(), c::Access::Discover)?;
    Ok(Original {
        root: root.to_path_buf(),
        catalog,
        enrollment,
        credentials,
        puts: funded
            .legacy
            .capabilities
            .into_iter()
            .filter(|c| c.grant().right == 1)
            .collect(),
        permissions: funded.permissions,
    })
}

/// Fresh, independently keyed S13 standby/original service. Callers register the
/// complete four-service enrollment only after all four identities are known.
pub fn provision_s13_domain(
    root: &Path,
    network: p::Id,
    session: p::Id,
    clock_path: &Path,
) -> Result<Original> {
    need(
        [PRIVATE_S13, PRIVATE_S20, PRIVATE_S21]
            .iter()
            .any(|scope| root.starts_with(scope) && clock_path.starts_with(scope)),
    )?;
    provision_domain(
        root,
        network,
        session,
        Arc::new(Metrics::default()),
        Arc::new(LogicalClock(clock_path.to_owned())),
        true,
        None,
        false,
        s13_capacity(root),
    )
}
/// Fresh NONFINANCIAL S23 migration transport fixture, using the unchanged S13
/// sponsored profile. No payment namespace or original recovery grant is edited.
pub fn provision_s23_migration_domain(
    root: &Path,
    network: p::Id,
    session: p::Id,
    clock_path: &Path,
) -> Result<Original> {
    let parent = root.parent().ok_or(Error::Denied)?;
    need(
        is_s23_path(root)
            && parent.file_name().is_some_and(|name| name == "migration")
            && root
                .file_name()
                .is_some_and(|name| matches!(name.to_str(), Some("a" | "b" | "c" | "d")))
            && clock_path.parent() == Some(parent),
    )?;
    provision_domain(
        root,
        network,
        session,
        Arc::new(Metrics::default()),
        Arc::new(LogicalClock(clock_path.to_path_buf())),
        true,
        None,
        false,
        v::wire::Capacity::Legacy,
    )
}
/// Creates one fresh pair and its complete original encrypted-kit input carrier.
/// The writer carrier is separate and is never an input to fresh recovery.
pub fn provision_pair(
    original_path: &Path,
    roots: [PathBuf; 2],
    clock_path: &Path,
    input: &Path,
    writer: &Path,
    pair_path: &Path,
) -> Result<()> {
    let original: [u8; 160] = read(original_path, 160)?
        .as_slice()
        .try_into()
        .map_err(|_| Error::Invalid)?;
    let network = original[..32].try_into().map_err(|_| Error::Invalid)?;
    let session = random()?;
    let m = Arc::new(Metrics::default());
    let clock = Arc::new(LogicalClock(clock_path.to_path_buf()));
    let mut domains = [
        provision_domain(
            &roots[0],
            network,
            session,
            m.clone(),
            clock.clone(),
            false,
            None,
            false,
            v::wire::Capacity::Legacy,
        )?,
        provision_domain(
            &roots[1],
            network,
            session,
            m.clone(),
            clock.clone(),
            false,
            None,
            false,
            v::wire::Capacity::Legacy,
        )?,
    ];
    domains.sort_by_key(|d| *d.catalog.pin().public_key());
    let pair = v::wire::Pair {
        capacity: v::wire::Capacity::Legacy,
        original,
        domains: std::array::from_fn(|i| v::wire::Domain {
            service: *domains[i].enrollment.pin.service(),
            key: *domains[i].enrollment.pin.public_key(),
            enrollment: domains[i].enrollment.identity(&m),
        }),
    };
    for (i, d) in domains.iter().enumerate() {
        Store::open_with_clock(&d.root, m.clone(), clock.clone())?
            .enroll_publication(&pair, i as u8, [0; 32])?;
    }
    let mut retrieval = Zeroizing::new(vec![2]);
    let mut journal = Zeroizing::new(vec![2]);
    let mut repair = Zeroizing::new(vec![2]);
    let mut writers = Zeroizing::new(b"PNDRS12W\x01".to_vec());
    for d in &domains {
        let endpoint = d.root.join("m.sock");
        let endpoint = endpoint.to_str().ok_or(Error::Invalid)?.as_bytes();
        need(endpoint.len() <= 100)?;
        for out in [&mut retrieval, &mut journal] {
            out.extend((endpoint.len() as u16).to_be_bytes());
            out.extend(endpoint);
        }
        let e = &d.catalog;
        for id in [
            e.pin().network(),
            e.pin().public_key(),
            e.namespace(),
            e.catalog(),
            e.config_digest(),
        ] {
            retrieval.extend(id);
        }
        retrieval.extend(e.max_events().to_be_bytes());
        retrieval.extend(e.account());
        retrieval.extend(e.policy());
        retrieval.extend(e.generation().to_be_bytes());
        retrieval.extend(e.discover().bytes());
        retrieval.extend(e.read().bytes());
        journal.extend(d.enrollment.encode());
        journal.extend(d.credentials.read.bytes());
        journal.extend(d.credentials.recovery.bytes());
        repair.extend(e.pin().service());
        repair.push(d.puts.len() as u8);
        for cap in &d.puts {
            repair.extend(cap.bytes());
        }
        repair.push(d.permissions.len() as u8);
        for cap in &d.permissions {
            repair.extend(cap.bytes());
        }
        blob(&mut writers, endpoint)?;
        blob(&mut writers, &d.enrollment.encode())?;
        blob(&mut writers, d.credentials.writer.bytes())?;
    }
    let mut carrier = Zeroizing::new(original.to_vec());
    blob(&mut carrier, &retrieval)?;
    blob(&mut carrier, &journal)?;
    blob(&mut carrier, &repair)?;
    write(input, &carrier)?;
    write(writer, &writers)?;
    write(pair_path, &pair.encode().map_err(|_| Error::Invalid)?)
}
/// Bounded owner-local transport; authentic fixed responses are parsed by callers.
pub fn exchange(endpoint: &Path, request: &[u8], max: usize) -> Result<Zeroizing<Vec<u8>>> {
    exchange_with_response_deadline(endpoint, request, max, None)
}
/// Current provider startup readiness only: a complete authenticated catalog
/// HEAD request, bounded by the existing common startup deadline.
pub fn exchange_catalog_head_until(
    endpoint: &Path,
    request: &[u8],
    deadline: Instant,
) -> Result<Zeroizing<Vec<u8>>> {
    need(
        request.len() == 4 + c::HEADER
            && request.get(4..13) == Some(b"PNDRS11Q\x01")
            && request.get(13) == Some(&1)
            && request[request.len() - 4..] == [0; 4],
    )?;
    let budget = deadline
        .checked_duration_since(Instant::now())
        .filter(|left| !left.is_zero())
        .ok_or(Error::Invalid)?;
    let _scope = s23_request_scope(deadline);
    exchange_with_response_deadline(
        endpoint,
        request,
        c::MAX_RESPONSE11,
        Some(budget.min(Duration::from_secs(10))),
    )
}
/// Explicit injected PREPARE only: the provider barrier is bounded at 120s.
/// This adds the normal 10s response allowance, never decision authority.
#[cfg(any(test, feature = "s12h-coordinator"))]
pub fn exchange_s12h_prelock(
    endpoint: &Path,
    request: &[u8],
    max: usize,
) -> Result<Zeroizing<Vec<u8>>> {
    need(
        request.len() >= 4 + v::HEADER
            && request.len() <= v::MAX_WIRE
            && u32::from_be_bytes(request[..4].try_into().map_err(|_| Error::Invalid)?) as usize
                == request.len() - 4
            && &request[4..13] == b"PNDRPUBQ\x01"
            && request[13] == v::PREPARE,
    )?;
    exchange_with_response_deadline(endpoint, request, max, Some(Duration::from_secs(130)))
}
fn read_exchange_response(
    stream: &mut UnixStream,
    buffer: &mut [u8],
    deadline: Option<std::time::Instant>,
) -> Result<()> {
    let Some(deadline) = deadline else {
        return stream.read_exact(buffer).map_err(|error| {
            exchange_failure("READ_RESPONSE", Error::PersistenceUncertain, Some(&error))
        });
    };
    let mut remaining = buffer;
    while !remaining.is_empty() {
        let left = deadline
            .checked_duration_since(std::time::Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| exchange_failure("READ_DEADLINE", Error::PersistenceUncertain, None))?;
        stream.set_read_timeout(Some(left)).map_err(|error| {
            exchange_failure(
                "READ_TIMEOUT_OPTION",
                Error::StorageUnavailable,
                Some(&error),
            )
        })?;
        match stream.read(remaining) {
            Ok(0) => {
                return Err(exchange_failure(
                    "READ_EOF",
                    Error::PersistenceUncertain,
                    None,
                ));
            }
            Ok(n) => remaining = &mut remaining[n..],
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => (),
            Err(error) => {
                return Err(exchange_failure(
                    "READ_RESPONSE",
                    Error::PersistenceUncertain,
                    Some(&error),
                ));
            }
        }
    }
    Ok(())
}
fn exchange_with_response_deadline(
    endpoint: &Path,
    request: &[u8],
    max: usize,
    response_budget: Option<Duration>,
) -> Result<Zeroizing<Vec<u8>>> {
    inside(endpoint)?;
    s23_admit_gateway(endpoint).inspect_err(|error| {
        exchange_failure("ADMISSION_INITIAL", *error, None);
    })?;
    super::private_root(endpoint.parent().ok_or(Error::Denied)?)?;
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::symlink_metadata(endpoint).map_err(|error| {
        exchange_failure("SOCKET_METADATA", Error::StorageUnavailable, Some(&error))
    })?;
    need(meta.uid() == unsafe { libc::geteuid() } && meta.mode() & 0o777 == 0o600)?;
    let address = super::local_socket::PinnedSocketPath::new(endpoint)
        .map_err(|error| exchange_failure("PIN_SOCKET", Error::StorageUnavailable, Some(&error)))?;
    address.check_current().map_err(|error| {
        exchange_failure(
            "PIN_BEFORE_CONNECT",
            Error::StorageUnavailable,
            Some(&error),
        )
    })?;
    let connected = UnixStream::connect(address.kernel_path());
    address.check_current().map_err(|error| {
        exchange_failure("PIN_AFTER_CONNECT", Error::StorageUnavailable, Some(&error))
    })?;
    let mut stream = connected
        .map_err(|error| exchange_failure("CONNECT", Error::StorageUnavailable, Some(&error)))?;
    let current = std::fs::symlink_metadata(endpoint).map_err(|error| {
        exchange_failure(
            "CONNECTED_SOCKET_METADATA",
            Error::StorageUnavailable,
            Some(&error),
        )
    })?;
    need(meta.dev() == current.dev() && meta.ino() == current.ino())?;
    let mut peer: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    use std::os::fd::AsRawFd;
    need(
        unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                &mut peer as *mut _ as *mut _,
                &mut len,
            )
        } == 0
            && peer.uid == unsafe { libc::geteuid() },
    )?;
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .map_err(|error| {
            exchange_failure(
                "READ_TIMEOUT_OPTION",
                Error::StorageUnavailable,
                Some(&error),
            )
        })?;
    stream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .map_err(|error| {
            exchange_failure(
                "WRITE_TIMEOUT_OPTION",
                Error::StorageUnavailable,
                Some(&error),
            )
        })?;
    s23_admit_gateway(endpoint).inspect_err(|error| {
        exchange_failure("ADMISSION_BEFORE_WRITE", *error, None);
    })?;
    write_exchange_request(&mut stream, request)?;
    let response_budget = s23_gateway_response_budget(endpoint).or(response_budget);
    let deadline = response_budget.map(|d| s23_scoped_deadline(Instant::now() + d));
    let mut size = [0; 4];
    read_exchange_response(&mut stream, &mut size, deadline).inspect_err(|error| {
        exchange_failure("READ_LENGTH", *error, None);
    })?;
    let size = u32::from_be_bytes(size) as usize;
    need(size <= max)?;
    let mut response = Zeroizing::new(vec![0; size]);
    read_exchange_response(&mut stream, &mut response, deadline).inspect_err(|error| {
        exchange_failure("READ_BODY", *error, None);
    })?;
    let mut framed = Zeroizing::new((size as u32).to_be_bytes().to_vec());
    framed.extend_from_slice(&response);
    Ok(framed)
}
/// Read-only observation distinguishes an absent peer BEFORE request dispatch.
/// Disk/config/setup faults and post-dispatch ambiguity keep their old classes.
#[derive(Debug, PartialEq, Eq)]
pub enum ObservationExchangeError {
    Unavailable,
    Fault(Error),
}
fn unavailable_connect(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
    )
}
pub fn observation_exchange(
    endpoint: &Path,
    request: &[u8],
    max: usize,
) -> std::result::Result<Zeroizing<Vec<u8>>, ObservationExchangeError> {
    use ObservationExchangeError::{Fault, Unavailable};
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    inside(endpoint).map_err(Fault)?;
    super::private_root(endpoint.parent().ok_or(Fault(Error::Denied))?).map_err(Fault)?;
    let meta = match std::fs::symlink_metadata(endpoint) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(Unavailable),
        Err(_) => return Err(Fault(Error::StorageUnavailable)),
    };
    need(
        meta.file_type().is_socket()
            && meta.uid() == unsafe { libc::geteuid() }
            && meta.mode() & 0o777 == 0o600,
    )
    .map_err(Fault)?;
    let address = super::local_socket::PinnedSocketPath::new(endpoint)
        .map_err(|_| Fault(Error::StorageUnavailable))?;
    address
        .check_current()
        .map_err(|_| Fault(Error::StorageUnavailable))?;
    let connected = UnixStream::connect(address.kernel_path());
    address
        .check_current()
        .map_err(|_| Fault(Error::StorageUnavailable))?;
    let mut stream = match connected {
        Ok(stream) => stream,
        Err(e) if unavailable_connect(&e) => return Err(Unavailable),
        Err(_) => return Err(Fault(Error::StorageUnavailable)),
    };
    let current =
        std::fs::symlink_metadata(endpoint).map_err(|_| Fault(Error::StorageUnavailable))?;
    need(meta.dev() == current.dev() && meta.ino() == current.ino()).map_err(Fault)?;
    let mut peer: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    use std::os::fd::AsRawFd;
    need(
        unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut peer as *mut libc::ucred).cast(),
                &mut len,
            )
        } == 0
            && len as usize == std::mem::size_of::<libc::ucred>()
            && peer.uid == unsafe { libc::geteuid() },
    )
    .map_err(Fault)?;
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .map_err(|_| Fault(Error::StorageUnavailable))?;
    stream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .map_err(|_| Fault(Error::StorageUnavailable))?;
    s23_admit_gateway(endpoint).map_err(Fault)?;
    write_exchange_request(&mut stream, request).map_err(Fault)?;
    let deadline =
        s23_gateway_response_budget(endpoint).map(|d| s23_scoped_deadline(Instant::now() + d));
    let mut size = [0; 4];
    read_exchange_response(&mut stream, &mut size, deadline).map_err(Fault)?;
    let size = u32::from_be_bytes(size) as usize;
    need(size <= max).map_err(Fault)?;
    let mut response = Zeroizing::new(vec![0; size]);
    read_exchange_response(&mut stream, &mut response, deadline).map_err(Fault)?;
    let mut framed = Zeroizing::new((size as u32).to_be_bytes().to_vec());
    framed.extend_from_slice(&response);
    Ok(framed)
}
#[cfg(test)]
mod observation_error_tests {
    #[test]
    fn s23_scoped_write_backpressure_obeys_absolute_deadline_without_replaying_bytes() {
        use super::*;
        use std::os::fd::AsRawFd;
        let (mut client, mut peer) = UnixStream::pair().unwrap();
        let send_buffer = 4096i32;
        assert_eq!(
            unsafe {
                libc::setsockopt(
                    client.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_SNDBUF,
                    (&send_buffer as *const i32).cast(),
                    std::mem::size_of_val(&send_buffer) as libc::socklen_t,
                )
            },
            0
        );
        peer.set_nonblocking(true).unwrap();
        let drainer = std::thread::spawn(move || {
            let end = Instant::now() + Duration::from_millis(400);
            let mut offset = 0usize;
            while Instant::now() < end {
                let mut bytes = [0u8; 2048];
                match peer.read(&mut bytes) {
                    Ok(0) => break,
                    Ok(count) => {
                        for (index, byte) in bytes[..count].iter().enumerate() {
                            assert_eq!(*byte, ((offset + index) % 251) as u8);
                        }
                        offset += count;
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => (),
                    Err(error) => panic!("COMPONENT_DRAIN_FAILED: {:?}", error.kind()),
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            offset
        });
        let request = (0..1024 * 1024)
            .map(|index| (index % 251) as u8)
            .collect::<Vec<_>>();
        let started = Instant::now();
        let _scope = s23_request_scope(started + Duration::from_millis(80));
        let result = write_exchange_request(&mut client, &request);
        let elapsed = started.elapsed();
        assert_eq!(result, Err(Error::PersistenceUncertain));
        let received = drainer.join().unwrap();
        assert!(received > 0 && received < request.len());
        assert!(
            elapsed < Duration::from_millis(250),
            "COMPONENT_ABSOLUTE_WRITE_DEADLINE"
        );
    }
    #[test]
    fn s23_request_scope_restores_parent_and_admits_only_complete_gateway_budget() {
        use super::*;
        let now = Instant::now();
        let gateway = Path::new(PRIVATE_S23).join("rescue-01/p/g0/m.sock");
        assert_eq!(
            s23_scoped_deadline(now + Duration::from_secs(999)),
            now + Duration::from_secs(999)
        );
        {
            let parent = now + Duration::from_secs(300);
            let _scope = s23_request_scope(parent);
            assert!(s23_admit_gateway(&gateway).is_ok());
            assert_eq!(s23_scoped_deadline(now + Duration::from_secs(999)), parent);
            {
                let _nested = s23_request_scope(now + Duration::from_secs(100));
                assert_eq!(
                    s23_admit_gateway(&gateway),
                    Err(Error::PersistenceUncertain)
                );
                let _cannot_widen = s23_request_scope(now + Duration::from_secs(900));
                assert_eq!(
                    s23_scoped_deadline(now + Duration::from_secs(999)),
                    now + Duration::from_secs(100)
                );
            }
            assert_eq!(s23_scoped_deadline(now + Duration::from_secs(999)), parent);
            assert!(s23_admit_gateway(&gateway).is_ok());
        }
        assert_eq!(
            s23_scoped_deadline(now + Duration::from_secs(999)),
            now + Duration::from_secs(999)
        );
    }
    #[test]
    fn s23_operation_budget_distinguishes_remote_work_from_local_frozen_reads() {
        use super::*;
        assert_eq!(s23_coordinator_budget(3), Duration::from_secs(900));
        assert_eq!(s23_coordinator_budget(32), Duration::from_secs(900));
        for op in [1, 2, 17, 18, 19, 20, 21, 23, 33, 34] {
            assert_eq!(s23_coordinator_budget(op), Duration::from_secs(600));
        }
        for op in [4, 24, 255] {
            assert_eq!(s23_coordinator_budget(op), Duration::from_secs(120));
        }
    }
    #[test]
    fn s23_retained_financial_budget_preserves_probe_and_short_parent() {
        use super::*;
        for op in 0..=255 {
            assert_eq!(
                s23_selected_coordinator_budget(op, false, false),
                s23_coordinator_budget(op)
            );
            if !matches!(op, 3 | 17 | 21) {
                assert_eq!(
                    s23_selected_coordinator_budget(op, true, false),
                    s23_coordinator_budget(op)
                );
            }
            if !matches!(op, 32 | 33) {
                assert_eq!(
                    s23_selected_coordinator_budget(op, false, true),
                    s23_coordinator_budget(op)
                );
            }
        }
        for op in [32, 33] {
            assert_eq!(
                s23_selected_coordinator_budget(op, false, true),
                Duration::from_secs(1800)
            );
        }
        let now = Instant::now();
        let gateway = Path::new(PRIVATE_S23).join("rescue-01/p/g0/m.sock");
        let elapsed = Duration::from_millis(282_247);
        for op in [17, 21] {
            assert_eq!(
                s23_selected_coordinator_budget(op, true, false),
                Duration::from_secs(1800)
            );
            {
                let _probe = s23_request_scope(
                    now + s23_selected_coordinator_budget(op, false, false)
                        - Duration::from_secs(120)
                        - elapsed,
                );
                assert_eq!(
                    s23_admit_gateway(&gateway),
                    Err(Error::PersistenceUncertain)
                );
            }
            {
                let handler = now + s23_selected_coordinator_budget(op, true, false)
                    - Duration::from_secs(120)
                    - elapsed;
                let _financial = s23_request_scope(handler);
                assert!(s23_admit_gateway(&gateway).is_ok());
                let short = now + Duration::from_secs(199);
                let _short = s23_request_scope(short);
                let _cannot_widen = s23_request_scope(now + Duration::from_secs(10800));
                assert_eq!(s23_scoped_deadline(handler), short);
                assert_eq!(
                    s23_admit_gateway(&gateway),
                    Err(Error::PersistenceUncertain)
                );
            }
        }
    }
    #[test]
    fn s23_retained_publication_admits_observed_protect_without_widening_parent() {
        use super::*;
        let now = Instant::now();
        let gateway = Path::new(PRIVATE_S23).join("rescue-01/p/g0/m.sock");
        let response = Duration::from_secs(120);
        let elapsed = Duration::from_millis(581_352);
        let selected = s23_selected_coordinator_budget(3, true, false);
        assert_eq!(selected, Duration::from_secs(1800));
        assert_eq!(
            s23_selected_coordinator_budget(3, false, false),
            Duration::from_secs(900)
        );
        assert_eq!(
            s23_selected_coordinator_budget(3, false, true),
            Duration::from_secs(900)
        );
        assert_eq!(
            s23_gateway_response_budget(&gateway),
            Some(Duration::from_secs(190))
        );
        {
            // Legacy900 - response120 - observed581.352 leaves198.648s,
            // below the unchanged full190+10s gateway admission requirement.
            let _probe = s23_request_scope(now + s23_coordinator_budget(3) - response - elapsed);
            assert_eq!(
                s23_admit_gateway(&gateway),
                Err(Error::PersistenceUncertain)
            );
        }
        {
            let _parent = s23_request_scope(now + Duration::from_secs(21600));
            let handler = now + selected - response - elapsed;
            let _financial = s23_request_scope(handler);
            assert!(s23_admit_gateway(&gateway).is_ok());
            let _cannot_widen = s23_request_scope(now + Duration::from_secs(21600));
            assert_eq!(
                s23_scoped_deadline(now + Duration::from_secs(21600)),
                handler
            );
            let short = now + Duration::from_secs(199);
            let _short = s23_request_scope(short);
            let _cannot_widen = s23_request_scope(now + selected);
            assert_eq!(s23_scoped_deadline(handler), short);
            assert_eq!(
                s23_admit_gateway(&gateway),
                Err(Error::PersistenceUncertain)
            );
        }
    }
    #[test]
    fn s23_discovery_late_reconciliation_admits_full_gateway_without_widening_parent() {
        use super::*;
        let now = Instant::now();
        let gateway = Path::new(PRIVATE_S23).join("rescue-01/p/g0/m.sock");
        let reserve = Duration::from_secs(120);
        // Retained metadata bounds, not a reconstruction of the caught enum:
        // the first control existed at274.627s and the failure line at280.565s.
        for (elapsed, old_admitted) in [(274_627, true), (280_565, false)] {
            let elapsed = Duration::from_millis(elapsed);
            {
                let _scope = s23_request_scope(now + Duration::from_secs(600) - reserve - elapsed);
                assert_eq!(s23_admit_gateway(&gateway).is_ok(), old_admitted);
            }
            {
                let handler = now + s23_coordinator_budget(32) - reserve - elapsed;
                let _scope = s23_request_scope(handler);
                assert!(s23_admit_gateway(&gateway).is_ok());
                let short = now + Duration::from_secs(199);
                let _short = s23_request_scope(short);
                assert_eq!(
                    s23_admit_gateway(&gateway),
                    Err(Error::PersistenceUncertain)
                );
                let _cannot_widen = s23_request_scope(now + Duration::from_secs(3300));
                assert_eq!(s23_scoped_deadline(handler), short);
                assert_eq!(
                    s23_admit_gateway(&gateway),
                    Err(Error::PersistenceUncertain)
                );
            }
        }
    }
    #[test]
    fn s23_publication_tail_admission_reproduces_retained_elapsed_without_sleep() {
        use super::*;
        let now = Instant::now();
        let gateway = Path::new(PRIVATE_S23).join("rescue-01/p/g0/m.sock");
        let reserve = Duration::from_secs(120);
        let elapsed = Duration::from_millis(283_517);
        assert_eq!(
            s23_gateway_response_budget(&gateway),
            Some(Duration::from_secs(190))
        );
        {
            // Old600s total -120s response -283.517s observed work leaves
            //196.483s, which cannot admit the unchanged190+10s gateway call.
            let old = now + Duration::from_secs(600) - reserve - elapsed;
            let _scope = s23_request_scope(old);
            assert_eq!(
                s23_admit_gateway(&gateway),
                Err(Error::PersistenceUncertain)
            );
        }
        {
            let handler = now + s23_coordinator_budget(3) - reserve;
            let _scope = s23_request_scope(handler - elapsed);
            assert!(s23_admit_gateway(&gateway).is_ok());
            let short = now + Duration::from_secs(199);
            let _short_parent = s23_request_scope(short);
            assert_eq!(
                s23_admit_gateway(&gateway),
                Err(Error::PersistenceUncertain)
            );
            let _cannot_widen = s23_request_scope(now + Duration::from_secs(3300));
            assert_eq!(s23_scoped_deadline(now + Duration::from_secs(3300)), short);
            assert_eq!(
                s23_admit_gateway(&gateway),
                Err(Error::PersistenceUncertain)
            );
        }
        for (elapsed_seconds, admitted) in [(579, true), (581, false)] {
            let _scope = s23_request_scope(
                now + s23_coordinator_budget(3) - reserve - Duration::from_secs(elapsed_seconds),
            );
            assert_eq!(s23_admit_gateway(&gateway).is_ok(), admitted);
        }
    }
    #[test]
    fn private_response_budget_requires_exact_original_gateway_scope() {
        use super::{PRIVATE_S19, PRIVATE_S23, s23_gateway_response_budget};
        use std::path::Path;
        for slot in 0..4 {
            assert_eq!(
                s23_gateway_response_budget(
                    &Path::new(PRIVATE_S23).join(format!("w/p/g{slot}/m.sock"))
                ),
                Some(std::time::Duration::from_secs(190))
            );
        }
        for suffix in [
            "w/p/sa/m.sock",
            "w/p/g4/m.sock",
            "w/p/g0/c.sock",
            "w/p/g0/../g1/m.sock",
            "w/p//g0/m.sock",
        ] {
            assert_eq!(
                s23_gateway_response_budget(&Path::new(PRIVATE_S23).join(suffix)),
                None
            );
        }
        assert_eq!(
            s23_gateway_response_budget(&Path::new(PRIVATE_S19).join("w/p/g0/m.sock")),
            None
        );
    }
    #[test]
    fn injected_response_deadline_covers_partial_prefix_and_body() -> super::Result<()> {
        use std::{
            io::Write,
            os::unix::net::UnixStream,
            time::{Duration, Instant},
        };
        let (mut reader, mut writer) =
            UnixStream::pair().map_err(|_| super::Error::StorageUnavailable)?;
        let deadline = Instant::now() + Duration::from_millis(200);
        std::thread::scope(|scope| -> super::Result<()> {
            let worker = scope.spawn(move || {
                let _ = writer.write_all(&[0, 0]);
                std::thread::sleep(Duration::from_millis(20));
                let _ = writer.write_all(&[0, 2]);
                std::thread::sleep(Duration::from_millis(50));
                let _ = writer.write_all(&[1]);
                std::thread::sleep(Duration::from_millis(300));
                let _ = writer.write_all(&[2]);
            });
            let mut prefix = [0; 4];
            super::read_exchange_response(&mut reader, &mut prefix, Some(deadline))?;
            let mut body = [0; 2];
            super::need(matches!(
                super::read_exchange_response(&mut reader, &mut body, Some(deadline)),
                Err(super::Error::PersistenceUncertain)
            ))?;
            worker
                .join()
                .map_err(|_| super::Error::StorageUnavailable)?;
            Ok(())
        })
    }
    #[test]
    fn only_predispatch_absence_and_refusal_are_peer_unavailable() {
        use std::io::{Error, ErrorKind};
        for kind in [ErrorKind::NotFound, ErrorKind::ConnectionRefused] {
            assert!(super::unavailable_connect(&Error::from(kind)));
        }
        for kind in [
            ErrorKind::PermissionDenied,
            ErrorKind::TimedOut,
            ErrorKind::ConnectionReset,
            ErrorKind::UnexpectedEof,
            ErrorKind::Other,
        ] {
            assert!(!super::unavailable_connect(&Error::from(kind)));
        }
    }
}
/// Explicit v2 cumulative admission. Both retained complete versions, root
/// upper bounds, and every actual retained/planned control count together.
/// This does not change the original X v1 per-packet admission formula.
pub fn cumulative_preflight(versions: &[Vec<u64>], controls: &[u64]) -> Result<[u64; 5]> {
    cumulative_preflight_for_capacity(versions, controls, v::wire::Capacity::Legacy)
}
pub fn cumulative_preflight_for_capacity(
    versions: &[Vec<u64>],
    controls: &[u64],
    capacity: v::wire::Capacity,
) -> Result<[u64; 5]> {
    let expanded = capacity == v::wire::Capacity::S18LabV1;
    need(
        !versions.is_empty()
            && versions.len() <= if expanded { 3 } else { 2 }
            && !controls.is_empty()
            && controls.len() <= 6,
    )?;
    let mut grants = [0u64; 3];
    let mut count = [0u64; 3];
    let mut total = 0u64;
    for (version, objects) in versions.iter().enumerate() {
        need(objects.len() == 24)?;
        for (ordinal, size) in objects.iter().copied().enumerate() {
            need(size > 0 && size <= 65536)?;
            let slot = if expanded || version == 0 {
                if ordinal < 15 || ordinal == 23 { 0 } else { 1 }
            } else if ordinal < 8 {
                1
            } else {
                2
            };
            grants[slot] = grants[slot].checked_add(size).ok_or(Error::Invalid)?;
            count[slot] += 1;
            total = total.checked_add(size).ok_or(Error::Invalid)?;
        }
    }
    for size in controls.iter().copied() {
        need(size > 0 && size <= if expanded { 61129 } else { 38980 })?;
        grants[2] = grants[2].checked_add(size).ok_or(Error::Invalid)?;
        count[2] += 1;
        total = total.checked_add(size).ok_or(Error::Invalid)?;
    }
    need(
        grants.iter().enumerate().all(|(i, n)| {
            *n <= if expanded && i < 2 {
                8 * 1048576
            } else {
                1048576
            }
        }) && count.iter().enumerate().all(|(i, n)| {
            *n <= if expanded && i < 2 {
                128
            } else if expanded {
                16
            } else {
                64
            }
        }) && total <= if expanded { 10 * 1048576 } else { 3145728 },
    )?;
    // Worst protected interval999; per-object reservation/deposit and ceil
    // storage charges plus every set charge are charged by actual S10 ledger.
    let storage = versions
        .iter()
        .flatten()
        .chain(controls.iter())
        .try_fold(0u64, |sum, n| {
            sum.checked_add(n.div_ceil(1024) + 2).ok_or(Error::Invalid)
        })?;
    let bound = storage
        .checked_mul(999)
        .and_then(|n| n.checked_add(128 * 42 + 32 * 999))
        .ok_or(Error::Invalid)?;
    need(bound <= if expanded { 32000000 } else { 16000000 })?;
    Ok([grants[0], grants[1], grants[2], total, bound])
}
/// Project the fixed S12h original profile against its authenticated lifetime
/// catalog. Planned lengths are allocation bounds, never receipt associations.
/// The actual S10 ledger remains the final reservation/protection authority.
pub fn schedule_preflight(
    prefix: &c::VerifiedCatalogPrefix,
    planned: &[(p::Id, p::Id, Vec<u32>)],
    new_reservations: u64,
) -> Result<[u64; 4]> {
    schedule_preflight_for_capacity(prefix, planned, new_reservations, v::wire::Capacity::Legacy)
}

/// Projection under the independently authenticated prospective capacity.
/// Existing receipts and protected bytes remain charged for their full lifetime.
pub fn schedule_preflight_for_capacity(
    prefix: &c::VerifiedCatalogPrefix,
    planned: &[(p::Id, p::Id, Vec<u32>)],
    new_reservations: u64,
    capacity: v::wire::Capacity,
) -> Result<[u64; 4]> {
    let expanded = capacity.is_extended_local();
    let mut sets = prefix.retained_sets().len() as u64;
    let mut members = 0u64;
    let mut bytes = 0u64;
    for protected in prefix.retained_sets() {
        members = members
            .checked_add(protected.fields().members.len() as u64)
            .ok_or(Error::Invalid)?;
        for member in &protected.fields().members {
            bytes = bytes
                .checked_add(u64::from(member.length))
                .ok_or(Error::Invalid)?;
        }
    }
    let mut identities = std::collections::BTreeSet::new();
    for (grant, request, lengths) in planned {
        need(
            identities.insert((*grant, *request))
                && !lengths.is_empty()
                && lengths.len() <= 8
                && lengths.iter().all(|n| {
                    *n > 0
                        && *n as usize
                            <= if expanded {
                                capacity.max_object()
                            } else {
                                65536
                            }
                }),
        )?;
        if let Some(existing) = prefix.retained_sets().iter().find(|p| {
            p.fields().original_grant == *grant && p.fields().original_request == *request
        }) {
            let mut actual = existing
                .fields()
                .members
                .iter()
                .map(|m| m.length)
                .collect::<Vec<_>>();
            let mut expected = lengths.clone();
            actual.sort();
            expected.sort();
            need(actual == expected)?;
            continue;
        }
        sets = sets.checked_add(1).ok_or(Error::Invalid)?;
        members = members
            .checked_add(lengths.len() as u64)
            .ok_or(Error::Invalid)?;
        for length in lengths {
            bytes = bytes
                .checked_add(u64::from(*length))
                .ok_or(Error::Invalid)?;
        }
    }
    let reservations = (prefix.objects().len() as u64)
        .checked_add(new_reservations)
        .ok_or(Error::Invalid)?;
    need(
        sets <= if expanded {
            capacity.max_sets() as u64
        } else {
            32
        } && members
            <= if expanded {
                capacity.max_members() as u64
            } else if capacity == v::wire::Capacity::S18LabV1 {
                160
            } else {
                240
            }
            && bytes
                <= if expanded {
                    v::wire::S28Local::PROTECTED_BYTES
                } else if capacity == v::wire::Capacity::S18LabV1 {
                    10 * 1048576
                } else {
                    3145728
                }
            && reservations
                <= if expanded {
                    capacity.max_members() as u64
                } else if capacity == v::wire::Capacity::S18LabV1 {
                    160
                } else {
                    128
                }
            && prefix.renewal_count().checked_add(16).is_some_and(|n| {
                n <= if expanded {
                    capacity.max_catalog_events() as u64
                } else {
                    64
                }
            }),
    )?;
    Ok([sets, members, bytes, reservations])
}

/// Bind explicit lab instrumentation to the actual original store service pin.
#[cfg(any(test, feature = "s12h-coordinator"))]
pub fn configure_prepare_pause(
    root: &Path,
    clock: &Path,
    endpoint: PathBuf,
    request: p::Id,
) -> Result<()> {
    inside(root)?;
    inside(clock)?;
    let store = Store::open_with_clock(
        root,
        Arc::new(Metrics::default()),
        Arc::new(LogicalClock(clock.to_path_buf())),
    )?;
    v::configure_s12h_prepare_pause(*store.pin().service(), endpoint, request)
}

/// Finite S17 scope: two owner namespaces share exactly one enrolled provider
/// identity. The service seed stays inside owner-only provisioning/process state.
pub fn provision_s17_domain(
    root: &Path,
    network: p::Id,
    session: p::Id,
    clock_path: &Path,
    seed: &[u8; 32],
    delivery_only: bool,
) -> Result<Original> {
    need(is_s17_path(root) && is_s17_path(clock_path))?;
    provision_domain(
        root,
        network,
        session,
        Arc::new(Metrics::default()),
        Arc::new(LogicalClock(clock_path.to_owned())),
        false,
        Some(seed),
        delivery_only,
        v::wire::Capacity::Legacy,
    )
}

/// S18 reuses provider authentication and quotas under its own bounded root.
/// Recipient delivery and sender recovery are independent namespaces; sharing
/// the native owner's identity does not transfer a journal writer capability.
pub fn provision_s18_domain(
    root: &Path,
    network: p::Id,
    session: p::Id,
    clock_path: &Path,
    seed: &[u8; 32],
    delivery_only: bool,
) -> Result<Original> {
    need(is_s18_path(root) && is_s18_path(clock_path))?;
    provision_domain(
        root,
        network,
        session,
        Arc::new(Metrics::default()),
        Arc::new(LogicalClock(clock_path.to_owned())),
        false,
        Some(seed),
        delivery_only,
        v::wire::Capacity::Legacy,
    )
}

/// Prospective, explicitly selected S18 capacity. This can provision only the
/// fresh S18 attempt-02 or S19 root; retained capabilities are never rewritten.
pub fn provision_s18_capacity_domain(
    root: &Path,
    network: p::Id,
    session: p::Id,
    clock_path: &Path,
    seed: &[u8; 32],
    delivery_only: bool,
    capacity: v::wire::Capacity,
) -> Result<Original> {
    need(
        (capacity == v::wire::Capacity::S18LabV1
            || (capacity.is_extended_local() && is_s28_capacity_path(root)))
            && ((root.starts_with(PRIVATE_S18_NEXT)
                && clock_path.starts_with(PRIVATE_S18_NEXT)
                && is_s18_path(root)
                && is_s18_path(clock_path))
                || (is_s19_path(root) && is_s19_path(clock_path))
                || (is_s23_path(root) && is_s23_path(clock_path))
                || (is_s25_path(root) && is_s25_path(clock_path))
                || (is_s26_path(root) && is_s26_path(clock_path))
                || (is_s28_path(root)
                    && is_s28_path(clock_path)
                    && current_local_root(root) == current_local_root(clock_path))
                || (is_recovery_closure_fixture(root)
                    && is_recovery_closure_fixture(clock_path)
                    && root.parent() == clock_path.parent())),
    )?;
    provision_domain(
        root,
        network,
        session,
        Arc::new(Metrics::default()),
        Arc::new(LogicalClock(clock_path.to_owned())),
        false,
        Some(seed),
        delivery_only,
        capacity,
    )
}

pub fn original_capacity(original: &Original) -> v::wire::Capacity {
    // This read capability is retained from the authenticated namespace
    // configuration. An opaque legacy lane hash cannot opt into a new profile.
    original.catalog.read().grant().capacity
}

/// Reopen the exact original S18 namespace, retaining every signed capability.
/// Store open verifies the persisted configuration, signing seed, and ledger;
/// this path never provisions or signs replacement credentials.
pub fn reopen_s18_domain(root: &Path, clock_path: &Path) -> Result<Original> {
    need(is_s18_path(root) && is_s18_path(clock_path))?;
    reopen_original_domain(root, clock_path)
}
/// Exact pre-service S25 repair only. It never widens the S18 reopen scope.
pub(crate) fn reopen_s25_domain(root: &Path, clock_path: &Path) -> Result<Original> {
    let base = Path::new(PRIVATE_S25);
    need(
        clock_path == base.join("clock")
            && root.parent() == Some(base.join("p").as_path())
            && root
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| matches!(name, "sa" | "ra" | "sb" | "rb")),
    )?;
    reopen_original_domain(root, clock_path)
}
/// Operator-only reopen of the original signed S26 namespace and credentials.
pub fn reopen_s28_domain(root: &Path, clock_path: &Path) -> Result<Original> {
    need(
        is_s28_path(root)
            && is_s28_path(clock_path)
            && current_local_root(root) == current_local_root(clock_path),
    )?;
    let original = reopen_original_domain(root, clock_path)?;
    let expected = if current_local_root(root).is_some_and(|run| uses_dpos_local_capacity(&run)) {
        v::wire::Capacity::DposI5LocalV1
    } else if is_s28_capacity_path(root) {
        v::wire::Capacity::S28LocalV1
    } else {
        v::wire::Capacity::S18LabV1
    };
    need(original_capacity(&original) == expected)?;
    Ok(original)
}
pub fn reopen_s26_domain(root: &Path, clock_path: &Path) -> Result<Original> {
    need(is_s26_path(root) && is_s26_path(clock_path))?;
    reopen_original_domain(root, clock_path)
}
fn reopen_original_domain(root: &Path, clock_path: &Path) -> Result<Original> {
    for name in ["config", "seed", "db"] {
        match std::fs::symlink_metadata(root.join(name)) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(Error::MissingObject);
            }
            Err(_) => return Err(Error::StorageUnavailable),
            Ok(_) => (),
        }
    }
    let m = Arc::new(Metrics::default());
    let store = Store::open_with_clock(
        root,
        m.clone(),
        Arc::new(LogicalClock(clock_path.to_owned())),
    )?;
    let pin = store.pin();
    let raw = read_config(root)?;
    let (base11, journal_raw) = j::config_sections(&raw)?;
    let (base, funding, _) = c::config_sections(base11)?;
    let (capacity, base_offset) = super::store::namespace_config_capacity(base)?;
    let mut r = Cursor::new(&base[base_offset..]);
    need(r.array::<32>()? == *pin.network())?;
    let namespace = r.array()?;
    need(r.array::<32>()? == *pin.public_key())?;
    let limits = Limits {
        objects: u32::from_be_bytes(r.array()?),
        bytes: u64::from_be_bytes(r.array()?),
    };
    let n = usize::from(r.byte()?);
    need((2..=8).contains(&n))?;
    let mut capabilities = Vec::new();
    for _ in 0..n {
        capabilities.push(p::Capability::parse_for_capacity(
            r.take(p::CAP_LEN)?,
            &pin,
            &m,
            capacity,
        )?);
    }
    r.end()?;
    let seed = super::private_read(root, "seed", 32)?;
    let mut fixed = Zeroizing::new([0; 32]);
    need(seed.len() == fixed.len())?;
    fixed.copy_from_slice(&seed);
    let signer = p::ServiceSigner::from_seed(&fixed, *pin.network(), m.clone())?;
    need(signer.pin.public_key() == pin.public_key())?;
    let funded = a::FundedConfig::parse(&funding, &signer, &capabilities, limits, &m)?;
    need(funded.policy.capacity == capacity)?;
    let journal =
        j::JournalConfig::parse(journal_raw, base11, namespace, &funded.policy, &signer, &m)?;
    need(
        journal.enrollment.encode() == store.enrollment12()?.encode()
            && store.publication_capacity()? == capacity,
    )?;
    let readcap = capabilities
        .iter()
        .find(|cap| cap.grant().right == 2)
        .ok_or(Error::IntegrityFailure)?
        .clone();
    let catalog = catalog_from_config(root, &funded.policy, pin, readcap, &m)?;
    need(read_config(root)?.as_slice() == raw.as_slice())?;
    Ok(Original {
        root: root.to_owned(),
        catalog,
        enrollment: journal.enrollment,
        credentials: j::Credentials {
            writer: journal.writer,
            read: journal.read,
            recovery: journal.recovery,
        },
        puts: capabilities
            .into_iter()
            .filter(|cap| cap.grant().right == 1)
            .collect(),
        permissions: funded.permissions,
    })
}

#[cfg(test)]
mod current_local_policy_tests {
    use super::*;
    #[test]
    fn nam_s10_selects_only_two_closed_roots_and_current_capacity() {
        for root in [PRIVATE_NAM_S10_PREFLIGHT, PRIVATE_NAM_S10] {
            let root = Path::new(root);
            assert!(is_current_nam_root(root) && is_nam_s10_root(root));
            assert!(uses_dpos_local_capacity(root));
            for suffix in [
                "p/sa",
                "q/send",
                "r/routes/recv",
                "w/p/original",
                "w/q/recovery-backend",
                "w/r/change-key.cipher",
            ] {
                let path = root.join(suffix);
                assert_eq!(current_local_root(&path).as_deref(), Some(root));
                assert!(is_s28_capacity_path(&path));
            }
            for text in [
                format!("{}/p/./sa", root.display()),
                format!("{}/p/../q/sa", root.display()),
                format!("{}//p/sa", root.display()),
                format!("{}-other/p/sa", root.display()),
            ] {
                assert!(current_local_root(Path::new(&text)).is_none());
                assert!(!is_s28_capacity_path(Path::new(&text)));
            }
        }
        for suffix in [
            "run-02",
            "preflight-01",
            "preflight-02",
            "preflight-04",
            "run-01-extra",
            "preflight-03-extra",
        ] {
            let path = Path::new(PRIVATE_NAM_S10).parent().unwrap().join(suffix);
            assert!(!is_current_nam_root(&path) && !uses_dpos_local_capacity(&path));
            assert!(current_local_root(&path.join("p/sa")).is_none());
        }
        assert!(!uses_dpos_local_capacity(Path::new(PRIVATE_NAM_S09)));
        assert!(uses_dpos_local_capacity(Path::new(PRIVATE_DPOS_P6)));
    }
    #[test]
    fn p6_storage_scope_selects_existing_capacity_without_old_authority_roots() {
        let root = Path::new(PRIVATE_DPOS_P6);
        assert!(is_dpos_p6_root(root));
        assert!(!is_dpos_i5_root(root));
        assert!(!is_current_nam_root(root));
        for path in [
            root.to_path_buf(),
            root.join("p/sa"),
            root.join("q/ra"),
            root.join("clock"),
        ] {
            assert_eq!(current_local_root(&path).as_deref(), Some(root));
            assert!(is_s28_capacity_path(&path));
            assert!(inside(&path).is_ok());
        }
        for path in [
            root.parent().unwrap().join("run-02/p/sa"),
            PathBuf::from(format!("{PRIVATE_DPOS_P6}-extra/p/sa")),
            PathBuf::from(format!("{PRIVATE_DPOS_P6}/p/./sa")),
            PathBuf::from(format!("{PRIVATE_DPOS_P6}/p/../q/sa")),
            PathBuf::from(format!("{PRIVATE_DPOS_P6}//p/sa")),
        ] {
            assert!(current_local_root(&path).is_none());
            assert!(!is_s28_capacity_path(&path));
            assert!(inside(&path).is_err());
        }
    }
    #[test]
    fn p10_storage_scope_selects_only_current_run_without_retained_or_future_roots() {
        let root = Path::new(PRIVATE_DPOS_P10);
        assert!(is_dpos_p10_root(root));
        for path in [
            root.join("p/send"),
            root.join("restored/operator/original-inputs"),
        ] {
            assert_eq!(current_local_root(&path).as_deref(), Some(root));
            assert!(inside(&path).is_ok());
            assert!(is_s28_capacity_path(&path));
        }
        for old_or_future in ["run-01", "run-02", "run-03", "run-05"] {
            let foreign = root.parent().unwrap().join(old_or_future);
            assert!(!is_dpos_p10_root(&foreign));
            for path in [
                foreign.join("p/send"),
                foreign.join("restored/operator/original-inputs"),
            ] {
                assert!(current_local_root(&path).is_none());
                assert!(!is_s28_capacity_path(&path));
                assert!(inside(&path).is_err());
            }
        }
    }

    #[test]
    fn p11_storage_scope_selects_exact_original_and_restored_namespaces() {
        let root = Path::new(PRIVATE_DPOS_P11);
        assert!(is_dpos_p11_root(root));
        assert!(is_dpos_same_pair_recovery_root(root));
        for tail in [
            "p/send",
            "p/recv",
            "p/sa",
            "restored/operator/original-inputs",
            "archive-work",
            "clock",
        ] {
            let path = root.join(tail);
            assert_eq!(current_local_root(&path).as_deref(), Some(root));
            assert!(inside(&path).is_ok());
            assert!(is_s28_capacity_path(&path));
        }
        for foreign_run in ["run-00", "run-02", "run-03", "run-04"] {
            let other = root.parent().unwrap().join(foreign_run);
            assert!(!is_dpos_p11_root(&other));
            for tail in ["p/send", "restored/operator/original-inputs"] {
                let path = other.join(tail);
                assert!(current_local_root(&path).is_none());
                assert!(!is_s28_capacity_path(&path));
                assert!(inside(&path).is_err());
            }
        }
        for text in [
            format!("{PRIVATE_DPOS_P11}-extra/p/send"),
            format!("{PRIVATE_DPOS_P11}/p/./send"),
            format!("{PRIVATE_DPOS_P11}/p/../p/send"),
            format!("{PRIVATE_DPOS_P11}//p/send"),
        ] {
            assert!(current_local_root(Path::new(&text)).is_none());
            assert!(inside(Path::new(&text)).is_err());
        }
    }

    #[test]
    fn original_operator_storage_scope_selects_existing_capacity_without_old_authority_roots() {
        for selected_root in [
            PRIVATE_DPOS_P7,
            PRIVATE_DPOS_P9,
            PRIVATE_DPOS_P10,
            PRIVATE_DPOS_P11,
        ] {
            let root = Path::new(selected_root);
            assert!(is_dpos_original_operator_root(root));
            assert!(!is_dpos_i5_root(root));
            assert!(!is_current_nam_root(root));
            for path in [
                root.to_path_buf(),
                root.join("p/sa"),
                root.join("q/ra"),
                root.join("clock"),
            ] {
                assert_eq!(current_local_root(&path).as_deref(), Some(root));
                assert!(is_s28_capacity_path(&path));
                assert!(inside(&path).is_ok());
            }
            for path in [
                root.parent().unwrap().join("run-02/p/sa"),
                PathBuf::from(format!("{selected_root}-extra/p/sa")),
                PathBuf::from(format!("{selected_root}/p/./sa")),
                PathBuf::from(format!("{selected_root}/p/../q/sa")),
                PathBuf::from(format!("{selected_root}//p/sa")),
            ] {
                assert!(current_local_root(&path).is_none());
                assert!(!is_s28_capacity_path(&path));
                assert!(inside(&path).is_err());
            }
        }
    }
    #[test]
    fn i5_storage_scope_is_exact_and_does_not_select_nam() {
        let root = Path::new(PRIVATE_DPOS_I5);
        assert!(is_dpos_i5_root(root));
        assert!(!is_current_nam_root(root));
        for path in [root.to_path_buf(), root.join("p/sa"), root.join("clock")] {
            assert_eq!(current_local_root(&path).as_deref(), Some(root));
            assert!(is_s28_capacity_path(&path));
            assert!(inside(&path).is_ok());
        }
        for path in [
            root.parent().unwrap().join("run-01/p/sa"),
            root.parent().unwrap().join("run-r1-01/p/sa"),
            root.parent().unwrap().join("run-r2-01/p/sa"),
            root.parent().unwrap().join("run-02/p/sa"),
            PathBuf::from(format!("{PRIVATE_DPOS_I5}-extra/p/sa")),
            PathBuf::from(format!("{PRIVATE_DPOS_I5}/p/./sa")),
            PathBuf::from(format!("{PRIVATE_DPOS_I5}/p/../q/sa")),
            PathBuf::from(format!("{PRIVATE_DPOS_I5}//p/sa")),
        ] {
            assert!(current_local_root(&path).is_none());
            assert!(!is_s28_capacity_path(&path));
            assert!(inside(&path).is_err());
        }
    }

    #[test]
    fn current_nam_exact_roots_select_capacity_and_eight_delivery_objects() {
        for root in [
            PRIVATE_NAM_S07,
            PRIVATE_NAM_S08,
            PRIVATE_NAM_S08_SECOND,
            PRIVATE_NAM_S09,
        ] {
            let root = Path::new(root);
            let provider = root.join("p/ra");
            assert!(is_current_nam_root(root));
            assert!(!is_current_nam_root(&provider));
            assert_eq!(current_local_root(&provider).as_deref(), Some(root));
            assert!(is_s28_capacity_path(&provider));
            assert!(inside(&provider).is_ok());
            assert_eq!(delivery_object_allowance(&provider), 8);
        }
        assert_ne!(
            current_local_root(Path::new(PRIVATE_NAM_S07)),
            current_local_root(Path::new(PRIVATE_NAM_S08))
        );
        assert_ne!(
            current_local_root(Path::new(PRIVATE_NAM_S08)),
            current_local_root(Path::new(PRIVATE_NAM_S08_SECOND))
        );
        let selected = Path::new(PRIVATE_NAM_S08_SECOND);
        for foreign in [
            selected.parent().unwrap().join("integration-run-03/p/ra"),
            selected.parent().unwrap().join("p/ra"),
            PathBuf::from(format!("{PRIVATE_NAM_S08}-other/p/ra")),
            PathBuf::from(
                "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-NAM/S08/integration-run-01/p/ra",
            ),
            selected.join("../integration-run-03/p/ra"),
        ] {
            assert!(!is_current_nam_root(&foreign));
            assert!(current_local_root(&foreign).is_none());
            assert!(!is_s28_capacity_path(&foreign));
            assert!(inside(&foreign).is_err());
            assert_eq!(delivery_object_allowance(&foreign), 3);
        }
        assert_eq!(
            delivery_object_allowance(&Path::new(PRIVATE_S29).join("p/ra")),
            3
        );
    }

    #[test]
    fn s29_exact_roots_select_existing_prospective_capacity() {
        for root in [PRIVATE_S29, PRIVATE_S29_SECOND] {
            let provider = Path::new(root).join("p/sa");
            assert_eq!(current_local_root(&provider), Some(PathBuf::from(root)));
            assert!(is_s28_capacity_path(&provider));
            assert!(inside(&provider).is_ok());
            // The old fixed-origin profile must not provision these fresh roots.
            assert!(
                service_policy(
                    &provider,
                    false,
                    v::wire::Capacity::S18LabV1,
                    [1; 32],
                    [2; 32]
                )
                .is_err()
            );
            assert!(!is_s28_capacity_path(Path::new(&format!(
                "{root}-other/p/sa"
            ))));
            assert!(!is_s28_capacity_path(Path::new(&format!("{root}/../p/sa"))));
        }
        assert!(!is_s28_capacity_path(Path::new(
            "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S29/run-03/p/sa"
        )));
        assert_ne!(
            current_local_root(Path::new(PRIVATE_S29)),
            current_local_root(Path::new(PRIVATE_S29_SECOND))
        );
    }
    #[test]
    fn current_local_selects_existing_signed_horizon_without_changing_capacity() {
        let policy = service_policy(
            &Path::new(PRIVATE_S28).join("p/sa"),
            false,
            v::wire::Capacity::S18LabV1,
            [1; 32],
            [2; 32],
        )
        .unwrap();
        let existing = a::Policy::s21_laboratory([1; 32], [2; 32]);
        assert_eq!(policy.prepaid, existing.prepaid);
        assert_eq!(policy.new_admission_until, 980);
        assert_eq!(policy.max_funded_until, 1000);
        assert_eq!((policy.protected_members, policy.protected_sets), (160, 32));
        let old = service_policy(
            &Path::new(PRIVATE_S26).join("p/sa"),
            false,
            v::wire::Capacity::S18LabV1,
            [1; 32],
            [2; 32],
        )
        .unwrap();
        assert_eq!(old.new_admission_until, 200);
        assert!(
            service_policy(
                Path::new(PRIVATE_S28),
                false,
                v::wire::Capacity::Legacy,
                [1; 32],
                [2; 32]
            )
            .is_err()
        );
    }
}
