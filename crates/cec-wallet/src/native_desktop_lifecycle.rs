//! Native desktop event custody for the selected Linux logind + XFCE route.
//!
//! Subscribe before starting a factor/provider operation and retain the handle
//! through the resulting interactive session. OpeningLifecycle forwards to the
//! exact completed wallet; a late callback cannot create a new generation.
//! Events revoke on the subscription thread, before the host joins workers via
//! `NativeWallet::finish_pending_cleanup`. The host still owns app/last-window
//! close notification. Dropping or losing this subscription revokes as well.
//!
//! No Windows/macOS event adapter is claimed: WTS session lock/change, power and
//! application-close delivery (Windows), and screen-lock/session/power plus
//! application-close delivery (macOS) remain unsupported here. A generic resign
//! notification is not substituted for screen lock. No wake/unlock authenticates.
use crate::{
    Result, WalletError,
    interactive_authority::InteractiveAuthority,
    native_restore_staging::RestoreLifecycle,
    native_session::{LifecycleEvent, NativeLifecycle, OpeningLifecycle},
    native_setup::SetupLifecycle,
};
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicU16, Ordering},
};

#[derive(Clone)]
enum Sink {
    #[cfg(test)]
    ObservedOpening(OpeningLifecycle, Arc<hardware_test::Observation>),
    Catalog(crate::native_catalog::CatalogLifecycle),
    Restore(RestoreLifecycle),
    Setup(SetupLifecycle),
    #[cfg(target_os = "linux")]
    Pipe(Arc<transport::PipeSink>),
    Opening(OpeningLifecycle),
    Session(NativeLifecycle),
    Authority(Arc<InteractiveAuthority>),
}
impl Sink {
    fn revoke(&self, event: LifecycleEvent) {
        let _ = match self {
            Self::Opening(v) => v.notify(event),
            #[cfg(test)]
            Self::ObservedOpening(v, _) => v.notify(event),
            Self::Catalog(v) => v.notify(event),
            Self::Restore(v) => v.notify(event),
            Self::Setup(v) => {
                v.lock();
                Ok(true)
            }
            #[cfg(target_os = "linux")]
            Self::Pipe(v) => {
                v.revoke();
                Ok(true)
            }
            Self::Session(v) => v.notify(event),
            Self::Authority(v) => {
                v.revoke();
                Ok(true)
            }
        };
    }
}

#[cfg(test)]
mod hardware_test;
#[cfg(target_os = "linux")]
mod transport;
#[cfg(target_os = "linux")]
pub use transport::{
    InheritedDesktopLifecycle, LifecyclePipeIdentity, serve_native_lifecycle_relay,
};

/// A live OS subscription, not an event-injection interface. Unsupported native
/// cells and missing/inactive/unauthenticated dependencies refuse before prompts.
pub struct NativeDesktopLifecycle {
    sink: Sink,
    stop: Arc<AtomicBool>,
    revoked: Arc<AtomicBool>,
    observed: Arc<AtomicU16>,
    thread: Option<std::thread::JoinHandle<()>>,
}
impl NativeDesktopLifecycle {
    pub fn subscribe_opening(lifecycle: OpeningLifecycle) -> Result<Self> {
        Self::start(Sink::Opening(lifecycle))
    }
    /// For an already open wallet. New prompt flows should use subscribe_opening.
    pub fn subscribe_session(lifecycle: NativeLifecycle) -> Result<Self> {
        Self::start(Sink::Session(lifecycle))
    }
    /// Catalog and original-master openings share this route through their
    /// exact subsequent opaque stages. Attach before the first prompt.
    pub fn subscribe_catalog(lifecycle: crate::native_catalog::CatalogLifecycle) -> Result<Self> {
        Self::start(Sink::Catalog(lifecycle))
    }
    /// Attach before selecting restore inputs or prompting for a factor.
    pub fn subscribe_restore(lifecycle: RestoreLifecycle) -> Result<Self> {
        Self::start(Sink::Restore(lifecycle))
    }
    pub fn subscribe_setup(lifecycle: SetupLifecycle) -> Result<Self> {
        Self::start(Sink::Setup(lifecycle))
    }
    /// Trusted recovered-owner host seam. Retain this handle alongside the exact
    /// authority through restore and cold-open session handoffs. The host still
    /// conceals its UI and services owned-worker cleanup after revocation.
    pub(crate) fn subscribe_authority(authority: Arc<InteractiveAuthority>) -> Result<Self> {
        Self::start(Sink::Authority(authority))
    }
    /// Authenticated callback routes only; Drop/startup refusal never populates this evidence.
    pub fn observed_event_routes(&self) -> Vec<&'static str> {
        let bits = self.observed.load(Ordering::Acquire);
        [
            (1, "xfce-active-changed"),
            (2, "logind-lock"),
            (4, "logind-session-properties"),
            (8, "logind-prepare-sleep"),
            (16, "logind-prepare-shutdown"),
            (32, "dbus-service-owner-change"),
            (64, "logind-session-removed"),
        ]
        .into_iter()
        .filter_map(|(bit, label)| (bits & bit != 0).then_some(label))
        .collect()
    }
    pub fn revoked(&self) -> bool {
        self.revoked.load(Ordering::Acquire)
    }
    #[cfg(target_os = "linux")]
    fn start(sink: Sink) -> Result<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let revoked = Arc::new(AtomicBool::new(false));
        let observed = Arc::new(AtomicU16::new(0));
        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel(1);
        let (worker_sink, worker_stop, worker_revoked) =
            (sink.clone(), stop.clone(), revoked.clone());
        let worker_observed = observed.clone();
        let thread = std::thread::Builder::new()
            .name("cec-desktop-events".into())
            .spawn(move || {
                // All sd-bus objects and callback pointers stay on this thread.
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    linux::run(
                        &worker_sink,
                        &worker_stop,
                        &worker_revoked,
                        &worker_observed,
                        ready_tx.clone(),
                    )
                }));
                if result.map_or(true, |result| result.is_err()) {
                    worker_sink.revoke(LifecycleEvent::Restart);
                    worker_revoked.store(true, Ordering::Release);
                    let _ = ready_tx.send(Err(WalletError::RecoveryGuarded));
                }
            })
            .map_err(|_| {
                sink.revoke(LifecycleEvent::Restart);
                WalletError::Io
            })?;
        let mut adapter = Self {
            sink,
            stop,
            revoked,
            observed,
            thread: Some(thread),
        };
        match ready_rx.recv_timeout(std::time::Duration::from_secs(30)) {
            Ok(Ok(())) if !adapter.revoked() => Ok(adapter),
            _ => {
                adapter.shutdown();
                Err(WalletError::RecoveryGuarded)
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    fn start(sink: Sink) -> Result<Self> {
        sink.revoke(LifecycleEvent::Restart);
        Err(WalletError::RecoveryGuarded)
    }
    fn shutdown(&mut self) {
        // Revoke first, including when setup/teardown or bus calls are pending.
        self.sink.revoke(LifecycleEvent::Restart);
        self.revoked.store(true, Ordering::Release);
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}
impl Drop for NativeDesktopLifecycle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::{
        ffi::{CStr, CString},
        os::unix::fs::{MetadataExt, PermissionsExt},
        path::Path,
        ptr,
    };
    type P = *mut libc::c_void;
    type S = *const libc::c_char;
    type Callback = unsafe extern "C" fn(P, P, P) -> i32;
    const DBUS: &CStr = c"org.freedesktop.DBus";
    const DBUS_PATH: &CStr = c"/org/freedesktop/DBus";
    const LOGIN: &CStr = c"org.freedesktop.login1";
    const MANAGER_PATH: &CStr = c"/org/freedesktop/login1";
    const MANAGER: &CStr = c"org.freedesktop.login1.Manager";
    const SESSION: &CStr = c"org.freedesktop.login1.Session";
    const SAVER: &CStr = c"org.xfce.ScreenSaver";
    const SAVER_PATH: &CStr = c"/org/xfce/ScreenSaver";
    const PROPS: &CStr = c"org.freedesktop.DBus.Properties";

    // Narrow stable public sd-bus ABI (systemd v255 sd-bus.h). No command output
    // parser, shell, inherited bus-address override, or new Rust dependency.
    struct Api {
        library: P,
        new: unsafe extern "C" fn(*mut P) -> i32,
        set_address: unsafe extern "C" fn(P, S) -> i32,
        set_bus_client: unsafe extern "C" fn(P, i32) -> i32,
        set_timeout: unsafe extern "C" fn(P, u64) -> i32,
        start: unsafe extern "C" fn(P) -> i32,
        close_unref: unsafe extern "C" fn(P) -> P,
        call: unsafe extern "C" fn(P, S, S, S, S, P, *mut P, S, ...) -> i32,
        read: unsafe extern "C" fn(P, libc::c_char, P) -> i32,
        signature: unsafe extern "C" fn(P, S) -> i32,
        sender: unsafe extern "C" fn(P) -> S,
        enter: unsafe extern "C" fn(P, libc::c_char, S) -> i32,
        exit: unsafe extern "C" fn(P) -> i32,
        skip: unsafe extern "C" fn(P, S) -> i32,
        at_end: unsafe extern "C" fn(P, i32) -> i32,
        message_unref: unsafe extern "C" fn(P) -> P,
        property: unsafe extern "C" fn(P, S, S, S, S, P, libc::c_char, P) -> i32,
        match_signal: unsafe extern "C" fn(P, *mut P, S, S, S, S, Callback, P) -> i32,
        slot_unref: unsafe extern "C" fn(P) -> P,
        process: unsafe extern "C" fn(P, *mut P) -> i32,
        fd: unsafe extern "C" fn(P) -> i32,
        pid_session: unsafe extern "C" fn(libc::pid_t, *mut *mut libc::c_char) -> i32,
        pid_unit: unsafe extern "C" fn(libc::pid_t, *mut *mut libc::c_char) -> i32,
        session_uid: unsafe extern "C" fn(S, *mut libc::uid_t) -> i32,
        session_desktop: unsafe extern "C" fn(S, *mut *mut libc::c_char) -> i32,
        session_type: unsafe extern "C" fn(S, *mut *mut libc::c_char) -> i32,
    }
    impl Api {
        fn load() -> Result<Self> {
            // Trusted system loader/library is part of this native route's host
            // dependency; arbitrary library paths are never accepted from files.
            let library = unsafe {
                libc::dlopen(
                    c"libsystemd.so.0".as_ptr(),
                    libc::RTLD_NOW | libc::RTLD_LOCAL,
                )
            };
            if library.is_null() {
                return Err(WalletError::RecoveryGuarded);
            }
            macro_rules! symbol {
                ($name:literal, $ty:ty) => {{
                    let p = unsafe { libc::dlsym(library, concat!($name, "\0").as_ptr().cast()) };
                    if p.is_null() {
                        unsafe {
                            libc::dlclose(library);
                        }
                        return Err(WalletError::RecoveryGuarded);
                    }
                    unsafe { std::mem::transmute::<P, $ty>(p) }
                }};
            }
            Ok(Self {
                library,
                new: symbol!("sd_bus_new", unsafe extern "C" fn(*mut P) -> i32),
                set_address: symbol!("sd_bus_set_address", unsafe extern "C" fn(P, S) -> i32),
                set_bus_client: symbol!(
                    "sd_bus_set_bus_client",
                    unsafe extern "C" fn(P, i32) -> i32
                ),
                set_timeout: symbol!(
                    "sd_bus_set_method_call_timeout",
                    unsafe extern "C" fn(P, u64) -> i32
                ),
                start: symbol!("sd_bus_start", unsafe extern "C" fn(P) -> i32),
                close_unref: symbol!("sd_bus_close_unref", unsafe extern "C" fn(P) -> P),
                call: symbol!(
                    "sd_bus_call_method",
                    unsafe extern "C" fn(P, S, S, S, S, P, *mut P, S, ...) -> i32
                ),
                read: symbol!(
                    "sd_bus_message_read_basic",
                    unsafe extern "C" fn(P, libc::c_char, P) -> i32
                ),
                signature: symbol!(
                    "sd_bus_message_has_signature",
                    unsafe extern "C" fn(P, S) -> i32
                ),
                sender: symbol!("sd_bus_message_get_sender", unsafe extern "C" fn(P) -> S),
                enter: symbol!(
                    "sd_bus_message_enter_container",
                    unsafe extern "C" fn(P, libc::c_char, S) -> i32
                ),
                exit: symbol!(
                    "sd_bus_message_exit_container",
                    unsafe extern "C" fn(P) -> i32
                ),
                skip: symbol!("sd_bus_message_skip", unsafe extern "C" fn(P, S) -> i32),
                at_end: symbol!("sd_bus_message_at_end", unsafe extern "C" fn(P, i32) -> i32),
                message_unref: symbol!("sd_bus_message_unref", unsafe extern "C" fn(P) -> P),
                property: symbol!(
                    "sd_bus_get_property_trivial",
                    unsafe extern "C" fn(P, S, S, S, S, P, libc::c_char, P) -> i32
                ),
                match_signal: symbol!(
                    "sd_bus_match_signal",
                    unsafe extern "C" fn(P, *mut P, S, S, S, S, Callback, P) -> i32
                ),
                slot_unref: symbol!("sd_bus_slot_unref", unsafe extern "C" fn(P) -> P),
                process: symbol!("sd_bus_process", unsafe extern "C" fn(P, *mut P) -> i32),
                fd: symbol!("sd_bus_get_fd", unsafe extern "C" fn(P) -> i32),
                pid_unit: symbol!(
                    "sd_pid_get_unit",
                    unsafe extern "C" fn(libc::pid_t, *mut *mut libc::c_char) -> i32
                ),
                pid_session: symbol!(
                    "sd_pid_get_session",
                    unsafe extern "C" fn(libc::pid_t, *mut *mut libc::c_char) -> i32
                ),
                session_uid: symbol!(
                    "sd_session_get_uid",
                    unsafe extern "C" fn(S, *mut libc::uid_t) -> i32
                ),
                session_desktop: symbol!(
                    "sd_session_get_desktop",
                    unsafe extern "C" fn(S, *mut *mut libc::c_char) -> i32
                ),
                session_type: symbol!(
                    "sd_session_get_type",
                    unsafe extern "C" fn(S, *mut *mut libc::c_char) -> i32
                ),
            })
        }
        fn text(&self, m: P, kind: u8) -> Result<CString> {
            let mut value: S = ptr::null();
            positive(unsafe { (self.read)(m, kind as _, (&mut value as *mut S).cast()) })?;
            if value.is_null() {
                return Err(WalletError::RecoveryGuarded);
            }
            Ok(unsafe { CStr::from_ptr(value) }.to_owned())
        }
        fn end(&self, m: P) -> Result<bool> {
            let value = unsafe { (self.at_end)(m, 0) };
            success(value)?;
            Ok(value != 0)
        }
        fn boolean(&self, m: P) -> Result<bool> {
            let mut value = 0i32;
            positive(unsafe { (self.read)(m, b'b' as _, (&mut value as *mut i32).cast()) })?;
            bool_value(value)
        }
        fn call_text(
            &self,
            bus: &Bus<'_>,
            dest: &CStr,
            path: &CStr,
            iface: &CStr,
            member: &CStr,
            arg: &CStr,
            kind: u8,
        ) -> Result<CString> {
            let mut reply = ptr::null_mut();
            let code = unsafe {
                (self.call)(
                    bus.p,
                    dest.as_ptr(),
                    path.as_ptr(),
                    iface.as_ptr(),
                    member.as_ptr(),
                    ptr::null_mut(),
                    &mut reply,
                    c"s".as_ptr(),
                    arg.as_ptr(),
                )
            };
            let reply = Message {
                api: self,
                p: reply,
            };
            success(code)?;
            self.text(reply.p, kind)
        }
        fn uint(&self, bus: &Bus<'_>, member: &CStr, name: &CStr) -> Result<u32> {
            let mut reply = ptr::null_mut();
            let code = unsafe {
                (self.call)(
                    bus.p,
                    DBUS.as_ptr(),
                    DBUS_PATH.as_ptr(),
                    DBUS.as_ptr(),
                    member.as_ptr(),
                    ptr::null_mut(),
                    &mut reply,
                    c"s".as_ptr(),
                    name.as_ptr(),
                )
            };
            let reply = Message {
                api: self,
                p: reply,
            };
            success(code)?;
            let mut value = 0u32;
            positive(unsafe { (self.read)(reply.p, b'u' as _, (&mut value as *mut u32).cast()) })?;
            Ok(value)
        }
        fn owner(
            &self,
            bus: &Bus<'_>,
            name: &CStr,
            uid: u32,
            executable: &Path,
        ) -> Result<CString> {
            let owner = self.call_text(bus, DBUS, DBUS_PATH, DBUS, c"GetNameOwner", name, b's')?;
            if !owner.to_bytes().starts_with(b":")
                || self.uint(bus, c"GetConnectionUnixUser", &owner)? != uid
            {
                return Err(WalletError::Permissions);
            }
            let pid = self.uint(bus, c"GetConnectionUnixProcessID", &owner)?;
            // Sender is the pinned unique bus connection. Ordinary users cannot
            // open a root daemon's /proc/PID/exe; authenticate this one privileged
            // route through the native systemd service binding instead. The bus
            // daemon supplies both UID and PID, and only the selected root service
            // is accepted. Same-user XFCE retains opened executable-inode pinning.
            let expected = std::fs::File::open(executable).map_err(|_| WalletError::Io)?;
            let e = expected.metadata().map_err(|_| WalletError::Io)?;
            if !e.is_file()
                || e.uid() != 0
                || e.mode() & 0o022 != 0
                || pid == 0
                || pid > i32::MAX as u32
            {
                return Err(WalletError::Permissions);
            }
            if uid == 0 {
                let unit = owned_text(|out| unsafe { (self.pid_unit)(pid as libc::pid_t, out) })?;
                if name != LOGIN || unit.as_c_str() != c"systemd-logind.service" {
                    return Err(WalletError::Permissions);
                }
            } else {
                let actual = std::fs::File::open(format!("/proc/{pid}/exe"))
                    .map_err(|_| WalletError::Permissions)?;
                let a = actual.metadata().map_err(|_| WalletError::Io)?;
                if e.dev() != a.dev() || e.ino() != a.ino() {
                    return Err(WalletError::Permissions);
                }
            }
            Ok(owner)
        }
        fn property_bool(
            &self,
            bus: &Bus<'_>,
            owner: &CStr,
            path: &CStr,
            iface: &CStr,
            property: &CStr,
        ) -> Result<bool> {
            let mut value = 0i32;
            success(unsafe {
                (self.property)(
                    bus.p,
                    owner.as_ptr(),
                    path.as_ptr(),
                    iface.as_ptr(),
                    property.as_ptr(),
                    ptr::null_mut(),
                    b'b' as _,
                    (&mut value as *mut i32).cast(),
                )
            })?;
            bool_value(value)
        }
    }
    impl Drop for Api {
        fn drop(&mut self) {
            unsafe {
                libc::dlclose(self.library);
            }
        }
    }
    struct Bus<'a> {
        api: &'a Api,
        p: P,
    }
    impl<'a> Bus<'a> {
        fn connect(api: &'a Api, address: &CStr) -> Result<Self> {
            let mut p = ptr::null_mut();
            success(unsafe { (api.new)(&mut p) })?;
            let bus = Self { api, p };
            success(unsafe { (api.set_address)(p, address.as_ptr()) })?;
            success(unsafe { (api.set_bus_client)(p, 1) })?;
            success(unsafe { (api.set_timeout)(p, 2_000_000) })?;
            success(unsafe { (api.start)(p) })?;
            Ok(bus)
        }
    }
    impl Drop for Bus<'_> {
        fn drop(&mut self) {
            unsafe {
                (self.api.close_unref)(self.p);
            }
        }
    }
    struct Message<'a> {
        api: &'a Api,
        p: P,
    }
    impl Drop for Message<'_> {
        fn drop(&mut self) {
            unsafe {
                (self.api.message_unref)(self.p);
            }
        }
    }
    fn success(v: i32) -> Result<()> {
        if v < 0 {
            Err(WalletError::RecoveryGuarded)
        } else {
            Ok(())
        }
    }
    fn positive(v: i32) -> Result<()> {
        if v <= 0 {
            Err(WalletError::RecoveryGuarded)
        } else {
            Ok(())
        }
    }
    fn bool_value(v: i32) -> Result<bool> {
        match v {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(WalletError::RecoveryGuarded),
        }
    }

    #[derive(Clone, Copy)]
    enum Kind {
        Screen,
        Lock,
        Properties,
        Sleep,
        Shutdown,
        Owner,
        Removed,
    }
    impl Kind {
        fn bit(self) -> u16 {
            match self {
                Self::Screen => 1,
                Self::Lock => 2,
                Self::Properties => 4,
                Self::Sleep => 8,
                Self::Shutdown => 16,
                Self::Owner => 32,
                Self::Removed => 64,
            }
        }
    }
    struct Context<'a> {
        api: &'a Api,
        sink: &'a Sink,
        revoked: &'a AtomicBool,
        observed: &'a AtomicU16,
        sender: CString,
        kind: Kind,
        selected: CString,
    }
    impl Context<'_> {
        fn revoke(&self, event: LifecycleEvent) {
            self.observed.fetch_or(self.kind.bit(), Ordering::AcqRel);
            #[cfg(test)]
            if let Sink::ObservedOpening(_, observation) = self.sink {
                observation.note_event(self.kind.bit(), event);
            }
            self.sink.revoke(event);
            self.revoked.store(true, Ordering::Release);
        }
        fn dispatch(&self, m: P) -> Result<()> {
            let sender = unsafe { (self.api.sender)(m) };
            if sender.is_null()
                || !authenticated_sender(self.sender.as_c_str(), unsafe { CStr::from_ptr(sender) })
            {
                return Err(WalletError::Permissions);
            }
            match self.kind {
                Kind::Screen | Kind::Sleep | Kind::Shutdown => {
                    if unsafe { (self.api.signature)(m, c"b".as_ptr()) } != 1 {
                        return Err(WalletError::Artifact);
                    }
                    if let Some(event) = boolean_event(self.kind, self.api.boolean(m)?) {
                        self.revoke(event);
                    }
                }
                Kind::Lock => {
                    if unsafe { (self.api.signature)(m, c"".as_ptr()) } != 1 {
                        return Err(WalletError::Artifact);
                    }
                    self.revoke(LifecycleEvent::ScreenLock);
                }
                Kind::Owner => {
                    if unsafe { (self.api.signature)(m, c"sss".as_ptr()) } != 1 {
                        return Err(WalletError::Artifact);
                    }
                    let name = self.api.text(m, b's')?;
                    let old = self.api.text(m, b's')?;
                    let new = self.api.text(m, b's')?;
                    if name == self.selected && old != new {
                        self.revoke(LifecycleEvent::Restart);
                    }
                }
                Kind::Removed => {
                    if unsafe { (self.api.signature)(m, c"so".as_ptr()) } != 1 {
                        return Err(WalletError::Artifact);
                    }
                    if self.api.text(m, b's')? == self.selected {
                        self.revoke(LifecycleEvent::SessionSwitch);
                    }
                }
                Kind::Properties => self.properties(m)?,
            }
            Ok(())
        }
        fn properties(&self, m: P) -> Result<()> {
            if unsafe { (self.api.signature)(m, c"sa{sv}as".as_ptr()) } != 1 {
                return Err(WalletError::Artifact);
            }
            if self.api.text(m, b's')?.as_c_str() != SESSION {
                return Ok(());
            }
            positive(unsafe { (self.api.enter)(m, b'a' as _, c"{sv}".as_ptr()) })?;
            while !self.api.end(m)? {
                positive(unsafe { (self.api.enter)(m, b'e' as _, c"sv".as_ptr()) })?;
                let property = self.api.text(m, b's')?;
                if property.as_c_str() == c"Active" || property.as_c_str() == c"LockedHint" {
                    positive(unsafe { (self.api.enter)(m, b'v' as _, c"b".as_ptr()) })?;
                    let value = self.api.boolean(m)?;
                    if let Some(event) = property_event(property.as_bytes(), value) {
                        self.revoke(event);
                    }
                    success(unsafe { (self.api.exit)(m) })?;
                } else {
                    positive(unsafe { (self.api.skip)(m, c"v".as_ptr()) })?;
                }
                success(unsafe { (self.api.exit)(m) })?;
            }
            success(unsafe { (self.api.exit)(m) })?;
            // Invalidation of a required state is uncertainty, never permission
            // to continue with the old active/unlocked value.
            positive(unsafe { (self.api.enter)(m, b'a' as _, c"s".as_ptr()) })?;
            while !self.api.end(m)? {
                let p = self.api.text(m, b's')?;
                if p.as_c_str() == c"Active" || p.as_c_str() == c"LockedHint" {
                    self.revoke(LifecycleEvent::SessionSwitch);
                }
            }
            Ok(())
        }
    }
    fn authenticated_sender(expected: &CStr, actual: &CStr) -> bool {
        expected == actual && (actual == DBUS || actual.to_bytes().starts_with(b":"))
    }
    fn boolean_event(kind: Kind, value: bool) -> Option<LifecycleEvent> {
        if !value {
            return None;
        }
        match kind {
            Kind::Screen => Some(LifecycleEvent::ScreenLock),
            Kind::Sleep => Some(LifecycleEvent::Sleep),
            Kind::Shutdown => Some(LifecycleEvent::Restart),
            _ => None,
        }
    }
    fn property_event(property: &[u8], value: bool) -> Option<LifecycleEvent> {
        match (property, value) {
            (b"Active", false) => Some(LifecycleEvent::SessionSwitch),
            (b"LockedHint", true) => Some(LifecycleEvent::ScreenLock),
            _ => None,
        }
    }
    unsafe extern "C" fn callback(m: P, userdata: P, _error: P) -> i32 {
        // No panic crosses C. Native hooks only mutate shared revocation state.
        let c = unsafe { &*(userdata as *const Context<'_>) };
        if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| c.dispatch(m)))
            .map_or(true, |result| result.is_err())
        {
            c.revoke(LifecycleEvent::Restart);
        }
        0
    }
    struct Subscription<'a> {
        api: &'a Api,
        slot: P,
        _context: Box<Context<'a>>,
    }
    impl<'a> Subscription<'a> {
        fn new(
            bus: &Bus<'a>,
            context: Context<'a>,
            path: &CStr,
            iface: &CStr,
            member: &CStr,
        ) -> Result<Self> {
            let mut context = Box::new(context);
            let mut slot = ptr::null_mut();
            success(unsafe {
                (bus.api.match_signal)(
                    bus.p,
                    &mut slot,
                    context.sender.as_ptr(),
                    path.as_ptr(),
                    iface.as_ptr(),
                    member.as_ptr(),
                    callback,
                    (&mut *context as *mut Context<'a>).cast(),
                )
            })?;
            Ok(Self {
                api: bus.api,
                slot,
                _context: context,
            })
        }
    }
    impl Drop for Subscription<'_> {
        fn drop(&mut self) {
            unsafe {
                (self.api.slot_unref)(self.slot);
            }
        }
    }
    fn owned_text(call: impl FnOnce(*mut *mut libc::c_char) -> i32) -> Result<CString> {
        let mut value = ptr::null_mut();
        let code = call(&mut value);
        let result = if code >= 0 && !value.is_null() {
            Ok(unsafe { CStr::from_ptr(value) }.to_owned())
        } else {
            Err(WalletError::RecoveryGuarded)
        };
        unsafe {
            libc::free(value.cast());
        }
        result
    }
    fn check_socket(path: &Path, uid: u32, private_parent: bool) -> Result<()> {
        use std::os::unix::fs::FileTypeExt;
        let parent = std::fs::symlink_metadata(path.parent().ok_or(WalletError::Permissions)?)
            .map_err(|_| WalletError::Io)?;
        let socket = std::fs::symlink_metadata(path).map_err(|_| WalletError::Io)?;
        if !parent.is_dir()
            || parent.uid() != uid
            || (private_parent && parent.permissions().mode() & 0o077 != 0)
            || !socket.file_type().is_socket()
            || socket.uid() != uid
        {
            return Err(WalletError::Permissions);
        }
        Ok(())
    }
    pub(super) fn run(
        sink: &Sink,
        stop: &AtomicBool,
        revoked: &AtomicBool,
        observed: &AtomicU16,
        ready: std::sync::mpsc::SyncSender<Result<()>>,
    ) -> Result<()> {
        let api = Api::load()?;
        let session = owned_text(|out| unsafe { (api.pid_session)(0, out) })?;
        let mut uid = 0;
        success(unsafe { (api.session_uid)(session.as_ptr(), &mut uid) })?;
        if uid != unsafe { libc::geteuid() } || uid == 0 {
            return Err(WalletError::Permissions);
        }
        let desktop = owned_text(|out| unsafe { (api.session_desktop)(session.as_ptr(), out) })?;
        let kind = owned_text(|out| unsafe { (api.session_type)(session.as_ptr(), out) })?;
        if desktop.as_c_str() != c"xfce" || kind.as_c_str() != c"x11" {
            return Err(WalletError::RecoveryGuarded);
        }
        let user_path = format!("/run/user/{uid}/bus");
        check_socket(Path::new(&user_path), uid, true)?;
        check_socket(Path::new("/run/dbus/system_bus_socket"), 0, false)?;
        let system = Bus::connect(&api, c"unix:path=/run/dbus/system_bus_socket")?;
        let user = Bus::connect(
            &api,
            &CString::new(format!("unix:path={user_path}")).map_err(|_| WalletError::Io)?,
        )?;
        let login = api.owner(
            &system,
            LOGIN,
            0,
            Path::new("/usr/lib/systemd/systemd-logind"),
        )?;
        let saver = api.owner(&user, SAVER, uid, Path::new("/usr/bin/xfce4-screensaver"))?;
        let session_path = api.call_text(
            &system,
            &login,
            MANAGER_PATH,
            MANAGER,
            c"GetSession",
            &session,
            b'o',
        )?;
        let make = |sender: &CStr, kind, selected: &CStr| Context {
            api: &api,
            sink,
            revoked,
            observed,
            sender: sender.to_owned(),
            kind,
            selected: selected.to_owned(),
        };
        // Install all matches synchronously before reading initial state. Events
        // arriving during those reads remain queued and are drained before ready.
        let _subscriptions = [
            Subscription::new(
                &system,
                make(&login, Kind::Lock, c""),
                &session_path,
                SESSION,
                c"Lock",
            )?,
            Subscription::new(
                &system,
                make(&login, Kind::Properties, c""),
                &session_path,
                PROPS,
                c"PropertiesChanged",
            )?,
            Subscription::new(
                &system,
                make(&login, Kind::Sleep, c""),
                MANAGER_PATH,
                MANAGER,
                c"PrepareForSleep",
            )?,
            Subscription::new(
                &system,
                make(&login, Kind::Shutdown, c""),
                MANAGER_PATH,
                MANAGER,
                c"PrepareForShutdown",
            )?,
            Subscription::new(
                &system,
                make(&login, Kind::Removed, &session),
                MANAGER_PATH,
                MANAGER,
                c"SessionRemoved",
            )?,
            Subscription::new(
                &user,
                make(&saver, Kind::Screen, c""),
                SAVER_PATH,
                SAVER,
                c"ActiveChanged",
            )?,
            Subscription::new(
                &system,
                make(DBUS, Kind::Owner, LOGIN),
                DBUS_PATH,
                DBUS,
                c"NameOwnerChanged",
            )?,
            Subscription::new(
                &user,
                make(DBUS, Kind::Owner, SAVER),
                DBUS_PATH,
                DBUS,
                c"NameOwnerChanged",
            )?,
        ];
        if !api.property_bool(&system, &login, &session_path, SESSION, c"Active")?
            || api.property_bool(&system, &login, &session_path, SESSION, c"LockedHint")?
            || api.property_bool(&system, &login, MANAGER_PATH, MANAGER, c"PreparingForSleep")?
            || api.property_bool(
                &system,
                &login,
                MANAGER_PATH,
                MANAGER,
                c"PreparingForShutdown",
            )?
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let mut reply = ptr::null_mut();
        let code = unsafe {
            (api.call)(
                user.p,
                saver.as_ptr(),
                SAVER_PATH.as_ptr(),
                SAVER.as_ptr(),
                c"GetActive".as_ptr(),
                ptr::null_mut(),
                &mut reply,
                c"".as_ptr(),
            )
        };
        let reply = Message {
            api: &api,
            p: reply,
        };
        success(code)?;
        if unsafe { (api.signature)(reply.p, c"b".as_ptr()) } != 1 {
            return Err(WalletError::Artifact);
        }
        if api.boolean(reply.p)? {
            return Err(WalletError::RecoveryGuarded);
        }
        let mut announced = false;
        while !stop.load(Ordering::Acquire) && !revoked.load(Ordering::Acquire) {
            // Fair bounded batches prevent one busy bus starving the other or
            // shutdown. poll wakes immediately on signals (100 ms stop bound).
            for bus in [&system, &user] {
                for _ in 0..64 {
                    let n = unsafe { (api.process)(bus.p, ptr::null_mut()) };
                    success(n)?;
                    if n == 0 {
                        break;
                    }
                }
            }
            if revoked.load(Ordering::Acquire) {
                break;
            }
            if !announced {
                ready.send(Ok(())).map_err(|_| WalletError::Io)?;
                announced = true;
            }
            let mut fds = [
                libc::pollfd {
                    fd: unsafe { (api.fd)(system.p) },
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: unsafe { (api.fd)(user.p) },
                    events: libc::POLLIN,
                    revents: 0,
                },
            ];
            if fds.iter().any(|p| p.fd < 0) {
                return Err(WalletError::Io);
            }
            let n = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as _, 100) };
            if n < 0 && std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
                return Err(WalletError::Io);
            }
            if fds
                .iter()
                .any(|p| p.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0)
            {
                return Err(WalletError::Io);
            }
        }
        Ok(())
    }
    #[cfg(test)]
    mod tests {
        use super::*;
        #[test]
        fn selected_events_revoke_and_wake_cannot_authenticate() {
            assert_eq!(
                boolean_event(Kind::Screen, true),
                Some(LifecycleEvent::ScreenLock)
            );
            assert_eq!(
                boolean_event(Kind::Sleep, true),
                Some(LifecycleEvent::Sleep)
            );
            assert_eq!(
                boolean_event(Kind::Shutdown, true),
                Some(LifecycleEvent::Restart)
            );
            for kind in [Kind::Screen, Kind::Sleep, Kind::Shutdown] {
                assert_eq!(boolean_event(kind, false), None);
            }
            assert_eq!(
                property_event(b"Active", false),
                Some(LifecycleEvent::SessionSwitch)
            );
            assert_eq!(
                property_event(b"LockedHint", true),
                Some(LifecycleEvent::ScreenLock)
            );
            assert_eq!(property_event(b"Active", true), None);
            assert_eq!(property_event(b"LockedHint", false), None);
            // Idle/minimize/app-switch have no selected native revocation route.
            assert_eq!(property_event(b"IdleHint", true), None);
        }
        /// Read-only native dependency/subscription probe. This does not fire OS
        /// lock/switch/sleep events and is not lifecycle qualification evidence.
        #[test]
        #[ignore = "requires the selected active local XFCE/logind session"]
        fn native_subscription_ready_and_drop_revokes() {
            let authority = InteractiveAuthority::new([0x71; 32], true, [0x72; 32]).unwrap();
            let adapter = NativeDesktopLifecycle::subscribe_authority(authority.clone()).unwrap();
            assert!(!adapter.revoked());
            let stamp = authority.authentication_stamp().unwrap();
            let session = authority.open_session_if(&stamp).unwrap();
            assert!(authority.check_session(&session).is_ok());
            drop(adapter);
            assert!(authority.check_session(&session).is_err());
        }
        #[test]
        fn only_pinned_unique_sender_or_bus_daemon_is_admitted() {
            assert!(authenticated_sender(c":1.47", c":1.47"));
            assert!(authenticated_sender(DBUS, DBUS));
            assert!(!authenticated_sender(c":1.47", c":1.999"));
            assert!(!authenticated_sender(c":1.47", SAVER));
            assert!(!authenticated_sender(SAVER, SAVER));
            assert!(!authenticated_sender(c"", c""));
        }
        #[test]
        fn selected_socket_rejects_symlink_and_public_parent() {
            use std::os::unix::{
                fs::{DirBuilderExt, symlink},
                net::UnixListener,
            };
            let root = std::env::temp_dir().join(format!(
                "cec-lifecycle-socket-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&root)
                .unwrap();
            let socket = root.join("bus");
            let listener = UnixListener::bind(&socket).unwrap();
            let uid = unsafe { libc::geteuid() };
            assert!(check_socket(&socket, uid, true).is_ok());
            let alias = root.join("alias");
            symlink(&socket, &alias).unwrap();
            assert!(check_socket(&alias, uid, true).is_err());
            std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755)).unwrap();
            assert!(check_socket(&socket, uid, true).is_err());
            drop(listener);
            std::fs::remove_file(alias).unwrap();
            std::fs::remove_file(socket).unwrap();
            std::fs::remove_dir(root).unwrap();
        }
        #[test]
        fn invalid_boolean_is_not_an_unlock() {
            assert!(bool_value(-1).is_err());
            assert!(bool_value(2).is_err());
        }
    }
}
