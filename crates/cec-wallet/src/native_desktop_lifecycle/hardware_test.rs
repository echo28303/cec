//! Explicit one-assertion native-event test. Never runs in the ordinary suite.
//! No registration, credential administration, native auto-lock/suspend, source
//! vault opening/mutation, payment or package export occurs in this selector.
use super::*;
use crate::{
    native_hardware::{
        HardwareDescriptor, HardwareWorker, MAX_DESCRIPTOR_BYTES, MAX_OPERATION, NativeHardware,
    },
    native_session::NativeWallet,
};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use std::{
    fs::{File, OpenOptions},
    io::{Read, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
    sync::{Mutex, Weak},
    time::{Duration, Instant},
};

/// Only a real authenticated native callback invokes note_event. Observing the
/// actual owned worker there establishes pending-at-delivery without enum
/// injection, polling-order assumptions or Drop-induced revocation.
pub(super) struct Observation {
    worker: Mutex<Option<Weak<HardwareWorker>>>,
    expected: u16,
    expected_event: LifecycleEvent,
    pending_at_event: AtomicBool,
    matched: AtomicBool,
}
impl Observation {
    pub(super) fn note_event(&self, route: u16, event: LifecycleEvent) {
        if route & self.expected == 0 || event != self.expected_event {
            return;
        }
        if let Ok(worker) = self.worker.lock() {
            if let Some(worker) = worker.as_ref().and_then(Weak::upgrade) {
                self.pending_at_event
                    .store(!worker.is_finished(), Ordering::Release);
                self.matched.store(true, Ordering::Release);
            }
        }
    }
}
fn tty_notice(tty: &mut File, message: &str) {
    writeln!(tty, "\nCEC S10 native lifecycle: {message}").expect("trusted native terminal output");
    tty.flush().unwrap();
}
fn ready(tty: &mut File) {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        assert!(
            Instant::now() < deadline,
            "operator readiness expired; no assertion started"
        );
        let mut fd = libc::pollfd {
            fd: tty.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        assert!(
            unsafe { libc::poll(&mut fd, 1, 100) } >= 0,
            "native terminal readiness failed"
        );
        if fd.revents & libc::POLLIN == 0 {
            continue;
        }
        let mut byte = [0];
        assert_eq!(unsafe { libc::read(fd.fd, byte.as_mut_ptr().cast(), 1) }, 1);
        assert!(
            byte[0] == b'\n' || byte[0] == b'\r',
            "readiness accepts Enter only; no PIN is requested here"
        );
        return;
    }
}
fn hidden_prompt(tty: &File) -> bool {
    let mut settings: libc::termios = unsafe { std::mem::zeroed() };
    assert_eq!(
        unsafe { libc::tcgetattr(tty.as_raw_fd(), &mut settings) },
        0,
        "native terminal state unavailable"
    );
    settings.c_lflag & (libc::ECHO | libc::ICANON) == 0
}
fn descriptor(path: &Path, expected_sha256: &str) -> HardwareDescriptor {
    assert!(path.is_absolute());
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .expect("independently selected existing descriptor");
    let metadata = file.metadata().unwrap();
    assert!(
        metadata.is_file()
            && metadata.nlink() == 1
            && metadata.uid() == unsafe { libc::geteuid() }
            && metadata.mode() & 0o077 == 0
    );
    assert!(metadata.len() > 0 && metadata.len() <= MAX_DESCRIPTOR_BYTES as u64);
    let mut bytes = Vec::new();
    file.take((MAX_DESCRIPTOR_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .unwrap();
    assert_eq!(bytes.len() as u64, metadata.len());
    assert_eq!(
        hex::encode(Sha256::digest(&bytes)),
        expected_sha256,
        "descriptor differs from independently selected identity"
    );
    HardwareDescriptor::decode(&bytes).expect("bounded unchanged eligible descriptor")
}

/// Explicit env contract:
/// CEC_S10_LIFECYCLE_PHYSICAL_READY=ONE_READ_ONLY_ASSERTION_AND_OS_EVENT
/// CEC_S10_LIFECYCLE_EVENT=screen-lock|session-switch|sleep
/// CEC_S10_LIFECYCLE_DESCRIPTOR=/absolute/owner-only/descriptor
/// CEC_S10_LIFECYCLE_DESCRIPTOR_SHA256=<independently selected lowercase hash>
/// CEC_S10_LIFECYCLE_HID=/dev/hidrawN
/// The operator performs only the selected event; this test never invokes it.
#[test]
#[ignore = "requires explicit native terminal, existing selected key, and operator OS event"]
fn actual_os_event_revokes_pending_hardware_opening() {
    assert_eq!(
        std::env::var("CEC_S10_LIFECYCLE_PHYSICAL_READY").as_deref(),
        Ok("ONE_READ_ONLY_ASSERTION_AND_OS_EVENT"),
        "physical event test was not explicitly armed"
    );
    let event =
        std::env::var("CEC_S10_LIFECYCLE_EVENT").expect("one explicitly selected native event");
    let (expected, expected_event, action) = match event.as_str() {
        "screen-lock" => (
            1 | 2 | 4,
            LifecycleEvent::ScreenLock,
            "lock this desktop with its normal screen-lock shortcut",
        ),
        "session-switch" => (
            4,
            LifecycleEvent::SessionSwitch,
            "switch away from this login session using the normal desktop control",
        ),
        "sleep" => (
            8,
            LifecycleEvent::Sleep,
            "suspend using the normal desktop control, then resume",
        ),
        _ => panic!("unsupported physical event selector"),
    };
    let descriptor = descriptor(
        &PathBuf::from(
            std::env::var_os("CEC_S10_LIFECYCLE_DESCRIPTOR").expect("selected descriptor file"),
        ),
        &std::env::var("CEC_S10_LIFECYCLE_DESCRIPTOR_SHA256")
            .expect("independent descriptor identity"),
    );
    let device = NativeHardware::selected_device(Path::new(
        &std::env::var_os("CEC_S10_LIFECYCLE_HID").expect("independently selected HID node"),
    ))
    .expect("selected actual USB HID route");
    let mut operation = [0u8; 32];
    OsRng.try_fill_bytes(&mut operation).unwrap();
    assert_ne!(operation, [0; 32]);
    // No directory is created or read. Any attempt to reach it after revocation
    // is a defect; the NativeOpening admission must refuse first.
    let absent = std::env::temp_dir().join(format!(
        "cec-s10-revoked-opening-{}-{}",
        std::process::id(),
        hex::encode(&operation[..8])
    ));
    assert!(!absent.exists());
    let opening = NativeWallet::begin_open(&absent, descriptor.vault_id()).unwrap();
    let observation = Arc::new(Observation {
        worker: Mutex::new(None),
        expected,
        expected_event,
        pending_at_event: AtomicBool::new(false),
        matched: AtomicBool::new(false),
    });
    let native = NativeDesktopLifecycle::start(Sink::ObservedOpening(
        opening.lifecycle_handle(),
        observation.clone(),
    ))
    .expect("actual current logind and XFCE subscriptions must be ready before prompts");
    assert!(native.observed_event_routes().is_empty());
    opening.test_check_pending().unwrap();
    let mut tty = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .expect("trusted native terminal");
    assert!(
        !hidden_prompt(&tty),
        "terminal already has hidden noncanonical input; do not overlap ceremonies"
    );
    tty_notice(
        &mut tty,
        &format!(
            "1. This is ONE read-only assertion using the existing credential. Enter its existing PIN only at the provider's hidden prompt; do not retry a rejected PIN.\n2. Wait for the actual PIN prompt or flashing key. Keep the assertion pending: do not touch yet. Then {action}. This program will not perform that action.\n3. If the key is still waiting, touch it once after the selected OS event. Return/unlock this desktop to inspect the result. If the PIN prompt is still pending after return, enter the existing PIN once and touch once.\n4. Escape cancels at the provider prompt; its original 120-second operation limit is unchanged. No fresh opening or retry follows.\nPress Enter now only when ready for these steps."
        ),
    );
    ready(&mut tty);
    assert!(
        !native.revoked(),
        "native event occurred before the real factor began; not qualified"
    );
    let deadline = Instant::now() + MAX_OPERATION;
    let worker = Arc::new(
        HardwareWorker::authenticate(descriptor, operation, deadline, device.clone())
            .expect("one real native assertion starts"),
    );
    *observation.worker.lock().unwrap() = Some(Arc::downgrade(&worker));
    let mut saw_prompt = false;
    while !native.revoked() {
        saw_prompt |= hidden_prompt(&tty);
        if worker.is_finished() {
            let worker = Arc::try_unwrap(worker)
                .unwrap_or_else(|_| panic!("native event observer still owns completed worker"));
            let outcome = worker.join();
            panic!(
                "factor completed before observed OS revocation ({:?}); no event qualification",
                outcome.as_ref().err()
            );
        }
        if Instant::now() >= deadline {
            worker.cancel();
            panic!("selected OS event not delivered inside the original factor deadline");
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    let routes = native.observed_event_routes();
    assert!(
        !routes.is_empty(),
        "Drop/startup failure is not an observed OS event"
    );
    assert!(
        observation.matched.load(Ordering::Acquire),
        "actual event route differs from selected event"
    );
    assert!(
        observation.pending_at_event.load(Ordering::Acquire),
        "actual factor was not pending at native callback delivery"
    );
    assert!(
        saw_prompt,
        "actual provider-owned hidden PIN prompt was not observed before event; no qualification"
    );
    assert!(
        opening.test_check_pending().is_err(),
        "OS event failed to immediately revoke original opening"
    );
    eprintln!(
        "S10_NATIVE_EVENT observed={} routes={} pending_at_delivery=true original_opening_refused=true",
        event,
        routes.join(",")
    );
    // Retain the actual subscription during the original pending worker's late
    // completion. HardwareWorker owns the unchanged finite deadline and handles.
    while !worker.is_finished() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    if !worker.is_finished() {
        worker.cancel();
    }
    let worker = Arc::try_unwrap(worker)
        .unwrap_or_else(|_| panic!("native observer retained hardware worker"));
    let late = worker.join();
    let late_status = match &late {
        Ok(_) => "fresh_assertion_completed_after_revocation",
        Err(crate::native_hardware::Error::Cancelled) => "original_assertion_cancelled",
        Err(crate::native_hardware::Error::Deadline) => "original_assertion_deadline",
        Err(error) => panic!(
            "actual factor refused unexpectedly ({error:?}); original native event remains observed, but this test fails"
        ),
    };
    assert!(
        opening.test_check_pending().is_err(),
        "late factor result revived original opening"
    );
    // The real native completion path itself must refuse before a second device
    // operation or filesystem opening can occur. No material is exported/logged.
    drop(late);
    assert!(matches!(
        opening.open_methods_hardware([0x73; 16], device),
        Err(WalletError::Hardware(
            crate::native_hardware::Error::Cancelled
        ))
    ));
    assert!(!absent.exists());
    assert!(native.revoked());
    eprintln!(
        "S10_NATIVE_EVENT late={late_status} no_revival=true cleanup=joined PASS selected_event_only=true"
    );
    tty_notice(
        &mut tty,
        "Selected event was observed by the actual native subscription while the real factor was pending. The original opening stayed revoked through late completion; worker cleanup joined. Other event routes remain unqualified.",
    );
    drop(native);
}
