//! One fresh saved-v3, source-denied supported Derived recovery.
use super::*;
use crate::{
    native_catalog::{CatalogProviders, NativeCatalog},
    native_session::NativeWallet,
    pndr_owner_restore::OwnerRestoreRequest,
    pndr_owner_runtime::ArchiveCodecSettings,
    pndr_recovery_kit::{KitCheckRequest, RecoveryFactor},
    runtime_ipc::{ResponseStatus, TypedRuntimeCommand},
    wallet_recovery_package::{
        OfflineChecker,
        portable::{self, MethodDescriptor, MethodMaterial, PortablePlan},
    },
};
use age::{secrecy::ExposeSecret, x25519};
use cec_core::pndr_catalog_authority as a;
use cec_wallet_catalog::Action;
use serde::{Deserialize, Serialize};
use std::{
    io::{Read, Write},
    os::unix::{
        fs::{OpenOptionsExt, PermissionsExt},
        net::{UnixListener, UnixStream},
    },
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
};

const PACKAGE: &str = "full-wallet.cec";
const COMPANION: &str = "catalog-continuity.cec";
const OWNER_OPERATION: Id = [0xb1; 32];
const STAGE_OPERATION: Id = [0xb2; 32];
fn finite_carrier_selected() -> bool {
    crate::wallet_w06_w10_s06_native::is_r4() || crate::wallet_w06_w10_s06_native::is_r5()
}
fn original_command() -> [u8; 16] {
    if crate::wallet_w06_w10_s06_native::is_r5() {
        [0xbf; 16]
    } else if crate::wallet_w06_w10_s06_native::is_r4() {
        [0xbe; 16]
    } else if crate::wallet_w06_w10_s06_native::is_r3() {
        [0xbd; 16]
    } else {
        [0xbc; 16]
    }
}
pub(super) fn endpoints() -> [PathBuf; 2] {
    [root().join("p/sa/m.sock"), root().join("p/sb/m.sock")]
}
fn package_secret() -> Zeroizing<Vec<u8>> {
    Zeroizing::new(crate::secret_store::read_private(Path::new("/inputs/package"), 32).unwrap())
}
fn method() -> MethodMaterial {
    MethodMaterial::Password {
        slot: SLOT,
        password: package_secret(),
    }
}
pub(super) fn checker(fixture: &NativeFixture) -> OfflineChecker {
    OfflineChecker {
        worker: fixture.roles["archive"].archive(),
        workspace: root().join("check"),
    }
}
fn allocate(namespace: Id, label: &str) -> Action {
    Action::Allocate {
        version: cec_wallet_keys::DerivationVersion::DevV1,
        namespace,
        label: label.into(),
    }
}
fn save<T: Serialize>(path: &Path, value: &T) {
    base::save(path, &serde_json::to_value(value).unwrap());
}
fn read<T: for<'a> Deserialize<'a>>(path: &Path) -> T {
    serde_json::from_slice(&crate::secret_store::read_private(path, 1024 * 1024).unwrap()).unwrap()
}
fn providers() -> CatalogProviders {
    let raw = crate::secret_store::read_private(&root().join("catalog-provider-enrollment"), 4096)
        .unwrap();
    let mut cursor = raw.as_slice();
    assert!(cursor.starts_with(b"PNDRW09CATS\x01"));
    cursor = &cursor[b"PNDRW09CATS\x01".len()..];
    let mut identities = Vec::new();
    let mut networks = Vec::new();
    let mut caps = Vec::new();
    for _ in 0..2 {
        assert!(cursor.len() >= 98);
        identities.push(a::Provider {
            service: cursor[..32].try_into().unwrap(),
            key: cursor[32..64].try_into().unwrap(),
        });
        networks.push(<Id>::try_from(&cursor[64..96]).unwrap());
        let n = u16::from_be_bytes(cursor[96..98].try_into().unwrap()) as usize;
        cursor = &cursor[98..];
        assert!(n <= 492 && cursor.len() >= n);
        caps.push(cursor[..n].to_vec());
        cursor = &cursor[n..];
    }
    assert!(cursor.is_empty());
    assert_eq!(networks[0], networks[1]);
    CatalogProviders {
        endpoints: endpoints(),
        identities: identities.try_into().unwrap(),
        network: networks[0],
        capabilities: caps.try_into().unwrap(),
    }
}
/// Test-only transport fault: forward the exact original request to its genuine
/// provider, receive its durable decision, then lose exactly that one reply.
struct LostReply {
    path: PathBuf,
    armed: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}
impl LostReply {
    fn start(real: PathBuf) -> Self {
        let path = root().join("p/loss.sock");
        let listener = UnixListener::bind(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let armed = Arc::new(AtomicBool::new(false));
        let stop = Arc::new(AtomicBool::new(false));
        let (a, s) = (armed.clone(), stop.clone());
        let worker = thread::spawn(move || {
            while !s.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut input, _)) => {
                        input
                            .set_read_timeout(Some(Duration::from_secs(15)))
                            .unwrap();
                        let mut length = [0; 4];
                        input.read_exact(&mut length).unwrap();
                        let n = u32::from_be_bytes(length) as usize;
                        assert!(n <= a::MAX_FRAME);
                        let mut frame = vec![0; n + 4];
                        frame[..4].copy_from_slice(&length);
                        input.read_exact(&mut frame[4..]).unwrap();
                        let mut upstream = UnixStream::connect(&real).unwrap();
                        upstream
                            .set_read_timeout(Some(Duration::from_secs(15)))
                            .unwrap();
                        upstream.write_all(&frame).unwrap();
                        upstream.read_exact(&mut length).unwrap();
                        let n = u32::from_be_bytes(length) as usize;
                        assert!(n <= a::MAX_FRAME);
                        let mut reply = vec![0; n + 4];
                        reply[..4].copy_from_slice(&length);
                        upstream.read_exact(&mut reply[4..]).unwrap();
                        if frame.get(13) == Some(&a::DECIDE) && a.swap(false, Ordering::SeqCst) {
                            a::Reply::parse(&reply)
                                .expect("successful durable provider decision before reply loss");
                            base::save(
                                &root().join("lost-reply-durable"),
                                &json!({"request_sha256":hex::encode(Sha256::digest(&frame)),"reply_sha256":hex::encode(Sha256::digest(&reply))}),
                            );
                        } else {
                            input.write_all(&reply).unwrap();
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10))
                    }
                    Err(_) => panic!("S05B loss proxy"),
                }
            }
        });
        Self {
            path,
            armed,
            stop,
            thread: Some(worker),
        }
    }
}
impl Drop for LostReply {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(worker) = self.thread.take() {
            worker.join().unwrap();
        }
        fs::remove_file(&self.path).unwrap();
    }
}

pub(super) fn view_helpers(fixture: &NativeFixture) -> cec_disclosure::account_view::PinnedHelpers {
    let crypto = &fixture.roles["view_crypto"];
    let scopes = &fixture.roles["view_scopes"];
    cec_disclosure::account_view::PinnedHelpers::pin(
        &crypto.path,
        hex::decode(&crypto.sha256_hex).unwrap().try_into().unwrap(),
        &scopes.path,
        hex::decode(&scopes.sha256_hex).unwrap().try_into().unwrap(),
    )
    .unwrap()
}
fn phase(name: &str, started: Instant) {
    eprintln!(
        "S05B_STAGE {name} elapsed_ms={}",
        started.elapsed().as_millis()
    );
}
#[test]
#[ignore = "one exact fresh S05B launcher and immutable current role selection"]
pub(crate) fn supported_derived_recovery() {
    let started = Instant::now();
    let resume = std::env::var("CEC_W06_W10_S05B_RESUME_CAPTURE").as_deref() == Ok("1");
    let mut carrier = crate::wallet_w06_w10_s06_native::BootstrapCarrier::default();
    let finite_carrier = finite_carrier_selected();
    assert!(
        !finite_carrier || !resume,
        "R4 never resumes historical source bootstrap"
    );
    let mut source = if finite_carrier {
        carrier.bootstrap("source-fresh", |owner| Source::fresh_carried(Some(owner)))
    } else if resume {
        Source::resume_capture()
    } else {
        Source::fresh()
    };
    phase("signed-funded-source", started);
    let services = if finite_carrier {
        carrier.bootstrap("provider-and-history-services", |owner| {
            source.services_carried(Some(owner))
        })
    } else {
        source.services()
    };
    phase("provider-and-history-services", started);
    let card = if finite_carrier {
        carrier.bootstrap("original-financial-protection", |_| {
            let card = source.protect();
            // Read the saved kit/card through the owning validator; protection
            // also performs the required Catalog-provider export.
            assert!(source.selected.retained_recovery_trust().unwrap() == card);
            card
        })
    } else if resume {
        source.selected.retained_recovery_trust().unwrap()
    } else {
        source.protect()
    };
    phase("original-financial-protection", started);
    let (fixture, _, _) = capture_source(source, started, resume);
    let proxy = LostReply::start(endpoints()[0].clone());
    proxy.armed.store(true, Ordering::SeqCst);
    let lost = source_denied_peer(&fixture, "outage");
    assert!(root().join("lost-reply-durable").exists());
    let recovered = source_denied_peer(&fixture, "recover");
    let cold = source_denied_peer(&fixture, "cold");
    assert!(lost != recovered && recovered != cold && lost != cold);
    if is_s06() {
        if crate::wallet_w06_w10_s06_native::is_review_followup() {
            assert!(
                deadline().saturating_duration_since(Instant::now())
                    >= if finite_carrier {
                        crate::wallet_w06_w10_s06_native::r4_required_remaining(
                            "before_explicit_hold",
                        )
                    } else {
                        Duration::from_secs(5100)
                    },
                "preparation/startup and fresh observation must preserve the 4200-second monetary/cold tail"
            );
            source_denied_peer(&fixture, "hold-original");
        }
        if crate::wallet_w06_w10_s06_native::is_review_followup() {
            assert!(
                deadline().saturating_duration_since(Instant::now())
                    >= if finite_carrier {
                        crate::wallet_w06_w10_s06_native::r4_required_remaining(
                            "before_fresh_observation",
                        )
                    } else {
                        Duration::from_secs(4800)
                    },
                "fresh observation must preserve the 4200-second monetary/cold tail"
            );
        }
        source_denied_peer(&fixture, "observe");
        assert!(
            deadline().saturating_duration_since(Instant::now())
                >= Duration::from_secs(if crate::wallet_w06_w10_s06_native::is_r5() {
                    2400
                } else if finite_carrier {
                    2100
                } else if crate::wallet_w06_w10_s06_native::r2_route().is_some() {
                    4200
                } else {
                    3000
                }),
            "S06 full monetary/protection/cold tail does not fit original parent"
        );
        source_denied_peer(&fixture, "continue");
        assert!(
            deadline().saturating_duration_since(Instant::now())
                >= Duration::from_secs(if finite_carrier {
                    600
                } else if crate::wallet_w06_w10_s06_native::r2_route().is_some() {
                    900
                } else {
                    600
                }),
            "S06 terminal cold tail does not fit original parent"
        );
        if finite_carrier {
            source_denied_peer(&fixture, "accounting");
        }
        source_denied_peer(&fixture, "terminal");
        assert!(root().join("native/monetary-inclusion").exists());
        drop(proxy);
        drop(services);
        drop(carrier);
        phase("s06-complete-healthy-closed", started);
        return;
    }
    let pending = source_denied_peer(&fixture, "pending");
    assert_ne!(cold, pending);
    assert!(root().join("c/pending-refused").exists());
    let result: serde_json::Value = read(&root().join("c/s05b-result"));
    assert_eq!(result["new_payments"], 0);
    assert_eq!(result["quote_amount"], 5);
    drop(proxy);
    drop(services);
    let _ = card;
    phase("complete-healthy-closed", started);
}

/// Capture one original covered account and its uncovered sibling using the
/// same owning setup APIs in S05B and the separately admitted desktop fixture.
pub(super) fn capture_source(
    source: Source,
    started: Instant,
    resume: bool,
) -> (
    NativeFixture,
    crate::wallet_recovery_package::IntendedCapture,
    a::Enrollment,
) {
    let Source {
        fixture,
        vault,
        account,
        request,
        selected,
        driver: _,
    } = source;
    let id = cec_abci::local_custody::read_marker(&root().join("a/vault"))
        .unwrap()
        .unwrap();
    drop(vault);
    if !resume {
        for name in ["receive-bundle", "change-bundle"] {
            base::write(
                &root()
                    .join(if is_gui_s11() { "trust" } else { "recovery" })
                    .join(name),
                &selected
                    .read(
                        &selected.directory().join(name),
                        cec_crypto::pndr_contacts::BUNDLE_BODY_LEN + 64,
                    )
                    .unwrap(),
            );
        }
    }
    let secret = password("a");
    let (mut native, session) = NativeCatalog::begin_opening()
        .open_source(
            &root().join("a/vault"),
            id,
            credential(&secret),
            endpoints(),
        )
        .unwrap();
    let session = if resume {
        let inventory = native.inventory(&session).unwrap();
        assert_eq!(inventory.accounts.len(), 2);
        assert_eq!(
            inventory.accounts[1].label,
            "captured missing-factor sibling"
        );
        session
    } else {
        let independent_device = ed25519_dalek::SigningKey::from_bytes(&base::random())
            .verifying_key()
            .to_bytes();
        let action = native
            .preview_enrollment(&session, providers(), independent_device)
            .unwrap();
        let (session, _) = native
            .enroll(&session, action, credential(&secret), false)
            .unwrap();
        session
    };
    let initial = native.current_snapshot(&session).unwrap();
    // A second genuine Derived Catalog row is deliberately captured without its
    // independent operational recovery kit. Root knowledge never fills that gap.
    let _ = initial;
    drop(native);
    // The actual namespace comes from the enrolled source Catalog allocation.
    let source_vault =
        ProtectedSetup::open(&root().join("a/vault"), id, credential(&secret)).unwrap();
    let catalog = source_vault.continuity_catalog().unwrap();
    let namespace = catalog.accounts().unwrap()[0].path.network_namespace;
    let retained_sibling = catalog.lookup_request([0xb3; 32]).unwrap().cloned();
    drop(catalog);
    drop(source_vault);
    let (mut native, session) = NativeCatalog::begin_opening()
        .open_source(
            &root().join("a/vault"),
            id,
            credential(&secret),
            endpoints(),
        )
        .unwrap();
    let sibling = if resume {
        let inventory = native.inventory(&session).unwrap();
        let original = retained_sibling.unwrap();
        assert_eq!(original.path, inventory.accounts[1].path);
        original
    } else {
        native
            .apply(
                &session,
                [0xb3; 32],
                allocate(namespace, "captured missing-factor sibling"),
            )
            .unwrap()
    };
    assert_eq!(sibling.path.account_index, 1);
    drop(native);
    let check = checker(&fixture);
    if !resume {
        base::directory(&check.workspace);
    }
    let helpers = view_helpers(&fixture);
    let (mut wallet, session) = NativeWallet::open(
        &root().join("a/vault"),
        id,
        credential(&secret),
        &account,
        &request,
        &fixture.environment(),
    )
    .unwrap();
    let personal = wallet
        .open_personal_records(&session, credential(&secret))
        .unwrap();
    use crate::personal_records::{PersonalMutation, PersonalValue};
    if !resume {
        let first = wallet
            .mutate_personal_records(
                &session,
                &personal,
                &PersonalMutation {
                    request_id: [0xb4; 32],
                    record_id: [0xb4; 32],
                    expected_parent: None,
                    value: Some(PersonalValue::Note {
                        account: None,
                        text: "S05B private original note".into(),
                        categories: vec![],
                    }),
                },
            )
            .unwrap();
        let revision = first
            .records
            .iter()
            .find(|r| r.id == [0xb4; 32])
            .unwrap()
            .revision;
        wallet
            .mutate_personal_records(
                &session,
                &personal,
                &PersonalMutation {
                    request_id: [0xb5; 32],
                    record_id: [0xb4; 32],
                    expected_parent: Some(revision),
                    value: Some(PersonalValue::Note {
                        account: None,
                        text: "S05B revised private original note".into(),
                        categories: vec![],
                    }),
                },
            )
            .unwrap();
        let added = wallet
            .mutate_personal_records(
                &session,
                &personal,
                &PersonalMutation {
                    request_id: [0xb6; 32],
                    record_id: [0xb6; 32],
                    expected_parent: None,
                    value: Some(PersonalValue::Category {
                        name: "deleted original category".into(),
                    }),
                },
            )
            .unwrap();
        let revision = added
            .records
            .iter()
            .find(|r| r.id == [0xb6; 32])
            .unwrap()
            .revision;
        wallet
            .mutate_personal_records(
                &session,
                &personal,
                &PersonalMutation {
                    request_id: [0xb7; 32],
                    record_id: [0xb6; 32],
                    expected_parent: Some(revision),
                    value: None,
                },
            )
            .unwrap();
    } else {
        let retained = wallet.personal_records(&session, &personal).unwrap();
        assert_eq!(retained.summary.tombstones, 1);
        assert!(
            retained
                .records
                .iter()
                .any(|r| r.id == [0xb4; 32] && r.value.is_some())
        );
        assert!(
            retained
                .records
                .iter()
                .any(|r| r.id == [0xb6; 32] && r.value.is_none())
        );
    }
    let plan =
        PortablePlan::new([0xb8; 32], vec![MethodDescriptor::password(SLOT).unwrap()]).unwrap();
    let package = root().join("recovery").join(PACKAGE);
    let action = wallet
        .prepare_composed_recovery(
            &session,
            credential(&secret),
            Some(&request),
            plan.clone(),
            &package,
            &check,
            &helpers,
        )
        .unwrap();
    let intended = action.intended_capture().clone();
    let approval = action.recovery_preview().clone();
    assert!(intended.personal.is_some());
    assert_eq!(approval.personal.as_ref().unwrap().snapshot.tombstones, 1);
    wallet
        .export_composed_recovery(
            &session,
            action,
            credential(&secret),
            Some(&request),
            &check,
            &helpers,
            |_, _, _| Ok(vec![method()]),
        )
        .unwrap();
    let raw = fs::read(&package).unwrap();
    let expectations = crate::native_restore_staging::RestoreExpectations::new(
        plan,
        intended.clone(),
        approval,
        Sha256::digest(&raw).into(),
        raw.len() as u64,
    )
    .unwrap();
    let expected_path = root().join(if is_gui_s11() {
        "trust/expectations"
    } else {
        "recovery/expectations"
    });
    base::write(&expected_path, &expectations.encode().unwrap());
    if is_gui_s11() {
        let independently_saved =
            crate::native_restore_staging::RestoreExpectations::read_selected(
                &expected_path,
                Sha256::digest(expectations.encode().unwrap()).into(),
            )
            .unwrap();
        independently_saved
            .verify_saved(&package, method(), &check, &helpers)
            .unwrap();
    }
    wallet.close().unwrap();
    drop(personal);
    let identity = x25519::Identity::generate();
    base::write(
        &if is_gui_s11() {
            root().join("inputs/companion")
        } else {
            PathBuf::from("/inputs/companion")
        },
        identity.to_string().expose_secret().as_bytes(),
    );
    let (mut native, session) = NativeCatalog::begin_opening()
        .open_source(
            &root().join("a/vault"),
            id,
            credential(&secret),
            endpoints(),
        )
        .unwrap();
    let action = native
        .preview_companion(
            &session,
            &root().join("recovery").join(COMPANION),
            identity.to_public(),
        )
        .unwrap();
    native
        .save_companion(&session, action, &identity, credential(&secret), false)
        .unwrap();
    // One later metadata change proves current join without another allocation.
    native
        .apply(
            &session,
            [0xb9; 32],
            Action::Rename {
                path: sibling.path,
                label: "current missing-factor sibling".into(),
            },
        )
        .unwrap();
    let before = native.current_snapshot(&session).unwrap();
    save(
        &root().join(if is_gui_s11() {
            "witness/expected-latest"
        } else {
            "recovery/expected-latest"
        }),
        &json!({"generation":before.decision().state().generation,
        "digest":before.decision().state().digest,"owner":intended.accounts[0].expected.owner,
        "captured_generation":intended.catalog.generation}),
    );
    drop(native);
    drop(selected);
    phase("saved-v3-and-companion", started);
    (fixture, intended, before.decision().enrollment().clone())
}

#[test]
#[ignore = "fixed fresh source-denied v3 staging/promotion/recovery peer"]
fn source_denied_recovered_owner() {
    require_source_denied();
    let fixture = recovered_fixture();
    let check = checker(&fixture);
    base::directory(&check.workspace);
    let helpers = view_helpers(&fixture);
    let phase = std::env::var("CEC_W06_W10_S05B_PHASE").unwrap();
    let accounting = phase == "accounting";
    let hold_original = phase == "hold-original";
    let inspect_original = phase == "inspect-original" || hold_original;
    let reopen = phase == "cold" || phase == "pending" || inspect_original || accounting;
    let retry_restore = phase == "recover"
        && crate::wallet_w06_w10_s06_native::r2_route().is_some()
        && std::env::var("CEC_W06_W10_S06_R2_CHILD_ATTEMPT")
            .unwrap()
            .parse::<u32>()
            .unwrap()
            > 1;
    let secret = password("c");
    let staging = root().join("c/vault");
    let master_id = if phase == "outage" {
        base::random()
    } else {
        cec_abci::local_custody::read_marker(&staging)
            .unwrap()
            .unwrap()
    };
    let mut staged = if phase == "outage" {
        let raw = crate::secret_store::read_private(
            &root().join("recovery/expectations"),
            8 * 1024 * 1024,
        )
        .unwrap();
        let expectations =
            crate::native_restore_staging::RestoreExpectations::decode(&raw).unwrap();
        crate::native_restore_staging::RestoreOpening::begin(&staging, master_id, STAGE_OPERATION)
            .unwrap()
            .prepare_saved(
                &root().join("recovery").join(PACKAGE),
                expectations,
                method(),
                &check,
                &helpers,
            )
            .unwrap()
            .confirm_password(SLOT, &secret)
            .unwrap()
    } else {
        crate::native_restore_staging::RestoreOpening::begin(&staging, master_id, STAGE_OPERATION)
            .unwrap()
            .open_password(SLOT, &secret, &check, &helpers)
            .unwrap()
    };
    if phase == "outage" {
        staged
            .declare_possible_exposure([0xba; 32], credential(&secret))
            .unwrap();
    }
    let progress = staged.progress().unwrap();
    assert_eq!(progress.personal_tombstones, 1);
    assert!(progress.personal_live_records >= 1);
    assert_eq!(progress.rows.len(), 2);
    assert!(matches!(
        progress.rows[1].material,
        crate::native_restore_staging::RestoreMaterial::Missing
    ));
    assert!(matches!(
        progress.exposure,
        crate::native_restore_staging::ExposureState::UserDeclaredPossible
    ));
    let personal = staged.personal_records().unwrap();
    assert!(personal.records.iter().any(|r| r.value.is_none()));
    let identity: Option<x25519::Identity> = if reopen {
        assert!(!Path::new("/inputs/companion").exists());
        assert!(!root().join("recovery").join(COMPANION).exists());
        None
    } else {
        let raw = Zeroizing::new(
            crate::secret_store::read_private(Path::new("/inputs/companion"), 4096).unwrap(),
        );
        Some(std::str::from_utf8(&raw).unwrap().parse().unwrap())
    };
    let via = [root().join("p/loss.sock"), endpoints()[1].clone()];
    if phase == "outage" {
        // Genuine native refusals precede any child/candidate publication.
        // Both original protected source selections must remain byte-exact.
        let original_current = fs::read(
            staging
                .join(cec_abci::local_custody::VAULT_DIRECTORY)
                .join("CURRENT"),
        )
        .unwrap();
        let original_body = fs::read(staging.join("restore-v3-captured")).unwrap();
        let child = staging.join("recovered-master");
        assert!(!child.exists());
        let identity = identity.as_ref().unwrap();
        let wrong_opener = x25519::Identity::generate();
        for (companion, opener) in [
            (root().join("recovery/missing-companion.cec"), identity),
            (root().join("recovery").join(COMPANION), &wrong_opener),
        ] {
            assert!(
                NativeCatalog::begin_opening()
                    .begin_staged_recovery(
                        &staged,
                        &companion,
                        opener,
                        via.clone(),
                        credential(&secret)
                    )
                    .is_err()
            );
            assert!(!child.exists());
            assert_eq!(
                fs::read(
                    staging
                        .join(cec_abci::local_custody::VAULT_DIRECTORY)
                        .join("CURRENT")
                )
                .unwrap(),
                original_current
            );
            assert_eq!(
                fs::read(staging.join("restore-v3-captured")).unwrap(),
                original_body
            );
        }
        let (mut native, session) = NativeCatalog::begin_opening()
            .begin_staged_recovery(
                &staged,
                &root().join("recovery").join(COMPANION),
                &identity,
                via,
                credential(&secret),
            )
            .unwrap();
        let action = native.preview_recovery(&session).unwrap();
        assert!(
            native
                .recover(&session, action, credential(&secret), false)
                .is_err()
        );
        save(
            &root().join("c/outage-observed"),
            &json!({"stage_operation":STAGE_OPERATION,"durable_reply_lost":true}),
        );
        return;
    }
    let (mut native, session) = if reopen || retry_restore {
        NativeCatalog::begin_opening()
            .open_staged_catalog(&staged, credential(&secret), endpoints())
            .unwrap()
    } else {
        NativeCatalog::begin_opening()
            .resume_staged_recovery(
                &staged,
                &root().join("recovery").join(COMPANION),
                identity.as_ref().unwrap(),
                via,
                credential(&secret),
            )
            .unwrap()
    };
    if !reopen && !retry_restore {
        // Query/reconcile the already-signed original RECOVER; no replacement
        // preview, request, writer or approval is manufactured after reply loss.
        native.resume_recovery(&session).unwrap();
    }
    if reopen {
        native.read_staged_progress(&mut staged, &session).unwrap();
        let retained = staged.progress().unwrap();
        assert!(!retained.current_catalog_established);
        assert!(matches!(
            retained.rows[0].recovery.stage,
            crate::native_restore_staging::RestoreRecoveryStage::SelectionRetained
        ));
        assert_eq!(retained.rows[0].recovery.last_verified_height, Some(2));
        assert_eq!(
            retained.rows[1].recovery.gap,
            Some(crate::native_restore_staging::RestoreAccountGap::MissingFactor)
        );
    }
    let mut current = native.current_snapshot(&session).unwrap();
    let mut latest = native.refresh(&session).unwrap();
    drop(native);
    let intended = staged.captured_intended().unwrap().clone();
    let mut catalog = NativeCatalog::begin_opening()
        .open_staged_catalog(&staged, credential(&secret), endpoints())
        .unwrap();
    let inventory = catalog.0.inventory(&catalog.1).unwrap();
    assert_eq!(inventory.identity.generation, latest.generation);
    assert_eq!(inventory.accounts.len(), 2);
    assert_eq!(
        inventory.accounts[1].label,
        if reopen || retry_restore {
            "guarded current missing-factor sibling"
        } else {
            "current missing-factor sibling"
        }
    );
    drop(catalog);
    let owner_path = intended.accounts[0].allocation.path;
    let package = root().join("recovery").join(PACKAGE); // path carrier only; archive opening is destination-owned.
    let restore_request = || OwnerRestoreRequest {
        kit: KitCheckRequest {
            trust: intended.accounts[0].trust.clone(),
            factor: RecoveryFactor::SoftwareRecoveryKitV1,
            kit: package.clone(),
            worker: fixture.roles["archive"].archive(),
            workspace: root().join("check"),
        },
        destination: PathBuf::from(restored_owner_root()),
        coordinator: root().join("p/c.sock"),
        archive_verifier: fixture.roles["verifier"].archive(),
        envelope_worker: fixture.roles["envelope"].archive(),
        provider_worker: fixture.roles["provider"].archive(),
        history_helper: fixture.roles["helper"].archive(),
        engine_genesis: fixture.engine.clone(),
        clock: root().join("clock"),
        archive_codec: ArchiveCodecSettings::DposI5LocalV1,
        timeout_seconds: 900,
    };
    if !reopen && !retry_restore {
        // The public owner boundary must freshly challenge the same approved
        // Catalog cut. A real later metadata decision invalidates this preview.
        let (mut newer, newer_session) = NativeCatalog::begin_opening()
            .open_staged_catalog(&staged, credential(&secret), endpoints())
            .unwrap();
        newer
            .apply(
                &newer_session,
                [0xbf; 32],
                Action::Rename {
                    path: inventory.accounts[1].path,
                    label: "guarded current missing-factor sibling".into(),
                },
            )
            .unwrap();
        drop(newer);
        assert!(
            NativeCatalog::begin_opening()
                .preview_staged_owner_restore(
                    &staged,
                    credential(&secret),
                    owner_path,
                    &check,
                    &helpers,
                    current,
                    endpoints(),
                    OWNER_OPERATION,
                    restore_request()
                )
                .is_err()
        );
        assert!(!Path::new(restored_owner_root()).exists());
        let (mut fresh, fresh_session) = NativeCatalog::begin_opening()
            .open_staged_catalog(&staged, credential(&secret), endpoints())
            .unwrap();
        current = fresh.current_snapshot(&fresh_session).unwrap();
        latest = fresh.refresh(&fresh_session).unwrap();
    }
    let catalog_epoch = current.decision().epoch();
    let mut first_fence = None;
    let mut writer_generation = None;
    let mut eligible_inputs = None;
    {
        let opening = if reopen { 1 } else { 0 };
        let mut admission = NativeCatalog::begin_opening()
            .preview_staged_owner_restore(
                &staged,
                credential(&secret),
                owner_path,
                &check,
                &helpers,
                current,
                endpoints(),
                OWNER_OPERATION,
                restore_request(),
            )
            .unwrap();
        let prior_fence = fs::read(Path::new(restored_owner_root()).join("same-pair-fence")).ok();
        assert!(
            admission
                .restore(credential(b"wrong recovery factor"))
                .is_err()
        );
        assert_eq!(
            fs::read(Path::new(restored_owner_root()).join("same-pair-fence")).ok(),
            prior_fence
        );
        let owner = admission.restore(credential(&secret)).unwrap();
        let admitted_fence =
            fs::read(Path::new(restored_owner_root()).join("same-pair-fence")).unwrap();
        if reopen || retry_restore {
            assert_eq!(prior_fence.as_ref(), Some(&admitted_fence));
        }
        assert!(admission.restore(credential(&secret)).is_err());
        assert_eq!(
            fs::read(Path::new(restored_owner_root()).join("same-pair-fence")).unwrap(),
            admitted_fence
        );
        drop(admission);
        assert!(owner.recovery_report().unwrap().disk_reopened);
        assert_eq!(owner.recovery_report().unwrap().verified_height, 2);
        assert!(owner.recovery_report().unwrap().writer_generation > 0);
        if let Some(generation) = writer_generation {
            assert_eq!(
                owner.recovery_report().unwrap().writer_generation,
                generation
            );
        } else {
            writer_generation = Some(owner.recovery_report().unwrap().writer_generation);
        }
        let fence = fs::read(Path::new(restored_owner_root()).join("same-pair-fence")).unwrap();
        if reopen {
            let first: serde_json::Value = read(&root().join("c/s05b-opening-0"));
            assert_eq!(first["fence_sha256"], hex::encode(Sha256::digest(&fence)));
            assert_eq!(
                first["writer_generation"],
                owner.recovery_report().unwrap().writer_generation
            );
        }
        if let Some(first) = &first_fence {
            assert_eq!(&fence, first);
        } else {
            first_fence = Some(fence);
        }
        let socket = root().join(format!("c/owner-{opening}.sock"));
        let mut proposed_config =
            restored_config(&fixture, &owner, &intended.accounts[0].trust, &socket);
        if accounting {
            proposed_config.history_target = Some(4);
        }
        let config = owner.configure_runtime(proposed_config).unwrap();
        if accounting {
            assert!(finite_carrier_selected());
            let amounts = owner
                .test_native_output_amounts(&config, fixture.genesis.clone(), deadline())
                .unwrap();
            assert_eq!(amounts, vec![5, 994]);
            let readiness = owner
                .recovery_readiness(&config, fixture.genesis.clone(), deadline())
                .unwrap();
            assert_eq!(readiness.verified_height, 4);
            assert_eq!(readiness.eligible_native_amount, 999);
            save(
                &root().join(if crate::wallet_w06_w10_s06_native::is_r5() {
                    "c/s06-r5-actual-output-accounting.json"
                } else {
                    "c/s06-r4-actual-output-accounting.json"
                }),
                &json!({"actual_eligible_native_outputs":amounts,"eligible_total":readiness.eligible_native_amount.to_string(),
                    "authenticated_height":readiness.verified_height,"financial_dispatches":0}),
            );
            drop(owner);
            return;
        }
        let external_runtime =
            restored_config_value(&fixture, &owner, &intended.accounts[0].trust, &socket);
        let socket = config.socket.clone();
        let external_input_data = |command: [u8; 16], client_state: &Path| {
            json!({
                "master_id":master_id,"stage_operation":STAGE_OPERATION,"owner_operation":OWNER_OPERATION,
                "command_id":hex::encode(command),"socket":socket,"client_state":client_state,
                "derivation_path":{
                    "version":intended.accounts[0].allocation.path.version.as_u16(),
                    "network_namespace":hex::encode(intended.accounts[0].allocation.path.network_namespace),
                    "account_index":intended.accounts[0].allocation.path.account_index,
                    "purpose":intended.accounts[0].allocation.path.purpose.as_u16()
                },
                "trust":{
                    "original":hex::encode(intended.accounts[0].trust.original),
                    "receive_root":hex::encode(intended.accounts[0].trust.receive_root),
                    "change_root":hex::encode(intended.accounts[0].trust.change_root),
                    "required_until":intended.accounts[0].trust.required_until,
                    "transport":intended.accounts[0].trust.transport
                },
                "runtime":external_runtime
            })
        };
        if !inspect_original {
            let readiness = owner.recovery_readiness(&config, fixture.genesis.clone(), deadline());
            if phase == "pending" {
                assert!(readiness.is_err());
            } else {
                let readiness = readiness.unwrap();
                assert_eq!(readiness.verified_height, 2);
                assert_eq!(readiness.writer_generation, writer_generation.unwrap());
                assert!(readiness.obligations_complete_and_empty);
                assert_eq!(readiness.eligible_native_notes, 1);
                assert_eq!(readiness.eligible_native_amount, 1000);
                eligible_inputs = Some((
                    readiness.eligible_native_notes,
                    readiness.eligible_native_amount,
                ));
            }
        }
        let recipient_preflight = if crate::wallet_w06_w10_s06_native::is_review_followup()
            && phase == "cold"
        {
            assert!(
                deadline().saturating_duration_since(Instant::now())
                    >= if finite_carrier_selected() {
                        crate::wallet_w06_w10_s06_native::r4_required_remaining(
                            "before_original_confirm",
                        )
                    } else {
                        Duration::from_secs(5400)
                    },
                "effect-free preflight, preparation and observation must preserve the full monetary/cold tail before Confirm"
            );
            assert_eq!(config.startup_timeout_seconds, 300);
            assert_eq!(config.proof_timeout_seconds, 300);
            if crate::wallet_w06_w10_s06_native::is_r5() {
                // The already recovered owner has authenticated H2. Independently
                // replay only its public H2 to bind the finite issuer's advertised
                // key custody to the exact current financial roster before Confirm.
                let replay = cec_abci::observer::VerifiedReplay::replay(
                    &fixture.genesis,
                    &fixture.roles["helper"].path,
                    &fixture.engine,
                    &fixture.history,
                    2,
                )
                .unwrap();
                let ledger = replay.ledger();
                assert_eq!(ledger.height(), 2);
                let roster = ledger.cec_roster_at(3).unwrap();
                let ready = cec_api::http::post_blocking_guarded_local_until(
                    "127.0.0.1:29300".parse().unwrap(),
                    &cec_api::Request::GetHealth,
                    65536,
                    Duration::from_secs(30),
                    deadline(),
                    || Ok(()),
                )
                .unwrap()
                .into_result()
                .unwrap();
                assert_eq!(
                    ready["checkpoint_path"],
                    "production-ordered-proposal-before-sign"
                );
                assert_eq!(ready["height"], 2);
                assert_eq!(ready["next_height"], 3);
                assert_eq!(ready["certificate_custody"], true);
                assert_eq!(ready["block_interval_ms"], 12000);
                assert_eq!(ready["epoch_blocks"], 5);
                assert_eq!(ready["state_hash"], hex::encode(ledger.state_hash()));
                assert_eq!(
                    ready["cec_roster_authority"],
                    serde_json::to_value(roster.authority_tag().unwrap()).unwrap()
                );
                assert_eq!(
                    ready["cec_keys"],
                    json!(roster.keys().map(hex::encode).collect::<Vec<_>>())
                );
                save(
                    &root().join("c/checkpoint-readiness.json"),
                    &json!({
                        "schema":"cec-wallet-s06-r5-effect-free-checkpoint-readiness-v1",
                        "authenticated_h2_state_hash":hex::encode(ledger.state_hash()),
                        "authenticated_native_tip":hex::encode(replay.native_tip()),
                        "readiness":ready,"confirm_calls":0,"proof_starts":0,
                        "candidate_selections":0,"financial_continue_calls":0,
                    }),
                );
            }
            let context = fixture.genesis.ledger().context();
            let now =
                u64::from_be_bytes(fs::read(root().join("clock")).unwrap().try_into().unwrap());
            let policy = |role, root_id, name| {
                let context = cec_crypto::pndr_nd1::Context::new(
                    context.network,
                    context.config,
                    context.profile,
                    fixture.genesis.ledger().genesis_hash(),
                    cec_crypto::pndr_nd1::Purpose::Delivery,
                    role,
                    1,
                )
                .unwrap();
                crate::pndr_send_contact::CheckedReceivingPolicy::verify(
                    &fs::read(root().join("recovery").join(name)).unwrap(),
                    root_id,
                    &context,
                    now,
                )
                .unwrap()
            };
            let recipient = policy(1, intended.accounts[0].trust.receive_root, "receive-bundle");
            let sender = policy(2, intended.accounts[0].trust.change_root, "change-bundle");
            let request = crate::NamPaymentRequest::new(
                context.network,
                vec![
                    crate::NamPaymentLeg::new(cec_nam::note::NATIVE, recipient.destination(), "5")
                        .unwrap(),
                ],
                "1",
            )
            .unwrap();
            let mut native_command = Sha256::new();
            native_command.update(b"CEC-PNDR-NAM-NATIVE-COMMAND\x01");
            native_command.update(context.network);
            native_command.update(fixture.genesis.ledger().genesis_hash());
            native_command.update(intended.accounts[0].trust.receive_root);
            native_command.update(original_command());
            let capacity = owner
                .preflight_proposed_payment(
                    &config,
                    fixture.genesis.clone(),
                    native_command.finalize().into(),
                    &request,
                    std::slice::from_ref(&recipient),
                    &sender,
                    1,
                )
                .unwrap();
            assert!(capacity.service_credit_authorization_verified);
            assert!(capacity.admitted_head.is_none() && capacity.admission_commitment.is_none());
            assert_eq!(capacity.recipient_members, 2);
            save(
                &root().join("c/recovered-recipient-preflight.json"),
                &json!({
                "schema":"cec-wallet-s06-r3-effect-free-recipient-preflight-v1",
                "authenticated_destination_configuration":true,
                "original_recipient_locator":hex::encode(recipient.locator()),
                "recipient_bundle_id":hex::encode(recipient.bundle_id()),
                "recipient_policy_commitment":hex::encode(recipient.policy_commitment()),
                "recipient_members":capacity.recipient_members,
                "native_publications_observed":capacity.native_publications_observed,
                "native_publications_planned":capacity.native_publications_planned,
                "service_credit_authorization_verified":true,
                "service_prepaid":capacity.service_prepaid,"service_charge_upper":capacity.service_charge_upper,
                "completion_reserve":capacity.completion_reserve,
                "no_reservation_proof_publication_or_continue":true,
                "proof_timeout_seconds":config.proof_timeout_seconds,"startup_timeout_seconds":config.startup_timeout_seconds,
                "history_target":config.history_target}),
            );
            Some((
                recipient.bundle_id(),
                recipient.policy_commitment(),
                recipient.generation(),
            ))
        } else {
            None
        };
        let mut wallet = owner.open(credential(&secret)).unwrap();
        if phase == "pending" {
            assert!(
                wallet
                    .recovered_start_preview(&config, fixture.genesis.clone(), false, deadline())
                    .is_err()
            );
            wallet
                .test_backend_start_refused(config, deadline())
                .unwrap();
            assert_eq!(
                fs::read(Path::new(restored_owner_root()).join("same-pair-fence")).unwrap(),
                admitted_fence
            );
            assert!(wallet.close().unwrap().is_none());
            save(
                &root().join("c/pending-refused"),
                &json!({"native_start_refused":true,"backend_start_refused":true,
                "same_fence":true,"new_proofs":0,"new_transactions":0,"original_pending_preserved":true}),
            );
            return;
        }
        let action = if inspect_original {
            wallet
                .recovered_observation_preview(&config, fixture.genesis.clone(), false, deadline())
                .unwrap()
        } else {
            wallet
                .recovered_start_preview(&config, fixture.genesis.clone(), false, deadline())
                .unwrap()
        };
        let policy = wallet.recovered_start_policy(&action).unwrap();
        assert!(policy.local_pause_was_not_restored);
        assert!(!policy.pause_first);
        assert!(
            wallet
                .approve_recovered_start(credential(b"wrong password"), &action)
                .is_err()
        );
        let grant = wallet
            .approve_recovered_start(credential(&secret), &action)
            .unwrap();
        wallet
            .start_recovered(action, &grant, config, fixture.genesis.clone(), deadline())
            .unwrap();
        let client_path = Path::new(restored_owner_root()).join(format!("client-{opening}"));
        if inspect_original {
            assert!(
                client_path.is_dir(),
                "existing original client state required"
            );
        } else {
            base::directory(&client_path);
        }
        let client = wallet.client(&socket, &client_path).unwrap();
        let status = client.status().unwrap().payload.unwrap();
        if inspect_original {
            let command = original_command();
            let command_id = hex::encode(command);
            let mut facts = json!({"scope":if hold_original {"exact-original-approved-preparation-hold"} else {"exact-original-read-only-inspection"},"command_id":command_id,"status":status,"owning_join":false,"external_metadata_exported":false,"confirm_calls":0,"continue_calls":0});
            let mut retained_bytes = None;
            if let Ok(retained) = client.load(&command_id) {
                assert!(retained.command_id() == Some(command_id.as_str()));
                let request = client.request_file(&retained).unwrap();
                let receipt = client.receipt_file(&retained).unwrap();
                let before_request = fs::read(&request).unwrap();
                let before_receipt = fs::read(&receipt).unwrap();
                facts["request_sha256"] = json!(retained.request_sha256_hex());
                facts["request_cipher_sha256"] =
                    json!(hex::encode(Sha256::digest(&before_request)));
                facts["receipt_cipher_sha256"] =
                    json!(hex::encode(Sha256::digest(&before_receipt)));
                let unknown = client.test_original_receipt_is_unknown(&retained).unwrap();
                facts["attempted_unknown_receipt"] = json!(unknown);
                let held = if hold_original {
                    assert!(
                        deadline().saturating_duration_since(Instant::now())
                            >= if finite_carrier_selected() {
                                crate::wallet_w06_w10_s06_native::r4_required_remaining(
                                    "before_explicit_hold",
                                )
                            } else {
                                Duration::from_secs(3000)
                            },
                        "remaining approved preparation and monetary/cold tail must fit"
                    );
                    assert!(unknown, "the exact attempted UNKNOWN receipt must remain");
                    let review = wallet
                        .review_original_contact_payment(&client, &retained)
                        .unwrap();
                    let before = wallet.recovered_operation_view(&review).unwrap();
                    assert!(before.inventory_complete && before.one_original_only);
                    assert!(matches!(before.next_effect, crate::native_session_operation_review::RecoveredOperationEffect::FirstProof));
                    assert!(before.transaction.is_none());
                    facts["before_preparation"] = serde_json::to_value(&before).unwrap();
                    let held = crate::pndr_owner_backend::test_hold_confirmed(command);
                    let grant = wallet.approve_recovered_operation(&review).unwrap();
                    // This consent prepares the same original. Its actual reply is
                    // retained privately; no reply-loss claim is made at dispatch.
                    let preparation =
                        wallet.continue_recovered_operation(&client, &retained, review, &grant);
                    facts["preparation_response"] = match preparation {
                        Ok(response) => serde_json::to_value(&response).unwrap(),
                        Err(error) => json!({"error":error.to_string()}),
                    };
                    facts["continue_calls"] = json!(1);
                    facts["preparation_consent"] = json!(true);
                    Some(held)
                } else {
                    None
                };
                let until = deadline().min(
                    Instant::now() + Duration::from_secs(if hold_original { 300 } else { 120 }),
                );
                let mut observed = false;
                let mut reviewed = false;
                loop {
                    match client.query_original(&retained) {
                        Ok(q) => {
                            if matches!(q.status, ResponseStatus::Observed) {
                                observed = true;
                                facts["query_status"] = json!(q.status);
                                facts["query_error_code"] = json!(q.error_code);
                            }
                            facts["latest_query_acquisition"] = json!(q.status);
                        }
                        Err(error) => facts["latest_query_error"] = json!(error.to_string()),
                    }
                    match wallet.review_original_contact_payment(&client, &retained) {
                        Ok(review) => {
                            let view = wallet.recovered_operation_view(&review).unwrap();
                            if let Ok(current) = client.status_details() {
                                facts["status"] = json!(current);
                            }
                            let active = facts["status"]["pending_commands"].as_u64() == Some(1);
                            let reservation_held = held
                                .as_ref()
                                .is_none_or(|signal| signal.load(Ordering::Acquire));
                            facts["real_reservation_held"] = json!(
                                held.as_ref()
                                    .is_some_and(|signal| signal.load(Ordering::Acquire))
                            );
                            let joined=observed && unknown && reservation_held && view.inventory_complete
                                && matches!(view.next_effect,crate::native_session_operation_review::RecoveredOperationEffect::FirstProof)
                                && matches!(view.financial,crate::pndr_api::FinancialState::Preparing)
                                && view.transaction.is_none() && active;
                            facts["review"] = serde_json::to_value(&view).unwrap();
                            facts["owning_join"] = json!(joined);
                            reviewed = true;
                            if joined {
                                assert!(!root().join("c/external-input.json").exists());
                                save(
                                    &root().join("c/external-input.json"),
                                    &external_input_data(command, &client_path),
                                );
                                facts["external_metadata_exported"] = json!(true);
                            }
                        }
                        Err(error) => facts["latest_review_error"] = json!(error.to_string()),
                    }
                    if (observed && reviewed && (!hold_original || facts["owning_join"] == true))
                        || Instant::now() >= until
                    {
                        break;
                    }
                    thread::sleep(Duration::from_millis(250));
                }
                facts["authenticated_query_observed"] = json!(observed);
                facts["authenticated_review_observed"] = json!(reviewed);
                if !observed || !reviewed {
                    facts["unresolved_gap"] = json!(
                        "owning observation unavailable after bounded read-only acquisition; absence not inferred"
                    );
                }
                retained_bytes = Some((request, receipt, before_request, before_receipt));
            } else {
                facts["missing_legitimate_original_client"] = json!(true);
            }
            let report = wallet.close().unwrap().unwrap();
            base::healthy(&report);
            assert_eq!(report.proof_jobs_started, 0);
            assert_eq!(report.network_jobs_started, 0);
            facts["proof_jobs_started"] = json!(report.proof_jobs_started);
            facts["network_jobs_started"] = json!(report.network_jobs_started);
            facts["healthy_closed"] = json!(true);
            if let Some((request, receipt, before_request, before_receipt)) = retained_bytes {
                assert_eq!(fs::read(request).unwrap(), before_request);
                assert_eq!(fs::read(receipt).unwrap(), before_receipt);
                facts["original_records_unchanged"] = json!(true);
            }
            let attempt = std::env::var("CEC_W06_W10_S06_R2_CHILD_ATTEMPT").unwrap();
            save(&root().join(format!("c/{phase}-{attempt}.json")), &facts);
            if hold_original {
                assert_eq!(
                    facts["real_reservation_held"], true,
                    "native reservation did not reach the preproof hold"
                );
                assert_eq!(
                    facts["owning_join"], true,
                    "held original did not join authenticated Preparing inventory"
                );
            }
            return;
        }

        assert_eq!(status.verified_height, 2);
        assert_eq!(status.pending_commands, 0);
        assert!(!status.paused && !status.seed_only_guard && !status.contradiction_guard);

        for (root_id, name) in [
            (intended.accounts[0].trust.receive_root, "receive-bundle"),
            (intended.accounts[0].trust.change_root, "change-bundle"),
        ] {
            let root_hex = hex::encode(root_id);
            if !matches!(
                client.contact_payment(Command::Contact {
                    root_hex: root_hex.clone()
                }),
                Ok(Response::Contact { .. })
            ) {
                let raw = fs::read(root().join("recovery").join(name)).unwrap();
                let retained = client
                    .retain(TypedRuntimeCommand::ContactPayment {
                        operation: Command::VerifyContact {
                            root_hex: root_hex.clone(),
                            label: "Original recovered account".into(),
                            history_b64: vec![cec_api::encode(&raw)],
                        },
                    })
                    .unwrap();
                let preview = wallet.preview_command(retained.command()).unwrap();
                let grant = wallet.approve(&preview).unwrap();
                let response = client.deliver_once_authorized(&retained, &grant).unwrap();
                assert!(matches!(
                    response.status,
                    ResponseStatus::Observed | ResponseStatus::Unknown
                ));
                let end = deadline();
                loop {
                    if matches!(client.contact_payment(Command::Contact{root_hex:root_hex.clone()}),Ok(Response::Contact{contact}) if contact.root_hex==root_hex)
                    {
                        break;
                    }
                    assert!(Instant::now() < end, "original contact lookup expired");
                    thread::sleep(Duration::from_millis(250));
                }
            }
        }
        let quote = usable_quote(&client, intended.accounts[0].trust.receive_root);
        if let Some((bundle, commitment, generation)) = recipient_preflight {
            assert_eq!(quote.legs.len(), 1);
            assert_eq!(
                quote.legs[0].payment.root_hex,
                hex::encode(intended.accounts[0].trust.receive_root)
            );
            assert_eq!(quote.legs[0].bundle_id_hex, hex::encode(bundle));
            assert_eq!(quote.legs[0].policy_commitment_hex, hex::encode(commitment));
            assert_eq!(quote.legs[0].bundle_generation, generation);
        }
        assert_eq!(quote.fee, 1);
        assert!(quote.valid_until > 112);
        assert!(u128::from(5 + quote.fee) <= eligible_inputs.unwrap().1);
        assert_eq!(quote.legs[0].payment.amount, 5);
        assert_eq!(
            quote.genesis_hex,
            hex::encode(intended.accounts[0].expected.genesis)
        );
        if reopen {
            // Exact test-only hold after a genuine durable reservation, before
            // dispatching any proof. Preserve it for A4; do not Continue it.
            let command = original_command();
            let reserved = crate::pndr_owner_backend::test_hold_confirmed(command);
            let actual_workflow_reply = if crate::wallet_w06_w10_s06_native::is_review_followup() {
                Some(
                    crate::runtime_client::test_drop_contact_reply_after_workflow(hex::encode(
                        command,
                    ))
                    .unwrap(),
                )
            } else {
                None
            };
            if is_s06() && actual_workflow_reply.is_none() {
                crate::runtime_client::test_drop_contact_reply_after_reservation(
                    hex::encode(command),
                    reserved.clone(),
                )
                .unwrap();
            }
            if crate::wallet_w06_w10_s06_native::r2_route().is_some() {
                assert!(
                    deadline().saturating_duration_since(Instant::now())
                        >= Duration::from_secs(if crate::wallet_w06_w10_s06_native::is_r5() {
                            3000
                        } else if finite_carrier_selected() {
                            2700
                        } else if crate::wallet_w06_w10_s06_native::is_review_followup() {
                            5400
                        } else {
                            4200
                        }),
                    "full preparation/payment/protection/cold tail must fit before original admission"
                );
                save(
                    &root().join("c/original-creation-boundary.json"),
                    &json!({"schema":if crate::wallet_w06_w10_s06_native::is_review_followup() {"cec-wallet-s06-r3-original-creation-boundary-v1"} else {"cec-wallet-s06-r2-original-creation-boundary-v1"},"stage":"before-retain-original-confirm","command_id":hex::encode(command),"replacement_permission_closed":true}),
                );
            }
            let retained = client
                .retain_contact_confirmation(hex::encode(command), quote.clone())
                .unwrap();
            let request_path = client.request_file(&retained).unwrap();
            let receipt_path = client.receipt_file(&retained).unwrap();
            let preview = wallet.preview_command(retained.command()).unwrap();
            let grant = wallet.approve(&preview).unwrap();
            let response = client.deliver_once_authorized(&retained, &grant).unwrap();
            if let Some(actual) = &actual_workflow_reply {
                let actual = actual.lock().unwrap();
                if let Some(actual) = actual.as_ref() {
                    // Preserve refusals/unavailability too, before any success
                    // assertion or deliberate workflow-reply mask claim.
                    save(
                        &root().join("c/initial-confirm-actual-response.json"),
                        actual,
                    );
                }
            }
            if is_s06() {
                assert!(matches!(response.status, ResponseStatus::Unknown));
                assert!(client.test_original_receipt_is_unknown(&retained).unwrap());
            } else {
                assert!(matches!(
                    response.status,
                    ResponseStatus::Accepted | ResponseStatus::Deferred | ResponseStatus::Unknown
                ));
            }
            if let Some(actual) = &actual_workflow_reply {
                let actual = actual.lock().unwrap();
                let actual = actual
                    .as_ref()
                    .expect("actual owning workflow response recorded before mask");
                assert!(
                    matches!(
                        actual.status,
                        ResponseStatus::Accepted | ResponseStatus::Unknown
                    ),
                    "an actual refusal/deferred result is retained, never disguised as reply loss"
                );
                if matches!(actual.status, ResponseStatus::Accepted) {
                    assert_eq!(
                        actual.command_id.as_deref(),
                        Some(hex::encode(command).as_str())
                    );
                }
                // An actual transport-UNKNOWN can precede the owner's durable
                // workflow response. Authenticate its exact owning stage now;
                // UNKNOWN or a bare ACK alone never establishes that stage.
                let query = client.query_original(&retained).unwrap();
                assert!(matches!(query.status, ResponseStatus::Observed));
                if finite_carrier_selected() {
                    // Confirm is admitted under ordinary recovered Start.
                    // Recovered-operation review is intentionally available only
                    // after a fresh observation-only Start, never in this actor.
                    // Authenticate this actor's exact typed original query now;
                    // the next process still acquires the native review.
                    assert!(
                        client.validate_original_contact_attempt(&retained).unwrap()
                            == Command::Confirm {
                                command_id: hex::encode(command),
                                quote: quote.clone()
                            }
                    );
                    assert!(query.contact_payment.as_ref().is_some_and(|payment| {
                        payment.valid_for(
                            &client.validate_original_contact_attempt(&retained).unwrap(),
                        )
                    }));
                    let Some(crate::pndr_api::Response::Operation { operation }) =
                        query.contact_payment.as_ref()
                    else {
                        panic!("exact original owning query required after UNKNOWN");
                    };
                    assert_eq!(
                        operation.command_id.as_deref(),
                        Some(hex::encode(command).as_str())
                    );
                    assert!(matches!(
                        operation.financial,
                        crate::pndr_api::FinancialState::IntentRetained
                            | crate::pndr_api::FinancialState::Preparing
                    ));
                    assert!(operation.transaction_id_hex.is_none());
                    save(
                        &root().join("c/initial-confirm-owning-stage.json"),
                        &json!({
                        "actual_status":actual.status,"workflow_reply_masked":matches!(actual.status, ResponseStatus::Accepted),
                        "actual_transport_unknown":matches!(actual.status, ResponseStatus::Unknown),
                        "query_status":query.status,"query_operation":operation,
                        "fresh_observation_review_required":true,"exact_request_sha256":retained.request_sha256_hex()}),
                    );
                } else {
                    let review = wallet
                        .review_original_contact_payment(&client, &retained)
                        .unwrap();
                    let view = wallet.recovered_operation_view(&review).unwrap();
                    assert!(view.inventory_complete && view.one_original_only);
                    assert!(matches!(
                    view.next_effect,
                    crate::native_session_operation_review::RecoveredOperationEffect::FirstProof
                ));
                    assert!(matches!(
                        view.financial,
                        crate::pndr_api::FinancialState::IntentRetained
                            | crate::pndr_api::FinancialState::Preparing
                    ));
                    assert!(view.transaction.is_none());
                    assert_eq!(view.fee, "1");
                    assert_eq!(view.payments.len(), 1);
                    assert_eq!(view.payments[0].amount, "5");
                    assert_eq!(
                        view.payments[0].recipient_root,
                        quote.legs[0].payment.root_hex
                    );
                    save(
                        &root().join("c/initial-confirm-owning-stage.json"),
                        &json!({
                    "actual_status":actual.status,"workflow_reply_masked":matches!(actual.status, ResponseStatus::Accepted),
                    "actual_transport_unknown":matches!(actual.status, ResponseStatus::Unknown),
                    "query_status":query.status,"view":view,
                    "exact_request_sha256":retained.request_sha256_hex()}),
                    );
                }
            }
            let reservation_deadline = deadline().min(Instant::now() + Duration::from_secs(120));
            while actual_workflow_reply.is_none() && !reserved.load(Ordering::Acquire) {
                assert!(
                    Instant::now() < reservation_deadline,
                    "real durable reservation did not reach held preproof boundary"
                );
                thread::sleep(Duration::from_millis(20));
            }
            if is_s06() && actual_workflow_reply.is_none() {
                save(
                    &root().join("c/external-input.json"),
                    &external_input_data(command, &client_path),
                );
            }
            let original_request = fs::read(&request_path).unwrap();
            let original_receipt = fs::read(&receipt_path).unwrap();
            let report = wallet.close().unwrap().unwrap();
            base::healthy(&report);
            assert_eq!(report.proof_jobs_started, 0);
            assert_eq!(report.network_jobs_started, 0);
            if actual_workflow_reply.is_some() {
                save(
                    &root().join("c/confirm-workflow-held.json"),
                    &json!({
                    "command_id":hex::encode(command),"confirm_calls":1,"preparation_continue_calls":0,
                    "actual_reply_recorded_before_mask":true,"attempted_unknown_receipt":true,
                    "real_reservation_held":reserved.load(Ordering::Acquire),"healthy_closed":true,"runtime":report}),
                );
            }
            assert_eq!(fs::read(&request_path).unwrap(), original_request);
            assert_eq!(fs::read(&receipt_path).unwrap(), original_receipt);
        } else {
            let report = wallet.close().unwrap().unwrap();
            base::healthy(&report);
        }
        drop(client);
    }

    // Acquire progress explicitly only after the financial owner has stopped.
    // A pure render reads this retained result without network acquisition.
    let (mut progress_catalog, progress_session) = NativeCatalog::begin_opening()
        .open_staged_catalog(&staged, credential(&secret), endpoints())
        .unwrap();
    let progress_session = progress_catalog
        .refresh_staged_progress(
            &mut staged,
            &progress_session,
            if reopen { [0xbe; 32] } else { [0xbd; 32] },
            credential(&secret),
        )
        .unwrap();
    let progress = staged.progress().unwrap();
    assert!(progress.current_catalog_established);
    assert!(matches!(
        progress.rows[0].recovery.stage,
        crate::native_restore_staging::RestoreRecoveryStage::SelectionRetained
    ));
    assert_eq!(progress.rows[0].recovery.last_verified_height, Some(2));
    assert_eq!(
        progress.rows[0].recovery.retained_writer_generation,
        writer_generation
    );
    assert_eq!(
        progress.rows[1].recovery.gap,
        Some(crate::native_restore_staging::RestoreAccountGap::MissingFactor)
    );
    assert!(matches!(
        progress.exposure,
        crate::native_restore_staging::ExposureState::UserDeclaredPossible
    ));
    drop(progress_catalog);
    let (native_note_count, native_amount) = eligible_inputs.unwrap();
    let evidence = json!({"fence_sha256":hex::encode(Sha256::digest(first_fence.as_ref().unwrap())),
        "writer_generation":writer_generation.unwrap(),"native_note_count":native_note_count,"native_amount":native_amount,"history_height":2,"quote_amount":5,"quote_fee":1,
        "healthy_closed":true,"new_payments":0,"new_monetary_transactions":0,"new_proofs":0,"retained_pending_confirm":if reopen {1}else{0},"stage_operation":STAGE_OPERATION,"owner_operation":OWNER_OPERATION,
        "catalog_epoch":catalog_epoch,"latest_generation":latest.generation,
        "captured_generation":intended.catalog.generation,"covered":1,"missing_factor_siblings":1,
        "overall_partial":true,"exposure_declared":true});
    save(
        &root().join(if reopen {
            "c/s05b-result"
        } else {
            "c/s05b-opening-0"
        }),
        &evidence,
    );
}
