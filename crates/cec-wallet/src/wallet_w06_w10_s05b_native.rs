//! Fresh S05B original-factor fixture, independently signed current history and
//! exact source-denied recovery process. This fixture creates no new payments.
use crate::{
    pndr_api::{Command, PaymentLeg, Quote, Response},
    pndr_owner_runtime::{OwnerRuntimeConfig, PinnedFile},
    pndr_owner_setup::CreateWallet,
    pndr_recovery_kit::{KitTrust, TransportMode},
    protected_setup::{Credential, ProtectedSetup, Protection, SelectedOwner},
    runtime_client::RuntimeClient,
    wallet_accounts::{AccountBinding, AccountContext},
    wallet_w04_w05_s01b_native::{self as base, NativeFixture, ServiceProcess},
};
use cec_core::{Id, cj, pndr_wallet_gui_s11_binding as s11, pndr_wallet_s05b_binding as binding};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    os::unix::{fs::OpenOptionsExt, process::CommandExt},
    path::{Path, PathBuf},
    process::{Command as ProcessCommand, Stdio},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

pub(crate) const ROLES_SCHEMA: &str = "cec-wallet-w06-w10-s05b-artifacts-v1";
pub(crate) const SLOT: [u8; 16] = [0x5b; 16];
pub(crate) fn root() -> &'static Path {
    Path::new(if is_gui_s11() {
        s11::RUN_ROOT
    } else if let Some(route) = crate::wallet_w06_w10_s06_native::r2_route() {
        route.root
    } else if is_s06() {
        cec_core::pndr_wallet_w06_s06_binding::RUN_ROOT
    } else {
        binding::RUN_ROOT
    })
}
pub(crate) fn is_gui_s11() -> bool {
    std::env::var("CEC_WALLET_GUI_S11_FIXTURE").as_deref() == Ok("1")
}
pub(crate) fn is_s06() -> bool {
    crate::wallet_w06_w10_s06_native::selected()
}
pub(crate) fn selected_roles_schema() -> &'static str {
    if is_gui_s11() {
        gui_s11::ROLES_SCHEMA
    } else if crate::wallet_w06_w10_s06_native::is_r5() {
        crate::wallet_w06_w10_s06_native::R5_ROLES_SCHEMA
    } else if crate::wallet_w06_w10_s06_native::is_r4() {
        crate::wallet_w06_w10_s06_native::R4_ROLES_SCHEMA
    } else if crate::wallet_w06_w10_s06_native::is_r3() {
        crate::wallet_w06_w10_s06_native::R3_ROLES_SCHEMA
    } else if crate::wallet_w06_w10_s06_native::r2_route().is_some() {
        crate::wallet_w06_w10_s06_native::R2_ROLES_SCHEMA
    } else if is_s06() {
        crate::wallet_w06_w10_s06_native::ROLES_SCHEMA
    } else {
        ROLES_SCHEMA
    }
}
pub(crate) fn restored_owner_root() -> &'static str {
    if is_gui_s11() {
        s11::RESTORED_OWNER_ROOT
    } else if let Some(route) = crate::wallet_w06_w10_s06_native::r2_route() {
        route.restored
    } else if is_s06() {
        cec_core::pndr_wallet_w06_s06_binding::RESTORED_OWNER_ROOT
    } else {
        binding::RESTORED_OWNER_ROOT
    }
}
fn owner_root() -> &'static str {
    if is_gui_s11() {
        s11::OWNER_ROOT
    } else if let Some(route) = crate::wallet_w06_w10_s06_native::r2_route() {
        route.owner
    } else if is_s06() {
        cec_core::pndr_wallet_w06_s06_binding::OWNER_ROOT
    } else {
        binding::OWNER_ROOT
    }
}
fn authorization_schema() -> &'static str {
    if is_gui_s11() {
        s11::AUTHORIZATION_SCHEMA
    } else if let Some(route) = crate::wallet_w06_w10_s06_native::r2_route() {
        route.authorization
    } else if is_s06() {
        cec_core::pndr_wallet_w06_s06_binding::AUTHORIZATION_SCHEMA
    } else {
        binding::AUTHORIZATION_SCHEMA
    }
}
fn verify_binding(value: &serde_json::Value) -> cec_core::Result<binding::Binding> {
    if is_gui_s11() {
        s11::verify(value)
    } else if crate::wallet_w06_w10_s06_native::r2_route().is_some() {
        cec_core::pndr_wallet_w06_s06_r2_binding::verify(value)
    } else if is_s06() {
        cec_core::pndr_wallet_w06_s06_binding::verify(value)
    } else {
        binding::verify(value)
    }
}
pub(crate) fn credential(password: &[u8]) -> Credential<'_> {
    Credential::Password {
        slot: SLOT,
        password,
    }
}
pub(crate) fn password(device: &str) -> Zeroizing<Vec<u8>> {
    assert!(matches!(device, "a" | "b" | "c"));
    let bytes = Zeroizing::new(
        crate::secret_store::read_private(&Path::new("/inputs").join(device), 32).unwrap(),
    );
    assert_eq!(bytes.len(), 32);
    bytes
}
pub(crate) fn deadline() -> Instant {
    if is_s06() {
        return Instant::now() + crate::wallet_w06_w10_s06_native::remaining();
    }
    let raw: u64 = std::env::var("CEC_W06_W10_S05B_DEADLINE_NS")
        .unwrap()
        .parse()
        .unwrap();
    let mut current = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    assert_eq!(
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut current) },
        0
    );
    let now = current.tv_sec as u64 * 1_000_000_000 + current.tv_nsec as u64;
    assert!(raw > now && raw - now <= 3600 * 1_000_000_000);
    Instant::now() + Duration::from_nanos(raw - now)
}
fn pin(path: PathBuf) -> PinnedFile {
    PinnedFile {
        sha256_hex: hex::encode(Sha256::digest(fs::read(&path).unwrap())),
        path,
    }
}

pub(crate) struct SourceServices {
    _coordinator: ServiceProcess,
    _history: Option<ServiceProcess>,
    _signed: Option<crate::wallet_w06_w10_s06_native::SignedChain>,
}
impl SourceServices {
    fn gui_s11_live(&mut self) -> bool {
        self._coordinator.is_live() && self._history.as_mut().unwrap().is_live()
    }

    fn stop_gui_s11(mut self) {
        use std::os::{fd::AsRawFd, unix::net::UnixStream};
        assert!(is_gui_s11() && self._signed.is_none());
        let socket = UnixStream::connect(root().join("p/c.sock")).unwrap();
        let mut credentials: libc::ucred = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of_val(&credentials) as libc::socklen_t;
        assert_eq!(
            unsafe {
                libc::getsockopt(
                    socket.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_PEERCRED,
                    (&mut credentials as *mut libc::ucred).cast(),
                    &mut len,
                )
            },
            0
        );
        drop(socket);
        self._coordinator.stop_peer(
            credentials.pid.try_into().unwrap(),
            Instant::now() + Duration::from_secs(30),
        );
        self._history
            .as_mut()
            .unwrap()
            .stop_child(Instant::now() + Duration::from_secs(30));
    }
}
pub(crate) struct Source {
    pub fixture: NativeFixture,
    pub vault: ProtectedSetup,
    pub account: AccountBinding,
    pub request: CreateWallet,
    pub selected: SelectedOwner,
    pub driver: Option<base::signed_fixture::Driver>,
}
impl Source {
    pub(crate) fn fresh() -> Self {
        Self::fresh_carried(None)
    }
    pub(crate) fn fresh_carried(
        mut carrier: Option<&mut crate::wallet_w06_w10_s06_native::BootstrapCarrier>,
    ) -> Self {
        assert!(std::env::var_os("CEC_W06_W10_S05B_RESUME_INITIALIZED").is_none());
        assert!(
            is_gui_s11() || is_s06() || std::env::var("CEC_W06_W10_S05B").as_deref() == Ok("1")
        );
        assert!(unsafe { libc::getpid() } <= 2);
        crate::protected_worker::require_tmpfs(Path::new("/")).unwrap();
        crate::protected_worker::require_tmpfs(root()).unwrap();
        assert!(!Path::new("/home").exists());
        if is_gui_s11() {
            assert!(cec_core::pndr_s28_grant::wallet_gui_s11_isolated_run_tree());
        } else {
            assert!(!Path::new("/run").exists());
        }
        if let Some(owner) = carrier.as_mut() {
            owner.funded = true;
        }
        let secret = password("a");
        let mut vault = ProtectedSetup::create(
            &root().join("a/vault"),
            base::random(),
            Protection::Password {
                slot: SLOT,
                password: &secret,
            },
            base::random(),
            base::random(),
            if is_gui_s11() {
                "Original protected wallet"
            } else {
                "S05B original master"
            },
        )
        .unwrap();
        let (fixture, driver) = if let Some(carrier) = carrier.as_mut() {
            (
                NativeFixture::build_w06_s06_carried(
                    base::selected_roles(selected_roles_schema()),
                    vault.public_owner().unwrap(),
                    &mut carrier.driver,
                ),
                None,
            )
        } else if is_s06() {
            let (fixture, driver) = NativeFixture::build_w06_s06(
                base::selected_roles(selected_roles_schema()),
                vault.public_owner().unwrap(),
            );
            (fixture, Some(driver))
        } else if is_gui_s11() {
            (
                NativeFixture::build_gui_s11(
                    base::selected_roles(selected_roles_schema()),
                    vault.public_owner().unwrap(),
                ),
                None,
            )
        } else {
            (
                NativeFixture::build_s05b(
                    base::selected_roles(selected_roles_schema()),
                    vault.public_owner().unwrap(),
                ),
                None,
            )
        };
        assert_eq!(
            fixture
                .genesis
                .ledger()
                .staking()
                .unwrap()
                .config()
                .epoch_blocks(),
            5
        );
        assert_eq!(
            cec_core::pndr_s28_capacity::DposS06Local::BLOCK_INTERVAL_MS,
            12000
        );
        let env = fixture.environment();
        let context = fixture.genesis.ledger().context();
        let account = AccountBinding {
            context: AccountContext::from_setup(&env),
            backend: cec_wallet_catalog::BackendReference {
                opaque_id: base::random(),
                version: 1,
                genesis: fixture.genesis.ledger().genesis_hash(),
                configuration: context.config,
                profile: context.profile,
            },
        };
        let request = CreateWallet {
            command_id: [0x5b; 16],
            directory: PathBuf::from(owner_root()),
            transport: TransportMode::Off,
        };
        vault
            .initialize(credential(&secret), &account, &request, &env)
            .unwrap();
        let selected = vault
            .enroll(credential(&secret), &account, &request, &env)
            .unwrap();
        Self {
            fixture,
            vault,
            account,
            request,
            selected,
            driver,
        }
    }
    /// Reopen exactly the stopped pre-capture source; no setup/protect/enroll
    /// or replacement financial/root identity is available on this route.
    pub(crate) fn resume_capture() -> Self {
        assert_eq!(
            std::env::var("CEC_W06_W10_S05B_RESUME_CAPTURE").as_deref(),
            Ok("1")
        );
        assert!(
            is_gui_s11() || is_s06() || std::env::var("CEC_W06_W10_S05B").as_deref() == Ok("1")
        );
        assert!(unsafe { libc::getpid() } <= 2);
        crate::protected_worker::require_tmpfs(Path::new("/")).unwrap();
        crate::protected_worker::require_tmpfs(root()).unwrap();
        assert!(!root().join("recovery/full-wallet.cec").exists());
        assert!(!root().join("recovery/expectations").exists());
        if is_gui_s11() {
            assert!(cec_core::pndr_s28_grant::wallet_gui_s11_isolated_run_tree());
            assert!(!root().join("trust/expectations").exists());
            assert!(!root().join("witness/fixture-ready.json").exists());
        }
        assert!(fs::read_dir(root().join("c")).unwrap().next().is_none());
        let fixture = recovered_fixture();
        let secret = password("a");
        let directory = root().join("a/vault");
        let id = cec_abci::local_custody::read_marker(&directory)
            .unwrap()
            .unwrap();
        let vault = ProtectedSetup::open(&directory, id, credential(&secret)).unwrap();
        let request = CreateWallet {
            command_id: [0x5b; 16],
            directory: PathBuf::from(owner_root()),
            transport: TransportMode::Off,
        };
        let account = vault
            .verifier_diagnostic_account_binding(&fixture.environment())
            .unwrap();
        let selected = if is_gui_s11() {
            // The original protection context was retained before the failed
            // bootstrap. The saved-kit recovery route starts after this phase.
            vault.selected_owner(
                credential(&secret),
                &account,
                &request,
                &fixture.environment(),
            )
        } else {
            vault.recovery_custody(
                credential(&secret),
                &account,
                &request,
                &fixture.environment(),
            )
        }
        .unwrap();
        Self {
            fixture,
            vault,
            account,
            request,
            selected,
            driver: None,
        }
    }
    pub(crate) fn services(&mut self) -> SourceServices {
        self.services_carried(None)
    }
    pub(crate) fn services_carried(
        &mut self,
        carrier: Option<&mut crate::wallet_w06_w10_s06_native::BootstrapCarrier>,
    ) -> SourceServices {
        // The carrier already owns the driver before starting any fallible service.
        let carried = carrier.is_some();
        if let Some(carrier) = carrier {
            carrier.start_services(&self.fixture);
        }
        if std::env::var("CEC_W06_W10_S05B_RESUME_CAPTURE").as_deref() == Ok("1") {
            use std::os::unix::fs::{FileTypeExt, MetadataExt};
            let socket = root().join("p/c.sock");
            if let Ok(before) = fs::symlink_metadata(&socket) {
                assert!(before.file_type().is_socket());
                assert_eq!(before.uid(), unsafe { libc::geteuid() });
                assert_eq!(before.mode() & 0o7777, 0o600);
                let error = std::os::unix::net::UnixStream::connect(&socket)
                    .expect_err("live original coordinator cannot be replaced");
                assert_eq!(error.kind(), std::io::ErrorKind::ConnectionRefused);
                let after = fs::symlink_metadata(&socket).unwrap();
                assert_eq!((before.dev(), before.ino()), (after.dev(), after.ino()));
                fs::remove_file(&socket).unwrap();
            }
        }
        let coordinator = self.fixture.services(&self.selected);
        let (history, signed) = if carried {
            (None, None)
        } else if is_s06() {
            (
                None,
                Some(crate::wallet_w06_w10_s06_native::SignedChain::start(
                    &self.fixture,
                    self.driver.take().unwrap(),
                )),
            )
        } else {
            (Some(self.fixture.history_service(&self.selected)), None)
        };
        SourceServices {
            _coordinator: coordinator,
            _history: history,
            _signed: signed,
        }
    }
    /// Save the real independent original kit before any source-denied phase.
    pub(crate) fn protect(&self) -> KitTrust {
        let protection = self
            .selected
            .protect(
                &self.request,
                &self.fixture.environment(),
                self.fixture.settings(&self.selected),
                self.fixture.history_trust.clone(),
            )
            .unwrap();
        let saved = self.selected.directory().join("saved");
        base::directory(&saved);
        self.selected
            .save_recovery(
                &protection,
                &saved.join("original-kit.cec"),
                &saved.join("original-card.cec"),
            )
            .unwrap();
        protection.recovery_card()
    }
}

/// Public bootstrap only: this loader never opens a source vault or Catalog.
pub(crate) fn recovered_fixture() -> NativeFixture {
    let native = root().join("native");
    let authorization = fs::read(native.join("pndr-local-authorization.json")).unwrap();
    let permit = cj::parse(&authorization, 262144).unwrap();
    assert_eq!(permit["schema_version"], authorization_schema());
    let selected = verify_binding(&permit["pndr_binding"]).unwrap();
    let roles = base::selected_roles(selected_roles_schema());
    for (name, worker) in &selected.workers {
        assert_eq!(worker.path, roles[name].path);
        assert_eq!(hex::encode(worker.sha256), roles[name].sha256_hex);
    }
    for (name, field) in [
        ("helper", "observer_sha256_hex"),
        ("engine", "engine_sha256_hex"),
        ("engine_guard", "guard_sha256_hex"),
    ] {
        assert_eq!(permit["native_artifacts"][field], roles[name].sha256_hex);
    }
    let engine = native.join("public/engine-genesis.json");
    let profile = cec_abci::cli::NamProfileFiles::load(&native.join("profile")).unwrap();
    let id = |name| {
        hex::decode(permit[name].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap()
    };
    let genesis = cec_abci::genesis::ApplicationGenesis::load_dpos_s06_local(
        &roles["helper"].path,
        &engine,
        id("engine_genesis_sha256_hex"),
        id("config_hash_hex"),
        profile.artifacts(),
        profile.trust(),
        &authorization,
    )
    .unwrap();
    assert_eq!(
        genesis.ledger().staking().unwrap().config().epoch_blocks(),
        5
    );
    NativeFixture {
        certificates: std::cell::RefCell::new(None),
        run: root().to_owned(),
        genesis: std::sync::Arc::new(genesis),
        engine,
        history: native.join("public/blocks"),
        history_trust: native.join("history-trust"),
        roles,
    }
}

pub(crate) fn restored_config(
    fixture: &NativeFixture,
    owner: &crate::native_catalog::RecoveredMasterOwner,
    card: &KitTrust,
    socket: &Path,
) -> OwnerRuntimeConfig {
    serde_json::from_value(restored_config_value(fixture, owner, card, socket)).unwrap()
}

pub(crate) fn restored_config_value(
    fixture: &NativeFixture,
    owner: &crate::native_catalog::RecoveredMasterOwner,
    card: &KitTrust,
    socket: &Path,
) -> serde_json::Value {
    let report = owner.recovery_report().unwrap();
    let inputs = &report.original_inputs;
    let endpoint = root().join("p");
    // Placeholder private pins are overwritten by the owning public configure
    // adapter; this host never opens protected original factors.
    let private = |path: PathBuf| PinnedFile {
        path,
        sha256_hex: "00".repeat(32),
    };
    let recipients: BTreeMap<String, serde_json::Value> = BTreeMap::new();
    let services = json!({"archive_codec":"dpos_i5_local_v1","current_local_plan":null,
        "endpoint_root":endpoint,"enrollment":pin(endpoint.join("enrollment")),
        "receive_enrollment":private(inputs.join("enrollment")),
        "writer_context":private(report.writer_context.clone()),"original":private(inputs.join("original")),
        "recovery_backend":private(inputs.join("software-backend")),"clock":root().join("clock"),"recipients":recipients,
        "sender_key_cipher":private(inputs.join("change-key-cipher")),
        "discovery_original":private(inputs.join("receive-discovery")),"discovery_key_cipher":private(inputs.join("receive-key-cipher")),
        "archive_worker":fixture.roles["archive"].pin(),"archive_verifier":fixture.roles["verifier"].pin(),
        "envelope_worker":fixture.roles["envelope"].pin(),"provider_worker":fixture.roles["provider"].pin(),
        "current_discovery_worker":fixture.roles["current_discovery"].pin(),"required_until":card.required_until});
    let c = fixture.genesis.ledger().context();
    json!({"schema":crate::pndr_owner_runtime::SCHEMA,"owner_root":report.destination,
        "wallet_directory":report.indexed_wallet.parent().unwrap(),"keyring_directory":report.keyring,"socket":socket,
        "open_mode":"published","restored_indexed_directory":report.indexed_wallet,
        "expected":{"network_hex":hex::encode(c.network),"config_hex":hex::encode(c.config),"profile_hex":hex::encode(c.profile),
            "genesis_hex":hex::encode(fixture.genesis.ledger().genesis_hash())},
        "own_contact_root_hex":hex::encode(card.receive_root),"own_change_root_hex":hex::encode(card.change_root),
        "engine_genesis":pin(fixture.engine.clone()),"profile_directory":root().join("native/profile"),
        "history_helper":fixture.roles["helper"].pin(),"history_blocks":report.history_cache,"public_pages":report.public_pages,
        "contact_history_worker":fixture.roles["contact"].pin(),"seal_worker":fixture.roles["seal"].pin(),"escrow_worker":null,
        "services":services,"release":{"mode":"local","authorization":pin(root().join("native/pndr-local-authorization.json")),
        "api_address":"127.0.0.1:29300","maximum_response_bytes":65536,"timeout_ms":30000},"requests":null,
        "startup_timeout_seconds":300,"proof_timeout_seconds":300,"seal_timeout_ms":30000,"history_target":2})
}

pub(crate) fn usable_quote(client: &RuntimeClient, recipient: Id) -> Quote {
    let Response::Quote { quote } = client
        .contact_payment(Command::Quote {
            legs: vec![PaymentLeg {
                root_hex: hex::encode(recipient),
                asset_hex: hex::encode(cec_nam::note::NATIVE),
                amount: 5,
            }],
            fee: 1,
            memo: "S05B recovered owner quote".into(),
            request_id: None,
        })
        .unwrap()
    else {
        panic!("ordinary quote required")
    };
    assert!(quote.valid());
    quote
}

/// Spawn the fixed recovery peer while the original provider/history actors
/// remain alive. Every readable file is selected explicitly; A/B, source
/// credentials, source Catalogs, aliases and inherited descriptors are absent.
pub(crate) fn source_denied_peer(fixture: &NativeFixture, phase: &str) -> u32 {
    let r2 = crate::wallet_w06_w10_s06_native::r2_route().is_some();
    let mut attempt = 1u32;
    loop {
        let (pid, healthy) = source_denied_peer_attempt(fixture, phase, attempt);
        if healthy {
            return pid;
        }
        assert!(r2, "S05B source-denied recovery peer failed");
        // The finite parent keeps the original signer and services alive while
        // the controller diagnoses this exact child; no retry is automatic.
        let control = root().join("control");
        let event = control.join(format!("failed-{phase}-{attempt}.json"));
        let value = json!({"schema":"cec-wallet-s06-r2-child-failure-v1","phase":phase,"attempt":attempt,"child_pid":pid,"signer_retained":true,"replacement_forbidden":root().join("c/original-creation-boundary.json").exists()});
        base::save(&event, &value);
        let event_hash = hex::encode(Sha256::digest(fs::read(&event).unwrap()));
        let decision = control.join(format!("decision-{phase}-{attempt}.json"));
        while !decision.exists() {
            assert!(
                crate::wallet_w06_w10_s06_native::action_is_open(),
                "R2 action deadline expired while preserving failed child evidence"
            );
            std::thread::sleep(Duration::from_millis(200));
        }
        let raw = crate::secret_store::read_private(&decision, 4096).unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(parsed["event_sha256"], event_hash);
        assert_eq!(parsed["phase"], phase);
        assert_eq!(parsed["attempt"], attempt);
        assert_eq!(parsed["schema"], "cec-wallet-s06-r2-child-decision-v1");
        assert!(parsed["diagnosis"].as_str().is_some_and(|s| !s.is_empty()));
        match parsed["action"].as_str() {
            Some("retry") => {
                if crate::wallet_w06_w10_s06_native::is_r4()
                    || crate::wallet_w06_w10_s06_native::is_r5()
                {
                    assert!(
                        matches!(
                            phase,
                            "observe" | "continue" | "terminal" | "inspect-original"
                        ),
                        "uncertain technical/Confirm/hold stage cannot blindly replay"
                    );
                    assert!(
                        root().join("c/original-creation-boundary.json").is_file(),
                        "exact original required"
                    );
                }
                attempt = attempt.checked_add(1).unwrap();
            }
            Some("stop") => panic!("R2 controller stopped after diagnosed child failure"),
            _ => panic!("R2 exact child decision required"),
        }
    }
}
pub(crate) fn source_denied_peer_attempt(
    fixture: &NativeFixture,
    phase: &str,
    attempt: u32,
) -> (u32, bool) {
    assert!(matches!(
        phase,
        "outage"
            | "recover"
            | "cold"
            | "pending"
            | "observe"
            | "continue"
            | "terminal"
            | "inspect-original"
            | "hold-original"
            | "accounting"
    ));
    let external = matches!(phase, "observe" | "continue" | "terminal");
    assert!(!external || is_s06());
    let executable = if external {
        fixture.roles["external_test"].path.clone()
    } else {
        std::env::current_exe().unwrap()
    };
    let roles_path = PathBuf::from(std::env::var_os("CEC_S01B_ROLES").unwrap());
    let mut files: BTreeMap<PathBuf, PathBuf> = BTreeMap::new();
    for role in fixture.roles.values() {
        files.insert(role.path.clone(), role.path.clone());
    }
    for path in ["/usr/bin/bwrap", "/bin/bash", "/usr/bin/ldd"] {
        files.insert(path.into(), path.into());
    }
    for path in [
        "native/public/engine-genesis.json",
        "native/pndr-local-authorization.json",
        "native/history-trust",
        "clock",
        "funding-origin",
        "p/enrollment",
        "p/original-recovery-kit",
        "p/own-receive-enrollment",
        "p/own-receive-original",
        "p/sender-original",
        "p/sa/config",
        "p/sb/config",
        "p/ra/config",
        "p/rb/config",
        "p/c.sock",
        "p/sa/m.sock",
        "p/sb/m.sock",
        "p/ra/m.sock",
        "p/rb/m.sock",
        "recovery/receive-bundle",
        "recovery/change-bundle",
        "recovery/expected-latest",
        "p/loss.sock",
    ] {
        files.insert(root().join(path), root().join(path));
    }
    if matches!(phase, "outage" | "recover") {
        files.insert(
            root().join("recovery/catalog-continuity.cec"),
            root().join("recovery/catalog-continuity.cec"),
        );
    }
    if phase == "outage" {
        for path in ["recovery/full-wallet.cec", "recovery/expectations"] {
            files.insert(root().join(path), root().join(path));
        }
    }
    // These node configuration hashes are part of the independent fresh permit.
    let permit = cj::parse(
        &fs::read(root().join("native/pndr-local-authorization.json")).unwrap(),
        262144,
    )
    .unwrap();
    assert_eq!(permit["schema_version"], authorization_schema());
    verify_binding(&permit["pndr_binding"]).unwrap();
    for node in permit["nodes"].as_array().unwrap() {
        let path = PathBuf::from(node["engine_config_path"].as_str().unwrap());
        assert!(path.starts_with(root().join("native/validators")));
        assert_eq!(
            pin(path.clone()).sha256_hex,
            node["engine_config_sha256_hex"]
        );
        files.insert(path.clone(), path);
    }
    let mut command = ProcessCommand::new("/usr/bin/bwrap");
    command.args([
        "--unshare-user",
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
        "--die-with-parent",
        "--new-session",
        "--cap-drop",
        "ALL",
        "--clearenv",
        "--tmpfs",
        "/",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--tmpfs",
        "/tmp",
    ]);
    let mut parents = std::collections::BTreeSet::new();
    for path in files.keys().chain(
        [
            root().join("c"),
            root().join("recovery"),
            root().join("native/profile"),
            root().join("native/public/blocks"),
            PathBuf::from("/inputs/s05b-roles.json"),
        ]
        .iter(),
    ) {
        parents.extend(
            path.ancestors()
                .skip(1)
                .filter(|parent| {
                    ![
                        Path::new("/"),
                        Path::new("/proc"),
                        Path::new("/dev"),
                        Path::new("/tmp"),
                    ]
                    .contains(parent)
                })
                .map(Path::to_owned),
        );
    }
    let mut parents: Vec<_> = parents.into_iter().collect();
    parents.sort_by_key(|path| path.components().count());
    for parent in parents {
        command.args(["--perms", "0700", "--dir"]).arg(&parent);
        if parent == root() {
            command.args(["--perms", "0700", "--tmpfs"]).arg(root());
        }
    }
    // These contain only exact ELF dependencies selected by the enclosing
    // empty-filesystem launcher, never the host library/source tree.
    for path in ["/usr/lib", "/lib", "/lib64"] {
        if Path::new(path).exists() {
            command.args(["--ro-bind", path, path]);
        }
    }
    for (destination, source) in files {
        command.arg("--ro-bind").arg(source).arg(destination);
    }
    for (source, destination) in [
        (
            root().join("public-retained/profile"),
            root().join("native/profile"),
        ),
        (
            root().join("public-retained/history"),
            root().join("native/public/blocks"),
        ),
        (roles_path, PathBuf::from("/inputs/s05b-roles.json")),
        (PathBuf::from("/inputs/c"), PathBuf::from("/inputs/c")),
    ] {
        command.arg("--ro-bind").arg(source).arg(destination);
    }
    if matches!(phase, "outage" | "recover") {
        command.args(["--ro-bind", "/inputs/companion", "/inputs/companion"]);
    }
    if phase == "outage" {
        command.args(["--ro-bind", "/inputs/package", "/inputs/package"]);
    }
    command
        .arg("--bind")
        .arg(root().join("c"))
        .arg(root().join("c"))
        .args(["--dir", "/dev/shm", "--tmpfs", "/dev/shm"]);
    for (name, value) in [
        ("HOME", "/tmp".to_owned()),
        ("TMPDIR", "/tmp".to_owned()),
        ("LANG", "C".to_owned()),
        ("LC_ALL", "C".to_owned()),
        ("RAYON_NUM_THREADS", "4".to_owned()),
        ("CEC_S01B_ROLES", "/inputs/s05b-roles.json".to_owned()),
        ("CEC_W06_W10_S05B", "1".to_owned()),
        ("CEC_W06_W10_S05B_RECOVERY_PEER", "1".to_owned()),
        (
            "CEC_W06_W10_S05B_DEADLINE_NS",
            std::env::var(if is_s06() {
                "CEC_W06_W10_S06_DEADLINE_NS"
            } else {
                "CEC_W06_W10_S05B_DEADLINE_NS"
            })
            .unwrap(),
        ),
    ] {
        command.args(["--setenv", name, &value]);
    }
    if is_s06() {
        command.args([
            "--setenv",
            "CEC_W06_W10_S06",
            "1",
            "--setenv",
            "CEC_W06_W10_S06_PHASE",
            phase,
            "--setenv",
            "CEC_W06_W10_S06_DEADLINE_NS",
            &std::env::var("CEC_W06_W10_S06_DEADLINE_NS").unwrap(),
        ]);
    }
    if crate::wallet_w06_w10_s06_native::is_r5() {
        command.args(["--setenv", "CEC_W06_W10_S06_R5", "1"]);
    } else if crate::wallet_w06_w10_s06_native::is_r4() {
        command.args(["--setenv", "CEC_W06_W10_S06_R4", "1"]);
    }
    if std::env::var("CEC_W06_W10_S06_R3").as_deref() == Ok("1") {
        command.args(["--setenv", "CEC_W06_W10_S06_R3", "1"]);
    }
    if let Ok(attempt) = std::env::var("CEC_W06_W10_S06_R2_ATTEMPT") {
        command.args(["--setenv", "CEC_W06_W10_S06_R2_ATTEMPT", &attempt]);
        command.args([
            "--setenv",
            "CEC_W06_W10_S06_R2_CLEANUP_DEADLINE_NS",
            &std::env::var("CEC_W06_W10_S06_R2_CLEANUP_DEADLINE_NS").unwrap(),
        ]);
    }
    if crate::wallet_w06_w10_s06_native::r2_route().is_some() {
        command.args([
            "--setenv",
            "CEC_W06_W10_S06_R2_CHILD_ATTEMPT",
            &attempt.to_string(),
        ]);
    }
    command.args(["--setenv", "CEC_W06_W10_S05B_PHASE", phase]);
    command
        .args(["--remount-ro", "/", "--chdir"])
        .arg(root())
        .arg("--")
        .arg(executable)
        .args([
            "--exact",
            if external {
                "recovered_original_review_native"
            } else {
                "wallet_w06_w10_s05b_native::journey::source_denied_recovered_owner"
            },
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .stdin(Stdio::null());
    unsafe {
        command.pre_exec(|| {
            libc::umask(0o077);
            if libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, 4u32) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let tail = if crate::wallet_w06_w10_s06_native::r2_route().is_some() {
        format!("-{phase}-{attempt}")
    } else {
        format!("-{phase}")
    };
    let capture_root = if std::env::var_os("CEC_W06_W10_S06_R2_SUPPLEMENT_PHASE").is_some() {
        let capture = root()
            .join("control")
            .join(format!("supplement-{phase}-{attempt}"));
        crate::pndr_owner_setup::private_directory(&capture).unwrap();
        capture
    } else {
        root().to_path_buf()
    };
    let output_path = capture_root.join(format!("recovery-peer{tail}.stdout"));
    let error_path = capture_root.join(format!("recovery-peer{tail}.stderr"));
    let capture = |path: &Path| {
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .unwrap()
    };
    let mut child = command
        .stdout(capture(&output_path))
        .stderr(capture(&error_path))
        .spawn()
        .unwrap();
    let process_id = child.id();
    base::save(
        &capture_root.join(format!("recovery-peer{tail}.process")),
        &json!({"parent_namespace_pid":process_id,"phase":phase,"fresh_empty_filesystem":true}),
    );
    let end = deadline();
    while child.try_wait().unwrap().is_none() {
        if Instant::now() >= end && crate::wallet_w06_w10_s06_native::r2_route().is_none() {
            let _ = child.kill();
            let _ = child.wait();
            panic!("S05B recovery peer deadline expired");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let status = child.wait().unwrap();
    let output = crate::secret_store::read_private(&output_path, 1024 * 1024).unwrap_or_default();
    let healthy = status.success()
        && output
            .windows(b"1 passed; 0 failed".len())
            .any(|b| b == b"1 passed; 0 failed");
    (process_id, healthy)
}

pub(crate) fn require_source_denied() {
    assert_eq!(
        std::env::var("CEC_W06_W10_S05B_RECOVERY_PEER").as_deref(),
        Ok("1")
    );
    assert!(unsafe { libc::getpid() } <= 2);
    for source in ["a", "b", "w", "public-retained"] {
        assert!(!root().join(source).exists());
    }
    assert!(!Path::new("/inputs/a").exists() && !Path::new("/inputs/b").exists());
    assert!(!Path::new("/home").exists() && !Path::new("/run").exists());
    if std::env::var("CEC_W06_W10_S05B_PHASE").as_deref() != Ok("outage") {
        assert!(!root().join("recovery/full-wallet.cec").exists());
        assert!(!Path::new("/inputs/package").exists());
        assert!(!root().join("recovery/expectations").exists());
    }
    for entry in fs::read_dir("/proc/self/fd").unwrap() {
        if let Ok(target) = fs::read_link(entry.unwrap().path()) {
            for source in ["a", "b", "w"] {
                assert!(!target.starts_with(root().join(source)));
            }
        }
    }
}

#[path = "wallet_gui_s11_fixture.rs"]
pub(crate) mod gui_s11;
#[path = "wallet_w06_w10_s05b_journey.rs"]
pub(crate) mod journey;
