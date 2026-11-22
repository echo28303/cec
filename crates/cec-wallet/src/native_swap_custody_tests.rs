//! Linux native fixture for protected external custody and independent cold recovery.

use super::{
    ExternalSwapBackupReceipt, ExternalSwapCoverage, ExternalSwapOriginalSource,
    PreFundSwapExpectation, SavedExternalSwap, SavedNativeSwapOwner, SwapRecoveryGap,
    backup::CUT_AFTER_COMPANION_PUBLICATION, open_external_swap_backup,
    signer_integration_tests::prove_selected_signers, stage_external_swap_backup,
    with_test_swap_signers,
};
use crate::{
    Id, WalletError,
    native_network::{
        AccountRoute, InstalledNetwork, NativeNetwork, NetworkConfiguration, NetworkKind,
        ReleaseDefault,
    },
    native_restore_staging::{RestoreExpectations, RestoreOpening},
    native_session::{ExternalAddress, ExternalChain, LifecycleEvent, NativeWallet, Session},
    native_setup::{NativeSetup, ProtectionChoice, SetupIntent},
    native_swap_original::fixture::OriginalFixture,
    pndr_recovery_kit::ArchiveWorkerPin,
    protected_setup::{Credential, ImportedAccountApproval, ProtectedSetup, Protection},
    selected_spending,
    wallet_accounts::{AccountBinding, AccountContext},
    wallet_recovery_package::{
        OfflineChecker,
        portable::{MethodDescriptor, MethodMaterial, PortablePlan, random_package_id},
    },
};
use age::{secrecy::ExposeSecret, x25519::Identity};
use cec_disclosure::{
    account_view::{self as view, ImportExpectations, PinnedHelpers},
    bounded_worker::PinnedSealWorker,
};
use cec_swap_core::nam_terms::{NamContext, NativeContext};
use cec_wallet_catalog::{BackendReference, ImportedIdentity, ImportedOrigin, Receipt};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs::{self, File, OpenOptions},
    io::{ErrorKind, Write},
    os::unix::{
        fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

#[cfg(all(
    feature = "local-fault-tests",
    feature = "pndr-local-network-candidate"
))]
#[path = "native_swap_native_fixture_tests.rs"]
mod native_factor_fixture;
#[path = "../tests/support/saved_copy_fixture.rs"]
mod saved_copy_fixture;

const SOURCE_SLOT: [u8; 16] = [0x73; 16];
const PACKAGE_SLOT: [u8; 16] = [0x74; 16];
const RESTORE_ID: Id = [0x75; 32];
const RESTORE_ATTEMPT: Id = [0x76; 32];
const PARK_ATTEMPT: Id = [0x77; 32];
const RESTORE_SLOT: [u8; 16] = [0x78; 16];
const RESTORE_PASSWORD: &[u8] = b"S07 disposable isolated staged recovery";
const NETWORK_A: Id = [0x71; 32];
const NETWORK_B: Id = [0x72; 32];
const SOURCE_PROBES: &str = "CEC_S07_COLD_SOURCE_PROBES";
const CHILD_LIMIT: Duration = Duration::from_secs(120);
const CRYPTO_SHA256: &str = "f848116a02e26c2f2862e3a3e9b95d25f1e75b5d9d9c289724c385234d8698c9";
const SCOPES_SHA256: &str = "35a7ad289a46d813b1ac43db55ec7486f9290166f42309f3eec48f25a119fc46";
const ND1_SHA256: &str = "366e24a71f32542f3a5b3a2e2864877a2f8ba24f644bae094d45b7b3b7b81a4c";
const ESCROW_CODE: &[u8] = &[0x60, 0x00, 0x60, 0x00, 0xfd];

fn evm_chain() -> ExternalChain {
    ExternalChain::EvmLocal {
        identity: cec_swap_base::native_eth::Identity {
            chain: cec_swap_base::native_eth::LOCAL_CHAIN,
            genesis: [0x81; 32],
            escrow: [0x82; 20],
            escrow_code_hash: cec_swap_base::code_hash(ESCROW_CODE),
            local_fixture: true,
        },
    }
}

fn random() -> Id {
    random_package_id().unwrap()
}

fn mkdir(path: &Path) {
    fs::DirBuilder::new().mode(0o700).create(path).unwrap();
}

fn output_file(path: &Path) -> File {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap()
}

fn private_write(path: &Path, bytes: &[u8]) {
    let mut file = output_file(path);
    file.write_all(bytes).unwrap();
    file.sync_all().unwrap();
    File::open(path.parent().unwrap())
        .unwrap()
        .sync_all()
        .unwrap();
}

fn account_context(id: Id) -> AccountContext {
    AccountContext {
        network: id,
        configuration: [id[0] + 2; 32],
        profile: [id[0] + 4; 32],
        genesis: [id[0] + 6; 32],
    }
}

fn network_configuration() -> NetworkConfiguration {
    NetworkConfiguration::new(
        vec![
            InstalledNetwork {
                id: NETWORK_A,
                label: "S07 local context A".into(),
                context: account_context(NETWORK_A),
                kind: NetworkKind::Testnet,
                enabled: true,
                release_qualified: true,
            },
            InstalledNetwork {
                id: NETWORK_B,
                label: "S07 local context B".into(),
                context: account_context(NETWORK_B),
                kind: NetworkKind::Testnet,
                enabled: true,
                release_qualified: true,
            },
        ],
        ReleaseDefault::PublicTestnet { testnet: NETWORK_A },
    )
    .unwrap()
}

fn route(custody: &ProtectedSetup, context: AccountContext) -> AccountRoute {
    AccountRoute::authenticate(
        custody,
        &AccountBinding {
            backend: BackendReference {
                opaque_id: context.network,
                version: 1,
                genesis: context.genesis,
                configuration: context.configuration,
                profile: context.profile,
            },
            context,
        },
    )
    .unwrap()
}

struct Fixture {
    root: PathBuf,
    source: PathBuf,
    setup: PathBuf,
    vault: Id,
    owner: Id,
    allocation: Option<Receipt>,
    password: Option<Zeroizing<Id>>,
    #[cfg(all(
        feature = "local-fault-tests",
        feature = "pndr-local-network-candidate"
    ))]
    native_factor: Option<native_factor_fixture::NativeFactorFixture>,
}

impl Fixture {
    fn private_root() -> PathBuf {
        let root = fs::canonicalize(std::env::temp_dir())
            .unwrap()
            .join(format!(
                "cec-w21-s07-{}-{}",
                std::process::id(),
                hex::encode(random())
            ));
        mkdir(&root);
        root
    }

    fn new() -> Self {
        let root = Self::private_root();
        let source = root.join("source-custody");
        let setup = root.join("source-setup");
        let password = Zeroizing::new(random());
        let credential = || Credential::Password {
            slot: SOURCE_SLOT,
            password: password.as_ref(),
        };
        let vault = random();
        let request = random();
        let intent = SetupIntent::create(
            random(),
            vault,
            request,
            NETWORK_A,
            &source,
            "S07 disposable Derived account",
            ProtectionChoice::Password { slot: SOURCE_SLOT },
        )
        .unwrap();
        let mut native_setup = NativeSetup::begin(&setup, intent).unwrap();
        let mut custody = native_setup
            .create_root(
                Protection::Password {
                    slot: SOURCE_SLOT,
                    password: password.as_ref(),
                },
                credential(),
            )
            .unwrap();
        let allocation = native_setup
            .allocate_initial(&mut custody, credential())
            .unwrap();
        assert!(custody.is_protected().unwrap());
        assert_eq!(allocation.command.request_id, request);
        let owner = native_setup.public_owner(&custody).unwrap();
        drop(custody);
        let (mut wallet, session) = NativeWallet::begin_open(&source, vault)
            .unwrap()
            .open_methods(credential())
            .unwrap();
        // Initialize protected records before obtaining any CURRENT-bound route.
        drop(
            wallet
                .open_personal_records(&session, credential())
                .unwrap(),
        );
        drop(wallet.open_copy_records(&session, credential()).unwrap());
        assert!(wallet.close().unwrap().is_none());
        Self {
            root,
            source,
            setup,
            vault,
            owner,
            allocation: Some(allocation),
            password: Some(password),
            #[cfg(all(
                feature = "local-fault-tests",
                feature = "pndr-local-network-candidate"
            ))]
            native_factor: None,
        }
    }

    fn for_recovery(helpers: &PinnedHelpers) -> Self {
        #[cfg(all(
            feature = "local-fault-tests",
            feature = "pndr-local-network-candidate"
        ))]
        if std::env::var("CEC_W21_S07_NATIVE_SOURCE").as_deref() == Ok("1") {
            let native = native_factor_fixture::NativeFactorFixture::prepare();
            let (mut wallet, session) = native.open_wallet();
            drop(
                wallet
                    .open_personal_records(&session, native.credential())
                    .unwrap(),
            );
            drop(
                wallet
                    .open_copy_records(&session, native.credential())
                    .unwrap(),
            );
            assert!(wallet.close().unwrap().is_none());
            return Self {
                root: Self::private_root(),
                source: native.source.clone(),
                setup: native.setup.clone(),
                vault: native.vault,
                owner: native.owner,
                allocation: None,
                password: None,
                native_factor: Some(native),
            };
        }
        let fixture = Self::new();
        fixture.install_full_wallet_factor(helpers);
        fixture
    }

    fn credential(&self) -> Credential<'_> {
        #[cfg(all(
            feature = "local-fault-tests",
            feature = "pndr-local-network-candidate"
        ))]
        if let Some(native) = &self.native_factor {
            return native.credential();
        }
        Credential::Password {
            slot: SOURCE_SLOT,
            password: self.password.as_ref().unwrap().as_ref(),
        }
    }

    fn context(&self) -> AccountContext {
        #[cfg(all(
            feature = "local-fault-tests",
            feature = "pndr-local-network-candidate"
        ))]
        if let Some(native) = &self.native_factor {
            return native.binding.context;
        }
        account_context(NETWORK_A)
    }

    fn open(&self) -> (NativeWallet, Session, NativeNetwork, AccountRoute) {
        let mut custody =
            ProtectedSetup::open(&self.source, self.vault, self.credential()).unwrap();
        let configuration = self.configuration();
        let mut network =
            NativeNetwork::open(&mut custody, self.credential(), configuration).unwrap();
        let selected = self.selected_route(&custody);
        drop(custody);
        let (wallet, session) = NativeWallet::begin_open(&self.source, self.vault)
            .unwrap()
            .open_methods(self.credential())
            .unwrap();
        network.attach_native(&wallet, &session).unwrap();
        (wallet, session, network, selected)
    }

    fn configuration(&self) -> NetworkConfiguration {
        if self.native_request().is_none() {
            return network_configuration();
        }
        let context = self.context();
        NetworkConfiguration::new(
            vec![InstalledNetwork {
                id: context.network,
                label: "S07 signed setup-only local network".into(),
                context,
                kind: NetworkKind::Testnet,
                enabled: true,
                release_qualified: true,
            }],
            ReleaseDefault::PublicTestnet {
                testnet: context.network,
            },
        )
        .unwrap()
    }

    fn selected_route(&self, custody: &ProtectedSetup) -> AccountRoute {
        #[cfg(all(
            feature = "local-fault-tests",
            feature = "pndr-local-network-candidate"
        ))]
        if let Some(native) = &self.native_factor {
            return AccountRoute::authenticate(custody, &native.binding).unwrap();
        }
        route(custody, self.context())
    }

    fn checker(&self) -> OfflineChecker {
        #[cfg(all(
            feature = "local-fault-tests",
            feature = "pndr-local-network-candidate"
        ))]
        if let Some(native) = &self.native_factor {
            return OfflineChecker {
                worker: ArchiveWorkerPin {
                    path: native.checker.worker.path.clone(),
                    sha256: native.checker.worker.sha256,
                },
                workspace: native.checker.workspace.clone(),
            };
        }
        offline_checker(&self.root)
    }

    fn native_request(&self) -> Option<&crate::pndr_owner_setup::CreateWallet> {
        #[cfg(all(
            feature = "local-fault-tests",
            feature = "pndr-local-network-candidate"
        ))]
        return self.native_factor.as_ref().map(|native| &native.request);
        #[cfg(not(all(
            feature = "local-fault-tests",
            feature = "pndr-local-network-candidate"
        )))]
        None
    }

    fn native_swap_context(&self) -> NativeContext {
        #[cfg(all(
            feature = "local-fault-tests",
            feature = "pndr-local-network-candidate"
        ))]
        if let Some(native) = &self.native_factor {
            return native.native.clone();
        }
        let context = self.context();
        NativeContext {
            nam: NamContext {
                bootstrap: [0x31; 32],
                genesis: context.genesis,
                proof: [0x32; 32],
                policy: [0x33; 32],
            },
            network: context.network,
            configuration: context.configuration,
            suite: 1,
            profile: context.profile,
            engine_genesis: [0x34; 32],
        }
    }

    fn lock_source(&self, mut wallet: NativeWallet) {
        let setup = NativeSetup::open(&self.setup).unwrap();
        setup.lifecycle_handle().lock();
        assert!(
            wallet
                .lifecycle_handle()
                .notify(LifecycleEvent::ManualLock)
                .unwrap()
        );
        assert!(setup.progress().is_err());
        assert!(wallet.finish_pending_cleanup().unwrap().is_none());
        assert!(wallet.close().unwrap().is_none());
    }

    /// The current FullWallet validator requires at least one genuine own or
    /// imported factor. Use the existing offline Viewing fixture and keep the
    /// real Derived allocation's financial coverage separate.
    fn install_full_wallet_factor(&self, helps: &PinnedHelpers) {
        let nd1 =
            PathBuf::from(std::env::var_os("CEC_S01_ND1_FIXTURE").expect("pinned ND1 fixture"));
        let worker = PinnedSealWorker::pin(&nd1, fixture_digest(ND1_SHA256))
            .ok()
            .expect("independently pinned ND1 fixture");
        let viewing = saved_copy_fixture::content(&worker);
        let mut custody =
            ProtectedSetup::open(&self.source, self.vault, self.credential()).unwrap();
        let recipient = custody.import_recipient(self.credential()).unwrap();
        let offered = view::preview(&viewing, &recipient).unwrap();
        let expected = ImportExpectations {
            owner: viewing.owner,
            context: viewing.context,
            content_digest: offered.content_digest,
        };
        let viewing_file = self.root.join("source-viewing.age");
        view::protect(&viewing, &recipient, &offered, helps)
            .unwrap()
            .save_new(&viewing_file)
            .unwrap();
        let approval = ImportedAccountApproval {
            request_id: random(),
            destination: custody.import_destination().unwrap(),
            recipient: selected_spending::recipient_digest(&recipient),
            identity: ImportedIdentity {
                owner: viewing.owner,
                network: viewing.context.network,
                configuration: viewing.context.configuration,
                profile: viewing.context.profile,
                genesis: viewing.context.genesis,
            },
            origin: ImportedOrigin::Viewing,
            authority_digest: expected.content_digest,
        };
        drop(
            custody
                .import_viewing_saved(
                    self.credential(),
                    &viewing_file,
                    &expected,
                    &approval,
                    &offline_checker(&self.root),
                    helps,
                )
                .unwrap(),
        );
    }

    fn capture_full_wallet(
        &self,
        wallet: &mut NativeWallet,
        session: &Session,
        helpers: &PinnedHelpers,
    ) -> FullWalletFixture {
        let mut records = wallet
            .open_copy_records(session, self.credential())
            .unwrap();
        let saved = self.root.join("full-wallet.cecrp");
        let plan = PortablePlan::new(
            random(),
            vec![MethodDescriptor::password(PACKAGE_SLOT).unwrap()],
        )
        .unwrap();
        let checker = self.checker();
        let action = wallet
            .prepare_composed_recovery(
                session,
                self.credential(),
                self.native_request(),
                plan.clone(),
                &saved,
                &checker,
                helpers,
            )
            .unwrap();
        let preview = action.recovery_preview().clone();
        let intended = action.intended_capture().clone();
        let copy = random();
        wallet
            .register_saved_copy(
                session,
                &mut records,
                &action,
                random(),
                copy,
                "S07 independent FullWallet copy",
            )
            .unwrap();
        let password = Zeroizing::new(random().to_vec());
        let digest = wallet
            .export_saved_copy_composed(
                session,
                &mut records,
                copy,
                action,
                self.credential(),
                self.native_request(),
                &checker,
                helpers,
                |_, _, check| {
                    check()?;
                    Ok(vec![MethodMaterial::Password {
                        slot: PACKAGE_SLOT,
                        password: password.clone(),
                    }])
                },
            )
            .unwrap();
        let raw = fs::read(&saved).unwrap();
        assert_eq!(digest, Id::from(Sha256::digest(&raw)));
        assert_eq!(
            fs::metadata(&saved).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let expectations =
            RestoreExpectations::new(plan, intended, preview, digest, raw.len() as u64).unwrap();
        let expected_file = self.root.join("independent-full-wallet-expectations");
        private_write(&expected_file, &expectations.encode().unwrap());
        let password_file = self.root.join("full-wallet-recovery-factor");
        private_write(&password_file, &password);
        FullWalletFixture {
            saved,
            expected_file,
            password_file,
            digest,
        }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!("S07 private fixture retained at {}", self.root.display());
        } else {
            fs::remove_dir_all(&self.root).unwrap();
        }
    }
}

struct FullWalletFixture {
    saved: PathBuf,
    expected_file: PathBuf,
    password_file: PathBuf,
    digest: Id,
}

fn fixture_digest(hex_digest: &str) -> Id {
    hex::decode(hex_digest).unwrap().try_into().unwrap()
}

fn full_wallet_helpers(crypto: &Path, scopes: &Path) -> PinnedHelpers {
    PinnedHelpers::pin(
        crypto,
        fixture_digest(CRYPTO_SHA256),
        scopes,
        fixture_digest(SCOPES_SHA256),
    )
    .unwrap()
}

fn offline_checker(workspace: &Path) -> OfflineChecker {
    if let Ok(pin) = fs::read_to_string("/input/archive-pin") {
        return OfflineChecker {
            worker: ArchiveWorkerPin {
                path: PathBuf::from("/runtime/archive"),
                sha256: fixture_digest(&pin),
            },
            workspace: workspace.to_owned(),
        };
    }
    // The catalog-only variant selects one real Viewing factor and no
    // financial factor. Its archive checker has no usable worker.
    OfflineChecker {
        worker: ArchiveWorkerPin {
            path: workspace.join("unused-archive-worker"),
            sha256: [0; 32],
        },
        workspace: workspace.to_owned(),
    }
}

fn full_wallet_factor(path: &Path) -> MethodMaterial {
    MethodMaterial::Password {
        slot: PACKAGE_SLOT,
        password: Zeroizing::new(fs::read(path).unwrap()),
    }
}

/// Run one ignored libtest child from an empty filesystem and private network.
/// Inputs map exact regular files to names under /input or /runtime. The only
/// writable host path visible to the child is its independently created output.
fn run_source_denied_child(
    root: &Path,
    child_name: &str,
    denied: &[&Path],
    inputs: &[(&Path, &str)],
    destination: &Path,
) {
    assert!(!denied.is_empty());
    let denied: Vec<PathBuf> = denied
        .iter()
        .map(|p| fs::canonicalize(p).unwrap())
        .collect();
    let destination = fs::canonicalize(destination).unwrap();
    assert!(destination.is_dir());
    assert!(
        denied
            .iter()
            .all(|p| !destination.starts_with(p) && !p.starts_with(&destination))
    );
    let executable = fs::canonicalize(std::env::current_exe().unwrap()).unwrap();
    let mut command = Command::new("/usr/bin/bwrap");
    let diagnostic = root.join(format!("cold-{}", hex::encode(random())));
    mkdir(&diagnostic);
    let stdout = diagnostic.join("stdout");
    command
        .env_clear()
        .stdin(Stdio::null())
        .stdout(output_file(&stdout))
        .stderr(output_file(&diagnostic.join("stderr")))
        .args([
            "--die-with-parent",
            "--new-session",
            "--unshare-all",
            "--cap-drop",
            "ALL",
            "--clearenv",
            "--tmpfs",
            "/",
            "--perms",
            "0700",
            "--dir",
            "/input",
            "--perms",
            "0700",
            "--dir",
            "/runtime",
            "--perms",
            "0700",
            "--tmpfs",
            "/scratch",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--setenv",
            SOURCE_PROBES,
        ])
        .arg(serde_json::to_string(&denied).unwrap())
        .arg("--ro-bind")
        .arg(&executable)
        .arg("/runtime/test");
    let mut libraries = runtime_dependencies(&executable);
    let mut targets = BTreeSet::from([Path::new("/runtime/test")]);
    for (source, mounted) in inputs {
        let source = fs::canonicalize(source).unwrap();
        let target = Path::new(mounted);
        let metadata = fs::metadata(&source).unwrap();
        assert!(metadata.is_file());
        assert!(denied.iter().all(|p| !source.starts_with(p)));
        assert!(matches!(
            target.parent().and_then(|path| path.to_str()),
            Some("/input" | "/runtime")
        ));
        assert!(targets.insert(target));
        if metadata.permissions().mode() & 0o111 != 0 {
            assert_eq!(target.parent(), Some(Path::new("/runtime")));
            libraries.extend(runtime_dependencies(&source));
        }
        command.arg("--ro-bind").arg(source).arg(target);
    }
    if targets.contains(Path::new("/runtime/archive")) {
        for program in ["/usr/bin/bwrap", "/usr/bin/ldd", "/bin/bash"] {
            let path = Path::new(program);
            if program != "/usr/bin/ldd" {
                libraries.extend(runtime_dependencies(path));
            }
            command
                .arg("--ro-bind")
                .arg(fs::canonicalize(path).unwrap())
                .arg(path);
        }
        command.args(["--tmpfs", "/tmp", "--tmpfs", "/dev/shm"]);
    }
    for library in libraries {
        command
            .arg("--ro-bind")
            .arg(fs::canonicalize(&library).unwrap())
            .arg(library);
    }
    command
        .arg("--bind")
        .arg(destination)
        .arg("/destination")
        .args([
            "--remount-ro",
            "/",
            "--chdir",
            "/scratch",
            "--",
            "/runtime/test",
            child_name,
            "--ignored",
            "--exact",
            "--test-threads=1",
        ]);
    unsafe {
        command.pre_exec(|| {
            if libc::close_range(3, u32::MAX, libc::CLOSE_RANGE_CLOEXEC as i32) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = command.spawn().unwrap();
    let deadline = Instant::now() + CHILD_LIMIT;
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("S07 source-denied child timed out");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    assert!(
        status.success(),
        "S07 source-denied child failed; private diagnostics retained"
    );
    let output = fs::read_to_string(stdout).unwrap();
    assert!(
        output.contains("1 passed; 0 failed"),
        "S07 child selector must run exactly once"
    );
}

fn runtime_dependencies(executable: &Path) -> BTreeSet<PathBuf> {
    let result = Command::new("/usr/bin/ldd")
        .env_clear()
        .arg(executable)
        .output()
        .unwrap();
    assert!(result.status.success(), "S07 ldd failed");
    let listing = std::str::from_utf8(&result.stdout).unwrap();
    assert!(
        !listing.contains("not found"),
        "S07 sandbox dependency missing"
    );
    listing
        .split_whitespace()
        .filter(|part| part.starts_with('/'))
        .map(PathBuf::from)
        .collect()
}

fn assert_sources_unavailable() {
    assert!(unsafe { libc::getpid() } <= 2);
    let denied: Vec<PathBuf> =
        serde_json::from_str(&std::env::var(SOURCE_PROBES).unwrap()).unwrap();
    assert!(!denied.is_empty());
    for path in &denied {
        let error = File::open(path).expect_err("original private source accessible in cold child");
        assert!(matches!(
            error.kind(),
            ErrorKind::NotFound | ErrorKind::PermissionDenied
        ));
    }
    for entry in fs::read_dir("/proc/self/fd").unwrap() {
        if let Ok(target) = fs::read_link(entry.unwrap().path()) {
            assert!(denied.iter().all(|path| !target.starts_with(path)));
        }
    }
}

#[test]
fn selected_derived_enrollment_reopen_and_owner_refusals() {
    let fixture = Fixture::new();
    let foreign = Fixture::new();
    let (foreign_wallet, _, foreign_network, foreign_account) = foreign.open();
    let (mut wallet, session, mut network, account) = fixture.open();
    let bitcoin = ExternalChain::bitcoin_regtest();
    let evm = evm_chain();
    assert_eq!(
        fixture.allocation.as_ref().unwrap().path.network_namespace,
        NETWORK_A
    );
    assert!(
        wallet
            .external_swap_accounts(&session, &network, &account, fixture.credential())
            .unwrap()
            .is_none()
    );
    let prepare = |wallet: &NativeWallet,
                   session: &Session,
                   network: &NativeNetwork,
                   account: &AccountRoute| {
        wallet.prepare_external_swap_enrollment(
            session,
            network,
            account,
            random(),
            bitcoin.clone(),
            evm.clone(),
        )
    };
    assert!(prepare(&wallet, &session, &network, &foreign_account).is_err());
    assert!(prepare(&wallet, &session, &foreign_network, &account).is_err());
    assert!(
        wallet
            .prepare_external_swap_enrollment(
                &session,
                &network,
                &account,
                random(),
                evm.clone(),
                bitcoin.clone(),
            )
            .is_err()
    );
    assert!(
        wallet
            .prepare_external_swap_enrollment(
                &session,
                &network,
                &account,
                random(),
                ExternalChain::BitcoinRegtest {
                    genesis: [0x91; 32]
                },
                evm.clone(),
            )
            .is_err()
    );
    let mut foreign_evm = evm.clone();
    let ExternalChain::EvmLocal { identity } = &mut foreign_evm else {
        unreachable!()
    };
    identity.chain = 1;
    assert!(
        wallet
            .prepare_external_swap_enrollment(
                &session,
                &network,
                &account,
                random(),
                bitcoin.clone(),
                foreign_evm,
            )
            .is_err()
    );
    let stale = prepare(&wallet, &session, &network, &account).unwrap();
    network.select(random(), NETWORK_B).unwrap();
    assert!(prepare(&wallet, &session, &network, &account).is_err());
    network.select(random(), NETWORK_A).unwrap();
    assert!(
        wallet
            .enroll_external_swap_accounts(
                &session,
                &network,
                &account,
                &stale,
                fixture.credential()
            )
            .is_err()
    );
    let action = prepare(&wallet, &session, &network, &account).unwrap();
    let (mut peer, peer_session, peer_network, peer_account) = fixture.open();
    let concurrent = prepare(&peer, &peer_session, &peer_network, &peer_account).unwrap();
    let lease = ProtectedSetup::open(&fixture.source, fixture.vault, fixture.credential()).unwrap();
    assert!(
        wallet
            .enroll_external_swap_accounts(
                &session,
                &network,
                &account,
                &action,
                fixture.credential()
            )
            .is_err()
    );
    drop(lease);
    let vault_dir = fixture
        .source
        .join(cec_abci::local_custody::VAULT_DIRECTORY);
    let current = vault_dir.join("CURRENT");
    let previous_current = Zeroizing::new(fs::read(&current).unwrap());
    let accounts = wallet
        .enroll_external_swap_accounts(&session, &network, &account, &action, fixture.credential())
        .unwrap();
    assert_eq!(accounts.owner, fixture.owner);
    assert!(accounts.bitcoin.chain == bitcoin && accounts.evm.chain == evm);
    assert_ne!(accounts.bitcoin.id, accounts.evm.id);
    assert!(
        matches!(&accounts.bitcoin.address, ExternalAddress::BitcoinP2wpkh { address, script_pubkey } if address.starts_with("bcrt1q") && script_pubkey.len() == 22)
    );
    assert!(
        matches!(&accounts.evm.address, ExternalAddress::Evm { address } if *address != [0;20])
    );
    assert!(
        wallet
            .external_swap_accounts(&session, &network, &account, fixture.credential())
            .is_err()
    );
    assert!(
        peer.enroll_external_swap_accounts(
            &peer_session,
            &peer_network,
            &peer_account,
            &concurrent,
            fixture.credential()
        )
        .is_err()
    );
    assert!(peer.close().unwrap().is_none());
    assert!(wallet.close().unwrap().is_none());
    assert!(foreign_wallet.close().unwrap().is_none());

    let (wallet, session, network, account) = fixture.open();
    assert!(
        wallet
            .external_swap_accounts(
                &session,
                &network,
                &account,
                Credential::Password {
                    slot: SOURCE_SLOT,
                    password: b"wrong fixture factor"
                }
            )
            .is_err()
    );
    let observed = wallet
        .external_swap_accounts(&session, &network, &account, fixture.credential())
        .unwrap()
        .unwrap();
    assert!(observed == accounts);
    with_test_swap_signers(
        &wallet,
        &session,
        &network,
        &account,
        fixture.credential(),
        &accounts,
        |bitcoin, evm| prove_selected_signers(bitcoin, evm, &accounts, ESCROW_CODE),
    )
    .unwrap();
    let mut crossed_accounts = accounts.clone();
    std::mem::swap(&mut crossed_accounts.bitcoin, &mut crossed_accounts.evm);
    assert!(
        with_test_swap_signers::<()>(
            &wallet,
            &session,
            &network,
            &account,
            fixture.credential(),
            &crossed_accounts,
            |_, _| { panic!("crossed signer request reached signing closure") }
        )
        .is_err()
    );

    let selected = vault_dir.join("test-selected-CURRENT");
    fs::rename(&current, &selected).unwrap();
    assert!(
        wallet
            .external_swap_accounts(&session, &network, &account, fixture.credential())
            .is_err()
    );
    private_write(&current, &previous_current);
    assert!(
        wallet
            .external_swap_accounts(&session, &network, &account, fixture.credential())
            .is_err()
    );
    fs::rename(&selected, &current).unwrap();
    assert!(wallet.close().unwrap().is_none());
    let (wallet, session, network, account) = fixture.open();
    let observed = wallet
        .external_swap_accounts(&session, &network, &account, fixture.credential())
        .unwrap()
        .unwrap();
    assert!(observed == accounts);

    assert!(
        wallet
            .lifecycle_handle()
            .notify(LifecycleEvent::ManualLock)
            .unwrap()
    );
    assert!(
        wallet
            .external_swap_accounts(&session, &network, &account, fixture.credential())
            .is_err()
    );
    assert!(
        with_test_swap_signers::<()>(
            &wallet,
            &session,
            &network,
            &account,
            fixture.credential(),
            &accounts,
            |_, _| { panic!("locked request reached signing closure") }
        )
        .is_err()
    );
    assert!(wallet.close().unwrap().is_none());
}

#[test]
fn interrupted_enrollment_resumes_only_the_original_protected_record() {
    let fixture = Fixture::new();
    let (mut wallet, session, network, account) = fixture.open();
    let enrollment = wallet
        .prepare_external_swap_enrollment(
            &session,
            &network,
            &account,
            random(),
            ExternalChain::bitcoin_regtest(),
            evm_chain(),
        )
        .unwrap();
    let intended = serde_json::to_vec(&enrollment.continuation()).unwrap();
    crate::local_vault::fail_next_selection();
    assert!(
        wallet
            .enroll_external_swap_accounts(
                &session,
                &network,
                &account,
                &enrollment,
                fixture.credential(),
            )
            .is_err()
    );
    drop(enrollment);
    assert!(wallet.close().unwrap().is_none());
    drop((session, network, account));

    let candidate = fixture
        .source
        .join(cec_abci::local_custody::VAULT_DIRECTORY)
        .join("CANDIDATE");
    let candidate_bytes = fs::read(&candidate).unwrap();
    let record_path = fixture.source.join(super::RECORD);
    let record_bytes = fs::read(&record_path).unwrap();
    let before = fs::metadata(&record_path).unwrap();
    assert_eq!(before.mode() & 0o777, 0o600);
    assert!(
        NativeWallet::begin_open(&fixture.source, fixture.vault)
            .and_then(|opening| opening.open_methods(fixture.credential()))
            .is_err()
    );

    let expected: super::ExternalSwapEnrollmentPin = serde_json::from_slice(&intended).unwrap();
    let mut wrong = expected.clone();
    wrong.request.attempt = random();
    assert!(
        NativeWallet::resume_external_swap_enrollment(
            &fixture.source,
            fixture.credential(),
            &wrong
        )
        .is_err()
    );
    assert_eq!(fs::read(&candidate).unwrap(), candidate_bytes);
    assert_eq!(fs::read(&record_path).unwrap(), record_bytes);

    let custody = ProtectedSetup::open_external_swap_pending(
        &fixture.source,
        fixture.vault,
        &fixture.credential(),
    )
    .unwrap();
    let key = custody
        .external_swap_record_key(expected.request.source)
        .unwrap();
    let selected = super::read_record(&key, &record_path, &record_bytes)
        .unwrap()
        .accounts(Sha256::digest(&record_bytes).into())
        .unwrap();
    drop(key);
    drop(custody);
    let restored = NativeWallet::resume_external_swap_enrollment(
        &fixture.source,
        fixture.credential(),
        &expected,
    )
    .unwrap();
    assert!(restored == selected);
    assert!(!candidate.exists());
    let after = fs::metadata(&record_path).unwrap();
    assert_eq!(
        (after.dev(), after.ino(), after.len()),
        (before.dev(), before.ino(), before.len())
    );
    assert_eq!(fs::read(&record_path).unwrap(), record_bytes);
    let (wallet, session, network, account) = fixture.open();
    assert!(
        wallet
            .external_swap_accounts(&session, &network, &account, fixture.credential())
            .unwrap()
            == Some(selected)
    );
    fixture.lock_source(wallet);
}

#[test]
#[ignore = "explicit pinned local BTC/EVM and FullWallet viewing fixtures, and Linux bwrap"]
fn genuine_external_companion_and_full_wallet_reopen_with_sources_denied() {
    let crypto =
        PathBuf::from(std::env::var_os("CEC_S01_VIEW_CRYPTO").expect("pinned account-view crypto"));
    let scopes =
        PathBuf::from(std::env::var_os("CEC_S01_VIEW_SCOPES").expect("pinned account-view scopes"));
    let helpers = full_wallet_helpers(&crypto, &scopes);
    let fixture = Fixture::for_recovery(&helpers);
    let native_head = fixture.native_request().map(|request| {
        let path = request.directory.join("keyring/current-head");
        let hash: Id = Sha256::digest(fs::read(&path).unwrap()).into();
        (path, hash)
    });
    let chain_root = fixture.root.join("source-chains");
    let chains = OriginalFixture::start(&chain_root);
    let (mut wallet, session, network, account) = fixture.open();
    let enrollment = wallet
        .prepare_external_swap_enrollment(
            &session,
            &network,
            &account,
            random(),
            ExternalChain::bitcoin_regtest(),
            chains.evm_chain(),
        )
        .unwrap();
    let accounts = wallet
        .enroll_external_swap_accounts(
            &session,
            &network,
            &account,
            &enrollment,
            fixture.credential(),
        )
        .unwrap();
    assert!(wallet.close().unwrap().is_none());

    let (mut wallet, session, network, account) = fixture.open();
    let native = fixture.native_swap_context();
    let [btc, evm] = with_test_swap_signers(
        &wallet,
        &session,
        &network,
        &account,
        fixture.credential(),
        &accounts,
        |bitcoin, evm| {
            prove_selected_signers(bitcoin, evm, &accounts, chains.evm_runtime())?;
            Ok(chains.prepare(&accounts, bitcoin, evm, &native))
        },
    )
    .unwrap();
    let sources = || {
        [
            ExternalSwapOriginalSource {
                journal: &btc.journal,
                policy: btc.policy.clone(),
                expected: &btc.intended,
                owned_preimage: None,
            },
            ExternalSwapOriginalSource {
                journal: &evm.journal,
                policy: evm.policy.clone(),
                expected: &evm.intended,
                owned_preimage: None,
            },
        ]
    };
    let [bitcoin, ethereum] = sources();
    let attempt = random();
    assert!(
        wallet
            .prepare_external_swap_originals(
                &session,
                &network,
                &account,
                fixture.credential(),
                &accounts,
                attempt,
                [ethereum, bitcoin],
            )
            .is_err()
    );
    let selection = wallet
        .prepare_external_swap_originals(
            &session,
            &network,
            &account,
            fixture.credential(),
            &accounts,
            attempt,
            sources(),
        )
        .unwrap();
    let originals = wallet
        .retain_external_swap_originals(
            &session,
            &network,
            &account,
            &selection,
            fixture.credential(),
        )
        .unwrap();
    for (summary, original) in originals.originals.iter().zip([&btc, &evm]) {
        assert_eq!(summary.trade, original.intended.inputs.trade);
        assert_eq!(summary.role, original.intended.inputs.role);
        assert_eq!(summary.journal, original.intended.journal);
        assert!(summary.native_checkpoint.is_none());
        assert_eq!(
            original
                .journal
                .capture_complete()
                .unwrap()
                .checkpoint()
                .unwrap(),
            summary.journal
        );
    }
    drop(selection);
    assert!(wallet.close().unwrap().is_none());

    let (mut wallet, session, network, account) = fixture.open();
    let full_wallet = fixture.capture_full_wallet(&mut wallet, &session, &helpers);
    let native_expected =
        RestoreExpectations::decode(&fs::read(&full_wallet.expected_file).unwrap()).unwrap();
    let companion = fixture.root.join("external-companion.cec");
    let recovery_factor = Identity::generate();
    let checker = fixture.checker();
    let mut backup = wallet
        .prepare_external_swap_backup(
            &session,
            &network,
            &account,
            fixture.credential(),
            &accounts,
            &originals,
            [&btc.intended, &evm.intended],
            &full_wallet.saved,
            &native_expected,
            full_wallet_factor(&full_wallet.password_file),
            &checker,
            &helpers,
            &recovery_factor.to_public(),
            random(),
            &companion,
        )
        .unwrap();
    let reviewed = backup.reviewed_receipt().clone();
    assert_eq!(reviewed.preview.native_ciphertext, full_wallet.digest);
    assert!(reviewed.preview.accounts == accounts && reviewed.preview.originals == originals);
    assert_partial_coverage(&reviewed, fixture.native_request().is_none());
    assert!(!companion.exists());
    CUT_AFTER_COMPANION_PUBLICATION.set(true);
    assert!(matches!(
        wallet.save_external_swap_backup(
            &session,
            &network,
            &account,
            fixture.credential(),
            &mut backup,
        ),
        Err(WalletError::PersistenceUncertain)
    ));
    let metadata = fs::metadata(&companion).unwrap();
    assert_eq!(metadata.mode() & 0o777, 0o600);
    assert_eq!(metadata.nlink(), 1);
    assert!(
        wallet
            .save_external_swap_backup(
                &session,
                &network,
                &account,
                fixture.credential(),
                &mut backup,
            )
            .is_err()
    );
    let saved = wallet
        .reconcile_external_swap_backup(&session, &network, &account, fixture.credential(), &backup)
        .unwrap();
    assert!(saved == reviewed);
    let after = fs::metadata(&companion).unwrap();
    assert_eq!(
        (after.dev(), after.ino(), after.len()),
        (metadata.dev(), metadata.ino(), reviewed.bytes)
    );
    assert_eq!(
        Id::from(Sha256::digest(fs::read(&companion).unwrap())),
        reviewed.ciphertext
    );

    let independently_approved = fixture.root.join("independent-external-approval");
    private_write(
        &independently_approved,
        &serde_json::to_vec(&reviewed).unwrap(),
    );
    let independently_intended = fixture.root.join("independent-external-originals");
    private_write(
        &independently_intended,
        &serde_json::to_vec(&[&btc.intended, &evm.intended]).unwrap(),
    );
    let factor_path = fixture.root.join("companion-recovery-factor");
    private_write(
        &factor_path,
        recovery_factor.to_string().expose_secret().as_bytes(),
    );
    let source_paths = [&btc, &evm].map(|original| {
        let (journal, keyring) = original.journal.source_paths();
        (journal.to_owned(), keyring.to_owned())
    });
    fixture.lock_source(wallet);
    if let Some((path, source_hash)) = native_head {
        let readback: Id = Sha256::digest(fs::read(path).unwrap()).into();
        assert_eq!(
            readback, source_hash,
            "S07 changed the source financial head"
        );
    }
    drop(backup);
    drop(recovery_factor);
    drop((btc, evm, chains));
    let output = fixture.root.join("destination");
    mkdir(&output);
    let mut denied = vec![
        fixture.source.as_path(),
        fixture.setup.as_path(),
        &chain_root,
        &source_paths[0].0,
        &source_paths[0].1,
        &source_paths[1].0,
        &source_paths[1].1,
    ];
    let viewing_path = fixture.root.join("source-viewing.age");
    if fixture.native_request().is_none() {
        denied.push(&viewing_path);
    }
    let archive_pin = fixture.root.join("pinned-archive-worker");
    let mut workers = vec![
        (crypto.as_path(), "/runtime/crypto"),
        (scopes.as_path(), "/runtime/scopes"),
    ];
    if fixture.native_request().is_some() {
        private_write(&archive_pin, hex::encode(checker.worker.sha256).as_bytes());
        workers.extend([
            (archive_pin.as_path(), "/input/archive-pin"),
            (checker.worker.path.as_path(), "/runtime/archive"),
        ]);
    }
    let mut stage_inputs = workers.clone();
    stage_inputs.extend([
        (companion.as_path(), "/input/companion"),
        (
            independently_approved.as_path(),
            "/input/companion-approval",
        ),
        (
            independently_intended.as_path(),
            "/input/original-expectations",
        ),
        (factor_path.as_path(), "/input/companion-factor"),
        (full_wallet.saved.as_path(), "/input/full-wallet"),
        (
            full_wallet.expected_file.as_path(),
            "/input/full-wallet-expectations",
        ),
        (
            full_wallet.password_file.as_path(),
            "/input/full-wallet-factor",
        ),
    ]);
    run_source_denied_child(
        &fixture.root,
        &format!(
            "{}::external_companion_source_denied_child",
            module_path!().strip_prefix("cec_wallet::").unwrap()
        ),
        &denied,
        &stage_inputs,
        &output,
    );
    denied.extend([
        companion.as_path(),
        full_wallet.saved.as_path(),
        factor_path.as_path(),
        full_wallet.password_file.as_path(),
    ]);
    workers.extend([
        (
            independently_approved.as_path(),
            "/input/companion-approval",
        ),
        (
            independently_intended.as_path(),
            "/input/original-expectations",
        ),
    ]);
    run_source_denied_child(
        &fixture.root,
        &format!(
            "{}::parked_external_swap_reopens_without_saved_files",
            module_path!().strip_prefix("cec_wallet::").unwrap()
        ),
        &denied,
        &workers,
        &output,
    );
    println!(
        "S07 paired restore native_factor={} native_sha256={} native_bytes={} companion_sha256={} companion_bytes={} btc_sequence={} evm_sequence={} parked_revision={}",
        fixture.native_request().is_some(),
        hex::encode(reviewed.preview.native_ciphertext),
        reviewed.preview.native_bytes,
        hex::encode(reviewed.ciphertext),
        reviewed.bytes,
        reviewed.preview.originals.originals[0].journal.sequence,
        reviewed.preview.originals.originals[1].journal.sequence,
        hex::encode(fs::read(output.join("parked-revision")).unwrap()),
    );
}

fn assert_partial_coverage(receipt: &ExternalSwapBackupReceipt, missing_native_factor: bool) {
    let ExternalSwapCoverage::Partial { missing } = &receipt.preview.coverage;
    assert_eq!(
        missing.contains(&SwapRecoveryGap::SelectedNativeRecoveryFactor),
        missing_native_factor
    );
    assert!(missing.contains(&SwapRecoveryGap::NativeSwapCheckpoint));
    assert!(missing.contains(&SwapRecoveryGap::IndependentBitcoinHistoryAndMaturity));
    assert!(missing.contains(&SwapRecoveryGap::IndependentEvmHistoryNonceAndGas));
    assert!(missing.contains(&SwapRecoveryGap::CurrentNativeAuthorityAndApproval));
}

#[test]
#[ignore = "started by genuine_external_companion_and_full_wallet_reopen_with_sources_denied"]
fn external_companion_source_denied_child() {
    assert_sources_unavailable();
    let helpers = full_wallet_helpers(Path::new("/runtime/crypto"), Path::new("/runtime/scopes"));
    let native_expected =
        RestoreExpectations::decode(&fs::read("/input/full-wallet-expectations").unwrap()).unwrap();
    let factor = Zeroizing::new(fs::read_to_string("/input/companion-factor").unwrap());
    let identity: Identity = factor.parse().unwrap();
    let receipt: ExternalSwapBackupReceipt =
        serde_json::from_slice(&fs::read("/input/companion-approval").unwrap()).unwrap();
    let [bitcoin, evm]: [PreFundSwapExpectation; 2] =
        serde_json::from_slice(&fs::read("/input/original-expectations").unwrap()).unwrap();
    let checker = offline_checker(Path::new("/scratch"));
    let companion = Path::new("/input/companion");
    let full_wallet = Path::new("/input/full-wallet");
    let open = |path: &Path,
                native: &Path,
                identity: &Identity,
                receipt: &ExternalSwapBackupReceipt,
                expected: [&PreFundSwapExpectation; 2]| {
        open_external_swap_backup(
            path,
            identity,
            receipt,
            expected,
            native,
            &native_expected,
            full_wallet_factor(Path::new("/input/full-wallet-factor")),
            &checker,
            &helpers,
        )
    };
    let missing = Path::new("/input/missing");
    let originals = [&bitcoin, &evm];
    assert!(open(missing, full_wallet, &identity, &receipt, originals).is_err());
    assert!(open(companion, missing, &identity, &receipt, originals).is_err());
    assert!(
        open(
            companion,
            full_wallet,
            &identity,
            &receipt,
            [&evm, &bitcoin]
        )
        .is_err()
    );
    assert!(
        open(
            companion,
            full_wallet,
            &Identity::generate(),
            &receipt,
            originals
        )
        .is_err()
    );
    let mut altered_receipt = receipt.clone();
    altered_receipt.ciphertext[0] ^= 1;
    assert!(
        open(
            companion,
            full_wallet,
            &identity,
            &altered_receipt,
            originals
        )
        .is_err()
    );
    let mut altered_bitcoin = bitcoin.clone();
    altered_bitcoin.journal.head[0] ^= 1;
    assert!(
        open(
            companion,
            full_wallet,
            &identity,
            &receipt,
            [&altered_bitcoin, &evm]
        )
        .is_err()
    );
    let mut wrong_role = bitcoin.clone();
    wrong_role.inputs.role = match bitcoin.inputs.role {
        cec_swap_core::nam_terms::Role::NativeContributor => {
            cec_swap_core::nam_terms::Role::ExternalContributor
        }
        cec_swap_core::nam_terms::Role::ExternalContributor => {
            cec_swap_core::nam_terms::Role::NativeContributor
        }
    };
    assert!(
        open(
            companion,
            full_wallet,
            &identity,
            &receipt,
            [&wrong_role, &evm]
        )
        .is_err()
    );
    let corrupt = Path::new("/scratch/corrupt");
    let mut raw = fs::read(companion).unwrap();
    raw.pop().unwrap();
    private_write(corrupt, &raw);
    assert!(open(corrupt, full_wallet, &identity, &receipt, originals).is_err());
    assert_eq!(fs::read_dir("/destination").unwrap().count(), 0);
    let opening = RestoreOpening::begin(
        Path::new("/destination/restore"),
        RESTORE_ID,
        RESTORE_ATTEMPT,
    )
    .unwrap();
    let (staged, revision) = stage_external_swap_backup(
        opening,
        SavedExternalSwap {
            path: companion,
            factor: &identity,
            receipt: &receipt,
            originals,
        },
        SavedNativeSwapOwner {
            path: full_wallet,
            expected: &native_expected,
            factor: full_wallet_factor(Path::new("/input/full-wallet-factor")),
            checker: &checker,
            helpers: &helpers,
        },
        PARK_ATTEMPT,
        RESTORE_SLOT,
        RESTORE_PASSWORD,
    )
    .unwrap();
    assert_eq!(
        staged
            .progress()
            .unwrap()
            .rows
            .iter()
            .filter(|row| row.financially_usable)
            .count(),
        0
    );
    let reopened = staged
        .reopen_parked_external_swap(revision, &receipt, originals)
        .unwrap();
    assert!(reopened.receipt() == &receipt);
    assert_partial_coverage(reopened.receipt(), !Path::new("/runtime/archive").exists());
    assert!(
        staged
            .lifecycle_handle()
            .notify(LifecycleEvent::ManualLock)
            .unwrap()
    );
    assert!(
        staged
            .reopen_parked_external_swap(revision, &receipt, originals)
            .is_err()
    );
    private_write(Path::new("/destination/parked-revision"), &revision);
}

#[test]
#[ignore = "started by genuine_external_companion_and_full_wallet_reopen_with_sources_denied"]
fn parked_external_swap_reopens_without_saved_files() {
    assert_sources_unavailable();
    let helpers = full_wallet_helpers(Path::new("/runtime/crypto"), Path::new("/runtime/scopes"));
    let checker = offline_checker(Path::new("/scratch"));
    let receipt: ExternalSwapBackupReceipt =
        serde_json::from_slice(&fs::read("/input/companion-approval").unwrap()).unwrap();
    let [bitcoin, evm]: [PreFundSwapExpectation; 2] =
        serde_json::from_slice(&fs::read("/input/original-expectations").unwrap()).unwrap();
    let revision: Id = fs::read("/destination/parked-revision")
        .unwrap()
        .try_into()
        .unwrap();
    let path = Path::new("/destination/restore");
    let staged = RestoreOpening::begin(path, RESTORE_ID, RESTORE_ATTEMPT)
        .unwrap()
        .open_password(RESTORE_SLOT, RESTORE_PASSWORD, &checker, &helpers)
        .unwrap();
    let progress = staged.progress().unwrap();
    assert!(progress.activation_pending && progress.rows.iter().all(|r| !r.financially_usable));
    let originals = [&bitcoin, &evm];
    let reopened = staged
        .reopen_parked_external_swap(revision, &receipt, originals)
        .unwrap();
    assert!(reopened.receipt() == &receipt);
    assert!(
        staged
            .reopen_parked_external_swap([0xff; 32], &receipt, originals)
            .is_err()
    );
    let mut changed_receipt = receipt.clone();
    changed_receipt.ciphertext[0] ^= 1;
    assert!(
        staged
            .reopen_parked_external_swap(revision, &changed_receipt, originals)
            .is_err()
    );
}
