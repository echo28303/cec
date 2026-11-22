//! Fresh unfunded Derived account for the S07 paired saved-file test.
//! The existing signed-history and protection worker route runs inside an
//! independently mounted tmpfs. Only its enrolled original factor is used.

use crate::{
    Id,
    native_session::{NativeWallet, Session},
    native_setup::{NativeSetup, ProtectionChoice, SetupIntent},
    pndr_owner_setup::{CreateWallet, SetupState},
    pndr_recovery_kit::TransportMode,
    protected_setup::{Credential, Protection},
    wallet_accounts::{AccountBinding, AccountContext},
    wallet_recovery_package::OfflineChecker,
    wallet_w04_w05_s01b_native::{self as base, NativeFixture},
};
use cec_swap_core::nam_terms::{NamContext, NativeContext};
use std::{
    fs,
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

const SLOT: [u8; 16] = [0x71; 16];

pub(super) struct NativeFactorFixture {
    pub(super) source: PathBuf,
    pub(super) setup: PathBuf,
    pub(super) vault: Id,
    pub(super) owner: Id,
    pub(super) binding: AccountBinding,
    pub(super) native: NativeContext,
    pub(super) request: CreateWallet,
    pub(super) checker: OfflineChecker,
    password: Zeroizing<Id>,
}

impl NativeFactorFixture {
    pub(super) fn credential(&self) -> Credential<'_> {
        Credential::Password {
            slot: SLOT,
            password: self.password.as_ref(),
        }
    }

    pub(super) fn open_wallet(&self) -> (NativeWallet, Session) {
        NativeWallet::begin_open(&self.source, self.vault)
            .unwrap()
            .open_methods(self.credential())
            .unwrap()
    }

    /// Mount a new, otherwise empty private tmpfs at the existing W06–W10
    /// S07-R1 logical route. Neither its old source nor an old signed permit can
    /// enter this fixture. The caller owns the tmpfs and the checked roles.
    pub(super) fn prepare() -> Self {
        let root = Path::new(cec_core::pndr_wallet_s07r1_binding::RUN_ROOT);
        assert_eq!(
            std::env::var("CEC_W21_S07_NATIVE_SOURCE").as_deref(),
            Ok("1")
        );
        assert!(unsafe { libc::getpid() } <= 2);
        for path in [Path::new("/"), root] {
            crate::protected_worker::require_tmpfs(path).unwrap();
        }
        assert!(!Path::new("/home").exists() && !Path::new("/run").exists());
        let devices = fs::read_to_string("/proc/net/dev").unwrap();
        assert!(
            devices
                .lines()
                .skip(2)
                .all(|line| line.split(':').next().unwrap().trim() == "lo")
        );
        // public-retained is the existing constructor's only caller-created
        // input directory. Compare empty state before generating any authority.
        let retained = root.join("public-retained");
        assert_eq!(fs::read_dir(root).unwrap().count(), 1);
        assert_eq!(fs::read_dir(&retained).unwrap().count(), 0);
        let roles = base::selected_roles("cec-wallet-w06-w10-s07r1-artifacts-v1");
        let password = Zeroizing::new(base::random());
        let credential = || Credential::Password {
            slot: SLOT,
            password: password.as_ref(),
        };
        let vault = base::random();
        let source = root.join("source");
        let setup = root.join("source-setup");
        let intent = SetupIntent::create(
            base::random(),
            vault,
            base::random(),
            base::random(),
            &source,
            "S07 disposable Derived account",
            ProtectionChoice::Password { slot: SLOT },
        )
        .unwrap();
        let mut onboarding = NativeSetup::begin(&setup, intent).unwrap();
        let mut custody = onboarding
            .create_root(
                Protection::Password {
                    slot: SLOT,
                    password: password.as_ref(),
                },
                credential(),
            )
            .unwrap();
        let owner = onboarding.public_owner(&custody).unwrap();

        // This established setup-only fixture authenticates and joins its
        // finite H1/H2 signer before opening provider services. It launches no
        // CEC validator or wallet actor and does not create a native swap.
        let chain = NativeFixture::build_s07r1(roles, owner);
        let env = chain.environment();
        let descriptor = chain.genesis.ledger().descriptor();
        let context = AccountContext::from_setup(&env);
        let binding = AccountBinding {
            context,
            backend: cec_wallet_catalog::BackendReference {
                opaque_id: base::random(),
                version: 1,
                genesis: context.genesis,
                configuration: context.configuration,
                profile: context.profile,
            },
        };
        let nam = descriptor.nam_context();
        // Only the checked descriptor's context is bound into inert external
        // terms. This profile does not admit a native swap transaction.
        assert!(!descriptor.swaps_enabled());
        let native = NativeContext {
            nam: NamContext {
                bootstrap: nam.bootstrap,
                genesis: nam.genesis,
                proof: nam.proof,
                policy: nam.policy,
            },
            network: context.network,
            configuration: context.configuration,
            suite: 1,
            profile: context.profile,
            engine_genesis: descriptor.native_genesis_sha().unwrap(),
        };
        assert_eq!(native.nam.genesis, context.genesis);
        let request = CreateWallet {
            command_id: base::random()[..16].try_into().unwrap(),
            directory: source.join("account"),
            transport: TransportMode::Off,
        };
        let initialized = onboarding
            .initialize(&mut custody, credential(), &binding, &request, &env)
            .unwrap();
        assert_eq!(initialized.verified_height, 1);
        onboarding
            .enroll(&mut custody, credential(), &binding, &request, &env)
            .unwrap();
        drop(custody);

        let (wallet, session) = NativeWallet::begin_open(&source, vault)
            .unwrap()
            .open(credential(), &binding, &request, &env)
            .unwrap();
        let selected = wallet.selected(&session).unwrap();
        assert_eq!(selected.expected_kit_account().unwrap().owner, owner);
        let services = chain.services(selected);
        let history = chain.history_service(selected);
        let protected = onboarding
            .protect(
                &wallet,
                &session,
                &request,
                &env,
                chain.settings(selected),
                chain.history_trust.clone(),
            )
            .unwrap();
        let saved = request.directory.join("saved");
        base::directory(&saved);
        let checked = onboarding
            .save_recovery(
                &wallet,
                &session,
                &protected,
                &saved.join("original-kit.cec"),
                &saved.join("original-card.cec"),
            )
            .unwrap();
        assert!(checked.report.read_back_authenticated);
        assert_eq!(checked.report.original_files, 8);
        assert_eq!(
            selected.protection_status(&protected).unwrap().state,
            SetupState::ReadyToReceive
        );
        drop(protected);
        drop(history);
        drop(services);
        assert!(UnixStream::connect(root.join("p/c.sock")).is_err());
        assert!(wallet.close().unwrap().is_none());

        let workspace = root.join("s07-original-kit-check");
        base::directory(&workspace);
        let checker = OfflineChecker {
            worker: chain.roles["archive"].archive(),
            workspace,
        };
        Self {
            source,
            setup,
            vault,
            owner,
            binding,
            native,
            request,
            checker,
            password,
        }
    }
}
