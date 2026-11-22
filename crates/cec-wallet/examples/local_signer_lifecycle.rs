//! Ordinary protected wallet host for a fresh isolated local signer.
#[cfg(not(target_os = "linux"))]
fn main() {
    std::process::exit(1);
}

#[cfg(target_os = "linux")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    linux::run()
}

#[cfg(target_os = "linux")]
mod linux {
    use cec_core::Id;
    use cec_wallet::{
        interactive_authority::Session,
        native_local_node::{
            self,
            signer_test_service::{Action, Selection, SignerState, SignerStatus},
        },
        native_network::{
            AccountRoute, InstalledNetwork, NativeNetwork, NetworkConfiguration, NetworkKind,
            ReleaseDefault,
        },
        native_session::NativeWallet,
        native_setup::{NativeSetup, ProtectionChoice, SetupIntent},
        protected_setup::{Credential, ProtectedSetup, Protection},
        wallet_accounts::{AccountBinding, AccountContext},
        wallet_recovery_package::portable::random_package_id,
    };
    use serde::Serialize;
    use serde_json::json;
    use std::{
        fs::{self, OpenOptions},
        io::{self, Write},
        os::unix::fs::OpenOptionsExt,
        path::{Path, PathBuf},
        thread,
        time::{Duration, Instant},
    };
    use zeroize::Zeroizing;

    type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
    const SLOT: [u8; 16] = [11; 16];

    fn verify(condition: bool, reason: &'static str) -> Result<()> {
        if condition {
            Ok(())
        } else {
            Err(io::Error::other(reason).into())
        }
    }

    fn stage<T>(
        label: impl std::fmt::Display,
        result: std::result::Result<T, impl std::fmt::Debug>,
    ) -> Result<T> {
        result.map_err(|error| io::Error::other(format!("{label} {error:?}")).into())
    }

    fn password(bytes: &[u8]) -> Credential<'_> {
        Credential::Password {
            slot: SLOT,
            password: bytes,
        }
    }

    fn marker(rendezvous: &Path, name: &str, facts: &impl Serialize) -> Result<()> {
        let path = rendezvous.join(name);
        let pending = path.with_extension("pending");
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&pending)?;
        serde_json::to_writer(&mut file, facts)?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        fs::hard_link(&pending, &path)?;
        fs::remove_file(pending)?;
        fs::File::open(rendezvous)?.sync_all()?;
        Ok(())
    }

    fn wait_marker(rendezvous: &Path, name: &str, seconds: u64) -> Result<PathBuf> {
        let until = Instant::now() + Duration::from_secs(seconds);
        let path = rendezvous.join(name);
        let abort = rendezvous.join("abort.json");
        while Instant::now() < until {
            verify(!abort.try_exists()?, "fixture aborted")?;
            if path.try_exists()? {
                return Ok(path);
            }
            thread::sleep(Duration::from_millis(150));
        }
        Err(io::Error::new(io::ErrorKind::TimedOut, format!("waiting for {name}")).into())
    }

    fn configuration(context: AccountContext, alternate: Id) -> Result<NetworkConfiguration> {
        let installed = |label: &str, context: AccountContext| InstalledNetwork {
            id: context.network,
            label: label.into(),
            context,
            kind: NetworkKind::Testnet,
            enabled: true,
            release_qualified: true, // Local fixture only.
        };
        Ok(NetworkConfiguration::new(
            vec![
                installed("S11 isolated S01 fixture", context),
                installed(
                    "S11 other isolated selection",
                    AccountContext {
                        network: alternate,
                        ..context
                    },
                ),
            ],
            ReleaseDefault::PublicTestnet {
                testnet: context.network,
            },
        )?)
    }

    struct Host<'a> {
        wallet: &'a NativeWallet,
        session: &'a Session,
        network: &'a mut NativeNetwork,
        account: &'a AccountRoute,
        password: &'a [u8],
        rendezvous: &'a Path,
    }

    impl Host<'_> {
        fn action(&self, action: Action) -> Result<()> {
            let review = stage(
                format_args!("{action:?} preview"),
                self.wallet.preview_local_test_signer(
                    self.session,
                    self.network,
                    self.account,
                    action,
                ),
            )?;
            let grant = stage(
                format_args!("{action:?} approval"),
                self.wallet.authorize_sensitive(
                    self.session,
                    review.authorization_preview(),
                    password(self.password),
                ),
            )?;
            stage(
                format_args!("{action:?} apply"),
                self.wallet.apply_local_test_signer(
                    self.session,
                    self.network,
                    self.account,
                    review,
                    &grant,
                ),
            )
        }

        fn status(&self) -> Result<SignerStatus> {
            stage(
                "status",
                self.wallet
                    .local_test_signer_status(self.session, self.network, self.account),
            )
        }

        fn inactive(&self, state: SignerState) -> Result<SignerStatus> {
            let facts = self.status()?;
            verify(
                facts.state == state && facts.current.is_none(),
                "unexpected inactive signer view",
            )?;
            Ok(facts)
        }

        fn ready(&self, minimum: u64) -> Result<SignerStatus> {
            let until = Instant::now() + Duration::from_secs(30);
            while Instant::now() < until {
                let facts = self.status()?;
                verify(facts.state != SignerState::Guarded, "guarded signer")?;
                if facts.state == SignerState::SigningReady
                    && facts.current.as_ref().is_some_and(|current| {
                        current.committed_height >= minimum
                            && current.height >= minimum
                            && current.journal_sequence != 0
                    })
                {
                    return Ok(facts);
                }
                thread::sleep(Duration::from_millis(200));
            }
            Err(io::Error::other("current signer readiness deadline").into())
        }

        fn refused_action(&self, action: Action) -> bool {
            self.wallet
                .preview_local_test_signer(self.session, self.network, self.account, action)
                .is_err()
        }

        fn enroll(
            &mut self,
            root: &Path,
            manifest: Id,
            selection: Selection,
            primary: Id,
            alternate: Id,
        ) -> Result<()> {
            let review = stage(
                "stale setup preview",
                self.wallet.preview_local_test_signer_setup(
                    self.session,
                    self.network,
                    self.account,
                    selection,
                ),
            )?;
            verify(
                self.wallet
                    .authorize_sensitive(
                        self.session,
                        review.authorization_preview(),
                        password(b"incorrect disposable fixture factor"),
                    )
                    .is_err(),
                "incorrect factor accepted",
            )?;
            let grant = stage(
                "setup approval before selection change",
                self.wallet.authorize_sensitive(
                    self.session,
                    review.authorization_preview(),
                    password(self.password),
                ),
            )?;
            self.network.select(random_package_id()?, alternate)?;
            verify(
                self.wallet
                    .local_test_signer_status(self.session, self.network, self.account)
                    .is_err(),
                "other network accepted original account route",
            )?;
            self.network.select(random_package_id()?, primary)?;
            verify(
                self.wallet
                    .apply_local_test_signer_setup(
                        self.session,
                        self.network,
                        self.account,
                        review,
                        &grant,
                    )
                    .is_err(),
                "A to B to A restored stale setup approval",
            )?;
            self.inactive(SignerState::NotEnrolled)?;
            let review = stage(
                "current setup preview",
                self.wallet.preview_local_test_signer_setup(
                    self.session,
                    self.network,
                    self.account,
                    stage(
                        "read original protected signer selection",
                        Selection::read(root, manifest),
                    )?,
                ),
            )?;
            marker(self.rendezvous, "setup-review.json", review.facts())?;
            let grant = stage(
                "current setup approval",
                self.wallet.authorize_sensitive(
                    self.session,
                    review.authorization_preview(),
                    password(self.password),
                ),
            )?;
            stage(
                "apply approved setup",
                self.wallet.apply_local_test_signer_setup(
                    self.session,
                    self.network,
                    self.account,
                    review,
                    &grant,
                ),
            )?;
            self.inactive(SignerState::Stopped)?;
            let duplicate = stage(
                "read original for duplicate preview",
                Selection::read(root, manifest),
            )?;
            verify(
                self.wallet
                    .preview_local_test_signer_setup(
                        self.session,
                        self.network,
                        self.account,
                        duplicate,
                    )
                    .is_err(),
                "duplicate signer selection accepted",
            )?;
            verify(
                self.refused_action(Action::Start),
                "Start accepted before Enable",
            )
        }

        fn exercise(&self, manifest: Id) -> Result<()> {
            self.action(Action::Enable)?;
            marker(
                self.rendezvous,
                "wallet-enabled.json",
                &self.inactive(SignerState::Enabled)?,
            )?;
            wait_marker(self.rendezvous, "start-ready.json", 70)?;
            self.action(Action::Start)?;
            marker(self.rendezvous, "wallet-started.json", &self.status()?)?;
            wait_marker(self.rendezvous, "basic-ready.json", 460)?;
            let first = self.ready(10)?;
            marker(self.rendezvous, "wallet-first-signing.json", &first)?;
            verify(self.refused_action(Action::Resume), "live Resume accepted")?;
            self.action(Action::Stop)?;
            marker(
                self.rendezvous,
                "wallet-stopped.json",
                &self.inactive(SignerState::Stopped)?,
            )?;

            let path = wait_marker(self.rendezvous, "history-ready.json", 160)?;
            let binding: serde_json::Value = serde_json::from_slice(&fs::read(path)?)?;
            let copy = binding["copy"]
                .as_str()
                .ok_or_else(|| io::Error::other("stopped copy path"))?;
            verify(
                Selection::read(Path::new(copy), manifest).is_err(),
                "copied signer selected",
            )?;
            self.action(Action::Resume)?;
            marker(self.rendezvous, "wallet-resumed.json", &self.status()?)?;
            wait_marker(self.rendezvous, "resume-ready.json", 200)?;
            let previous = first
                .current
                .expect("SigningReady contains guard observation");
            let resumed = self.ready(previous.committed_height)?;
            let current = resumed
                .current
                .as_ref()
                .expect("SigningReady contains guard observation");
            verify(
                current.incarnation != previous.incarnation
                    && current.public_key_hex == previous.public_key_hex
                    && current.owner_generation > previous.owner_generation
                    && current.journal_sequence > previous.journal_sequence,
                "reopened signer observations did not join original identity",
            )?;
            marker(self.rendezvous, "wallet-resumed-signing.json", &resumed)?;
            self.action(Action::Stop)?;
            marker(
                self.rendezvous,
                "wallet-final-stopped.json",
                &self.inactive(SignerState::Stopped)?,
            )
        }
    }

    pub fn run() -> Result<()> {
        let mut args = std::env::args_os().skip(1);
        let root = PathBuf::from(args.next().ok_or_else(|| io::Error::other("signer root"))?);
        let rendezvous = PathBuf::from(args.next().ok_or_else(|| io::Error::other("rendezvous"))?);
        let digest = args
            .next()
            .ok_or_else(|| io::Error::other("selection digest"))?;
        let mut manifest = Id::default();
        hex::decode_to_slice(digest.as_encoded_bytes(), &mut manifest)?;
        verify(args.next().is_none(), "unsupported arguments")?;
        if rendezvous == Path::new("--refuse-installation") {
            return verify(
                Selection::read(&root, manifest).is_err(),
                "crossed signer installation was accepted",
            );
        }
        verify(
            native_local_node::availability()
                == native_local_node::Availability::NonSigningNodeUnavailable
                && native_local_node::signer_recovery()
                    == native_local_node::SignerRecovery::Unavailable,
            "release node or active imported signer became available",
        )?;
        verify(
            Selection::read(&root, [0; 32]).is_err(),
            "forged install pin accepted",
        )?;
        let selection = stage(
            "private original signer selection",
            Selection::read(&root, manifest),
        )?;
        let selected = selection.context();
        let context = AccountContext {
            network: selected.network,
            configuration: selected.configuration,
            profile: selected.profile,
            genesis: selected.genesis,
        };
        let vault = random_package_id()?;
        let alternate = random_package_id()?;
        let factor = Zeroizing::new(random_package_id()?);
        let wallet_root = rendezvous.join("custody");
        let creation = SetupIntent::create(
            random_package_id()?,
            vault,
            random_package_id()?,
            context.network,
            &wallet_root,
            "S11 isolated spending wallet",
            ProtectionChoice::Password { slot: SLOT },
        )?;
        let mut setup = NativeSetup::begin(&rendezvous.join("setup"), creation)?;
        let mut custody = setup.create_root(
            Protection::Password {
                slot: SLOT,
                password: factor.as_ref(),
            },
            password(factor.as_ref()),
        )?;
        setup.allocate_initial(&mut custody, password(factor.as_ref()))?;
        let owner = setup.public_owner(&custody)?;
        drop(setup);
        let binding = AccountBinding {
            backend: cec_wallet_catalog::BackendReference {
                opaque_id: random_package_id()?,
                version: 1,
                genesis: context.genesis,
                configuration: context.configuration,
                profile: context.profile,
            },
            context,
        };
        let mut read_only =
            NativeNetwork::open_read_only(&custody, configuration(context, alternate)?)?;
        let read_route = AccountRoute::authenticate(&custody, &binding)?;
        drop(custody);
        let (observer, read_session) = NativeWallet::begin_open(&wallet_root, vault)?
            .open_methods(password(factor.as_ref()))?;
        read_only.attach_native(&observer, &read_session)?;
        verify(
            observer
                .local_test_signer_status(&read_session, &read_only, &read_route)
                .is_err(),
            "read-only wallet exposed signer selection authority",
        )?;
        observer.close()?;

        let mut custody = ProtectedSetup::open(&wallet_root, vault, password(factor.as_ref()))?;
        let mut network = NativeNetwork::open(
            &mut custody,
            password(factor.as_ref()),
            configuration(context, alternate)?,
        )?;
        let route = AccountRoute::authenticate(&custody, &binding)?;
        let other_route = AccountRoute::authenticate(
            &custody,
            &AccountBinding {
                backend: cec_wallet_catalog::BackendReference {
                    opaque_id: random_package_id()?,
                    ..binding.backend
                },
                context,
            },
        )?;
        drop(custody);
        let (mut wallet, session) = NativeWallet::begin_open(&wallet_root, vault)?
            .open_methods(password(factor.as_ref()))?;
        network.attach_native(&wallet, &session)?;
        let mut host = Host {
            wallet: &wallet,
            session: &session,
            network: &mut network,
            account: &route,
            password: factor.as_ref(),
            rendezvous: &rendezvous,
        };
        let result = (|| -> Result<()> {
            let default = host.inactive(SignerState::NotEnrolled)?;
            marker(
                &rendezvous,
                "wallet-default.json",
                &json!({"state": default.state, "wallet_owner_hex": hex::encode(owner)}),
            )?;
            wait_marker(&rendezvous, "default-ready.json", 60)?;
            host.enroll(&root, manifest, selection, context.network, alternate)?;
            verify(
                host.wallet
                    .local_test_signer_status(&session, host.network, &other_route)
                    .is_err(),
                "other backend route exposed a signer panel",
            )?;
            host.exercise(manifest)
        })();
        let locked = wallet.lock();
        result?;
        locked?;
        verify(
            wallet
                .local_test_signer_status(&session, &network, &route)
                .is_err()
                && wallet
                    .preview_local_test_signer(&session, &network, &route, Action::Resume)
                    .is_err(),
            "locked session retained signer access",
        )?;
        verify(
            ProtectedSetup::open(&wallet_root, vault, password(factor.as_ref())).is_ok(),
            "original wallet failed protected reopen",
        )?;
        marker(
            &rendezvous,
            "wallet-finished.json",
            &json!({
                "public_capability_unavailable": true,
                "active_imported_signer_unavailable": true,
                "copied_selection_refused": true,
                "duplicate_selection_refused": true,
                "wrong_factor_refused": true,
                "changed_selection_refused": true,
                "wrong_backend_refused": true,
                "locked_session_refused": true,
                "wallet_reopened": true,
            }),
        )
    }
}
