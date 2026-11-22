//! Ordinary linked wallet host for the private S10 lifecycle fixture.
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
        WalletError,
        interactive_authority::Session,
        native_local_node::{
            self,
            test_service::{Action, Observation, Phase, Selection},
        },
        native_network::{
            AccountRoute, InstalledNetwork, NativeNetwork, NetworkConfiguration, NetworkKind,
            ReleaseDefault,
        },
        native_session::NativeWallet,
        protected_setup::{Credential, ProtectedSetup, Protection},
        wallet_accounts::{AccountBinding, AccountContext},
        wallet_recovery_package::portable::random_package_id,
    };
    use serde::Serialize;
    use std::{
        fs::{self, OpenOptions},
        io::{self, Write},
        os::unix::fs::OpenOptionsExt,
        path::{Path, PathBuf},
        thread,
        time::{Duration, Instant},
    };

    type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
    const SLOT: [u8; 16] = [10; 16];
    const PASSWORD: &[u8] = b"Disposable S10 native lifecycle test";
    const PRIMARY: Id = [1; 32];
    const ALTERNATE: Id = [2; 32];

    fn verify(condition: bool, reason: &'static str) -> Result<()> {
        if condition {
            Ok(())
        } else {
            Err(io::Error::other(reason).into())
        }
    }

    fn stage<T>(label: impl std::fmt::Display, result: cec_wallet::Result<T>) -> Result<T> {
        result.map_err(|error| io::Error::other(format!("{label} {error}")).into())
    }

    fn password() -> Credential<'static> {
        Credential::Password {
            slot: SLOT,
            password: PASSWORD,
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

    fn wait_marker(rendezvous: &Path, name: &str, budget: Duration) -> Result<()> {
        let until = Instant::now() + budget;
        let path = rendezvous.join(name);
        let abort = rendezvous.join("abort.json");
        while Instant::now() < until {
            verify(!abort.try_exists()?, "fixture aborted")?;
            if path.try_exists()? {
                return Ok(());
            }
            thread::sleep(Duration::from_millis(150));
        }
        Err(io::Error::new(io::ErrorKind::TimedOut, format!("waiting for {name}")).into())
    }

    fn configuration(context: AccountContext) -> Result<NetworkConfiguration> {
        let installed = |id, label: &str, context| InstalledNetwork {
            id,
            label: label.into(),
            context,
            kind: NetworkKind::Testnet,
            enabled: true,
            release_qualified: true, // Private in-process fixture selection.
        };
        Ok(NetworkConfiguration::new(
            vec![
                installed(PRIMARY, "S10 isolated S01 fixture", context),
                installed(
                    ALTERNATE,
                    "S10 unrelated selection",
                    AccountContext {
                        network: ALTERNATE,
                        ..context
                    },
                ),
            ],
            ReleaseDefault::PublicTestnet { testnet: PRIMARY },
        )?)
    }

    struct Host<'a> {
        wallet: &'a NativeWallet,
        session: &'a Session,
        network: &'a mut NativeNetwork,
        account: &'a AccountRoute,
        rendezvous: &'a Path,
    }

    impl Host<'_> {
        fn action(&self, action: Action) -> Result<()> {
            let review = stage(
                format_args!("{action:?} preview"),
                self.wallet.preview_local_test_node(
                    self.session,
                    self.network,
                    self.account,
                    action,
                ),
            )?;
            verify(review.action() == action, "wrong action review")?;
            if action == Action::Enable {
                marker(self.rendezvous, "preflight.json", review.facts())?;
            }
            let grant = stage(
                format_args!("{action:?} approval"),
                self.wallet.authorize_sensitive(
                    self.session,
                    review.authorization_preview(),
                    password(),
                ),
            )?;
            stage(
                format_args!("{action:?} apply"),
                self.wallet.apply_local_test_node(
                    self.session,
                    self.network,
                    self.account,
                    review,
                    &grant,
                ),
            )?;
            Ok(())
        }

        fn observation(&self) -> Result<Observation> {
            self.wallet
                .local_test_node_status(self.session, self.network, self.account)?
                .ok_or_else(|| io::Error::other("missing selected node").into())
        }

        fn phase(&self, phase: Phase) -> Result<Observation> {
            let observed = self.observation()?;
            verify(observed.phase == phase, "wrong lifecycle phase")?;
            Ok(observed)
        }

        fn ready(&self, minimum: u64) -> Result<Observation> {
            let until = Instant::now() + Duration::from_secs(30);
            while Instant::now() < until {
                let observed = self.observation()?;
                if observed.phase == Phase::Running
                    && observed.health.as_ref().is_some_and(|facts| {
                        facts.consensus_ready
                            && facts.writer_height >= minimum
                            && facts.native_height == Some(facts.writer_height)
                            && facts
                                .observation_age_ms
                                .is_some_and(|age| age <= facts.fresh_for_ms)
                    })
                {
                    return Ok(observed);
                }
                verify(observed.phase != Phase::Unknown, "native readiness unknown")?;
                thread::sleep(Duration::from_millis(200));
            }
            Err(io::Error::other("native readiness deadline").into())
        }

        fn refused_action(&self, action: Action) -> bool {
            self.wallet
                .preview_local_test_node(self.session, self.network, self.account, action)
                .is_err()
        }

        fn exercise(&mut self) -> Result<()> {
            self.phase(Phase::Available)?;
            verify(self.refused_action(Action::Start), "start before enable")?;
            let stale = stage(
                "stale-selection Enable preview",
                self.wallet.preview_local_test_node(
                    self.session,
                    self.network,
                    self.account,
                    Action::Enable,
                ),
            )?;
            verify(
                self.wallet
                    .authorize_sensitive(
                        self.session,
                        stale.authorization_preview(),
                        Credential::Password {
                            slot: SLOT,
                            password: b"wrong",
                        },
                    )
                    .is_err(),
                "wrong factor accepted",
            )?;
            let stale_grant = stage(
                "stale-selection approval",
                self.wallet.authorize_sensitive(
                    self.session,
                    stale.authorization_preview(),
                    password(),
                ),
            )?;
            stage(
                "alternate selection",
                self.network.select(random_package_id()?, ALTERNATE),
            )?;
            verify(
                self.wallet
                    .local_test_node_status(self.session, self.network, self.account)
                    .is_err(),
                "wrong network exposed selected node",
            )?;
            stage(
                "original selection",
                self.network.select(random_package_id()?, PRIMARY),
            )?;
            verify(
                self.wallet
                    .apply_local_test_node(
                        self.session,
                        self.network,
                        self.account,
                        stale,
                        &stale_grant,
                    )
                    .is_err(),
                "stale network review accepted",
            )?;

            self.action(Action::Enable)?;
            marker(
                self.rendezvous,
                "wallet-enabled.json",
                &self.phase(Phase::Enabled)?,
            )?;
            wait_marker(self.rendezvous, "start-ready.json", Duration::from_secs(60))?;
            self.action(Action::Start)?;
            marker(self.rendezvous, "wallet-started.json", &self.observation()?)?;
            wait_marker(
                self.rendezvous,
                "basic-ready.json",
                Duration::from_secs(460),
            )?;
            marker(
                self.rendezvous,
                "wallet-first-health.json",
                &self.ready(10)?,
            )?;
            verify(
                self.refused_action(Action::Remove),
                "running remove enabled",
            )?;
            verify(
                self.refused_action(Action::Resume),
                "running resume enabled",
            )?;
            self.action(Action::Stop)?;
            marker(
                self.rendezvous,
                "wallet-stopped.json",
                &self.phase(Phase::Stopped)?,
            )?;
            wait_marker(
                self.rendezvous,
                "history-ready.json",
                Duration::from_secs(180),
            )?;
            self.action(Action::Resume)?;
            marker(self.rendezvous, "wallet-resumed.json", &self.observation()?)?;
            wait_marker(
                self.rendezvous,
                "resume-ready.json",
                Duration::from_secs(280),
            )?;
            marker(
                self.rendezvous,
                "wallet-resumed-health.json",
                &self.ready(11)?,
            )?;
            self.action(Action::Stop)?;
            verify(
                self.refused_action(Action::Remove),
                "remove enabled while fixture peers were active",
            )?;
            marker(
                self.rendezvous,
                "wallet-final-stopped.json",
                &self.phase(Phase::Stopped)?,
            )?;
            wait_marker(
                self.rendezvous,
                "remove-ready.json",
                Duration::from_secs(180),
            )?;
            self.action(Action::Remove)?;
            self.phase(Phase::Removed)?;
            verify(
                self.refused_action(Action::Resume),
                "removed cache resume enabled",
            )?;
            Ok(())
        }
    }

    pub fn run() -> Result<()> {
        let mut args = std::env::args_os().skip(1);
        let root = PathBuf::from(args.next().ok_or_else(|| io::Error::other("node root"))?);
        let rendezvous = PathBuf::from(args.next().ok_or_else(|| io::Error::other("rendezvous"))?);
        let digest = args
            .next()
            .ok_or_else(|| io::Error::other("selection digest"))?;
        let mut manifest = Id::default();
        hex::decode_to_slice(digest.as_encoded_bytes(), &mut manifest)?;
        verify(args.next().is_none(), "unsupported arguments")?;
        verify(
            native_local_node::availability()
                == native_local_node::Availability::NonSigningNodeUnavailable,
            "unexpected release availability",
        )?;
        verify(
            Selection::read(&root, [0; 32]).is_err(),
            "wrong pin accepted",
        )?;
        let selection =
            Selection::read(&root, manifest).map_err(|_| WalletError::RecoveryGuarded)?;
        let context = selection.context();
        let context = AccountContext {
            network: context.network,
            configuration: context.configuration,
            profile: context.profile,
            genesis: context.genesis,
        };
        let vault = random_package_id()?;
        let wallet_root = rendezvous.join("custody");
        let mut custody = ProtectedSetup::create(
            &wallet_root,
            vault,
            Protection::Password {
                slot: SLOT,
                password: PASSWORD,
            },
            random_package_id()?,
            random_package_id()?,
            "S10 isolated wallet",
        )?;
        custody.allocate_initial_catalog(password())?;
        let mut read_only = NativeNetwork::open_read_only(&custody, configuration(context)?)?;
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
        let observation_route = AccountRoute::authenticate(&custody, &binding)?;
        drop(custody);
        let (observer, read_only_session) =
            NativeWallet::begin_open(&wallet_root, vault)?.open_methods(password())?;
        read_only.attach_native(&observer, &read_only_session)?;
        verify(
            observer
                .local_test_node_status(&read_only_session, &read_only, &observation_route)
                .is_err(),
            "read-only network accepted lifecycle selection",
        )?;
        observer.close()?;
        let mut custody = ProtectedSetup::open(&wallet_root, vault, password())?;
        let mut network = NativeNetwork::open(&mut custody, password(), configuration(context)?)?;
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
        let (mut wallet, session) =
            NativeWallet::begin_open(&wallet_root, vault)?.open_methods(password())?;
        network.attach_native(&wallet, &session)?;
        verify(
            wallet
                .local_test_node_status(&session, &network, &route)?
                .is_none(),
            "default node effect",
        )?;
        marker(
            &rendezvous,
            "wallet-default.json",
            &serde_json::json!({"opened": true, "selected": false}),
        )?;
        wait_marker(&rendezvous, "default-ready.json", Duration::from_secs(60))?;
        verify(
            Selection::read(&wallet_root, manifest).is_err(),
            "wallet path accepted",
        )?;
        stage(
            "bind managed selection",
            wallet.select_local_test_node(&session, &network, &route, selection),
        )?;
        verify(
            wallet
                .local_test_node_status(&session, &network, &other_route)
                .is_err(),
            "wrong backend route accepted",
        )?;

        let run = Host {
            wallet: &wallet,
            session: &session,
            network: &mut network,
            account: &route,
            rendezvous: &rendezvous,
        }
        .exercise();
        let locked = wallet.lock();
        run?;
        locked?;
        verify(
            wallet
                .local_test_node_status(&session, &network, &route)
                .is_err(),
            "locked session accepted",
        )?;
        verify(
            ProtectedSetup::open(&wallet_root, vault, password()).is_ok(),
            "protected vault disappeared",
        )?;
        marker(
            &rendezvous,
            "wallet-finished.json",
            &serde_json::json!({
                "removed": true,
                "wallet_reopen": true,
                "lock_refusal": true
            }),
        )?;
        Ok(())
    }
}
