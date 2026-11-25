//! Normal protected Linux host for one disposable S12 operator fixture.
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
    use cec_abci::{cli::NamProfileFiles, client_trust::GuardMode, genesis::ApplicationGenesis};
    use cec_core::Id;
    use cec_swap_core::private_io::read_private;
    use cec_wallet::{
        interactive_authority::Session,
        native_local_node::{
            self,
            operator_admin::{
                Administrator, Edit, Intent, IntentReview, MetadataFacts, MetadataStatus,
            },
            operator_stop::{StopOriginalId, StopOutcome, StopReview},
            signer_test_service::{Action, Selection, SignerState, SignerStatus},
        },
        native_network::{
            AccountRoute, InstalledNetwork, NativeNetwork, NetworkConfiguration, NetworkKind,
            ReleaseDefault,
        },
        native_session::{NativeTrustInput, NativeWallet},
        native_setup::{NativeSetup, ProtectionChoice, SetupIntent},
        protected_setup::{Credential, ProtectedSetup, Protection},
        wallet_accounts::{AccountBinding, AccountContext},
        wallet_recovery_package::portable::random_package_id,
    };
    use serde::{Deserialize, Serialize, de::DeserializeOwned};
    use serde_json::{Value, json};
    use sha2::{Digest, Sha256};
    use std::{
        fs::{self, OpenOptions},
        io::{self, Write},
        os::unix::fs::OpenOptionsExt,
        path::{Path, PathBuf},
        sync::{Arc, atomic::AtomicBool},
        thread,
        time::{Duration, Instant},
    };
    use zeroize::Zeroizing;

    mod operator_audit {
        include!("local_operator_audit/mod.rs");
    }

    type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
    const SLOT: [u8; 16] = [12; 16];

    fn check(condition: bool, reason: &str) -> Result<()> {
        if condition {
            Ok(())
        } else {
            Err(io::Error::other(reason).into())
        }
    }

    fn stage<T>(name: &str, result: std::result::Result<T, impl std::fmt::Debug>) -> Result<T> {
        result.map_err(|error| io::Error::other(format!("{name}: {error:?}")).into())
    }

    fn id(text: &str) -> Result<Id> {
        stage("fixture identity", cec_api::id(text))
    }

    fn credential(factor: &[u8]) -> Credential<'_> {
        Credential::Password {
            slot: SLOT,
            password: factor,
        }
    }

    fn marker(output: &Path, name: &str, facts: &impl Serialize) -> Result<()> {
        let path = output.join(name);
        let pending = path.with_extension("pending");
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&pending)?;
        serde_json::to_writer(&mut file, facts)?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        fs::hard_link(&pending, path)?;
        fs::remove_file(pending)?;
        fs::File::open(output)?.sync_all()?;
        Ok(())
    }

    fn wait_marker<T: DeserializeOwned>(output: &Path, name: &str, seconds: u64) -> Result<T> {
        let deadline = Instant::now() + Duration::from_secs(seconds);
        let path = output.join(name);
        while Instant::now() < deadline {
            check(!output.join("abort.json").try_exists()?, "fixture aborted")?;
            if path.try_exists()? {
                return read_json(&path);
            }
            thread::sleep(Duration::from_millis(120));
        }
        Err(io::Error::new(io::ErrorKind::TimedOut, format!("waiting for {name}")).into())
    }

    fn read_json<T: DeserializeOwned>(path: &Path) -> Result<T> {
        let raw = stage("private fixture input", read_private(path, 1024 * 1024))?;
        Ok(serde_json::from_slice(&raw)?)
    }

    fn configuration(context: AccountContext, alternate: Id) -> Result<NetworkConfiguration> {
        let installed = |label: &str, context: AccountContext| InstalledNetwork {
            id: context.network,
            label: label.into(),
            context,
            kind: NetworkKind::Testnet,
            enabled: true,
            release_qualified: true, // Restricted to this local development fixture.
        };
        Ok(NetworkConfiguration::new(
            vec![
                installed("S12 isolated S01 fixture", context),
                installed(
                    "S12 separate fixture selection",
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

    #[derive(Deserialize, Serialize)]
    struct CustodyBinding {
        vault: Id,
        backend: Id,
        alternate: Id,
        network: Id,
        configuration: Id,
        profile: Id,
        genesis: Id,
    }

    impl CustodyBinding {
        fn new(context: AccountContext) -> Result<Self> {
            Ok(Self {
                vault: random_package_id()?,
                backend: random_package_id()?,
                alternate: random_package_id()?,
                network: context.network,
                configuration: context.configuration,
                profile: context.profile,
                genesis: context.genesis,
            })
        }

        fn context(&self) -> AccountContext {
            AccountContext {
                network: self.network,
                configuration: self.configuration,
                profile: self.profile,
                genesis: self.genesis,
            }
        }

        fn account(&self) -> AccountBinding {
            AccountBinding {
                backend: cec_wallet_catalog::BackendReference {
                    opaque_id: self.backend,
                    version: 1,
                    genesis: self.genesis,
                    configuration: self.configuration,
                    profile: self.profile,
                },
                context: self.context(),
            }
        }
    }

    fn create_custody(output: &Path, binding: &CustodyBinding, factor: &[u8]) -> Result<Id> {
        let wallet_root = output.join("custody");
        let creation = SetupIntent::create(
            random_package_id()?,
            binding.vault,
            random_package_id()?,
            binding.network,
            &wallet_root,
            "S12 isolated spending wallet",
            ProtectionChoice::Password { slot: SLOT },
        )?;
        let mut setup = NativeSetup::begin(&output.join("setup"), creation)?;
        let mut custody = setup.create_root(
            Protection::Password {
                slot: SLOT,
                password: factor,
            },
            credential(factor),
        )?;
        setup.allocate_initial(&mut custody, credential(factor))?;
        let owner = setup.public_owner(&custody)?;
        // A saved private factor is fixture input to the second OS process.
        // It is separate from the wallet files and never emitted in evidence.
        let mut recovery = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(output.join("fixture-factor.bin"))?;
        recovery.write_all(factor)?;
        recovery.sync_all()?;
        marker(output, "fixture-custody.json", binding)?;
        Ok(owner)
    }

    fn prepare_desktop_custody(root: &Path, output: &Path, selector: Id) -> Result<()> {
        let selection = stage(
            "read exact S12 desktop installation",
            Selection::read_operator(root, selector),
        )?;
        let selected = selection.context();
        let binding = CustodyBinding::new(AccountContext {
            network: selected.network,
            configuration: selected.configuration,
            profile: selected.profile,
            genesis: selected.genesis,
        })?;
        let random = Zeroizing::new(random_package_id()?);
        let factor = Zeroizing::new(hex::encode(&random[..]));
        let owner = create_custody(output, &binding, factor.as_bytes())?;
        marker(
            output,
            "desktop-custody-ready.json",
            &json!({"wallet_owner_hex": hex::encode(owner)}),
        )
    }

    fn open(
        output: &Path,
        binding: &CustodyBinding,
        factor: &[u8],
    ) -> Result<(
        NativeWallet,
        Session,
        NativeNetwork,
        AccountRoute,
        AccountRoute,
    )> {
        let root = output.join("custody");
        let mut protected = ProtectedSetup::open(&root, binding.vault, credential(factor))?;
        let mut network = NativeNetwork::open(
            &mut protected,
            credential(factor),
            configuration(binding.context(), binding.alternate)?,
        )?;
        let account = AccountRoute::authenticate(&protected, &binding.account())?;
        let mut other_binding = binding.account();
        other_binding.backend.opaque_id = random_package_id()?;
        let other = AccountRoute::authenticate(&protected, &other_binding)?;
        drop(protected);
        let (wallet, session) =
            NativeWallet::begin_open(&root, binding.vault)?.open_methods(credential(factor))?;
        network.attach_native(&wallet, &session)?;
        Ok((wallet, session, network, account, other))
    }

    #[derive(Deserialize)]
    struct HistoryCut {
        header_height: u64,
        pin_sha256: String,
    }

    #[derive(Deserialize)]
    struct AdminGate {
        #[serde(flatten)]
        cut: HistoryCut,
        pool: String,
        administrator: String,
        metadata_name: String,
    }

    #[derive(Deserialize)]
    struct ChainSelection {
        genesis_sha256: String,
        permit_sha256: String,
    }

    struct ChainFiles {
        genesis: Arc<ApplicationGenesis>,
        helper: PathBuf,
        native_genesis: PathBuf,
        history: PathBuf,
    }

    impl ChainFiles {
        fn load(root: &Path, gate: &ChainSelection) -> Result<Self> {
            let proof = NamProfileFiles::load(&root.join("profile"))?;
            let auth = stage(
                "exact selected S01 permit",
                read_private(&root.join("authorization.json"), 1024 * 1024),
            )?;
            check(
                <Id>::from(Sha256::digest(&auth)) == id(&gate.permit_sha256)?,
                "selected permit changed",
            )?;
            let permit: Value = serde_json::from_slice(&auth)?;
            let native_genesis = root.join("v0/engine/config/genesis.json");
            let helper = root.join("bin/helper");
            let rpc = format!(
                "http://{}",
                permit["nodes"][0]["engine_rpc"]
                    .as_str()
                    .ok_or_else(|| io::Error::other("selected peer RPC"))?
            );
            let genesis = Arc::new(ApplicationGenesis::load_dpos_s01_candidate_with_cancel(
                &helper,
                &native_genesis,
                &rpc,
                id(&gate.genesis_sha256)?,
                id(permit["config_hash_hex"]
                    .as_str()
                    .ok_or_else(|| io::Error::other("selected config hash"))?)?,
                proof.artifacts(),
                proof.trust(),
                &auth,
                root,
                Arc::new(AtomicBool::new(false)),
                Instant::now() + Duration::from_secs(170),
            )?);
            let staking = genesis
                .ledger()
                .staking()
                .ok_or_else(|| io::Error::other("selected staking profile"))?;
            check(
                staking.config().epoch_blocks() == 5,
                "selected profile has a different staking epoch",
            )?;
            Ok(Self {
                genesis,
                helper,
                native_genesis,
                history: root.join("history"),
            })
        }
    }

    struct Host<'a> {
        wallet: &'a NativeWallet,
        session: &'a Session,
        network: &'a mut NativeNetwork,
        account: &'a AccountRoute,
        other_account: &'a AccountRoute,
        factor: &'a [u8],
        output: &'a Path,
    }

    impl Host<'_> {
        fn signer_status(&self) -> Result<SignerStatus> {
            Ok(self
                .wallet
                .local_test_signer_status(self.session, self.network, self.account)?)
        }

        fn signer_action(&self, action: Action) -> Result<()> {
            let review = self.wallet.preview_local_test_signer(
                self.session,
                self.network,
                self.account,
                action,
            )?;
            let grant = self.wallet.authorize_sensitive(
                self.session,
                review.authorization_preview(),
                credential(self.factor),
            )?;
            Ok(self.wallet.apply_local_test_signer(
                self.session,
                self.network,
                self.account,
                review,
                &grant,
            )?)
        }

        fn enroll(
            &mut self,
            selection: Selection,
            root: &Path,
            digest: Id,
            binding: &CustodyBinding,
        ) -> Result<()> {
            let stale = self.wallet.preview_local_test_signer_setup(
                self.session,
                self.network,
                self.account,
                selection,
            )?;
            let grant = self.wallet.authorize_sensitive(
                self.session,
                stale.authorization_preview(),
                credential(self.factor),
            )?;
            self.network
                .select(random_package_id()?, binding.alternate)?;
            check(
                self.signer_status().is_err(),
                "different network authorized original signer account",
            )?;
            self.network.select(random_package_id()?, binding.network)?;
            check(
                self.wallet
                    .apply_local_test_signer_setup(
                        self.session,
                        self.network,
                        self.account,
                        stale,
                        &grant,
                    )
                    .is_err(),
                "A to B to A revived stale signer setup",
            )?;
            let current = stage(
                "current selected installation",
                Selection::read_operator(root, digest),
            )?;
            let review = self.wallet.preview_local_test_signer_setup(
                self.session,
                self.network,
                self.account,
                current,
            )?;
            let grant = self.wallet.authorize_sensitive(
                self.session,
                review.authorization_preview(),
                credential(self.factor),
            )?;
            Ok(self.wallet.apply_local_test_signer_setup(
                self.session,
                self.network,
                self.account,
                review,
                &grant,
            )?)
        }

        fn wait_signing(&self, through: u64) -> Result<SignerStatus> {
            let deadline = Instant::now() + Duration::from_secs(45);
            while Instant::now() < deadline {
                let status = self.signer_status()?;
                check(status.state != SignerState::Guarded, "guarded local signer")?;
                if status.state == SignerState::SigningReady
                    && status
                        .current
                        .as_ref()
                        .is_some_and(|current| current.committed_height >= through)
                {
                    return Ok(status);
                }
                thread::sleep(Duration::from_millis(200));
            }
            Err(io::Error::other("current signer readiness deadline").into())
        }

        fn trust_cut(&self, cut: &HistoryCut) -> Result<Value> {
            let report =
                serde_json::to_value(self.wallet.current_chain_observation(self.session)?)?;
            let path = self
                .output
                .join(format!("independent-header-{}.json", cut.header_height));
            let pinned_bytes = stage("independent header", read_private(&path, 4096))?;
            check(
                <Id>::from(Sha256::digest(&pinned_bytes)) == id(&cut.pin_sha256)?,
                "independent header pin changed",
            )?;
            let pin: Value = serde_json::from_slice(&pinned_bytes)?;
            check(
                report["state_height"].as_u64() == cut.header_height.checked_sub(1)
                    && report["anchor_height"].as_u64() == Some(cut.header_height)
                    && report["anchor_hash"] == pin["header_hash"],
                "verified signed successor differs from independently selected header",
            )?;
            Ok(report)
        }

        fn provision_trust(&self, files: &ChainFiles, cut: &HistoryCut) -> Result<()> {
            self.wallet.provision_chain_trust(
                self.session,
                files.genesis.clone(),
                &NativeTrustInput::new(
                    id(&cut.pin_sha256)?,
                    "S12 independently selected header from fixture peer v1".into(),
                    self.output
                        .join(format!("independent-header-{}.json", cut.header_height)),
                    files.helper.clone(),
                    files.native_genesis.clone(),
                    files.history.clone(),
                    self.output.join("chain-guard"),
                    GuardMode::Create,
                )?,
                Instant::now() + Duration::from_secs(170),
            )?;
            self.trust_cut(cut)?;
            Ok(())
        }

        fn renew_trust(&self, files: &ChainFiles, cut: &HistoryCut) -> Result<Value> {
            self.wallet.renew_chain_trust(
                self.session,
                &files.native_genesis,
                &files.history,
                cut.header_height,
                Instant::now() + Duration::from_secs(150),
            )?;
            self.trust_cut(cut)
        }

        fn admin(&self, root: &Path, files: &ChainFiles, gate: &AdminGate) -> Result<()> {
            let administrator = Administrator::read(&root.join("fixture-custody/operator-0.key"))?;
            let wrong_administrator =
                Administrator::read(&root.join("fixture-custody/operator-1.key"))?;
            let pool = id(&gate.pool)?;
            check(
                administrator.public_key() == id(&gate.administrator)?
                    && wrong_administrator.public_key() != administrator.public_key(),
                "fixture original administrator identity mismatch",
            )?;
            let registry =
                self.wallet
                    .local_operator_registry(self.session, self.network, self.account)?;
            let row = registry
                .pools
                .iter()
                .find(|row| row.pool == pool)
                .ok_or_else(|| io::Error::other("signed registry omitted selected pool"))?;
            check(
                row.original_administrator == administrator.public_key() && row.sequence == 0,
                "signed registry disagrees on administrator or initial sequence",
            )?;
            marker(self.output, "wallet-registry-before.json", &registry)?;
            let preview = |who: &Administrator, intent: Intent| {
                self.wallet.preview_local_operator_admin(
                    self.session,
                    self.network,
                    self.account,
                    who,
                    intent,
                )
            };
            let metadata = || Intent::Edit {
                pool,
                edit: Edit::Metadata {
                    metadata: gate.metadata_name.clone(),
                },
            };
            check(
                preview(&wrong_administrator, metadata()).is_err(),
                "different administrator previewed edit",
            )?;
            check(
                matches!(
                    preview(&administrator, Intent::Register)?,
                    IntentReview::Unavailable(_)
                ),
                "unqualified Register executable",
            )?;
            check(
                row.commission.current_rate == 0 && row.commission.current_maximum == 0,
                "selected original commission differs from the reviewed zero-rate fixture",
            )?;
            check(
                matches!(
                    preview(
                        &administrator,
                        Intent::Edit {
                            pool,
                            edit: Edit::Commission {
                                current: 1,
                                maximum: 1
                            }
                        }
                    )?,
                    IntentReview::Unavailable(_)
                ),
                "unsupported commission increase executable",
            )?;
            let IntentReview::Metadata(review) = preview(&administrator, metadata())? else {
                return Err(io::Error::other("exact original Metadata unavailable").into());
            };
            let facts = review.facts().clone();
            check(
                facts.original.pool == pool
                    && facts.original.sequence == 1
                    && facts.administrator == administrator.public_key()
                    && facts.fee_atoms == 0
                    && facts.metadata == gate.metadata_name
                    && facts.cut.height == gate.cut.header_height - 1,
                "review changed exact pool, sequence, admin, fee, name or cut",
            )?;
            marker(self.output, "wallet-admin-review.json", &facts)?;
            let grant = self.wallet.authorize_sensitive(
                self.session,
                review.authorization_preview(),
                credential(self.factor),
            )?;
            let submitted = self.wallet.apply_local_operator_metadata(
                self.session,
                self.network,
                self.account,
                &administrator,
                *review,
                &grant,
            )?;
            let txid = submitted
                .transaction
                .ok_or_else(|| io::Error::other("original transaction missing"))?;
            let candidate_sha = submitted
                .candidate_sha256
                .ok_or_else(|| io::Error::other("original canonical bytes hash missing"))?;
            check(
                submitted.facts == facts
                    && matches!(
                        submitted.status,
                        MetadataStatus::Submitted | MetadataStatus::Unknown
                    ),
                "admin submission did not retain exact approved original",
            )?;
            marker(
                self.output,
                "wallet-admin-submitted.json",
                &json!({
                    "candidate_sha256": hex::encode(candidate_sha), "transaction": hex::encode(txid),
                    "request": hex::encode(facts.original.request), "fee_atoms": facts.fee_atoms,
                    "dispatch_reply": format!("{:?}", submitted.status),
                }),
            )?;
            // Before independently confirming inclusion, same pool/sequence has
            // a durable original. Preview cannot reserve a replacement.
            check(
                preview(&administrator, metadata()).is_err(),
                "duplicate unresolved admin edit previewed",
            )?;
            let included: HistoryCut = wait_marker(self.output, "admin-included.json", 230)?;
            let signed = self.renew_trust(files, &included)?;
            let found = self.wallet.local_operator_metadata_original(
                self.session,
                self.network,
                self.account,
                facts.original,
            )?;
            let receipt = found
                .receipt
                .ok_or_else(|| io::Error::other("signed successor has no exact control receipt"))?;
            check(
                found.facts == facts
                    && found.transaction == Some(txid)
                    && found.status == MetadataStatus::Effective
                    && receipt.transaction == txid
                    && receipt.candidate_sha256 == candidate_sha
                    && receipt.pool == pool
                    && receipt.request_id == facts.original.request
                    && receipt.original_administrator == administrator.public_key()
                    && receipt.sequence == facts.original.sequence
                    && receipt.metadata == gate.metadata_name
                    && receipt.fee == 0
                    && receipt.accepted_height == included.header_height - 1
                    && receipt.accepted_height == receipt.effective_height,
                "verified receipt disagrees with exact approved Metadata effect",
            )?;
            let updated =
                self.wallet
                    .local_operator_registry(self.session, self.network, self.account)?;
            let changed = updated
                .pools
                .iter()
                .find(|row| row.pool == pool)
                .ok_or_else(|| io::Error::other("updated signed registry omitted pool"))?;
            check(
                changed.metadata == gate.metadata_name
                    && changed.sequence == facts.original.sequence
                    && serde_json::to_value(&changed.commission)?
                        == serde_json::to_value(&row.commission)?,
                "Metadata edit changed unrelated commission or lacked the new name",
            )?;
            marker(self.output, "wallet-registry-after.json", &updated)?;
            marker(
                self.output,
                "wallet-admin-included.json",
                &json!({
                    "receipt": receipt, "signed_successor": signed, "wrong_administrator_refused": true,
                    "registration_unavailable": true, "commission_increase_unavailable": true,
                    "duplicate_unresolved_refused": true,
                }),
            )
        }

        fn health(&self, name: &str) -> Result<()> {
            let health = self
                .wallet
                .local_test_operator_health(self.session, self.network, self.account)?
                .ok_or_else(|| io::Error::other("selected operator health unavailable"))?;
            marker(self.output, name, &health)
        }

        fn stop(&self) -> Result<()> {
            check(
                self.wallet
                    .preview_local_operator_stop(self.session, self.network, self.other_account)
                    .is_err(),
                "different backend route previewed critical Stop",
            )?;
            check(
                self.wallet
                    .preview_local_test_signer(
                        self.session,
                        self.network,
                        self.account,
                        Action::Stop,
                    )
                    .is_err(),
                "S12 legacy Stop accepted",
            )?;
            let preview = || {
                self.wallet
                    .preview_local_operator_stop(self.session, self.network, self.account)
            };
            let approve = |review: &StopReview, factor| {
                self.wallet.authorize_sensitive(
                    self.session,
                    review.authorization_preview(),
                    credential(factor),
                )
            };
            let lookup = |id| {
                self.wallet.local_operator_stop_original(
                    self.session,
                    self.network,
                    self.account,
                    id,
                )
            };
            let apply = |review, grant| {
                self.wallet.apply_local_operator_stop(
                    self.session,
                    self.network,
                    self.account,
                    review,
                    grant,
                )
            };
            let stale = preview()?;
            let stale_id = stale.original();
            let old_height = stale.cut().committed_height;
            check(
                approve(&stale, b"incorrect fixture password").is_err(),
                "incorrect factor authorized critical Stop",
            )?;
            let stale_grant = approve(&stale, self.factor)?;
            marker(
                self.output,
                "wallet-stop-stale-review.json",
                &json!({"height": old_height}),
            )?;
            let advanced: Value = wait_marker(self.output, "stale-stop-advanced.json", 60)?;
            let height = advanced["height"]
                .as_u64()
                .filter(|h| *h > old_height)
                .ok_or_else(|| io::Error::other("selected Stop cut did not advance"))?;
            let later = self.wait_signing(height)?;
            check(
                apply(stale, &stale_grant).is_err() && lookup(stale_id)?.is_none(),
                "changed native cut dispatched or retained a stale Stop",
            )?;

            let reviewed = preview()?;
            let granted = approve(&reviewed, self.factor)?;
            let crossed = preview()?;
            let crossed_id = crossed.original();
            check(
                apply(crossed, &granted).is_err() && lookup(crossed_id)?.is_none(),
                "another exact Stop approval dispatched or retained a Stop",
            )?;
            let review = preview()?;
            let granted = approve(&review, self.factor)?;
            marker(
                self.output,
                "wallet-stop-original.json",
                &json!({
                    "original": hex::encode(review.original().id()), "cut": review.cut(),
                    "wrong_route_refused": true, "wrong_factor_refused": true,
                    "changed_cut_refused": {"reviewed_height": old_height, "current_height": later.current.map(|cut| cut.committed_height)},
                    "crossed_grant_refused": true,
                }),
            )?;
            // Suppress this reply and later reconcile the same original cold.
            drop(apply(review, &granted)?);
            self.health("wallet-stopped-health.json")?;
            marker(
                self.output,
                "wallet-stopped-status.json",
                &self.signer_status()?,
            )?;
            check(
                self.wallet
                    .preview_local_operator_stop(self.session, self.network, self.account)
                    .is_err(),
                "stopped signer issued another executable Stop review",
            )
        }
    }

    fn cold_custody(output: &Path) -> Result<(CustodyBinding, Zeroizing<Vec<u8>>)> {
        let binding = read_json(&output.join("fixture-custody.json"))?;
        let factor = Zeroizing::new(stage(
            "cold private fixture factor",
            read_private(&output.join("fixture-factor.bin"), 32),
        )?);
        Ok((binding, factor))
    }

    fn cold(output: &Path, selector: Id) -> Result<()> {
        let (binding, factor) = cold_custody(output)?;
        let request: Value = read_json(&output.join("wallet-stop-original.json"))?;
        let original = StopOriginalId::from_id(id(request["original"]
            .as_str()
            .ok_or_else(|| io::Error::other("stop original"))?)?);
        let (mut wallet, session, network, route, other) = open(output, &binding, &factor)?;
        let actual = wallet
            .local_operator_stop_original(&session, &network, &route, original)?
            .ok_or_else(|| io::Error::other("same Stop original absent on cold open"))?;
        check(
            actual.installation == selector,
            "cold Stop original belonged to a different selected installation",
        )?;
        let StopOutcome::Stopped(receipt) = actual.outcome else {
            return Err(io::Error::other("cold Stop original remains uncertain").into());
        };
        check(
            wallet
                .local_operator_stop_original(&session, &network, &other, original)
                .is_err(),
            "different route could recover a protected Stop",
        )?;
        wallet.lock()?;
        check(
            wallet
                .local_operator_stop_original(&session, &network, &route, original)
                .is_err(),
            "locked session could recover protected Stop",
        )?;
        marker(
            output,
            "wallet-cold-original.json",
            &json!({
                "original": hex::encode(original.id()), "cut": actual.cut, "receipt": receipt,
                "wrong_route_refused": true, "locked_refused": true,
            }),
        )
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct AdminDispatch {
        transaction: String,
        candidate_sha256: String,
        request: String,
        fee_atoms: u64,
        dispatch_reply: String,
    }

    fn cold_admin(root: &Path, output: &Path, selector: Id) -> Result<()> {
        let name = root
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| io::Error::other("retained fixture root name"))?;
        check(
            name.starts_with("s12-")
                && cec_core::dpos_s01_candidate::checked_run_root(root)
                && output == root.with_file_name(format!("{name}-wallet"))
                && output.canonicalize()? == output,
            "cold Metadata requires the original S12 root and custody",
        )?;
        let manifest = stage(
            "retained S12 installation manifest",
            read_private(&root.join("s12-operator.json"), 4096),
        )?;
        check(
            <Id>::from(Sha256::digest(&manifest)) == selector,
            "cold Metadata installation pin mismatch",
        )?;
        // The original network selection must already exist. This lookup uses
        // its protected CURRENT lease and never initializes a fresh selection.
        check(
            fs::symlink_metadata(output.join("custody/network-view-v1"))?.is_file(),
            "cold Metadata network selection absent",
        )?;
        let (binding, factor) = cold_custody(output)?;
        let review: MetadataFacts = read_json(&output.join("wallet-admin-review.json"))?;
        let dispatch: AdminDispatch = read_json(&output.join("wallet-admin-submitted.json"))?;
        let original = review.original;
        let transaction = id(&dispatch.transaction)?;
        let candidate_sha = id(&dispatch.candidate_sha256)?;
        check(
            original.request == id(&dispatch.request)?
                && review.fee_atoms == dispatch.fee_atoms
                && dispatch.dispatch_reply == "Unknown",
            "retained Metadata review and unknown dispatch disagree",
        )?;
        let (mut wallet, session, network, route, other) = open(output, &binding, &factor)?;
        check(
            wallet
                .local_test_signer_status(&session, &network, &route)?
                .state
                == SignerState::NotEnrolled,
            "cold Metadata opened a signer owner",
        )?;
        let readback =
            wallet.local_operator_metadata_original(&session, &network, &route, original)?;
        check(
            readback.facts == review
                && readback.transaction == Some(transaction)
                && readback.candidate_sha256 == Some(candidate_sha)
                && readback.status == MetadataStatus::Unknown
                && readback.receipt.is_none(),
            "cold Metadata disagrees with the retained exact unknown original",
        )?;
        check(
            wallet
                .local_operator_metadata_original(&session, &network, &other, original)
                .is_err(),
            "different route could recover protected Metadata",
        )?;
        wallet.lock()?;
        check(
            wallet
                .local_operator_metadata_original(&session, &network, &route, original)
                .is_err(),
            "locked session could recover protected Metadata",
        )?;
        println!(
            "{}",
            json!({
                "pool": hex::encode(original.pool), "sequence": original.sequence,
                "request": hex::encode(original.request), "transaction": hex::encode(transaction),
                "candidate_sha256": hex::encode(candidate_sha), "fee_atoms": review.fee_atoms,
                "status": readback.status, "receipt": readback.receipt, "signer_enrolled": false,
                "wrong_route_refused": true, "locked_refused": true,
            })
        );
        Ok(())
    }

    pub fn run() -> Result<()> {
        let mut args = std::env::args_os().skip(1);
        let root = PathBuf::from(args.next().ok_or_else(|| io::Error::other("S12 root"))?);
        let output = PathBuf::from(
            args.next()
                .ok_or_else(|| io::Error::other("S12 evidence directory"))?,
        );
        let digest = args
            .next()
            .ok_or_else(|| io::Error::other("S12 manifest digest"))?;
        let selector = id(digest
            .to_str()
            .ok_or_else(|| io::Error::other("non-UTF8 manifest digest"))?)?;
        if let Some(flag) = args.next() {
            check(args.next().is_none(), "unsupported fixture options")?;
            return match flag.to_str() {
                Some("--cold") => cold(&output, selector),
                Some("--cold-admin") => cold_admin(&root, &output, selector),
                Some("--prepare-desktop-custody") => {
                    prepare_desktop_custody(&root, &output, selector)
                }
                Some("--audit-public") => operator_audit::run(&root, &output, selector),
                Some("--audit-stop-originals") => {
                    operator_audit::read_originals(&root, &output, selector)
                }
                _ => Err(io::Error::other("unsupported fixture option").into()),
            };
        }
        check(
            native_local_node::availability()
                == native_local_node::Availability::NonSigningNodeUnavailable
                && native_local_node::signer_recovery()
                    == native_local_node::SignerRecovery::Unavailable,
            "release or imported-signer capability became available",
        )?;
        check(
            Selection::read(&root, selector).is_err()
                && Selection::read_operator(&root, [0; 32]).is_err(),
            "unversioned or forged operator selection accepted",
        )?;
        let selection = stage(
            "read exact S12 installation",
            Selection::read_operator(&root, selector),
        )?;
        let selected = selection.context();
        let binding = CustodyBinding::new(AccountContext {
            network: selected.network,
            configuration: selected.configuration,
            profile: selected.profile,
            genesis: selected.genesis,
        })?;
        let factor = Zeroizing::new(random_package_id()?);
        let owner = create_custody(&output, &binding, factor.as_ref())?;
        let (mut wallet, session, mut network, account, other_account) =
            open(&output, &binding, factor.as_ref())?;
        let mut host = Host {
            wallet: &wallet,
            session: &session,
            network: &mut network,
            account: &account,
            other_account: &other_account,
            factor: factor.as_ref(),
            output: &output,
        };
        let result = (|| -> Result<()> {
            check(
                host.signer_status()?.state == SignerState::NotEnrolled,
                "ordinary opening enrolled signer",
            )?;
            host.enroll(selection, &root, selector, &binding)?;
            host.signer_action(Action::Enable)?;
            marker(
                &output,
                "wallet-enabled.json",
                &json!({
                    "state": host.signer_status()?.state, "wallet_owner_hex": hex::encode(owner),
                }),
            )?;
            let selected: ChainSelection = wait_marker(&output, "start-ready.json", 75)?;
            host.signer_action(Action::Start)?;
            marker(&output, "wallet-started.json", &host.signer_status()?)?;
            let files = ChainFiles::load(&root, &selected)?;
            marker(
                &output,
                "wallet-genesis-ready.json",
                &json!({"ready": true}),
            )?;
            let gate: AdminGate = wait_marker(&output, "admin-ready.json", 420)?;
            let live = host.wait_signing(gate.cut.header_height - 1)?;
            marker(&output, "wallet-live-status.json", &live)?;
            host.provision_trust(&files, &gate.cut)?;
            host.health("wallet-live-health.json")?;
            let _: Value = wait_marker(&output, "admin-effect-ready.json", 15)?;
            host.admin(&root, &files, &gate)?;
            host.stop()?;
            let stopped: HistoryCut = wait_marker(&output, "stopped-history-ready.json", 200)?;
            host.renew_trust(&files, &stopped)?;
            host.health("wallet-stopped-verified-health.json")
        })();
        let locked = wallet.lock();
        result?;
        locked?;
        Ok(())
    }
}
