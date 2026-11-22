//! Ordinary protected Linux staking host. The fixture selects an independently
//! acquired chain pin and retained native owner. The review hash is only an
//! acknowledgement of the displayed DATA; the native handle stays in-process.
use cec_abci::{cli::NamProfileFiles, client_trust::GuardMode, genesis::ApplicationGenesis};
use cec_core::Id;
use cec_swap_core::private_io::read_private;
use cec_wallet::{
    Result, WalletAdmissionPolicy, WalletError,
    native_chain_trust::NativeTrustInput,
    native_network::{
        AccountRoute, InstalledNetwork, NativeNetwork, NetworkConfiguration, NetworkKind,
        ReleaseDefault,
    },
    native_session::{
        DelegationRequest, ExitAmount, ExitRequest, LifecycleEvent, LocalStakingWallet,
        NativeWallet, Session, StakeActionPreview, StakeRealization, StakeRealizationRequest,
        StakeStage,
    },
    native_staking::{StakingAccount, StakingDetail},
    native_staking_public::StakingPublicQuery,
    pndr_owner_setup::{CreateWallet, SetupEnvironment},
    pndr_recovery_kit::{ArchiveWorkerPin, TransportMode},
    protected_setup::{Credential, ProtectedSetup},
    wallet_accounts::{AccountBinding, AccountContext},
};
use rand_core::{OsRng, RngCore};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    io::{self, BufRead, Read, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{Arc, atomic::AtomicBool},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

const MAX_LINE_BYTES: usize = 16 * 1024;
const OTHER_FIXTURE_NETWORK: Id = [211; 32];

#[derive(Deserialize)]
struct Pin {
    path: PathBuf,
    sha256_hex: String,
}

#[derive(Deserialize)]
struct Selection {
    schema: String,
    root: PathBuf,
    profile: Profile,
    authorization: Pin,
    engine_genesis: Pin,
    history_helper: Pin,
    history_blocks: PathBuf,
    archive_worker: Pin,
    cut: Cut,
    owner: Owner,
    api_address: Option<SocketAddr>,
}

#[derive(Deserialize)]
struct Profile {
    id_hex: String,
    directory: PathBuf,
    block_interval_ms: u64,
    epoch_blocks: u64,
}

#[derive(Deserialize)]
struct Cut {
    height: u64,
    successor: Pin,
}

#[derive(Deserialize)]
struct Owner {
    vault: PathBuf,
    directory: PathBuf,
    identity: Pin,
    password_file: PathBuf,
    chain_guard: PathBuf,
    original_height: u64,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(try_from = "String")]
struct HexId(Id);

impl TryFrom<String> for HexId {
    type Error = &'static str;

    fn try_from(text: String) -> std::result::Result<Self, Self::Error> {
        cec_api::id(&text).map(Self).map_err(|_| "invalid identity")
    }
}

#[derive(Clone, Copy, Deserialize)]
#[serde(try_from = "String")]
struct Decimal(u64);

impl TryFrom<String> for Decimal {
    type Error = &'static str;

    fn try_from(text: String) -> std::result::Result<Self, Self::Error> {
        let value = text
            .parse::<u64>()
            .map_err(|_| "invalid amount or height")?;
        if value.to_string() != text {
            return Err("noncanonical amount or height");
        }
        Ok(Self(value))
    }
}

fn admission(height: Option<Decimal>) -> Result<WalletAdmissionPolicy> {
    match height {
        None => Ok(WalletAdmissionPolicy::NoExpiration),
        Some(Decimal(0)) => Err(WalletError::Request),
        Some(Decimal(height)) => Ok(WalletAdmissionPolicy::ThroughHeight(height)),
    }
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    Delegate {
        pool: HexId,
        principal_atoms: Decimal,
        fee: Decimal,
        through_height: Option<Decimal>,
        review_budget_ms: Option<Decimal>,
    },
    Exit {
        claim: HexId,
        amount_atoms: Option<Decimal>,
        fee: Decimal,
        through_height: Option<Decimal>,
    },
    UnstakeAll {
        fee: Decimal,
        through_height: Option<Decimal>,
    },
    UnstakeChild {
        group: HexId,
    },
    RealizeEntry {
        claim: HexId,
        fee: Decimal,
        through_height: Option<Decimal>,
    },
    RealizeExit {
        claim: HexId,
        fee: Decimal,
        through_height: Option<Decimal>,
    },
    Prove {
        original: HexId,
    },
    Check {
        original: HexId,
    },
    Submit {
        original: HexId,
    },
    ContinueSubmission {
        original: HexId,
    },
    Confirm {
        original: HexId,
    },
    Observe {
        original: HexId,
    },
    ObserveGroup {
        group: HexId,
    },
    Inspect,
    Sync,
    RefreshCut {
        cut: Cut,
    },
    HideAmounts {
        operation: HexId,
        hidden: bool,
    },
    Lock,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReviewReply {
    approve: String,
    after_review: Option<ReviewControl>,
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum ReviewControl {
    SelectionRoundTrip {
        away_operation: HexId,
        back_operation: HexId,
    },
    Lock,
}

fn id(text: &str) -> Id {
    cec_api::id(text).expect("canonical fixture identity")
}

fn exact_pin(pin: &Pin, limit: usize) -> Vec<u8> {
    let raw = read_private(&pin.path, limit).expect("read selected private fixture file");
    assert_eq!(<Id>::from(Sha256::digest(&raw)), id(&pin.sha256_hex));
    raw
}

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(240)
}

fn selected_trust(selection: &Selection, cut: &Cut) -> NativeTrustInput {
    NativeTrustInput::new(
        id(&cut.successor.sha256_hex),
        "Independently acquired and pinned isolated S06 fixture successor".into(),
        cut.successor.path.clone(),
        selection.history_helper.path.clone(),
        selection.engine_genesis.path.clone(),
        selection.history_blocks.clone(),
        selection.owner.chain_guard.clone(),
        GuardMode::Open,
    )
    .expect("native trust input")
}

fn verify_cut(wallet: &NativeWallet, session: &Session, cut: &Cut) -> Result<()> {
    let report = wallet
        .current_chain_observation(session)
        .map_err(|_| WalletError::History)?;
    let display = serde_json::to_value(report).map_err(|_| WalletError::History)?;
    if display["state_height"].as_u64() != Some(cut.height) {
        return Err(WalletError::History);
    }
    Ok(())
}

fn display(value: &impl serde::Serialize) -> Value {
    serde_json::to_value(value).expect("serialize native display DATA")
}

fn ok(value: Value) -> Value {
    json!({"phase": "result", "outcome": "ok", "status": value})
}

fn refused(error: WalletError) -> Value {
    json!({"phase": "result", "outcome": "refused", "reason": error.to_string()})
}

fn uncertain(original: Id, error: WalletError) -> Value {
    json!({
        "phase": "result",
        "outcome": "uncertain",
        "original": hex::encode(original),
        "reason": error.to_string(),
    })
}

struct Transport<R, W> {
    input: R,
    output: W,
}

impl<R: BufRead, W: Write> Transport<R, W> {
    fn read<T: for<'de> Deserialize<'de>>(&mut self) -> io::Result<Option<T>> {
        let mut buffer = Vec::new();
        self.input
            .by_ref()
            .take(MAX_LINE_BYTES as u64 + 1)
            .read_until(b'\n', &mut buffer)?;
        if buffer.is_empty() {
            return Ok(None);
        }
        if buffer.len() > MAX_LINE_BYTES || buffer.last() != Some(&b'\n') {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "request line"));
        }
        serde_json::from_slice(&buffer)
            .map(Some)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "request DATA"))
    }

    fn send(&mut self, value: &Value) -> io::Result<()> {
        serde_json::to_writer(&mut self.output, value)?;
        self.output.write_all(b"\n")?;
        self.output.flush()
    }

    fn reviewed(
        &mut self,
        id_field: &str,
        id: Id,
        review: Value,
    ) -> io::Result<Option<ReviewReply>> {
        let mut review_nonce = [0; 32];
        OsRng
            .try_fill_bytes(&mut review_nonce)
            .map_err(|_| io::Error::other("review nonce"))?;
        let mut response = json!({
            "phase": "review",
            "review": review,
            "review_nonce": hex::encode(review_nonce),
        });
        response[id_field] = json!(hex::encode(id));
        let sha = hex::encode(Sha256::digest(serde_json::to_vec(&response)?));
        response["review_sha256"] = json!(sha);
        self.send(&response)?;
        Ok(self
            .read::<ReviewReply>()?
            .filter(|reply| reply.approve == sha))
    }
}

enum HostExit {
    EndOfInput,
    Lock,
    LockPendingReview,
}

struct Actions<'a> {
    wallet: Option<LocalStakingWallet<'a>>,
    native: &'a NativeWallet,
    session: &'a Session,
    network: NativeNetwork,
    account: AccountRoute,
    env: &'a SetupEnvironment<'a>,
    selection: &'a Selection,
    api: SocketAddr,
    locked_review: bool,
}

impl<'a> Actions<'a> {
    fn wallet(&mut self) -> Result<&mut LocalStakingWallet<'a>> {
        if self.wallet.is_none() {
            self.wallet = Some(
                self.native
                    .open_local_staking(self.session, self.env, self.api)?,
            );
        }
        self.wallet.as_mut().ok_or(WalletError::RecoveryGuarded)
    }

    fn inspect(&mut self) -> Result<Value> {
        // The passive inventory uses the wallet's retained reader. Release the
        // writer held by the local action lane before opening that reader.
        self.wallet = None;
        self.network.publish_staking(
            &self.network.staking_selection()?,
            self.native,
            self.session,
            &self.env.genesis,
            StakingAccount::Selected(&self.account),
            &StakingPublicQuery::default(),
            StakingDetail::Advanced,
            deadline(),
            display,
        )
    }

    fn refresh_cut(&self, cut: &Cut) -> Result<Value> {
        self.native
            .rebootstrap_chain_trust(
                self.session,
                &selected_trust(self.selection, cut),
                deadline(),
            )
            .map_err(|_| WalletError::History)?;
        verify_cut(self.native, self.session, cut)?;
        Ok(json!({"phase": "result", "outcome": "ok", "height": cut.height.to_string()}))
    }

    fn execute<R: BufRead, W: Write>(
        &mut self,
        request: Request,
        transport: &mut Transport<R, W>,
    ) -> io::Result<Value> {
        match request {
            Request::Inspect => return Ok(self.inspect().map(ok).unwrap_or_else(refused)),
            Request::RefreshCut { cut } => {
                return Ok(self.refresh_cut(&cut).unwrap_or_else(refused));
            }
            Request::HideAmounts { operation, hidden } => {
                return Ok(self
                    .network
                    .set_hide_amounts(operation.0, hidden)
                    .map(|()| ok(json!({"hidden": hidden})))
                    .unwrap_or_else(refused));
            }
            _ => {}
        }

        if let Err(error) = self.wallet() {
            return Ok(refused(error));
        }
        let wallet = self.wallet.as_mut().expect("open local action wallet");
        let network = &mut self.network;
        let account = &self.account;
        let due = deadline();
        let preview = match request {
            Request::Delegate {
                pool,
                principal_atoms,
                fee,
                through_height,
                review_budget_ms,
            } => (|| {
                let preview_deadline = match review_budget_ms {
                    Some(Decimal(ms @ 1..=120_000)) => Instant::now() + Duration::from_millis(ms),
                    Some(_) => return Err(WalletError::Request),
                    None => due,
                };
                wallet.preview_delegation(
                    network,
                    account,
                    DelegationRequest {
                        pool: pool.0,
                        principal_atoms: principal_atoms.0,
                        fee: fee.0,
                        admission: admission(through_height)?,
                    },
                    preview_deadline,
                )
            })(),
            Request::Exit {
                claim,
                amount_atoms,
                fee,
                through_height,
            } => admission(through_height).and_then(|admission| {
                wallet.preview_exit(
                    network,
                    account,
                    ExitRequest {
                        claim: claim.0,
                        amount: amount_atoms.map_or(ExitAmount::All, |v| ExitAmount::Atoms(v.0)),
                        fee: fee.0,
                        admission,
                    },
                    due,
                )
            }),
            Request::RealizeEntry {
                claim,
                fee,
                through_height,
            } => preview_realization(
                wallet,
                network,
                account,
                claim,
                fee,
                through_height,
                StakeRealization::Entry,
                due,
            ),
            Request::RealizeExit {
                claim,
                fee,
                through_height,
            } => preview_realization(
                wallet,
                network,
                account,
                claim,
                fee,
                through_height,
                StakeRealization::Exit,
                due,
            ),
            Request::UnstakeChild { group } => {
                wallet.preview_unstake_child(network, account, group.0, due)
            }
            Request::UnstakeAll {
                fee,
                through_height,
            } => {
                let preview = admission(through_height).and_then(|admission| {
                    wallet.preview_unstake_all(network, account, fee.0, admission, due)
                });
                let mut preview = match preview {
                    Ok(preview) => preview,
                    Err(error) => return Ok(refused(error)),
                };
                let (group, review) = match wallet.publish_unstake_all_review(
                    network,
                    account,
                    &mut preview,
                    |review| (id(&review.group), display(review)),
                ) {
                    Ok(review) => review,
                    Err(error) => return Ok(refused(error)),
                };
                if !transport
                    .reviewed("group", group, review)?
                    .is_some_and(|reply| reply.after_review.is_none())
                {
                    return Ok(refused(WalletError::Request));
                }
                return Ok(wallet
                    .accept_unstake_all(network, account, preview)
                    .map(|retained| {
                        assert_eq!(retained, group);
                        json!({"phase": "result", "outcome": "ok", "group": hex::encode(group)})
                    })
                    .unwrap_or_else(refused));
            }
            Request::Observe { original } => {
                return Ok(wallet
                    .publish_stake_original(network, account, original.0, due, display)
                    .map(ok)
                    .unwrap_or_else(refused));
            }
            Request::ObserveGroup { group } => {
                return Ok(wallet
                    .observe_unstake_all(network, account, group.0, due, display)
                    .map(ok)
                    .unwrap_or_else(refused));
            }
            Request::Sync => {
                return Ok(wallet
                    .sync_stake_history(network, account, due)
                    .map(|height| {
                        json!({"phase": "result", "outcome": "ok", "height": height.to_string()})
                    })
                    .unwrap_or_else(refused));
            }
            Request::ContinueSubmission { original } => {
                let mut preview =
                    match wallet.preview_stake_continuation(network, account, original.0, due) {
                        Ok(preview) => preview,
                        Err(error) => return Ok(refused(error)),
                    };
                let review = match wallet.publish_stake_continuation_review(
                    network,
                    account,
                    &mut preview,
                    display,
                ) {
                    Ok(review) => review,
                    Err(error) => return Ok(refused(error)),
                };
                if !transport
                    .reviewed("original", original.0, review)?
                    .is_some_and(|reply| reply.after_review.is_none())
                {
                    return Ok(refused(WalletError::Request));
                }
                return Ok(wallet
                    .continue_stake_submission(network, account, preview, due)
                    .map(|data| ok(display(&data)))
                    .unwrap_or_else(|error| uncertain(original.0, error)));
            }
            Request::Prove { original }
            | Request::Check { original }
            | Request::Submit { original }
            | Request::Confirm { original } => {
                let (stage, label) = match request {
                    Request::Prove { .. } => (StakeStage::Prove, "prove"),
                    Request::Check { .. } => (StakeStage::Check, "check"),
                    Request::Submit { .. } => (StakeStage::Submit, "submit"),
                    Request::Confirm { .. } => (StakeStage::Confirm, "confirm"),
                    _ => unreachable!(),
                };
                if !transport
                    .reviewed("original", original.0, json!({"stage": label}))?
                    .is_some_and(|reply| reply.after_review.is_none())
                {
                    return Ok(refused(WalletError::Request));
                }
                return Ok(wallet
                    .run_stake_stage(network, account, original.0, stage, due)
                    .map(|data| ok(display(&data)))
                    .unwrap_or_else(|error| uncertain(original.0, error)));
            }
            Request::Inspect
            | Request::RefreshCut { .. }
            | Request::HideAmounts { .. }
            | Request::Lock => unreachable!(),
        };
        let mut preview = match preview {
            Ok(preview) => preview,
            Err(error) => return Ok(refused(error)),
        };
        let original = preview.original().id();
        let review = match wallet.publish_action_review(network, account, &mut preview, display) {
            Ok(review) => review,
            Err(error) => return Ok(refused(error)),
        };
        let Some(reply) = transport.reviewed("original", original, review)? else {
            return Ok(refused(WalletError::Request));
        };
        match reply.after_review {
            Some(ReviewControl::Lock) => {
                let revoked = self
                    .native
                    .lifecycle_handle()
                    .notify(LifecycleEvent::ManualLock)
                    .map_err(io::Error::other)?;
                assert!(revoked);
                assert!(wallet.approve_action(network, account, preview).is_err());
                self.locked_review = true;
                return Ok(refused(WalletError::RecoveryGuarded));
            }
            Some(ReviewControl::SelectionRoundTrip {
                away_operation,
                back_operation,
            }) => {
                let selected = AccountContext::from_setup(self.env).network;
                network
                    .select(away_operation.0, OTHER_FIXTURE_NETWORK)
                    .and_then(|()| network.select(back_operation.0, selected))
                    .map_err(io::Error::other)?;
            }
            None => {}
        }
        let approved = match wallet.approve_action(network, account, preview) {
            Ok(approved) => approved,
            Err(error) => return Ok(refused(error)),
        };
        Ok(wallet
            .dispatch_action(network, account, approved, due)
            .map(|retained| {
                assert_eq!(retained.id(), original);
                json!({"phase": "result", "outcome": "ok", "original": hex::encode(original)})
            })
            .unwrap_or_else(|error| uncertain(original, error)))
    }

    fn serve<R: BufRead, W: Write>(
        mut self,
        transport: &mut Transport<R, W>,
    ) -> io::Result<HostExit> {
        while let Some(request) = transport.read()? {
            if matches!(request, Request::Lock) {
                return Ok(HostExit::Lock);
            }
            let result = self.execute(request, transport)?;
            if self.locked_review {
                return Ok(HostExit::LockPendingReview);
            }
            transport.send(&result)?;
        }
        Ok(HostExit::EndOfInput)
    }
}

#[allow(clippy::too_many_arguments)]
fn preview_realization(
    wallet: &mut LocalStakingWallet<'_>,
    network: &NativeNetwork,
    account: &AccountRoute,
    claim: HexId,
    fee: Decimal,
    through_height: Option<Decimal>,
    kind: StakeRealization,
    due: Instant,
) -> Result<StakeActionPreview> {
    wallet.preview_stake_realization(
        network,
        account,
        StakeRealizationRequest {
            claim: claim.0,
            kind,
            fee: fee.0,
            admission: admission(through_height)?,
        },
        due,
    )
}

fn main() -> io::Result<()> {
    let mut args = std::env::args_os().skip(1);
    let path = PathBuf::from(args.next().expect("staking action fixture selection"));
    let view_only = args.next().is_some_and(|mode| {
        assert_eq!(mode, "--view-only");
        true
    });
    assert!(args.next().is_none());
    let selected = read_private(&path, MAX_LINE_BYTES).expect("read private fixture selection");
    let selection: Selection = serde_json::from_slice(&selected).expect("fixture selection format");
    assert_eq!(
        selection.schema,
        "cec-w21-w27-s06-staking-actions-fixture-v1"
    );
    assert_eq!(
        selection.root.canonicalize().expect("fixture root"),
        selection.root
    );
    assert_eq!(selection.owner.vault, selection.root.join("owner"));
    assert_eq!(
        selection.owner.directory,
        selection.owner.vault.join("account")
    );
    let auth = exact_pin(&selection.authorization, 256 * 1024);
    let permit: Value = serde_json::from_slice(&auth).expect("selected permit format");
    assert_eq!(
        permit["native_artifacts"]["observer_sha256_hex"].as_str(),
        Some(selection.history_helper.sha256_hex.as_str())
    );
    let config_file = selection.engine_genesis.path.with_file_name("config.toml");
    let node = permit["nodes"]
        .as_array()
        .expect("enrolled nodes")
        .iter()
        .find(|node| {
            node["engine_config_path"].as_str().map(Path::new) == Some(config_file.as_path())
        })
        .expect("exact selected permit member");
    let rpc = format!(
        "http://{}",
        node["engine_rpc"].as_str().expect("selected RPC")
    );
    let api: SocketAddr = node["api_address"]
        .as_str()
        .expect("selected API")
        .parse()
        .expect("API address");
    assert!(selection.api_address.is_none_or(|selected| selected == api));

    let profile = NamProfileFiles::load(&selection.profile.directory).expect("selected profile");
    let genesis = Arc::new(
        ApplicationGenesis::load_dpos_s01_candidate_with_cancel(
            &selection.history_helper.path,
            &selection.engine_genesis.path,
            &rpc,
            id(&selection.engine_genesis.sha256_hex),
            id(permit["config_hash_hex"]
                .as_str()
                .expect("selected configuration")),
            profile.artifacts(),
            profile.trust(),
            &auth,
            &selection.root,
            Arc::new(AtomicBool::new(false)),
            deadline(),
        )
        .expect("authenticate isolated application genesis"),
    );
    let staking = genesis.ledger().staking().expect("staking profile");
    assert_eq!(selection.profile.block_interval_ms, 12_000);
    assert_eq!(selection.profile.epoch_blocks, 5);
    assert_eq!(
        staking.config().epoch_blocks(),
        selection.profile.epoch_blocks
    );
    assert_eq!(
        staking.config().local_profile,
        id(&selection.profile.id_hex)
    );
    let env = SetupEnvironment {
        genesis,
        history_helper: &selection.history_helper.path,
        engine_genesis: &selection.engine_genesis.path,
        history_blocks: &selection.history_blocks,
        original_height: selection.owner.original_height,
        archive_worker: ArchiveWorkerPin {
            path: selection.archive_worker.path.clone(),
            sha256: id(&selection.archive_worker.sha256_hex),
        },
    };
    let context = AccountContext::from_setup(&env);
    let identity: Value = serde_json::from_slice(&exact_pin(&selection.owner.identity, 4096))
        .expect("protected owner identity");
    let owner_id = |name: &str| id(identity[name].as_str().expect("selected owner field"));
    assert_eq!(owner_id("network_id_hex"), context.network);
    let vault_id = owner_id("vault_id_hex");
    let binding = AccountBinding {
        backend: cec_wallet_catalog::BackendReference {
            opaque_id: owner_id("backend_id_hex"),
            version: 1,
            genesis: context.genesis,
            configuration: context.configuration,
            profile: context.profile,
        },
        context,
    };
    let create = CreateWallet {
        command_id: hex::decode(
            identity["setup_command_id_hex"]
                .as_str()
                .expect("setup command"),
        )
        .expect("setup command hex")
        .try_into()
        .expect("setup command bytes"),
        directory: selection.owner.directory.clone(),
        transport: TransportMode::Off,
    };
    let password = Zeroizing::new(
        read_private(&selection.owner.password_file, 32).expect("read private fixture credential"),
    );
    let credential = || Credential::Password {
        slot: [0xa7; 16],
        password: &password,
    };
    let vault = &selection.owner.vault;
    let mut custody =
        ProtectedSetup::open(vault, vault_id, credential()).expect("authenticate selected custody");
    let account =
        AccountRoute::authenticate(&custody, &binding).expect("authenticate account route");
    let selected = InstalledNetwork {
        id: context.network,
        label: "Isolated staking fixture".into(),
        context,
        kind: NetworkKind::Mainnet,
        enabled: true,
        release_qualified: true,
    };
    // This second context can be selected in the view. It has no enrolled
    // account, chain trust, or owner for a financial action.
    let other = InstalledNetwork {
        id: OTHER_FIXTURE_NETWORK,
        label: "Alternate fixture selection".into(),
        context: AccountContext {
            network: OTHER_FIXTURE_NETWORK,
            genesis: [212; 32],
            configuration: [213; 32],
            profile: [214; 32],
        },
        ..selected.clone()
    };
    let config = NetworkConfiguration::new(
        vec![selected, other],
        ReleaseDefault::Production {
            mainnet: context.network,
        },
    )
    .expect("isolated network selection");
    let mut network = NativeNetwork::open(&mut custody, credential(), config)
        .expect("open selected native network");
    drop(custody);
    let opening = NativeWallet::begin_open(vault, vault_id).expect("select native owner");
    let (mut wallet, session) = if view_only {
        opening.open_methods(credential())
    } else {
        opening.open(credential(), &binding, &create, &env)
    }
    .expect("open protected native custody");
    drop(password);
    network
        .attach_native(&wallet, &session)
        .expect("attach native session");
    wallet
        .provision_chain_trust(
            &session,
            env.genesis.clone(),
            &selected_trust(&selection, &selection.cut),
            deadline(),
        )
        .expect("authenticate selected signed chain cut");
    verify_cut(&wallet, &session, &selection.cut).expect("selected financial head");

    let mut transport = Transport {
        input: io::stdin().lock(),
        output: io::stdout().lock(),
    };
    let result = Actions {
        wallet: None,
        native: &wallet,
        session: &session,
        network,
        account,
        env: &env,
        selection: &selection,
        api,
        locked_review: false,
    }
    .serve(&mut transport);
    // Retire the native session even if the transport lost the result.
    let locked = wallet.lock().map_err(io::Error::other);
    let completed = result?;
    locked?;
    match completed {
        HostExit::EndOfInput => {}
        HostExit::Lock => transport.send(&ok(json!({"locked": true})))?,
        HostExit::LockPendingReview => {
            let error = wallet
                .open_local_staking(&session, &env, api)
                .err()
                .ok_or_else(|| io::Error::other("retired session opened the action lane"))?;
            transport.send(&refused(error))?;
        }
    }
    Ok(())
}
