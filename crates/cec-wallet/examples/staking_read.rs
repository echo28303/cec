//! Ordinary native host for an independently selected stopped S05 fixture.
//! The seeding controller provides retained identities and public pins.
use cec_abci::{cli::NamProfileFiles, client_trust::GuardMode, genesis::ApplicationGenesis};
use cec_core::Id;
use cec_wallet::{
    native_chain_trust::NativeTrustInput,
    native_network::{
        AccountRoute, InstalledNetwork, NativeNetwork, NetworkConfiguration, NetworkKind,
        ReleaseDefault,
    },
    native_session::NativeWallet,
    native_staking::{StakingAccount, StakingDetail, StakingView},
    native_staking_public::{StakingPoolSort, StakingPublicQuery},
    pndr_owner_setup::{CreateWallet, SetupEnvironment},
    pndr_recovery_kit::{ArchiveWorkerPin, TransportMode},
    protected_setup::{Credential, ProtectedSetup},
    wallet_accounts::{AccountBinding, AccountContext},
};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs::OpenOptions,
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::{Arc, atomic::AtomicBool},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

#[derive(Deserialize)]
struct Pin {
    path: PathBuf,
    sha256_hex: String,
}

#[derive(Deserialize)]
struct Selection {
    schema: String,
    root: PathBuf,
    cleanup: Pin,
    profile: Profile,
    authorization: Pin,
    engine_genesis: Pin,
    history_helper: Pin,
    history_blocks: PathBuf,
    archive_worker: Pin,
    cut: Cut,
    later_cut: Cut,
    owner: Owner,
    original: Original,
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

#[derive(Deserialize)]
struct Original {
    transaction: String,
    pool: String,
    inclusion_height: u64,
}

fn id(text: &str) -> Id {
    cec_api::id(text).expect("canonical fixture identity")
}

fn private(path: &Path, limit: u64) -> Vec<u8> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .expect("open selected fixture data");
    let metadata = file.metadata().expect("fixture file metadata");
    assert!(metadata.is_file() && metadata.mode() & 0o777 == 0o600);
    assert_eq!(metadata.uid(), unsafe { libc::geteuid() });
    assert!(metadata.len() <= limit);
    let mut raw = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut raw)
        .expect("read selected fixture data");
    assert!(raw.len() as u64 <= limit);
    raw
}

fn exact_pin(pin: &Pin, limit: u64) -> Vec<u8> {
    let raw = private(&pin.path, limit);
    assert_eq!(<Id>::from(Sha256::digest(&raw)), id(&pin.sha256_hex));
    raw
}

fn save(path: &Path, report: &Value) {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .expect("write new private display evidence");
    file.write_all(&serde_json::to_vec(report).expect("serialize native display"))
        .expect("write native display");
    file.sync_all().expect("sync display evidence");
}

fn configuration(context: AccountContext, switch: bool) -> NetworkConfiguration {
    let base = InstalledNetwork {
        id: context.network,
        label: "Isolated staking fixture".into(),
        context,
        kind: NetworkKind::Mainnet,
        enabled: true,
        release_qualified: true,
    };
    let mut choices = vec![base.clone()];
    if switch {
        choices.push(InstalledNetwork {
            id: [211; 32],
            label: "Other selection for lifecycle check".into(),
            context: AccountContext {
                network: [211; 32],
                ..context
            },
            ..base
        });
    }
    NetworkConfiguration::new(
        choices,
        ReleaseDefault::Production {
            mainnet: context.network,
        },
    )
    .expect("local native selection")
}

fn display(view: &StakingView) -> Value {
    serde_json::to_value(view).expect("serialize native staking data")
}

fn main() {
    let mut args = std::env::args_os().skip(1);
    let selection_path = PathBuf::from(args.next().expect("staking fixture selection"));
    let phase = args.next().unwrap_or_else(|| "read".into());
    let phase = phase.to_str().expect("native fixture phase");
    assert!(
        args.next().is_none()
            && matches!(phase, "read" | "cold" | "view-only" | "lifecycle" | "stale")
    );
    let selection: Selection = serde_json::from_slice(&private(&selection_path, 16384))
        .expect("staking fixture selection format");
    assert_eq!(selection.schema, "cec-w21-w27-s05-staking-read-fixture-v1");
    let root = selection.root;
    assert_eq!(root.canonicalize().expect("fixture root"), root);
    assert_eq!(selection_path, root.join("s05-seed/fixture.json"));
    exact_pin(&selection.cleanup, 65536);
    let auth = exact_pin(&selection.authorization, 256 * 1024);
    let permit: Value = serde_json::from_slice(&auth).expect("selected permit format");
    let config_file = selection.engine_genesis.path.with_file_name("config.toml");
    let node = permit["nodes"]
        .as_array()
        .expect("enrolled nodes")
        .iter()
        .find(|node| {
            node["engine_config_path"].as_str().map(Path::new) == Some(config_file.as_path())
        })
        .expect("engine selected by permit");
    let rpc = format!(
        "http://{}",
        node["engine_rpc"].as_str().expect("declared engine RPC")
    );
    let profile =
        NamProfileFiles::load(&selection.profile.directory).expect("selected proof profile");
    let deadline = Instant::now() + Duration::from_secs(240);
    let genesis = Arc::new(
        ApplicationGenesis::load_dpos_s01_candidate_with_cancel(
            &selection.history_helper.path,
            &selection.engine_genesis.path,
            &rpc,
            id(&selection.engine_genesis.sha256_hex),
            id(permit["config_hash_hex"]
                .as_str()
                .expect("expected config hash")),
            profile.artifacts(),
            profile.trust(),
            &auth,
            &root,
            Arc::new(AtomicBool::new(false)),
            deadline,
        )
        .expect("authenticate S01 application genesis"),
    );
    let staking = genesis
        .ledger()
        .staking()
        .expect("authenticated staking parameters");
    assert_eq!(selection.profile.block_interval_ms, 12_000);
    assert_eq!(
        staking.config().epoch_blocks(),
        selection.profile.epoch_blocks
    );
    assert_eq!(selection.profile.epoch_blocks, 5);
    assert_eq!(
        staking.config().local_profile,
        id(&selection.profile.id_hex)
    );
    let env = SetupEnvironment {
        genesis: genesis.clone(),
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
        .expect("fixture owner identity record");
    let owner_id = |name: &str| id(identity[name].as_str().expect("selected owner field"));
    assert_eq!(owner_id("network_id_hex"), context.network);
    let vault = &selection.owner.vault;
    assert_eq!(*vault, root.join("owner"));
    assert_eq!(selection.owner.directory, vault.join("account"));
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
    let password = Zeroizing::new(private(&selection.owner.password_file, 32));
    let credential = || Credential::Password {
        slot: [0xa7; 16],
        password: &password,
    };
    let mut custody = ProtectedSetup::open(vault, vault_id, credential())
        .expect("authenticate account route custody");
    let mut network = match phase {
        "lifecycle" | "stale" => {
            NativeNetwork::open(&mut custody, credential(), configuration(context, true))
        }
        _ => NativeNetwork::open_read_only(&custody, configuration(context, false)),
    }
    .expect("open native network view");
    let account =
        AccountRoute::authenticate(&custody, &binding).expect("authenticate account route");
    drop(custody);
    let opening = NativeWallet::begin_open(vault, vault_id).expect("select native owner");
    let (mut wallet, session) = if phase == "view-only" {
        opening.open_methods(credential())
    } else {
        opening.open(credential(), &binding, &create, &env)
    }
    .expect("open native fixture custody");
    network
        .attach_native(&wallet, &session)
        .expect("attach actual protected session");
    let trust = |cut: &Cut| {
        NativeTrustInput::new(
            id(&cut.successor.sha256_hex),
            "Independently captured and pinned S01 fixture successor".into(),
            cut.successor.path.clone(),
            selection.history_helper.path.clone(),
            selection.engine_genesis.path.clone(),
            selection.history_blocks.clone(),
            selection.owner.chain_guard.clone(),
            GuardMode::Open,
        )
        .expect("native trust input")
    };
    wallet
        .provision_chain_trust(&session, genesis.clone(), &trust(&selection.cut), deadline)
        .expect("verify signed successor and current native state");

    let query = StakingPublicQuery::default();
    let selected_view = network.staking_selection().expect("staking selection");
    let report = match phase {
        "read" | "cold" => {
            let advanced = network
                .publish_staking(
                    &selected_view,
                    &wallet,
                    &session,
                    &genesis,
                    StakingAccount::Selected(&account),
                    &query,
                    StakingDetail::Advanced,
                    deadline,
                    display,
                )
                .expect("publish advanced native staking");
            assert_eq!(advanced["status"], "verified");
            assert_eq!(advanced["account"]["coverage"], "supported_claims");
            assert_eq!(advanced["account"]["account_reward"], "reward_unattributed");
            let public = &advanced["pools"];
            assert_eq!(
                public["cut"]["finalized_height"],
                selection.cut.height.to_string()
            );
            let pool = public["pools"]
                .as_array()
                .expect("public pool census")
                .iter()
                .find(|row| row["pool_hex"] == selection.original.pool)
                .expect("private position's registered public pool");
            assert!(public["registered_population"].as_u64().unwrap() >= 4);
            assert_eq!(pool["active_at_finalized_cut"], true);
            let amounts = &pool["amounts"];
            assert!(
                amounts["active_voting_power"]
                    .as_str()
                    .unwrap()
                    .parse::<u64>()
                    .unwrap()
                    > 0
            );
            let commission = &amounts["commission"];
            assert_eq!(commission["accepted_rate"], 0);
            assert_eq!(commission["current_rate"], 0);
            assert_eq!(commission["current_maximum"], 0);
            assert_eq!(
                commission["scale"],
                cec_nam::genesis_partition::COMMISSION_SCALE
            );
            assert_eq!(pool["serious_event"]["status"], "no_proven_event_at_cut");
            let reward = &public["reward"];
            assert_eq!(reward["status"], "verified");
            assert_eq!(reward["height"], selection.cut.height.to_string());
            assert!(
                reward["sources"]["subsidy_atoms"]
                    .as_str()
                    .unwrap()
                    .parse::<u64>()
                    .unwrap()
                    > 0
            );
            assert_eq!(reward["sources"]["collected_fees_atoms"], "0");
            let allocations = reward["allocations"]
                .as_array()
                .expect("authenticated allocations");
            assert!(allocations.iter().any(|row| {
                row["pool_hex"] == selection.original.pool
                    && row["gross_funded_atoms"]
                        .as_str()
                        .unwrap()
                        .parse::<u64>()
                        .unwrap()
                        > 0
            }));

            let positions = advanced["account"]["positions"]["value"]["inventory"]["positions"]
                .as_array()
                .expect("owning position display");
            let position = positions
                .iter()
                .find(|position| {
                    position["source"]["transaction"] == selection.original.transaction
                })
                .expect("owning confirmed original transaction");
            assert_eq!(position["pool"], selection.original.pool);
            assert!(selection.original.inclusion_height <= selection.cut.height);
            if phase == "cold" {
                let first: Value =
                    serde_json::from_slice(&private(&root.join("s05-seed/read.json"), 1024 * 1024))
                        .expect("first ordinary display");
                assert_eq!(first["advanced"], advanced);
                json!({"advanced": advanced, "first_display_matched": true})
            } else {
                let simple = network
                    .publish_staking(
                        &selected_view,
                        &wallet,
                        &session,
                        &genesis,
                        StakingAccount::Selected(&account),
                        &query,
                        StakingDetail::Simple,
                        deadline,
                        display,
                    )
                    .expect("publish simple native staking");
                let outside = StakingPublicQuery {
                    limit: 2,
                    sort: StakingPoolSort::PowerDescending,
                    reward_height: Some(selection.cut.height + 1),
                    ..query
                };
                let public_only = network
                    .publish_staking(
                        &selected_view,
                        &wallet,
                        &session,
                        &genesis,
                        StakingAccount::PublicOnly,
                        &outside,
                        StakingDetail::Advanced,
                        deadline,
                        display,
                    )
                    .expect("publish typed public gap");
                assert_eq!(simple["account"]["positions"]["value"]["detail"], "simple");
                assert_eq!(public_only["account"]["reason"], "no_account_selected");
                assert_eq!(
                    public_only["pools"]["reward"]["status"],
                    "outside_verified_coverage"
                );
                assert_eq!(public_only["pools"]["pools"].as_array().unwrap().len(), 2);
                assert_eq!(
                    public_only["pools"]["registered_population"],
                    public["registered_population"]
                );
                assert_eq!(public_only["pools"]["next_offset"], 2);
                json!({"advanced": advanced, "simple": simple, "public_gap": public_only})
            }
        }
        "view-only" => {
            assert!(
                network
                    .publish_staking(
                        &selected_view,
                        &wallet,
                        &session,
                        &genesis,
                        StakingAccount::Selected(&account),
                        &query,
                        StakingDetail::Advanced,
                        deadline,
                        |_| panic!("method session released private stake"),
                    )
                    .is_err()
            );
            let viewing = network
                .publish_staking(
                    &selected_view,
                    &wallet,
                    &session,
                    &genesis,
                    StakingAccount::ViewingOnly,
                    &query,
                    StakingDetail::Advanced,
                    deadline,
                    display,
                )
                .expect("publish viewing limitation");
            assert_eq!(viewing["account"]["reason"], "view_scope_not_qualified");
            assert!(viewing["pools"]["registered_population"].as_u64().unwrap() >= 4);
            json!({"private_account_refused":true, "viewing":viewing})
        }
        "lifecycle" => {
            network
                .select([81; 32], [211; 32])
                .expect("select alternate route");
            network
                .select([82; 32], context.network)
                .expect("select original route again");
            assert!(
                network
                    .publish_staking(
                        &selected_view,
                        &wallet,
                        &session,
                        &genesis,
                        StakingAccount::Selected(&account),
                        &query,
                        StakingDetail::Advanced,
                        deadline,
                        |_| panic!("stale selection published"),
                    )
                    .is_err()
            );
            let selected = network.staking_selection().expect("fresh selection");
            let mut other = NativeNetwork::open_saved(
                vault,
                vault_id,
                credential(),
                configuration(context, true),
                None,
            )
            .expect("open second native view");
            other
                .attach_native(&wallet, &session)
                .expect("attach second view");
            other
                .set_hide_amounts([83; 32], true)
                .expect("apply native Hide Amounts");
            assert!(
                network
                    .publish_staking(
                        &selected,
                        &wallet,
                        &session,
                        &genesis,
                        StakingAccount::Selected(&account),
                        &query,
                        StakingDetail::Advanced,
                        deadline,
                        |_| panic!("external selection revision published"),
                    )
                    .is_err()
            );
            let hidden = other
                .publish_staking(
                    &other.staking_selection().expect("privacy selection"),
                    &wallet,
                    &session,
                    &genesis,
                    StakingAccount::Selected(&account),
                    &query,
                    StakingDetail::Advanced,
                    deadline,
                    display,
                )
                .expect("publish hidden native staking");
            assert_eq!(
                hidden["account"]["positions"],
                json!({"visibility":"hidden"})
            );
            other
                .set_hide_amounts([84; 32], false)
                .expect("restore display preference");
            json!({"a_b_a_refused": true, "external_revision_refused": true, "hidden": hidden})
        }
        "stale" => {
            network
                .select([93; 32], [211; 32])
                .expect("select crossed context");
            let crossed = network
                .staking_selection()
                .expect("crossed context selection");
            assert!(matches!(
                network.publish_staking(
                    &crossed,
                    &wallet,
                    &session,
                    &genesis,
                    StakingAccount::Selected(&account),
                    &query,
                    StakingDetail::Advanced,
                    deadline,
                    |_| panic!("crossed network released stake"),
                ),
                Err(cec_wallet::WalletError::Network),
            ));
            network
                .select([94; 32], context.network)
                .expect("restore scoped fixture context");
            let selected_view = network.staking_selection().expect("renewed view selection");
            assert_eq!(selection.later_cut.height, selection.cut.height + 1);
            wallet
                .rebootstrap_chain_trust(&session, &trust(&selection.later_cut), deadline)
                .expect("verify separately pinned successor at newer public cut");
            let stale = network
                .publish_staking(
                    &selected_view,
                    &wallet,
                    &session,
                    &genesis,
                    StakingAccount::Selected(&account),
                    &query,
                    StakingDetail::Advanced,
                    deadline,
                    display,
                )
                .expect("publish only current public facts");
            assert_eq!(stale["account"]["reason"], "owner_cut_mismatch");
            json!({"stale_private_cut": stale, "crossed_context_refused": true})
        }
        _ => unreachable!(),
    };
    let output = root.join("s05-seed");
    save(&output.join(format!("{phase}.json")), &report);
    drop(report);
    let expired = network
        .staking_selection()
        .expect("current timeout selection");
    assert!(
        network
            .publish_staking(
                &expired,
                &wallet,
                &session,
                &genesis,
                StakingAccount::PublicOnly,
                &query,
                StakingDetail::Advanced,
                Instant::now(),
                |_| panic!("expired read published"),
            )
            .is_err()
    );
    assert!(wallet.lock().expect("native Lock").is_none());
    assert!(
        network
            .publish_staking(
                &selected_view,
                &wallet,
                &session,
                &genesis,
                StakingAccount::Selected(&account),
                &query,
                StakingDetail::Advanced,
                deadline,
                |_| panic!("locked session published"),
            )
            .is_err()
    );
    save(
        &output.join(format!("{phase}-refusals.json")),
        &json!({
            "expired_read_refused": true,
            "lock_refused": true,
        }),
    );
    println!("S05 native staking {phase} passed");
}
