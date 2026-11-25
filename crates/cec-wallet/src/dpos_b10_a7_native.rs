//! Disposable controller for the ordinary protected A7 staking caller.
//! Every phase reopens the exact owner and requires a live signed history cut.
use super::{Credential, ProtectedSetup, Protection};
use crate::{
    dpos_owner::Command,
    native_chain_trust::NativeTrustInput,
    native_session::{LocalStakingWallet, NativeWallet},
    pndr_owner_runtime::PinnedFile,
    pndr_owner_setup::{CreateWallet, SetupEnvironment},
    pndr_recovery_kit::{ArchiveWorkerPin, TransportMode},
    runtime_ipc::{self, RuntimeRequest, TypedRuntimeCommand},
    wallet_accounts::{AccountBinding, AccountContext},
};
use cec_abci::{
    client_trust::{ClientTrust, GuardMode, IndependentHeaderPin, SystemClock},
    genesis::ApplicationGenesis,
};
use cec_core::{
    Id, dpos_s01_candidate as s01, dpos_s02_candidate as s02, pndr_dpos_b10_a7_binding as a7,
    pndr_dpos_b10_a8_binding as a8,
};
use rand_core::{OsRng, RngCore};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{Arc, atomic::AtomicBool},
    time::{Duration, Instant},
};

const SLOT: [u8; 16] = [0xa7; 16];

#[cfg(all(target_os = "linux", feature = "wallet-accounts-candidate"))]
#[path = "dpos_s08_stopped_wallet_audit.rs"]
mod gui_stopped_audit;

#[derive(Deserialize)]
struct Request {
    phase: String,
    root: PathBuf,
    password_file: PathBuf,
    timeout_seconds: u64,
    #[serde(flatten)]
    native: Option<NativeRequest>,
}

#[derive(Deserialize)]
struct NativeRequest {
    engine_genesis: PathBuf,
    engine_genesis_sha256_hex: String,
    config_hash_hex: String,
    profile_directory: PathBuf,
    history_helper: PathBuf,
    archive_worker: PinnedFile,
    authorization: PinnedFile,
    history_pin: PinnedFile,
    history_height: u64,
    api_address: SocketAddr,
    deposit: Option<Command>,
}

fn digest(text: &str) -> Id {
    let id = cec_api::id(text).unwrap();
    assert_eq!(hex::encode(id), text);
    id
}

fn random<const N: usize>() -> [u8; N] {
    let mut value = [0; N];
    OsRng.try_fill_bytes(&mut value).unwrap();
    value
}

fn load(root: &Path, name: &str) -> Value {
    let bytes = crate::secret_store::read_private(&root.join(name), 64 * 1024).unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

fn save(root: &Path, name: &str, value: &Value) {
    crate::secret_store::write_new_sync(&root.join(name), &serde_json::to_vec(value).unwrap())
        .unwrap();
}

fn present(path: &Path) -> bool {
    match std::fs::symlink_metadata(path) {
        Ok(_) => true,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(error) => panic!("private fixture metadata: {error}"),
    }
}

fn retain(root: &Path, name: &str, value: &Value) {
    if present(&root.join(name)) {
        assert_eq!(load(root, name), *value);
    } else {
        save(root, name, value);
    }
}

fn checked_pin(pin: &PinnedFile, max: usize) -> Vec<u8> {
    let bytes = crate::secret_store::read_private(&pin.path, max).unwrap();
    assert_eq!(<Id>::from(Sha256::digest(&bytes)), digest(&pin.sha256_hex));
    bytes
}

fn credential(password: &[u8]) -> Credential<'_> {
    Credential::Password {
        slot: SLOT,
        password,
    }
}

fn run_approved(
    wallet: &NativeWallet,
    session: &crate::interactive_authority::Session,
    staking: &mut LocalStakingWallet<'_>,
    command: Command,
    deadline: Instant,
) -> crate::Result<Value> {
    let start = Instant::now();
    let stage = match &command {
        Command::Sync { .. } => "owner_history_sync",
        Command::Deposit { .. } => "deposit_prepare",
        Command::Prove { .. } => "deposit_prove_and_retain",
        Command::Check { .. } => "deposit_candidate_check",
        Command::Submit { .. } => "deposit_submit_and_retain",
        Command::Reserve { .. } => "deposit_reserve_and_retain",
        Command::RecoverReservation { .. } => "same_deposit_reservation_recovered",
        Command::ContinueSubmission { .. } => "deposit_continue_and_retain",
        Command::Confirm { .. } => "confirmed_owner_accounting",
        _ => "owner_approved_command",
    };
    let preview = staking.preview(&command)?;
    let approval = wallet.approve(session, &preview)?;
    let result = staking.execute(command, Some(&approval), deadline);
    timing(stage, start);
    result
}

fn timing(stage: &str, start: Instant) {
    eprintln!(
        "A7_OWNER_TIMING stage={stage} elapsed_ms={}",
        start.elapsed().as_millis()
    );
}

fn load_genesis(
    request: &NativeRequest,
    root: &Path,
    deadline: Instant,
) -> (Arc<ApplicationGenesis>, Vec<SocketAddr>) {
    let authorization = checked_pin(
        &request.authorization,
        cec_ledger::descriptor::MAX_DESCRIPTOR_BYTES,
    );
    let manifest: Value = serde_json::from_slice(&authorization).unwrap();
    let config_path = request.engine_genesis.with_file_name("config.toml");
    let nodes = manifest["nodes"].as_array().unwrap();
    let node = nodes
        .iter()
        .find(|node| {
            node["engine_config_path"].as_str().map(Path::new) == Some(config_path.as_path())
        })
        .unwrap();
    assert_eq!(
        node["api_address"].as_str(),
        Some(request.api_address.to_string().as_str())
    );
    let rpc = format!("http://{}", node["engine_rpc"].as_str().unwrap());
    let profile = cec_abci::cli::NamProfileFiles::load(&request.profile_directory).unwrap();
    let load = if s02::checked_run_root(root) {
        ApplicationGenesis::load_dpos_s02_candidate_with_cancel
    } else if s01::checked_run_root(root) {
        ApplicationGenesis::load_dpos_s01_candidate_with_cancel
    } else if a8::checked_run_root(root) {
        ApplicationGenesis::load_dpos_b10_a8_live_local_with_cancel
    } else {
        ApplicationGenesis::load_dpos_b10_a7_live_local_with_cancel
    };
    let genesis = Arc::new(
        load(
            &request.history_helper,
            &request.engine_genesis,
            &rpc,
            digest(&request.engine_genesis_sha256_hex),
            digest(&request.config_hash_hex),
            profile.artifacts(),
            profile.trust(),
            &authorization,
            root,
            Arc::new(AtomicBool::new(false)),
            deadline,
        )
        .unwrap(),
    );
    let addresses = nodes
        .iter()
        .map(|node| node["api_address"].as_str().unwrap().parse().unwrap())
        .collect();
    (genesis, addresses)
}

fn native_read(
    address: SocketAddr,
    request: &cec_api::Request,
    deadline: Instant,
) -> cec_api::Result<Value> {
    assert!(address.ip().is_loopback());
    let timeout = deadline
        .saturating_duration_since(Instant::now())
        .min(Duration::from_secs(2));
    if timeout.is_zero() {
        return Err(cec_api::Code::Unavailable);
    }
    cec_api::http::post_blocking(address, request, 128 * 1024, timeout)?.into_result()
}

fn audit_original_writers(
    addresses: Vec<SocketAddr>,
    transaction: &str,
    candidate: Id,
    deadline: Instant,
) -> Option<String> {
    let mut observed = None;
    for address in addresses {
        let status = native_read(
            address,
            &cec_api::Request::GetPaymentStatus {
                tx_id_hex: transaction.into(),
            },
            deadline,
        )
        .unwrap();
        assert_eq!(status["tx_id_hex"], transaction);
        let disposition = status["status"].as_str().unwrap();
        if disposition == "UNKNOWN" {
            assert!(
                status
                    == json!({
                        "tx_id_hex": transaction, "status": "UNKNOWN", "receipt_b64": null,
                        "checkpoint_height": null, "last_error": null
                    })
            );
        } else {
            assert!(matches!(
                disposition,
                "PENDING_UNKNOWN" | "FINAL_NOT_YET_SPENDABLE" | "CHECKPOINTED"
            ));
            observed = Some(disposition.to_owned());
        }
        match native_read(
            address,
            &cec_api::Request::GetArtifact {
                tx_id_hex: transaction.into(),
                kind: cec_api::ArtifactKind::Payment,
            },
            deadline,
        ) {
            Ok(payment) => {
                assert_eq!(payment["tx_id_hex"], transaction);
                assert_eq!(payment["kind"], "payment");
                let bytes = cec_api::decode(
                    payment["artifact_b64"].as_str().unwrap(),
                    cec_nam::operation::MAX_CANDIDATE,
                )
                .unwrap();
                assert_eq!(<Id>::from(Sha256::digest(bytes)), candidate);
                observed.get_or_insert_with(|| disposition.into());
            }
            Err(cec_api::Code::NotFound) => {}
            Err(code) => panic!("original A7 Payment read returned {code:?}"),
        }
    }
    observed
}

fn wait_financial_window(
    address: SocketAddr,
    config_hash: &str,
    history_height: u64,
    deadline: Instant,
) -> u64 {
    let start = Instant::now();
    loop {
        let health = native_read(address, &cec_api::Request::GetHealth, deadline);
        match health {
            Ok(health) => {
                assert_eq!(health["config_hash_hex"], config_hash);
                let height = health["height"].as_u64().unwrap();
                if health["ready"] == true
                    && health["consensus_ready"] == true
                    && health["financial"]["ready"] == true
                    && height >= history_height
                    && matches!(height % a7::EPOCH_BLOCKS, 2 | 3)
                {
                    timing("deposit_financial_window", start);
                    return height;
                }
            }
            Err(cec_api::Code::Unavailable | cec_api::Code::NotReady) => {}
            Err(code) => panic!("A7 writer health returned {code:?}"),
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        assert!(
            !remaining.is_zero(),
            "A7 writer did not reach a ready financial window"
        );
        std::thread::sleep(remaining.min(Duration::from_millis(250)));
    }
}

fn continuation_command(
    plan: &str,
    transaction: &str,
    candidate_sha256: &str,
    config: Id,
    reserved: bool,
) -> Command {
    let original = serde_json::to_vec(&RuntimeRequest {
        schema: runtime_ipc::SCHEMA.into(),
        command: TypedRuntimeCommand::Staking {
            operation: if reserved {
                Command::Reserve { plan: plan.into() }
            } else {
                Command::Submit { plan: plan.into() }
            },
        },
    })
    .unwrap();
    runtime_ipc::decode_request(&original).unwrap();
    let request_hash: Id = Sha256::digest(original).into();
    let mut correction = Sha256::new();
    correction.update(if reserved {
        b"CEC-DPOS-B10-A8-ORIGINAL-DEPOSIT-CONTINUATION-v1\0".as_slice()
    } else {
        b"CEC-DPOS-B10-A7-ORIGINAL-DEPOSIT-CORRECTION-v1\0".as_slice()
    });
    correction.update(config);
    correction.update(request_hash);
    correction.update(digest(transaction));
    correction.update(digest(candidate_sha256));
    Command::ContinueSubmission {
        plan: plan.into(),
        original_request_sha256: hex::encode(request_hash),
        transaction: transaction.into(),
        candidate_sha256: candidate_sha256.into(),
        correction_id: hex::encode(correction.finalize()),
    }
}

fn audit(root: &Path, request: &NativeRequest, genesis: &ApplicationGenesis, deadline: Instant) {
    let checked = load(root, "owner-deposit-candidate.json");
    let transaction = digest(checked["transaction"].as_str().unwrap());
    let deposit: Command = serde_json::from_value(load(root, "owner-deposit-intent.json")).unwrap();
    let Command::Deposit {
        fee,
        pool,
        role,
        principal_atoms,
        source,
        ..
    } = deposit
    else {
        panic!("retained original is not a Deposit");
    };
    let source = digest(&source);
    let pin = IndependentHeaderPin::from_json(&checked_pin(&request.history_pin, 4096)).unwrap();
    assert_eq!(pin.header_height(), request.history_height + 1);
    let mut clock = SystemClock;
    let start = Instant::now();
    let descriptor = genesis.ledger().descriptor();
    let bootstrap = if descriptor.dpos_s02_candidate() {
        ClientTrust::bootstrap_dpos_s02_candidate
    } else if descriptor.dpos_s01_candidate() {
        ClientTrust::bootstrap_dpos_s01_candidate
    } else if descriptor.dpos_b10_a8_live_local() {
        ClientTrust::bootstrap_b10_a8_live_local
    } else {
        ClientTrust::bootstrap_b10_a7_live_local
    };
    let mut current = bootstrap(
        genesis,
        &request.history_helper,
        &request.engine_genesis,
        &root.join("history"),
        pin,
        &mut clock,
        deadline,
    )
    .unwrap();
    timing("independent_current_trust_replay", start);
    let start = Instant::now();
    let accounting = current
        .with_current(&mut clock, |ledger| {
            assert_eq!(ledger.height(), request.history_height);
            let (height, index) = ledger.applied_checked(&transaction).unwrap().unwrap();
            let staking = ledger.staking().unwrap();
            assert!(staking.source_consumed_checked(source).unwrap());
            let entry = staking.entry_record_checked(source).unwrap().unwrap();
            assert_eq!(
                (entry.accepted_height, entry.accepted_operation),
                (height, index)
            );
            assert_eq!(hex::encode(entry.pending.pool), pool);
            assert_eq!(
                entry.pending.units.get(),
                u128::from(principal_atoms) * u128::from(cec_nam::dpos::Q)
            );
            assert_eq!(ledger.collected_fees(), u128::from(fee));
            let mut accounting = json!({"height":height,"index":index,"transaction":hex::encode(transaction),
            "pool":pool,"role":role,"principal_atoms":principal_atoms,"fee":fee,
            "collected_fees":ledger.collected_fees().to_string(),"source_consumed":true,
            "effective_height":entry.effective_height,"realized_height":entry.realized_height,
            "refunded_height":entry.refunded_height});
            if ledger.descriptor().dpos_b10_a8_live_local() {
                let selected = load(&root.join("controls"), "membership.json");
                let bond = load(&root.join("controls"), "bond.json");
                let pool = digest(selected["pool_hex"].as_str().unwrap());
                let source = digest(bond["source_hex"].as_str().unwrap());
                let bond_id = digest(bond["identity_hex"].as_str().unwrap());
                let bond_principal = bond["principal_atoms"].as_u64().unwrap();
                let (bond_height, bond_index) = ledger.applied_checked(&bond_id).unwrap().unwrap();
                let funded = staking.entry_record_checked(source).unwrap().unwrap();
                assert!(staking.source_consumed_checked(source).unwrap());
                assert_eq!((funded.accepted_height, funded.accepted_operation), (bond_height, bond_index));
                assert_eq!(funded.pending.pool, pool);
                assert!(funded.pending.role == cec_nam::genesis_partition::Role::SelfBond);
                assert_eq!(funded.pending.units.get(), u128::from(bond_principal) * u128::from(cec_nam::dpos::Q));
                let mapping = ledger.financial_mapping_at(ledger.height()).unwrap();
                let expected_financial = digest(selected["financial_key_hex"].as_str().unwrap());
                assert_eq!(mapping.len(), 5);
                assert_eq!(mapping[4], (pool, expected_financial));
                let history = staking.consensus_history(pool).unwrap();
                assert_eq!(history.len(), 1);
                let (old, new, accepted, emitted, effective, request_id) = history[0];
                assert_eq!(hex::encode(old), selected["entrant_hex"]);
                assert_eq!(hex::encode(new), selected["successor_hex"]);
                let next_roster = ledger.cec_roster_at(ledger.height() + 1).unwrap();
                accounting["membership"] = json!({
                    "slot":4, "pool_hex":selected["pool_hex"], "financial_key_hex":selected["financial_key_hex"],
                    "financial_mapping":mapping.into_iter().map(|(pool,key)|json!({
                        "pool_hex":hex::encode(pool), "key_hex":hex::encode(key)
                    })).collect::<Vec<_>>(),
                    "next_financial_authority_hex":hex::encode(next_roster.authority_tag().unwrap().encode()),
                    "bond":{"height":bond_height,"index":bond_index,"principal_atoms":bond_principal,
                            "transaction":hex::encode(bond_id),"effective_height":funded.effective_height},
                    "rotation":{"predecessor":hex::encode(old),"successor":hex::encode(new),
                        "accepted_height":accepted,"emitted_height":emitted,"effective_height":effective,
                        "request_id":hex::encode(request_id)}
                });
            }
            accounting
        })
        .unwrap();
    let observed = serde_json::to_value(current.observe(&mut clock).unwrap()).unwrap();
    assert_eq!(observed["state_height"], request.history_height);
    assert_eq!(observed["anchor_height"], request.history_height + 1);
    timing("replay_accounting_and_current_authority", start);
    println!(
        "A7_OWNER_RESULT {}",
        json!({"phase":"audit","accounting":accounting,"current":observed})
    );
}

fn fixture_accounting(
    phase: &str,
    root: &Path,
    request: &NativeRequest,
    genesis: &ApplicationGenesis,
    deadline: Instant,
    gui: bool,
) {
    use cec_nam::{
        dpos,
        operation::{Candidate, Kind},
    };
    let pin = IndependentHeaderPin::from_json(&checked_pin(&request.history_pin, 4096)).unwrap();
    assert_eq!(pin.header_height(), request.history_height + 1);
    let mut clock = SystemClock;
    let mut current = ClientTrust::bootstrap_dpos_s01_candidate(
        genesis,
        &request.history_helper,
        &request.engine_genesis,
        &root.join("history"),
        pin,
        &mut clock,
        deadline,
    )
    .unwrap();
    let accounting = current.with_current(&mut clock, |ledger| {
        assert_eq!(ledger.height(), request.history_height);
        let staking = ledger.staking().unwrap();
        let partition = ledger.descriptor().nam_genesis().partition();
        let mut fees = 0;
        let mut principal = 0;
        let mut payouts = 0;
        let mut originals = serde_json::Map::new();
        for index in 0..ledger.payment_count() {
            // ClientTrust already verified the included proof and its exact
            // native coordinate. Decode that authenticated body for accounting.
            let row = ledger.public_payment(index).unwrap();
            let candidate = Candidate::decode(&row.payment).unwrap();
            assert_eq!(candidate.identity().unwrap(), row.tx);
            assert_eq!(ledger.applied_checked(&row.tx).unwrap(), Some((row.height, row.index)));
            let Kind::DposClaim { statement } = &candidate.body.kind else {
                panic!("unexpected non-staking transaction in fixture");
            };
            let claim = dpos::Statement::decode(statement).unwrap();
            let amount = claim.principal_atoms().unwrap();
            fees += u128::from(candidate.body.fee);
            principal += u128::from(amount);
            payouts += u128::from(claim.payout_atoms);
            let mut counted = json!({
                "height":row.height, "index":row.index, "action":claim.action as u8,
                "candidate_sha256":hex::encode(Sha256::digest(&row.payment)),
                "fee":candidate.body.fee, "principal":amount, "payout":claim.payout_atoms,
            });
            if gui {
                let metadata = |entry: &dpos::Metadata| {
                    json!({
                        "pool":hex::encode(entry.pool), "role":entry.role as u8,
                        "class":entry.class as u8, "units":entry.units.get().to_string(),
                        "effective_height":entry.effective_height,
                        "maturity_seconds":entry.maturity_seconds.to_string(),
                        "metadata_sha256":hex::encode(Sha256::digest(entry.encode().unwrap())),
                    })
                };
                counted["ordinary_inputs"] = json!(candidate.body.nullifiers.iter()
                    .map(|entry| hex::encode(entry.bytes())).collect::<Vec<_>>());
                counted["ordinary_outputs"] = json!(candidate.body.outputs.iter()
                    .map(|entry| hex::encode(entry.bytes())).collect::<Vec<_>>());
                counted["claim_inputs"] = json!(claim.nullifiers.iter().zip(&claim.inputs)
                    .map(|(nullifier, entry)| json!({
                        "nullifier":hex::encode(nullifier.bytes()), "metadata":metadata(entry),
                    })).collect::<Vec<_>>());
                counted["claim_outputs"] = json!(claim.outputs.iter()
                    .map(|(commitment, entry)| json!({
                        "commitment":hex::encode(commitment.bytes()), "metadata":metadata(entry),
                    })).collect::<Vec<_>>());
                counted["target_atoms"] = json!(claim.target_atoms);
            }
            assert!(originals.insert(hex::encode(row.tx), counted).is_none());
        }
        let quanta = u128::from(dpos::Q);
        let mut pool_quanta = 0;
        let pools = staking.pool_ids().into_iter().map(|pool| {
            let initial = partition.pools().iter()
                .find(|p| p.registration.pool == pool).unwrap();
            let d = staking.diagnostics_for(pool).unwrap();
            let stock = u128::from(d.backing.get()) + u128::from(d.commission_reserve.get())
                + u128::from(d.held_reserve.get()) + u128::from(d.unbonded.get());
            let flow = (initial.self_bond + initial.delegation) * quanta + d.funded_rewards
                + d.funded_deposits + d.transfer_in - d.transfer_out;
            assert_eq!(stock + d.paid_native, flow);
            pool_quanta += stock;
            json!({"pool":hex::encode(pool), "backing":d.backing.get(),
                "commission_reserve":d.commission_reserve.get(), "held":d.held_reserve.get(),
                "unbonded":d.unbonded.get(), "pending":d.pending_principal.get(),
                "delegation_units":d.delegator_units.get(), "operator_units":d.operator_units.get(),
                "funded_deposit_quanta":d.funded_deposits.to_string(), "paid_quanta":d.paid_native.to_string()})
        }).collect::<Vec<_>>();
        let fee_holding = ledger.collected_fees();
        assert_eq!(fees, fee_holding + staking.funded_fee_atoms());
        let totals = partition.totals();
        let liquid = totals.liquid - principal - fees + payouts;
        let current_quanta = pool_quanta + (liquid + totals.locked + fee_holding) * quanta;
        let native = ledger.registry().native();
        let issued_quanta = (native.genesis_issued + native.future_issued - native.burned) * quanta;
        assert_eq!(current_quanta, issued_quanta);
        json!({"height":ledger.height(), "state_hash":hex::encode(ledger.state_hash()),
            "originals":originals, "pools":pools, "liquid_atoms":liquid.to_string(),
            "locked_atoms":totals.locked.to_string(), "fee_holding_atoms":fee_holding.to_string(),
            "funded_fee_atoms":staking.funded_fee_atoms().to_string(), "total_fee_atoms":fees.to_string(),
            "funded_subsidy_atoms":staking.funded_subsidy_atoms().to_string(), "burned_atoms":native.burned.to_string(),
            "principal_atoms":principal.to_string(), "payout_atoms":payouts.to_string(),
            "current_quanta":current_quanta.to_string(), "issued_quanta":issued_quanta.to_string()})
    }).unwrap();
    println!(
        "A7_OWNER_RESULT {}",
        json!({"phase":phase, "accounting":accounting})
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires explicit fresh private A7 selection, matched normal worker and live signed history"]
async fn live_owner_phase() {
    let config = PathBuf::from(std::env::var_os("CEC_B10_A7_OWNER_REQUEST").unwrap());
    let request: Request =
        serde_json::from_slice(&crate::secret_store::read_private(&config, 64 * 1024).unwrap())
            .unwrap();
    let membership = cec_core::pndr_dpos_b10_a8_binding::checked_run_root(&request.root);
    let s01_candidate = s01::checked_run_root(&request.root);
    let s02_candidate = s02::checked_run_root(&request.root);
    assert!(a7::checked_run_root(&request.root) || membership || s01_candidate || s02_candidate);
    assert!(config.starts_with(&request.root) && request.password_file.starts_with(&request.root));
    let deadline = Instant::now()
        .checked_add(Duration::from_secs(request.timeout_seconds))
        .unwrap();
    let read_password = || {
        let password = zeroize::Zeroizing::new(
            crate::secret_store::read_private(&request.password_file, 32).unwrap(),
        );
        assert_eq!(password.len(), 32);
        password
    };
    let vault = request.root.join("owner");
    let identity_name = "owner-identity.json";
    if request.phase == "owner-key" {
        let start = Instant::now();
        let password = read_password();
        let vault_id: Id = random();
        let namespace: Id = random();
        let owner = ProtectedSetup::create(
            &vault,
            vault_id,
            Protection::Password {
                slot: SLOT,
                password: &password,
            },
            random(),
            namespace,
            if s02_candidate {
                "S02 fresh local staking owner"
            } else if s01_candidate {
                "S01 fresh local staking owner"
            } else if membership {
                "B10 A8 fresh local staking owner"
            } else {
                "B10 A7 fresh local staking owner"
            },
        )
        .unwrap();
        let identity = json!({
            "owner_key_hex": hex::encode(owner.public_owner().unwrap()),
            "network_id_hex": hex::encode(namespace),
            "vault_id_hex": hex::encode(vault_id),
            "backend_id_hex": hex::encode(random::<32>()),
            "setup_command_id_hex": hex::encode(random::<16>()),
        });
        save(&request.root, identity_name, &identity);
        timing("protected_owner_key", start);
        println!(
            "A7_OWNER_RESULT {}",
            json!({"phase":"owner-key","owner_key_hex":identity["owner_key_hex"],"network_id_hex":identity["network_id_hex"]})
        );
        return;
    }

    let root = &request.root;
    let native = request.native.unwrap();
    assert!(native.history_height >= 10);
    let start = Instant::now();
    let (genesis, addresses) = load_genesis(&native, root, deadline);
    timing("pinned_genesis_load", start);
    let gui = request.phase.starts_with("s08-gui-fixture-");
    let enroll = matches!(
        request.phase.as_str(),
        "fixture-enroll" | "s08-gui-fixture-enroll"
    );
    let accounting = matches!(
        request.phase.as_str(),
        "fixture-accounting-before"
            | "fixture-accounting-after"
            | "s08-gui-fixture-accounting-before"
            | "s08-gui-fixture-accounting-after"
    );
    let audit_gui_owner = cfg!(all(
        target_os = "linux",
        feature = "wallet-accounts-candidate"
    )) && request.phase == "s08-gui-fixture-audit-owner";
    if enroll || accounting || audit_gui_owner {
        let prefix = if gui { "wallet-gui-s08-" } else { "w21-s06-" };
        assert!(
            s01_candidate
                && root
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.starts_with(prefix) && name.len() > prefix.len())
                && native.deposit.is_none(),
            "fixture phase requires its own independent S01 selection"
        );
    }
    if accounting {
        fixture_accounting(&request.phase, root, &native, &genesis, deadline, gui);
        return;
    }
    let submit = match request.phase.as_str() {
        "submit" if !membership => true,
        "reserve" if membership => true,
        "continue" | "confirm" | "fixture-enroll" | "s08-gui-fixture-enroll" => false,
        "s08-gui-fixture-audit-owner" if audit_gui_owner => false,
        "confirm-retained" | "recover-reserve" if membership => false,
        "audit" => {
            audit(root, &native, &genesis, deadline);
            return;
        }
        _ => panic!("unselected A7 owner phase"),
    };
    let password = read_password();
    let identity = load(root, identity_name);
    let ledger = genesis.ledger();
    let context = ledger.context();
    assert_eq!(hex::encode(context.network), identity["network_id_hex"]);
    assert_eq!(
        hex::encode(
            ledger
                .descriptor()
                .local_pndr_authorization()
                .unwrap()
                .b10_owner()
                .unwrap()
                .0
        ),
        identity["owner_key_hex"]
    );
    let history = root.join("history");
    let setup_name = "owner-setup.json";
    let initialize = submit || enroll;
    let original_height = if initialize && !present(&root.join(setup_name)) {
        save(root, setup_name, &json!({"height":native.history_height}));
        native.history_height
    } else {
        load(root, setup_name)["height"].as_u64().unwrap()
    };
    let env = SetupEnvironment {
        genesis: genesis.clone(),
        history_helper: &native.history_helper,
        engine_genesis: &native.engine_genesis,
        history_blocks: &history,
        original_height,
        archive_worker: ArchiveWorkerPin {
            path: native.archive_worker.path.clone(),
            sha256: digest(&native.archive_worker.sha256_hex),
        },
    };
    let binding = AccountBinding {
        context: AccountContext::from_setup(&env),
        backend: cec_wallet_catalog::BackendReference {
            opaque_id: digest(identity["backend_id_hex"].as_str().unwrap()),
            version: 1,
            genesis: ledger.genesis_hash(),
            configuration: context.config,
            profile: context.profile,
        },
    };
    let create = CreateWallet {
        command_id: hex::decode(identity["setup_command_id_hex"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap(),
        directory: vault.join("account"),
        transport: TransportMode::Off,
    };
    let vault_id = digest(identity["vault_id_hex"].as_str().unwrap());
    if initialize {
        let start = Instant::now();
        let mut protected = ProtectedSetup::open(&vault, vault_id, credential(&password)).unwrap();
        protected
            .initialize(credential(&password), &binding, &create, &env)
            .unwrap();
        protected
            .enroll(credential(&password), &binding, &create, &env)
            .unwrap();
        timing("protected_initialization_and_enrollment", start);
    }
    let start = Instant::now();
    let (wallet, session) = NativeWallet::begin_open(&vault, vault_id)
        .unwrap()
        .open(credential(&password), &binding, &create, &env)
        .unwrap();
    timing("same_owner_native_open", start);
    #[cfg(all(target_os = "linux", feature = "wallet-accounts-candidate"))]
    if audit_gui_owner {
        let evidence = config.parent().unwrap();
        assert_eq!(evidence.parent(), Some(root.join("s08-gui").as_path()));
        assert!(
            evidence
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with("owner-audit-"))
        );
        let report = gui_stopped_audit::read(
            &wallet, &session, &genesis, &native, root, evidence, deadline,
        );
        assert!(wallet.close().unwrap().is_none());
        println!(
            "A7_OWNER_RESULT {}",
            json!({"phase":request.phase, "audit":report})
        );
        return;
    }
    let guard = root.join("owner-chain-guard");
    let trust_mode =
        if initialize && !present(&vault.join("chain-trust-binding")) && !present(&guard) {
            GuardMode::Create
        } else {
            GuardMode::Open
        };
    let trust = NativeTrustInput::new(
        digest(&native.history_pin.sha256_hex),
        if s02_candidate {
            "S02 independently captured signed native successor".into()
        } else {
            "A7 independently captured signed native successor".into()
        },
        native.history_pin.path.clone(),
        native.history_helper.clone(),
        native.engine_genesis.clone(),
        history.clone(),
        guard,
        trust_mode,
    )
    .unwrap();
    tokio::task::block_in_place(|| {
        let start = Instant::now();
        wallet
            .provision_chain_trust(&session, genesis, &trust, deadline)
            .unwrap();
        timing("protected_current_trust", start);
        let start = Instant::now();
        let mut staking = wallet
            .open_local_staking(&session, &env, native.api_address)
            .unwrap();
        timing("protected_staking_writer_open", start);
        run_approved(
            &wallet,
            &session,
            &mut staking,
            Command::Sync {
                height: native.history_height,
            },
            deadline,
        )
        .unwrap();
        if enroll {
            println!(
                "A7_OWNER_RESULT {}",
                json!({"phase":request.phase,"height":native.history_height})
            );
        } else if submit {
            let deposit = native.deposit.expect("one selected original Deposit");
            assert!(matches!(deposit, Command::Deposit { .. }));
            let lookup = deposit.preparation_lookup().unwrap();
            let original = staking.execute(lookup.clone(), None, deadline).unwrap();
            let intent_name = "owner-deposit-intent.json";
            if original["retained"] == true {
                assert!(present(&root.join(intent_name)));
            }
            retain(root, intent_name, &serde_json::to_value(&deposit).unwrap());
            let plan = if original["retained"] == true {
                original["plan"].as_str().unwrap().to_owned()
            } else {
                assert_eq!(original["audited"], true);
                assert_eq!(original["retained"], false);
                assert!(staking.execute(deposit.clone(), None, deadline).is_err());
                run_approved(&wallet, &session, &mut staking, deposit, deadline).unwrap()["plan"]
                    .as_str()
                    .unwrap()
                    .to_owned()
            };
            assert_eq!(
                staking.execute(lookup, None, deadline).unwrap()["plan"],
                plan
            );
            let proved = run_approved(
                &wallet,
                &session,
                &mut staking,
                Command::Prove { plan: plan.clone() },
                deadline,
            )
            .unwrap();
            let mut checked = run_approved(
                &wallet,
                &session,
                &mut staking,
                Command::Check { plan: plan.clone() },
                deadline,
            )
            .unwrap();
            assert_eq!(proved["transaction"], checked["transaction"]);
            checked.as_object_mut().unwrap().remove("height");
            retain(root, "owner-deposit-candidate.json", &checked);
            let retained = staking
                .execute(Command::LookupPlan { plan: plan.clone() }, None, deadline)
                .unwrap();
            let prior = &retained["submission_reply"];
            let response = if prior["submission"]["status"] == "NOT_SUBMITTED" {
                let dispatch = if membership {
                    Command::Reserve { plan }
                } else {
                    Command::Submit { plan }
                };
                let response =
                    run_approved(&wallet, &session, &mut staking, dispatch, deadline).unwrap();
                retain(root, "owner-deposit-submission.json", &response);
                response
            } else {
                // Reopen and report the selected original after uncertain handoff.
                // No observation re-arms a consumed Submit.
                assert!(prior.is_object());
                prior.clone()
            };
            assert_eq!(response["transaction"], checked["transaction"]);
            println!(
                "A7_OWNER_RESULT {}",
                json!({"phase":request.phase,"transaction":response["transaction"],"candidate_sha256":response["candidate_sha256"],"submission":response["submission"]["status"]})
            );
        } else {
            let deposit: Command =
                serde_json::from_value(load(root, "owner-deposit-intent.json")).unwrap();
            let checked = load(root, "owner-deposit-candidate.json");
            let plan = checked["plan"].as_str().unwrap().to_owned();
            let lookup = staking
                .execute(deposit.preparation_lookup().unwrap(), None, deadline)
                .unwrap();
            assert_eq!(lookup["plan"], plan);
            let retained = staking
                .execute(Command::LookupPlan { plan: plan.clone() }, None, deadline)
                .unwrap();
            assert_eq!(retained["transaction"], checked["transaction"]);
            assert_eq!(retained["candidate_sha256"], checked["candidate_sha256"]);
            if request.phase == "recover-reserve" {
                assert!(native.deposit.is_none());
                let original = load(root, "owner-deposit-submission.json");
                assert_eq!(retained["submission_reply"], original);
                assert_eq!(
                    original["submission"],
                    json!({"status":"DEFERRED","observation":"NATIVE_ERROR_REPLY","api_code":"UNAVAILABLE"})
                );
                let transaction = checked["transaction"].as_str().unwrap();
                let candidate = checked["candidate_sha256"].as_str().unwrap();
                let Command::ContinueSubmission {
                    plan,
                    original_request_sha256,
                    transaction,
                    candidate_sha256,
                    correction_id,
                } = continuation_command(
                    &plan,
                    transaction,
                    candidate,
                    digest(&native.config_hash_hex),
                    true,
                )
                else {
                    unreachable!()
                };
                let mut correction = Sha256::new();
                correction.update(b"CEC-DPOS-B10-A8-SAME-RESERVE-RECOVERY-v1\0");
                correction.update(digest(&correction_id));
                let command = Command::RecoverReservation {
                    plan,
                    original_request_sha256,
                    transaction,
                    candidate_sha256,
                    correction_id: hex::encode(correction.finalize()),
                };
                let start = Instant::now();
                wait_financial_window(
                    native.api_address,
                    &native.config_hash_hex,
                    native.history_height,
                    deadline,
                );
                timing("same_reserve_current_financial_window", start);
                let result =
                    run_approved(&wallet, &session, &mut staking, command, deadline).unwrap();
                assert_eq!(result["transaction"], checked["transaction"]);
                assert_eq!(result["candidate_sha256"], checked["candidate_sha256"]);
                retain(root, "owner-deposit-reserve-recovery.json", &result);
                println!(
                    "A7_OWNER_RESULT {}",
                    json!({"phase":"recover-reserve","transaction":result["transaction"],
                        "candidate_sha256":result["candidate_sha256"],"submission":result["submission"]["status"]})
                );
                drop(staking);
                wallet.close().unwrap();
                return;
            }
            if request.phase == "continue" {
                assert!(native.deposit.is_none());
                let transaction = checked["transaction"].as_str().unwrap();
                let candidate = checked["candidate_sha256"].as_str().unwrap();
                let original = load(root, "owner-deposit-submission.json");
                assert_eq!(retained["submission_reply"], original);
                if membership {
                    let status = original["submission"]["status"].as_str().unwrap();
                    if status != "RESERVED_NOT_PUBLISHED" {
                        assert_eq!(
                            original["submission"],
                            json!({"status":"DEFERRED","observation":"NATIVE_ERROR_REPLY","api_code":"UNAVAILABLE"})
                        );
                        let recovered = load(root, "owner-deposit-reserve-recovery.json");
                        assert_eq!(recovered["submission"]["status"], "RESERVED_NOT_PUBLISHED");
                        assert_eq!(recovered["transaction"], transaction);
                        assert_eq!(recovered["candidate_sha256"], candidate);
                    }
                } else {
                    assert_eq!(original["submission"]["status"], "DEFERRED");
                    assert_eq!(original["submission"]["observation"], "NATIVE_ERROR_REPLY");
                    assert_eq!(
                        original["submission"]["api_code"],
                        serde_json::to_value(cec_api::Code::NotReady).unwrap()
                    );
                }
                let command = continuation_command(
                    &plan,
                    transaction,
                    candidate,
                    digest(&native.config_hash_hex),
                    membership,
                );
                let binding = serde_json::to_value(&command).unwrap();
                let prior = &retained["submission_continuation"];
                let (status, disposition, ready_height) = if !prior.is_null() {
                    for key in [
                        "plan",
                        "original_request_sha256",
                        "transaction",
                        "candidate_sha256",
                        "correction_id",
                    ] {
                        assert_eq!(prior["binding"][key], binding[key]);
                    }
                    (
                        prior["result"]["submission"]["status"]
                            .as_str()
                            .unwrap_or("UNKNOWN")
                            .to_owned(),
                        "retained_continuation",
                        None,
                    )
                } else {
                    let start = Instant::now();
                    let status = if membership {
                        None
                    } else {
                        audit_original_writers(addresses, transaction, digest(candidate), deadline)
                    };
                    timing("deposit_original_writer_audit", start);
                    if let Some(status) = status {
                        (status, "original_known_to_writer", None)
                    } else {
                        retain(root, "owner-deposit-continuation-intent.json", &binding);
                        let height = wait_financial_window(
                            native.api_address,
                            &native.config_hash_hex,
                            native.history_height,
                            deadline,
                        );
                        let response =
                            run_approved(&wallet, &session, &mut staking, command, deadline)
                                .unwrap();
                        assert_eq!(response["transaction"], transaction);
                        assert_eq!(response["candidate_sha256"], candidate);
                        let readback = staking
                            .execute(Command::LookupPlan { plan }, None, deadline)
                            .unwrap();
                        assert_eq!(readback["submission_reply"], original);
                        assert_eq!(readback["submission_continuation"]["result"], response);
                        retain(
                            root,
                            "owner-deposit-continuation.json",
                            &readback["submission_continuation"],
                        );
                        (
                            response["submission"]["status"]
                                .as_str()
                                .unwrap()
                                .to_owned(),
                            "continued_original",
                            Some(height),
                        )
                    }
                };
                println!(
                    "A7_OWNER_RESULT {}",
                    json!({"phase":"continue","transaction":transaction,"candidate_sha256":candidate,"submission":status,
                        "disposition":disposition,"ready_height":ready_height})
                );
                drop(staking);
                wallet.close().unwrap();
                return;
            }
            assert!(matches!(
                run_approved(
                    &wallet,
                    &session,
                    &mut staking,
                    Command::Submit { plan: plan.clone() },
                    deadline
                ),
                Err(crate::WalletError::TerminalOperation)
            ));
            let prior = staking
                .execute(
                    Command::LookupConfirmation { plan: plan.clone() },
                    None,
                    deadline,
                )
                .unwrap();
            if request.phase == "confirm-retained" {
                assert_eq!(prior["completed"], true);
            }
            let confirmed = if prior["completed"] == true {
                prior
            } else {
                run_approved(
                    &wallet,
                    &session,
                    &mut staking,
                    Command::Confirm { plan: plan.clone() },
                    deadline,
                )
                .unwrap()
            };
            let readback = staking
                .execute(Command::LookupConfirmation { plan }, None, deadline)
                .unwrap();
            assert_eq!(readback["completed"], true);
            assert_eq!(readback["transaction"], confirmed["transaction"]);
            assert_eq!(readback["height"], confirmed["height"]);
            assert_eq!(confirmed["transaction"], checked["transaction"]);
            assert_eq!(confirmed["outputs"], 1);
            assert_eq!(confirmed["payout_atoms"], 0);
            retain(root, "owner-deposit-confirmation.json", &readback);
            println!(
                "A7_OWNER_RESULT {}",
                json!({"phase":"confirm","transaction":confirmed["transaction"],"height":confirmed["height"],"claim_outputs":confirmed["outputs"],"principal_atoms":lookup["principal_atoms"],"fee":lookup["fee"],"duplicate_refused":true,"retained_lookup":true})
            );
        }
        drop(staking);
        wallet.close().unwrap();
    });
}
