//! S27b current-only regression: genuine existing offline history, direct Joint
//! enrollment/import, and an unsigned durable reservation. No proof, transport,
//! provider, historical wallet opening, or financial-network initialization.
use crate::{
    PaymentRequest, WalletError,
    pndr_envelope::PinnedWorker,
    pndr_import_history,
    pndr_s17_fixture::{EnrollmentRefs, Fixture, Receiver, new_dir, private_dir, read_private},
    wallet_v2::pndr_send::PndrBegin,
};
use cec_abci::genesis::ApplicationGenesis;
use sha2::{Digest, Sha256};
use std::path::{Component, Path, PathBuf};
use zeroize::Zeroizing;

type Check<T = ()> = Result<T, &'static str>;
fn require(ok: bool, code: &'static str) -> Check {
    if ok { Ok(()) } else { Err(code) }
}
fn env_path(name: &str) -> Check<PathBuf> {
    std::env::var_os(name)
        .map(PathBuf::from)
        .ok_or("S27B_ENVIRONMENT")
}
pub(crate) fn load() -> Check<Fixture> {
    load_inner(false)
}
/// Only the interrupted one-candidate component fixture may reopen here.
/// This grants no fresh initialization or replacement signing material.
pub(crate) fn load_existing_s28_signed_reentry() -> Check<Fixture> {
    let root =
        Path::new("/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S27b/s28-signed-reentry-01");
    require(
        env_path("CEC_PNDR_S17_FIXTURE_DIRECTORY")? == root.join("source")
            && env_path("CEC_PNDR_S27B_CASE_DIRECTORY")? == root.join("cases-05"),
        "S28_REENTRY_RETAINED_SCOPE",
    )?;
    load_inner(true)
}
fn load_inner(existing: bool) -> Check<Fixture> {
    let source = env_path("CEC_PNDR_S17_FIXTURE_DIRECTORY")?;
    let cases = env_path("CEC_PNDR_S27B_CASE_DIRECTORY")?;
    let allowed = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../.local/CEC-PNDR/S27b")
        .canonicalize()
        .map_err(|_| "S27B_SCOPE")?;
    require(
        cases.is_absolute()
            && cases.starts_with(&allowed)
            && cases
                .components()
                .all(|p| matches!(p, Component::RootDir | Component::Normal(_)))
            && cases
                .parent()
                .and_then(|p| p.canonicalize().ok())
                .as_deref()
                == cases.parent(),
        "S27B_SCOPE",
    )?;
    private_dir(&source)?;
    private_dir(cases.parent().ok_or("S27B_SCOPE")?)?;
    if existing {
        private_dir(&cases)?;
    } else {
        new_dir(&cases)?;
    }
    let helper = env_path("CEC_PNDR_S17_HISTORY_HELPER")?;
    let worker_path = env_path("CEC_PNDR_S17_ENVELOPE_WORKER")?;
    let worker_sha = hex::decode(
        std::env::var("CEC_PNDR_S17_ENVELOPE_WORKER_SHA256").map_err(|_| "S27B_ENVIRONMENT")?,
    )
    .map_err(|_| "S27B_WORKER_PIN")?
    .try_into()
    .map_err(|_| "S27B_WORKER_PIN")?;
    let worker = PinnedWorker::pin(&worker_path, worker_sha).map_err(|_| "S27B_WORKER_PIN")?;
    let metadata: serde_json::Value =
        serde_json::from_slice(&read_private(&source.join("cec-fixture.json"), 16384)?)
            .map_err(|_| "S27B_FIXTURE_METADATA")?;
    let config = hex::decode(
        metadata["config_hash_hex"]
            .as_str()
            .ok_or("S27B_FIXTURE_METADATA")?,
    )
    .map_err(|_| "S27B_FIXTURE_METADATA")?
    .try_into()
    .map_err(|_| "S27B_FIXTURE_METADATA")?;
    let engine_path = source.join("engine-genesis.json");
    let engine = read_private(&engine_path, 32 * 1024 * 1024)?;
    let genesis = ApplicationGenesis::load_pndr_evaluation(
        &helper,
        &engine_path,
        Sha256::digest(&*engine).into(),
        config,
        cec_crypto::ProfileArtifacts::embedded(),
    )
    .map_err(|_| "S27B_AUTHENTIC_GENESIS")?;
    Ok(Fixture {
        source,
        cases,
        helper,
        genesis,
        worker,
    })
}
fn snapshot(receiver: &mut Receiver, command: [u8; 32]) -> Check<Zeroizing<Vec<u8>>> {
    let store = &mut receiver.wallet.store;
    let intent = store.intent_data(&command).map_err(|_| "S27B_INTENT")?;
    let locks = intent
        .inputs
        .iter()
        .map(|nf| {
            let lock = store
                .lock_data(nf)
                .map_err(|_| "S27B_LOCK")?
                .ok_or("S27B_LOCK")?;
            require(
                lock.original == command && lock.current_child.is_none(),
                "S27B_LOCK_OWNER",
            )?;
            Ok((*nf, lock.original, lock.current_child))
        })
        .collect::<Check<Vec<_>>>()?;
    let request = store
        .pndr_send_request(&command)
        .map_err(|_| "S27B_REQUEST")?
        .ok_or("S27B_REQUEST")?;
    require(
        !intent.inputs.is_empty()
            && store
                .pndr_outbox(&command)
                .map_err(|_| "S27B_OUTBOX")?
                .is_none(),
        "S27B_UNSIGNED_RESERVATION",
    )?;
    let metadata = store
        .financial_metadata_bytes()
        .map_err(|_| "S27B_METADATA")?;
    let head = read_private(&receiver.root.join("keyring/current-head"), 4096)?;
    serde_json::to_vec(&(
        intent,
        request,
        locks,
        store.generation(),
        &*metadata,
        &*head,
    ))
    .map(Zeroizing::new)
    .map_err(|_| "S27B_PRIVATE_SNAPSHOT")
}

#[test]
#[ignore = "S27b fresh scratch and existing genuine offline signed fixture required; no new proof"]
fn direct_joint_import_reopen_and_pending_retry_preserve_current_safety() {
    let result = (|| -> Check {
        let fixture = load()?;
        let mut owner = fixture.fresh_sender("owner")?;
        let nf = fixture.expected_nf(0, 0, 1)?;
        require(
            crate::pndr_s17_fixture::eligible(&mut owner, nf),
            "S27B_IMPORTED_ELIGIBLE",
        )?;
        let refs = EnrollmentRefs {
            recovery_key: [0x31; 1216],
            directory: [0x32; 32],
            arrangement: [0x33; 32],
            policy: [0x34; 32],
            locator: [0x35; 32],
        };
        // Fixed nonzero public key DATA suffices for reservation. No sealer or
        // provider ever consumes it; both contact signatures are genuine.
        let recipient = fixture.original_policy(
            2,
            1,
            &[0x36; 1216],
            &refs,
            &fixture.cases.join("recipient-policy"),
            100,
            200,
        )?;
        let sender = fixture.original_policy(
            1,
            2,
            &[0x37; 1216],
            &refs,
            &fixture.cases.join("sender-policy"),
            100,
            200,
        )?;
        let request = PaymentRequest {
            network: fixture.genesis.ledger().context().network,
            receiver: Option::from(cec_crypto::Address::from_raw_address_bytes(
                &recipient.destination(),
            ))
            .ok_or("S27B_ADDRESS")?,
            amount: 500,
        };
        let command = [0x27; 32];
        require(
            matches!(
                owner
                    .wallet
                    .pndr_begin_send(&mut owner.view, command, &request, &recipient, &sender, 100)
                    .map_err(|_| "S27B_RESERVE")?,
                PndrBegin::Proof(_)
            ),
            "S27B_FRESH_PROOF_INTENT",
        )?;
        // Reservation publishes a new private selection. Retry checks must use
        // the view bound to that selection before testing request semantics.
        owner
            .wallet
            .refresh_view(&mut owner.view)
            .map_err(|error| {
                let class = error.to_string();
                eprintln!("S27B_RESERVATION_VIEW {class}");
                "S27B_RESERVATION_VIEW"
            })?;
        let before = snapshot(&mut owner, command)?;
        // A second writer and mismatched retries cannot change the selected
        // original locks, counters, financial rows or exact request/policy bytes.
        require(
            pndr_import_history::reopen(
                &owner.root.join("wallet"),
                &owner.root.join("keyring"),
                &fixture.genesis,
                &owner.root.join("public-pages"),
            )
            .is_err(),
            "S27B_WRITER_FENCE",
        )?;
        let changed = PaymentRequest {
            network: request.network,
            receiver: request.receiver,
            amount: 499,
        };
        require(
            matches!(
                owner
                    .wallet
                    .pndr_begin_send(&mut owner.view, command, &changed, &recipient, &sender, 100)
                    .inspect_err(|error| {
                        if !matches!(error, WalletError::Request) {
                            let class = error.to_string();
                            eprintln!("S27B_CHANGED_RETRY_UNEXPECTED {class}");
                        }
                    }),
                Err(WalletError::Request)
            ),
            "S27B_CHANGED_RETRY_REFUSAL",
        )?;
        require(
            before.as_slice() == snapshot(&mut owner, command)?.as_slice(),
            "S27B_REFUSAL_UNCHANGED",
        )?;
        owner = fixture.reopen(owner)?;
        require(
            before.as_slice() == snapshot(&mut owner, command)?.as_slice(),
            "S27B_REOPEN_UNCHANGED",
        )?;
        require(
            matches!(
                owner
                    .wallet
                    .pndr_begin_send(&mut owner.view, command, &request, &recipient, &sender, 100)
                    .map_err(|_| "S27B_RETRY")?,
                PndrBegin::Retained
            ),
            "S27B_EXACT_RETAINED_RETRY",
        )?;
        crate::pndr_s17_sender_controls::legacy_and_unsupported_controls(
            &mut owner.wallet,
            &mut owner.view,
            &fixture.genesis.crypto(),
            command,
            &request,
        )
        .map_err(|_| "S27B_UNSUPPORTED_CONTROLS")?;
        require(
            before.as_slice() == snapshot(&mut owner, command)?.as_slice(),
            "S27B_RETRY_UNCHANGED",
        )?;
        owner
            .wallet
            .store
            .test_enable_seed_guard()
            .map_err(|_| "S27B_GUARD_INSTALL")?;
        owner
            .wallet
            .refresh_view(&mut owner.view)
            .map_err(|_| "S27B_GUARD_VIEW")?;
        let guarded = snapshot(&mut owner, command)?;
        require(
            matches!(
                owner
                    .wallet
                    .pndr_begin_send(&mut owner.view, command, &request, &recipient, &sender, 100)
                    .inspect_err(|error| {
                        if !matches!(error, WalletError::RecoveryGuarded) {
                            let class = error.to_string();
                            eprintln!("S27B_GUARDED_RETRY_UNEXPECTED {class}");
                        }
                    }),
                Err(WalletError::RecoveryGuarded)
            ),
            "S27B_GUARDED_RETRY_REFUSAL",
        )?;
        require(
            guarded.as_slice() == snapshot(&mut owner, command)?.as_slice(),
            "S27B_GUARDED_REFUSAL_UNCHANGED",
        )?;
        owner = fixture.reopen(owner)?;
        require(
            matches!(
                owner
                    .wallet
                    .pndr_begin_send(&mut owner.view, command, &request, &recipient, &sender, 100)
                    .inspect_err(|error| {
                        if !matches!(error, WalletError::RecoveryGuarded) {
                            let class = error.to_string();
                            eprintln!("S27B_GUARDED_RETRY_UNEXPECTED {class}");
                        }
                    }),
                Err(WalletError::RecoveryGuarded)
            ),
            "S27B_REOPEN_GUARDED_RETRY_REFUSAL",
        )?;
        require(
            guarded.as_slice() == snapshot(&mut owner, command)?.as_slice(),
            "S27B_REOPEN_GUARD_UNCHANGED",
        )?;
        Ok(())
    })();
    assert!(
        result.is_ok(),
        "S27B_CURRENT_STATE_FAILURE {}",
        result.err().unwrap_or("NONE")
    );
}

// A census remains private in memory. Refusal must preserve every directory,
// inode, permission and exact file, and must not create a public cache.
fn private_census(root: &Path) -> Check<Vec<(PathBuf, u32, u64, u64, [u8; 32])>> {
    use std::os::unix::fs::MetadataExt;
    fn walk(root: &Path, rows: &mut Vec<(PathBuf, u32, u64, u64, [u8; 32])>) -> Check {
        let metadata = std::fs::symlink_metadata(root).map_err(|_| "S27B_CENSUS")?;
        require(!metadata.file_type().is_symlink(), "S27B_CENSUS_SYMLINK")?;
        let digest = if metadata.is_file() {
            Sha256::digest(&*read_private(root, 32 * 1024 * 1024)?).into()
        } else {
            [0; 32]
        };
        rows.push((
            root.to_path_buf(),
            metadata.mode(),
            metadata.ino(),
            metadata.len(),
            digest,
        ));
        if metadata.is_dir() {
            let mut children = std::fs::read_dir(root)
                .map_err(|_| "S27B_CENSUS")?
                .map(|entry| entry.map(|entry| entry.path()).map_err(|_| "S27B_CENSUS"))
                .collect::<Check<Vec<_>>>()?;
            children.sort();
            for child in children {
                walk(&child, rows)?;
            }
        }
        Ok(())
    }
    let mut rows = Vec::new();
    walk(root, &mut rows)?;
    Ok(rows)
}

#[test]
#[ignore = "S27b fresh scratch and existing genuine offline genesis required; no new proof"]
fn fresh_initializer_rejects_foreign_retired_and_lost_selection_before_mutation() {
    let result = (|| -> Check {
        let fixture = load()?;
        let context = fixture.genesis.ledger().context();
        for case in 0..4 {
            let root = fixture.cases.join(format!("initial-refusal-{case}"));
            new_dir(&root)?;
            let wallet = root.join("wallet");
            let keyring = root.join("keyring");
            crate::wallet_setup::WalletSetup::create(
                &wallet,
                &keyring,
                context.network,
                context.profile,
            )
            .map_err(|_| "S27B_INITIAL_SETUP")?;
            let setup = crate::wallet_setup::WalletSetup::read_data(&wallet, &keyring)
                .map_err(|_| "S27B_INITIAL_SETUP")?;
            let identity = crate::secret_store::initial_wallet_identity(&keyring)
                .map_err(|_| "S27B_INITIAL_IDENTITY")?;
            match case {
                0 => {
                    let mut foreign = context.config;
                    foreign[0] ^= 1;
                    let foreign_context = cec_abci::joint_head::Context {
                        network: context.network,
                        profile: context.profile,
                        config: foreign,
                        genesis: fixture.genesis.ledger().genesis_hash(),
                    };
                    let indexed = wallet.join("indexed-objects-v2");
                    new_dir(&indexed)?;
                    let objects = indexed.join("objects");
                    new_dir(&objects)?;
                    // Generate current initial DATA through its maintained
                    // constructor, then release the actual writer lease.
                    let head = cec_abci::joint_head::OpenedJointHead::create_fresh(
                        &keyring,
                        &objects,
                        foreign_context.clone(),
                        identity,
                    )
                    .map_err(|_| "S27B_INITIAL_MARKER_CREATE")?;
                    drop(head);
                    let raw = read_private(&keyring.join("current-head"), 4096)?;
                    require(
                        cec_abci::joint_head::validate_initial_selection_data(
                            &raw,
                            &foreign_context,
                            identity,
                        )
                        .is_ok(),
                        "S27B_INITIAL_MARKER_VALID",
                    )?;
                }
                1 => crate::pndr_s17_fixture::write_private_new(
                    &keyring.join("current-head"),
                    b"CEC-WALLET-JOINT-HEAD-v1\n{}",
                )?,
                2 => {
                    let indexed = wallet.join("indexed-objects-v2");
                    new_dir(&indexed)?;
                    let objects = indexed.join("objects");
                    new_dir(&objects)?;
                    crate::pndr_s17_fixture::write_private_new(
                        &objects.join("retained-object"),
                        b"retained protected object",
                    )?;
                }
                _ => crate::pndr_s17_fixture::write_private_new(
                    &keyring.join("retained-protected-floor"),
                    b"retained protected history",
                )?,
            }
            let before = private_census(&root)?;
            let blocks = root.join("absent-block-cache");
            let pages = root.join("absent-public-pages");
            require(
                matches!(
                    pndr_import_history::create_native(
                        &wallet,
                        &keyring,
                        Zeroizing::new(setup.seed),
                        &fixture.genesis,
                        &pndr_import_history::HistoryPaths {
                            helper: &fixture.helper,
                            engine_genesis: &fixture.source.join("engine-genesis.json"),
                            blocks: &blocks,
                            pages: &pages,
                        },
                        0,
                        setup.next_receiver,
                    ),
                    Err(WalletError::JournalRollback)
                ),
                "S27B_INITIAL_REFUSAL",
            )?;
            require(
                before == private_census(&root)? && !blocks.exists() && !pages.exists(),
                "S27B_INITIAL_REFUSAL_UNCHANGED",
            )?;
        }
        Ok(())
    })();
    assert!(
        result.is_ok(),
        "S27B_INITIAL_FAILURE {}",
        result.err().unwrap_or("NONE")
    );
}
