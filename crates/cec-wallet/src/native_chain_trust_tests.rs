use super::*;
use crate::{ordinary_balances::OrdinaryBalanceCut, pndr_api::FeeCut};
use cec_abci::cli::NamProfileFiles;
use serde::Deserialize;
use std::{fs, time::Duration};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PublicCutSelection {
    engine: Id,
    configuration: Id,
    permit: Id,
    observer: Id,
    pin: Id,
    evaluated_at: ConsensusTime,
}

fn checked_public(path: &Path, expected: Id) -> Vec<u8> {
    let bytes = fs::read(path).unwrap();
    assert_eq!(Id::from(Sha256::digest(&bytes)), expected);
    bytes
}

fn load_public_genesis(
    root: &Path,
    engine: Id,
    configuration: Id,
    permit: Id,
    observer: Id,
) -> Arc<ApplicationGenesis> {
    let helper = root.join("cec-engine-observer");
    checked_public(&helper, observer);
    let permit = checked_public(&root.join("pndr-local-authorization.json"), permit);
    let profile = NamProfileFiles::load(&root.join("profile")).unwrap();
    Arc::new(
        ApplicationGenesis::load_dpos_s06_local(
            &helper,
            &root.join("engine-genesis.json"),
            engine,
            configuration,
            profile.artifacts(),
            profile.trust(),
            &permit,
        )
        .unwrap(),
    )
}

#[test]
#[ignore = "requires an independently selected local public history, pin and component clock"]
fn presentation_balance_rejects_different_signed_public_cut() {
    let root = PathBuf::from(std::env::var_os("CEC_PRESENTATION_PUBLIC_CUT_CASE").unwrap());
    assert!(root.is_absolute() && root == root.canonicalize().unwrap());
    // Separate selection and private scratch prepared by the verifier. The
    // source tree never starts a wallet, creates a signer or writes history.
    let selected: PublicCutSelection =
        serde_json::from_slice(&fs::read(root.join("selection.json")).unwrap()).unwrap();
    let helper = root.join("cec-engine-observer");
    let engine = root.join("engine-genesis.json");
    let genesis = load_public_genesis(
        &root,
        selected.engine,
        selected.configuration,
        selected.permit,
        selected.observer,
    );
    let input = NativeTrustInput::new(
        selected.pin,
        "independent signed public presentation test cut".into(),
        root.join("independent-pin.json"),
        helper,
        engine,
        root.join("history"),
        root.join("component-guard"),
        GuardMode::Create,
    )
    .unwrap();
    let chain = test_bootstrap_clock(selected.evaluated_at, || {
        NativeChainTrust::bootstrap(genesis, &input, Instant::now() + Duration::from_secs(90))
    })
    .unwrap();
    let (context, genesis, nam_context, checkpoint) = {
        let mut live = chain.live.lock().unwrap();
        let Live { trust, clock, .. } = &mut *live;
        trust
            .with_current(clock, |ledger| {
                (
                    ledger.context(),
                    ledger.genesis_hash(),
                    ledger.descriptor().nam_context().identity(),
                    FeeCut {
                        height: ledger.height(),
                        state_hash_hex: hex::encode(ledger.state_hash()),
                        block_hash_hex: ledger.block_context().engine_hash.map(hex::encode),
                    },
                )
            })
            .unwrap()
    };
    assert!(checkpoint.height > 1 && checkpoint.block_hash_hex.is_some());
    let exact = OrdinaryBalanceCut {
        cut_id: [1; 32],
        network: context.network,
        config: context.config,
        profile: context.profile,
        genesis,
        verified_height: checkpoint.height,
        private_scan_height: checkpoint.height,
        private_generation: 0,
        public_scan_count: 0,
    };
    chain
        .check_presentation_balance_cut(&exact, nam_context, &checkpoint)
        .unwrap();

    let conflicting = FeeCut {
        block_hash_hex: Some(hex::encode([0; 32])),
        ..checkpoint.clone()
    };
    assert_ne!(conflicting.block_hash_hex, checkpoint.block_hash_hex);
    assert!(matches!(
        chain.check_presentation_balance_cut(&exact, nam_context, &conflicting),
        Err(NativeTrustError::Snapshot)
    ));

    let older = FeeCut {
        height: checkpoint.height - 1,
        ..checkpoint
    };
    let older_input = OrdinaryBalanceCut {
        verified_height: older.height,
        private_scan_height: older.height,
        ..exact
    };
    assert_eq!(
        chain
            .presentation_balance_cut_is_current(&older_input, nam_context, &older)
            .unwrap(),
        false
    );
    assert!(matches!(
        chain.check_presentation_balance_cut(&older_input, nam_context, &older),
        Err(NativeTrustError::Snapshot)
    ));
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FundingAncestorSelection {
    engine: Id,
    configuration: Id,
    permit: Id,
    observer: Id,
    initial_pin: Id,
    current_pin: Id,
    original_ancestor: Id,
    funding_ancestor: Id,
    initial_anchor_time: ConsensusTime,
    current_anchor_time: ConsensusTime,
}

#[test]
#[ignore = "requires independently selected S20 signed H10/H36 ancestry and H11/H44 pins"]
fn funding_ancestor_rejects_substituted_signed_history_hash_without_guard_change() {
    let root = PathBuf::from(std::env::var_os("CEC_S20_FUNDING_ANCESTOR_CASE").unwrap());
    assert!(root.is_absolute() && root == root.canonicalize().unwrap());
    let selected: FundingAncestorSelection =
        serde_json::from_slice(&fs::read(root.join("selection.json")).unwrap()).unwrap();
    let genesis = load_public_genesis(
        &root,
        selected.engine,
        selected.configuration,
        selected.permit,
        selected.observer,
    );
    let guard = root.join("funding-ancestor-guard");
    let input = |pin, height, mode| {
        NativeTrustInput::new(
            pin,
            "independently selected stopped S20 public history".into(),
            root.join(format!("independent-pin-{height}.json")),
            root.join("cec-engine-observer"),
            root.join("engine-genesis.json"),
            root.join("history"),
            guard.clone(),
            mode,
        )
        .unwrap()
        .with_required_ancestor(10, selected.original_ancestor)
    };
    // Test-only clocks follow the signed anchors by one second. The assertions
    // below bind both selected times to the native verifier's actual results.
    let bootstrap = |input: NativeTrustInput, signed_time: ConsensusTime| {
        let evaluated_at = ConsensusTime {
            seconds: signed_time.seconds.checked_add(1).unwrap(),
            ..signed_time
        };
        test_bootstrap_clock(evaluated_at, || {
            NativeChainTrust::bootstrap(
                genesis.clone(),
                &input,
                Instant::now() + Duration::from_secs(90),
            )
        })
    };
    let assert_cut = |chain: &NativeChainTrust, height, anchor_time| {
        let observed = serde_json::to_value(chain.observe().unwrap()).unwrap();
        assert_eq!(observed["anchor_height"].as_u64(), Some(height));
        assert_eq!(observed["state_height"].as_u64(), Some(height - 1));
        assert_eq!(
            observed["anchor_time"],
            serde_json::to_value(anchor_time).unwrap()
        );
    };
    let initial = bootstrap(
        input(selected.initial_pin, 11, GuardMode::Create),
        selected.initial_anchor_time,
    )
    .unwrap();
    assert_cut(&initial, 11, selected.initial_anchor_time);
    drop(initial); // Release the scratch writer before either cold reopen.
    let selected_guard = guard.join("selected");
    let before = fs::read(&selected_guard).unwrap();
    assert!(!guard.join("stage").exists());

    let reopen = |funding_hash| {
        bootstrap(
            input(selected.current_pin, 44, GuardMode::Open)
                .with_additional_required_ancestor(36, funding_hash),
            selected.current_anchor_time,
        )
    };
    let mut wrong = selected.funding_ancestor;
    wrong[0] ^= 1;
    assert!(matches!(
        reopen(wrong),
        Err(NativeTrustError::Verification(ClientTrustError::Pin))
    ));
    assert_eq!(fs::read(&selected_guard).unwrap(), before);
    assert!(!guard.join("stage").exists());

    let current = reopen(selected.funding_ancestor).unwrap();
    assert_cut(&current, 44, selected.current_anchor_time);
    assert_ne!(fs::read(&selected_guard).unwrap(), before);
    assert!(!guard.join("stage").exists());
}

#[test]
#[ignore = "requires independently selected S20 signed H10/H36 ancestry and H11/H44 pins"]
fn expired_live_trust_requires_both_signed_ancestors_before_selection() {
    let root = PathBuf::from(std::env::var_os("CEC_S20_FUNDING_ANCESTOR_CASE").unwrap());
    assert!(root.is_absolute() && root == root.canonicalize().unwrap());
    let selected: FundingAncestorSelection =
        serde_json::from_slice(&fs::read(root.join("selection.json")).unwrap()).unwrap();
    let genesis = load_public_genesis(
        &root,
        selected.engine,
        selected.configuration,
        selected.permit,
        selected.observer,
    );
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let guard = root.join(format!(
        "warm-rebootstrap-guard-{}-{nonce}",
        std::process::id()
    ));
    let input = |pin, height, mode| {
        NativeTrustInput::new(
            pin,
            "independently selected stopped S20 public history".into(),
            root.join(format!("independent-pin-{height}.json")),
            root.join("cec-engine-observer"),
            root.join("engine-genesis.json"),
            root.join("history"),
            guard.clone(),
            mode,
        )
        .unwrap()
        .with_required_ancestor(10, selected.original_ancestor)
    };
    let deadline = || Instant::now() + Duration::from_secs(90);
    let initial = input(selected.initial_pin, 11, GuardMode::Create);
    let initial_now = ConsensusTime {
        seconds: selected.initial_anchor_time.seconds.checked_add(1).unwrap(),
        ..selected.initial_anchor_time
    };
    let chain = test_bootstrap_clock(initial_now, || {
        NativeChainTrust::bootstrap(genesis.clone(), &initial, deadline())
    })
    .unwrap();
    let (wallet, session) =
        crate::native_session::NativeWallet::test_chain_transition_session(&root);
    wallet
        .authority
        .install_chain(&session, chain.clone())
        .unwrap();
    let command = crate::runtime_ipc::TypedRuntimeCommand::ContactPayment {
        operation: crate::pndr_api::Command::Continue {
            command_id: "e7".repeat(16),
        },
    };
    let approve = || {
        let preview = wallet
            .authority
            .preview_runtime(&session, &command)
            .unwrap();
        wallet
            .authority
            .approve_ordinary(&session, &preview)
            .unwrap()
    };
    let approved = approve();
    wallet
        .authority
        .check_runtime_grant(&approved, &command)
        .unwrap();
    let held = crate::pndr_owner_backend::ChainDispatch::capture_startup(
        wallet.authority.clone(),
        genesis.clone(),
    )
    .unwrap();
    wallet
        .authority
        .admit_runtime_at_epoch(Some(&approve()), &command, Some(held.epoch()))
        .unwrap();
    // One command has consumed its grant but has not staged work. Another
    // grant still waits to be used. Neither may cross into the recovered cut.
    let observed = chain.observe().unwrap();
    assert_eq!(observed.state_height(), 10);
    let expiry = observed.expires_at();
    let just_before = ConsensusTime {
        seconds: expiry.seconds - 1,
        ..expiry
    };
    chain.live.lock().unwrap().clock.test_samples.extend([
        just_before,
        just_before,
        just_before,
        expiry,
    ]);
    let guard_path = guard.join("selected");
    let before_renew = fs::read(&guard_path).unwrap();
    assert!(matches!(
        chain.renew(
            &root.join("engine-genesis.json"),
            &root.join("history"),
            44,
            deadline()
        ),
        Err(NativeTrustError::Verification(ClientTrustError::Expired))
    ));
    assert_ne!(fs::read(&guard_path).unwrap(), before_renew);
    assert!(!guard.join("stage").exists());
    chain.set_test_time(Some(expiry)).unwrap();
    assert!(matches!(
        chain.observe(),
        Err(NativeTrustError::Verification(ClientTrustError::Expired))
    ));
    let before = fs::read(&guard_path).unwrap();
    chain
        .live
        .lock()
        .unwrap()
        .clock
        .test_samples
        .push_back(just_before);
    assert!(matches!(
        chain.observe(),
        Err(NativeTrustError::Verification(ClientTrustError::ClockRollback))
    ));
    assert!(matches!(
        chain.rebootstrap(&input(selected.initial_pin, 11, GuardMode::Open), deadline()),
        Err(NativeTrustError::Verification(ClientTrustError::Expired))
    ));
    assert_eq!(fs::read(&guard_path).unwrap(), before);
    let next = |funding_hash| {
        input(selected.current_pin, 44, GuardMode::Open)
            .with_additional_required_ancestor(36, funding_hash)
    };

    let mut wrong_original = selected.original_ancestor;
    wrong_original[0] ^= 1;
    let mut wrong_funding = selected.funding_ancestor;
    wrong_funding[0] ^= 1;
    for refused in [
        next(wrong_funding),
        next(selected.funding_ancestor).with_required_ancestor(10, wrong_original),
        next(selected.funding_ancestor)
            .with_additional_required_ancestor(10, selected.funding_ancestor),
    ] {
        assert!(matches!(
            chain.rebootstrap(&refused, deadline()),
            Err(NativeTrustError::Verification(ClientTrustError::Pin))
        ));
        assert_eq!(fs::read(&guard_path).unwrap(), before);
        assert!(!guard.join("stage").exists());
    }
    let successor = next(selected.funding_ancestor);
    // Departure wins after verified bytes reached the exact guard stage. The
    // protected commit is never admitted, and retry keeps the same live handle.
    assert!(matches!(
        chain.rebootstrap_guarded(
            &successor,
            deadline(),
            || true,
            |_select| {
                assert!(guard.join("stage").exists());
                assert_eq!(fs::read(&guard_path).unwrap(), before);
                Err(ClientTrustError::Retired)
            }
        ),
        Err(NativeTrustError::Session)
    ));
    assert!(!guard.join("stage").exists());
    assert_eq!(fs::read(&guard_path).unwrap(), before);
    assert!(matches!(
        chain.observe(),
        Err(NativeTrustError::Verification(ClientTrustError::Expired))
    ));
    assert!(matches!(
        chain.rebootstrap(&input([0x55; 32], 44, GuardMode::Open), deadline()),
        Err(NativeTrustError::Provisioning)
    ));
    assert_eq!(fs::read(&guard_path).unwrap(), before);

    let current = wallet
        .transition_installed_chain_trust(&session, |selected| {
            selected.rebootstrap_guarded(
                &successor,
                deadline(),
                || true,
                |commit| {
                    wallet
                        .authority
                        .publish_session(&session, commit)
                        .map_err(|_| ClientTrustError::Retired)?
                },
            )
        })
        .unwrap();
    assert!(
        held.check().is_err(),
        "consumed old grant must fail its retained staging epoch"
    );
    assert!(
        wallet
            .authority
            .check_runtime_grant(&approved, &command)
            .is_err()
    );
    assert!(
        wallet
            .authority
            .admit_runtime_at_epoch(Some(&approved), &command, Some(held.epoch()),)
            .is_err()
    );
    wallet.authority.check_session(&session).unwrap();
    assert_eq!(current.state_height(), 43);
    let current_expiry = current.expires_at();
    let observed = serde_json::to_value(current).unwrap();
    assert_eq!(observed["anchor_height"].as_u64(), Some(44));
    assert_eq!(
        observed["anchor_time"],
        serde_json::to_value(selected.current_anchor_time).unwrap()
    );
    assert_ne!(fs::read(&guard_path).unwrap(), before);
    assert!(!guard.join("stage").exists());
    let selected_bytes = fs::read(&guard_path).unwrap();
    chain.set_test_time(Some(current_expiry)).unwrap();
    fs::write(guard.join("unexpected"), b"owned scratch guard test").unwrap();
    assert!(matches!(
        chain.observe(),
        Err(NativeTrustError::Verification(ClientTrustError::Guard(_)))
    ));
    assert_eq!(fs::read(&guard_path).unwrap(), selected_bytes);
    drop(wallet);
    drop(chain);
    fs::remove_dir_all(guard).unwrap();
}
