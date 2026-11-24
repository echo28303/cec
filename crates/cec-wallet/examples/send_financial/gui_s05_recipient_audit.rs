//! Read the exact stopped R2 Q/R receiving routes in a disposable namespace.

use super::*;
use cec_wallet::pndr_owner_runtime::OwnerRuntimeConfig;
use gui_s02_accounting::{GuiSelection, check_owner_files, selected_manifest};

pub(super) fn read(env: &SetupEnvironment<'_>, workers: &Workers) {
    assert_eq!(fixture(), Fixture::GuiS05R2);
    assert!(!root().join("custody/p").exists());
    let interfaces = fs::read_to_string("/proc/net/dev").unwrap();
    assert!(interfaces.lines().skip(2).all(|line| {
        line.split_once(':')
            .is_some_and(|(name, _)| name.trim() == "lo")
    }));
    let manifest = selected_manifest(env, GuiSelection::S05);
    let funded_until = manifest["funded_until"].as_u64().unwrap();
    let started = now();
    let original_origin = u64::from_be_bytes(
        fs::read(root().join("funding-origin"))
            .unwrap()
            .try_into()
            .unwrap(),
    );
    assert_eq!(
        original_origin + fixture().gui_payment_funded_seconds().unwrap(),
        funded_until
    );
    let left = funded_until.checked_sub(started).unwrap();
    assert!(left > 0);
    let deadline = Instant::now() + Duration::from_secs(left);
    let replay = VerifiedReplay::replay_until(
        &env.genesis,
        env.history_helper,
        env.engine_genesis,
        env.history_blocks,
        214,
        deadline,
    )
    .unwrap();
    let following = replay
        .verify_follow_on_until(
            &env.genesis,
            env.history_helper,
            env.engine_genesis,
            env.history_blocks,
            deadline,
        )
        .unwrap();
    assert_eq!(following.height, 215);
    assert_eq!(
        replay
            .ledger()
            .committed_payments()
            .iter()
            .map(|payment| payment.height())
            .collect::<Vec<_>>(),
        vec![70, 213],
    );
    let clock = WallClock::start();
    let providers =
        Services::resume_fixture(fixture(), workers, &workers.coordinator, deadline).unwrap();
    let receipts = [Role::Recipient, Role::Onward].map(|role| {
        check_owner_files(&manifest, role.name());
        let mut owner = open_retained_role(env, role);
        let config: OwnerRuntimeConfig = load(&format!("{}-runtime.json", role.name()));
        assert_eq!(config.services.required_until, funded_until);
        assert!(!config.socket.exists());
        let report = owner
            .wallet
            .fixture_stopped_s05_recipient_receipts(
                &owner.session,
                env,
                role,
                &config,
                &replay,
                deadline,
            )
            .unwrap();
        assert!(owner.wallet.close().unwrap().is_none());
        report
    });
    drop(providers);
    drop(clock);
    assert!(now() < funded_until);
    println!(
        "{}",
        json!({
            "schema": "cec-wallet-gui-s05-r2-stopped-recipient-receipts-v1",
            "observation_height": 214,
            "observation_block_hash": hex::encode(replay.blocks().last().unwrap().block_hash),
            "observation_state_hash": hex::encode(replay.ledger().state_hash()),
            "signed_successor_height": following.height,
            "signed_successor_block_hash": hex::encode(following.block_hash),
            "funded_until": funded_until,
            "recipient_reads": receipts,
            "receiver_wallet_actors_started": 0,
            "financial_dispatches": 0,
            "scope": "stopped_historical_original_catalog_openings",
        })
    );
}
