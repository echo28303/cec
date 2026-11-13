//! Actual ordinary-library trusted host against fresh signed offline history.
//! This demonstrates the B06 native trust path, never financial acceptance.
#![cfg(all(
    target_os = "linux",
    feature = "wallet-accounts-candidate",
    feature = "pndr-local-network-candidate"
))]
#[path = "support/dpos_b06_fixture.rs"]
mod fixture;

use cec_abci::client_trust::GuardMode;
use cec_wallet::{
    native_session::{LifecycleEvent, NativeTrustInput, NativeWallet},
    protected_setup::{Credential, ProtectedSetup, Protection},
};
use sha2::{Digest, Sha256};
use std::{
    fs,
    os::unix::fs::{DirBuilderExt, symlink},
    path::PathBuf,
    time::Instant,
};

fn password() -> Credential<'static> {
    Credential::Password {
        slot: [2; 16],
        password: b"B06 isolated custody",
    }
}
fn input(history: &fixture::History, height: usize, mode: GuardMode) -> NativeTrustInput {
    // Producer-authenticated expectation was selected through the separate
    // fixture channel before this host opens the candidate pin or history.
    let expected: [u8; 32] = Sha256::digest(&history.producer_pins[height - 1]).into();
    custom_input(
        history,
        expected,
        history.root.join(format!("host-input/pin-{height}.json")),
        history.root.join("host-continuity"),
        mode,
    )
}
fn custom_input(
    history: &fixture::History,
    expected: [u8; 32],
    pin: PathBuf,
    guard: PathBuf,
    mode: GuardMode,
) -> NativeTrustInput {
    NativeTrustInput::new(
        expected,
        "B06 isolated purpose-bound producer transcript; independent selected host input"
            .to_owned(),
        pin,
        history.helper.clone(),
        history.engine.clone(),
        history.blocks.clone(),
        guard,
        mode,
    )
    .unwrap()
}

#[test]
#[ignore = "finite fresh B06 signed-history fixture; exact CEC_B06_ROOT/HELPER/FIXTURE_BIN required"]
fn normal_host_recent_display_renew_rebootstrap_reopen_and_revoke() {
    let history = fixture::History::fresh();
    deterministic_core_edges(&history);
    let directory = history.root.join("wallet-custody");
    let started = Instant::now();
    drop(
        ProtectedSetup::create(
            &directory,
            [1; 32],
            Protection::Password {
                slot: [2; 16],
                password: b"B06 isolated custody",
            },
            [3; 32],
            [4; 32],
            "B06 trusted native host",
        )
        .unwrap(),
    );
    let opening = NativeWallet::begin_open(&directory, [1; 32]).unwrap();
    let (wallet, session) = opening.open_methods(password()).unwrap();
    eprintln!("B06 wallet_open_ms={}", started.elapsed().as_millis());
    assert!(wallet.timers().idle.is_none() && wallet.timers().maximum.is_none());
    assert!(wallet.current_chain_observation(&session).is_err());
    let pin4 = history.root.join("host-input/pin-4.json");
    let digest4: [u8; 32] = Sha256::digest(&history.producer_pins[3]).into();
    let mut crossed = digest4;
    crossed[0] ^= 1;
    let guard = history.root.join("host-continuity");
    assert!(
        wallet
            .provision_chain_trust(
                &session,
                history.genesis.clone(),
                &custom_input(
                    &history,
                    crossed,
                    pin4.clone(),
                    guard.clone(),
                    GuardMode::Create
                ),
                history.deadline
            )
            .is_err()
    );
    assert!(!guard.exists());
    let link = history.root.join("host-input/pin-link.json");
    symlink(&pin4, &link).unwrap();
    assert!(
        wallet
            .provision_chain_trust(
                &session,
                history.genesis.clone(),
                &custom_input(&history, digest4, link, guard.clone(), GuardMode::Create),
                history.deadline
            )
            .is_err()
    );
    assert!(!guard.exists());
    let selected = input(&history, 4, GuardMode::Create);
    let started = Instant::now();
    wallet
        .provision_chain_trust(
            &session,
            history.genesis.clone(),
            &selected,
            history.deadline,
        )
        .unwrap();
    eprintln!("B06 bootstrap_replay_ms={}", started.elapsed().as_millis());
    let started = Instant::now();
    let observation =
        serde_json::to_value(wallet.current_chain_observation(&session).unwrap()).unwrap();
    eprintln!("B06 observation_use_ms={}", started.elapsed().as_millis());
    assert_eq!(observation["state_height"], 3);
    assert_eq!(observation["anchor_height"], 4);
    assert_eq!(
        observation["state_hash"],
        hex::encode(history.state_hashes[3])
    );
    // Actual old-valid renewal and independently selected newer pin reuse the
    // one genuine prefix and never recreate financial/signing custody.
    let started = Instant::now();
    wallet
        .renew_chain_trust(
            &session,
            &history.engine,
            &history.blocks,
            5,
            history.deadline,
        )
        .unwrap();
    eprintln!("B06 renewal_ms={}", started.elapsed().as_millis());
    let renewed =
        serde_json::to_value(wallet.current_chain_observation(&session).unwrap()).unwrap();
    assert_eq!(renewed["state_height"], 4);
    assert_eq!(renewed["anchor_height"], 5);
    let started = Instant::now();
    wallet
        .rebootstrap_chain_trust(
            &session,
            &input(&history, 6, GuardMode::Open),
            history.deadline,
        )
        .unwrap();
    eprintln!("B06 rebootstrap_ms={}", started.elapsed().as_millis());
    let current =
        serde_json::to_value(wallet.current_chain_observation(&session).unwrap()).unwrap();
    assert_eq!(current["state_height"], 5);
    assert_eq!(current["anchor_height"], 6);
    for (field, replacement, label) in [
        ("header_hash", "ff".repeat(32), "conflicting-header"),
        ("cec_genesis_hash", "ee".repeat(32), "wrong-genesis"),
        ("local_profile", "dd".repeat(32), "wrong-profile"),
    ] {
        let mut candidate: serde_json::Value =
            serde_json::from_slice(&history.producer_pins[5]).unwrap();
        candidate[field] = serde_json::json!(replacement);
        let candidate = serde_json::to_vec(&candidate).unwrap();
        let path = history.root.join(format!("host-input/{label}.json"));
        fixture::put(&path, &candidate);
        let expected: [u8; 32] = Sha256::digest(&candidate).into();
        assert!(
            wallet
                .rebootstrap_chain_trust(
                    &session,
                    &custom_input(&history, expected, path, guard.clone(), GuardMode::Open),
                    history.deadline
                )
                .is_err(),
            "{label}"
        );
    }
    assert!(
        wallet
            .rebootstrap_chain_trust(
                &session,
                &input(&history, 4, GuardMode::Open),
                history.deadline
            )
            .is_err()
    );
    assert!(
        wallet
            .lifecycle_handle()
            .notify(LifecycleEvent::ManualLock)
            .unwrap()
    );
    assert!(wallet.current_chain_observation(&session).is_err());
    wallet.close().unwrap();

    // Custody reopen has no live chain permission. Surviving continuity refuses
    // lower independently selected roots; fresh replay of the accepted root works.
    let (reopened, live) = NativeWallet::begin_open(&directory, [1; 32])
        .unwrap()
        .open_methods(password())
        .unwrap();
    assert!(reopened.current_chain_observation(&live).is_err());
    // These redirected paths must be rejected by the native selected-path
    // binding before guard parsing. They do not prove a fresh corruption read.
    let missing = history.root.join("missing-continuity");
    let digest6: [u8; 32] = Sha256::digest(&history.producer_pins[5]).into();
    let pin6 = history.root.join("host-input/pin-6.json");
    assert!(
        reopened
            .provision_chain_trust(
                &live,
                history.genesis.clone(),
                &custom_input(
                    &history,
                    digest6,
                    pin6.clone(),
                    missing.clone(),
                    GuardMode::Open
                ),
                history.deadline
            )
            .is_err()
    );
    assert!(!missing.exists());
    // Copy only public continuity DATA, never private financial/signing custody.
    let corrupt = history.root.join("corrupt-continuity");
    fs::DirBuilder::new().mode(0o700).create(&corrupt).unwrap();
    fixture::put(
        &corrupt.join("lock"),
        &fs::read(guard.join("lock")).unwrap(),
    );
    let mut raw = fs::read(guard.join("selected")).unwrap();
    raw[0] ^= 1;
    fixture::put(&corrupt.join("selected"), &raw);
    assert!(
        reopened
            .provision_chain_trust(
                &live,
                history.genesis.clone(),
                &custom_input(&history, digest6, pin6, corrupt, GuardMode::Open),
                history.deadline
            )
            .is_err()
    );
    assert!(reopened.current_chain_observation(&live).is_err());
    assert!(
        reopened
            .provision_chain_trust(
                &live,
                history.genesis.clone(),
                &input(&history, 4, GuardMode::Open),
                history.deadline
            )
            .is_err()
    );
    reopened
        .provision_chain_trust(
            &live,
            history.genesis.clone(),
            &input(&history, 6, GuardMode::Open),
            history.deadline,
        )
        .unwrap();
    let reopened_view =
        serde_json::to_value(reopened.current_chain_observation(&live).unwrap()).unwrap();
    assert_eq!(reopened_view["anchor_height"], 6);
    reopened.close().unwrap();
    assert!(Instant::now() < history.deadline);
    eprintln!(
        "B06 scope=normal_native_host_signed_history financial_actor=NOT_RUN prepare_submit_positive=NOT_RUN retained={}",
        history.root.display()
    );
}

/// Deterministic COMPONENT clocks exercise the same sealed core with only public
/// history/continuity copies. This is not native-wallet/actor expiry acceptance.
fn deterministic_core_edges(history: &fixture::History) {
    use cec_abci::client_trust::{
        ClientClock, ClientTrustError, ClientTrustProfile, GuardedClientTrust,
        IndependentHeaderPin, TRUST_SECONDS,
    };
    use cec_core::block_context::ConsensusTime;
    struct Clock {
        value: ConsensusTime,
        samples: std::collections::VecDeque<ConsensusTime>,
    }
    impl ClientClock for Clock {
        fn now(&mut self) -> Result<ConsensusTime, ClientTrustError> {
            if let Some(next) = self.samples.pop_front() {
                self.value = next;
            }
            Ok(self.value)
        }
    }
    let anchor = history.base_seconds as i64 + 36;
    let at = |seconds| ConsensusTime { seconds, nanos: 0 };
    let mut clock = Clock {
        value: at(anchor + 1),
        samples: Default::default(),
    };
    let pin = |height: usize| {
        IndependentHeaderPin::from_json(&history.producer_pins[height - 1]).unwrap()
    };
    let guard = history.root.join("component-edge-continuity");
    let mut trust = GuardedClientTrust::bootstrap(
        ClientTrustProfile::CurrentDpos,
        &history.genesis,
        &history.helper,
        &history.engine,
        &history.blocks,
        pin(4),
        &mut clock,
        history.deadline,
        &guard,
        GuardMode::Create,
    )
    .unwrap();
    clock.value = at(anchor + TRUST_SECONDS - 1);
    assert!(trust.observe(&mut clock).is_ok());
    // OLD anchor valid before extension, expired after genuine verification.
    clock.samples = [at(anchor + TRUST_SECONDS - 1), at(anchor + TRUST_SECONDS)].into();
    assert!(matches!(
        trust.renew(
            &history.genesis,
            &history.helper,
            &history.engine,
            &history.blocks,
            5,
            &mut clock,
            history.deadline
        ),
        Err(ClientTrustError::Expired)
    ));
    assert!(matches!(
        trust.observe(&mut clock),
        Err(ClientTrustError::Expired)
    ));
    clock.value = at(anchor + TRUST_SECONDS - 1);
    assert!(matches!(
        trust.observe(&mut clock),
        Err(ClientTrustError::ClockRollback)
    ));
    clock.value = at(anchor + TRUST_SECONDS);
    // A separately selected NEW recent pin permits genuine replay; old anchor
    // renewal did not silently replace or extend the five-day endpoint.
    trust
        .rebootstrap(
            &history.genesis,
            &history.helper,
            &history.engine,
            &history.blocks,
            pin(6),
            &mut clock,
            history.deadline,
        )
        .unwrap();
    let report = serde_json::to_value(trust.observe(&mut clock).unwrap()).unwrap();
    assert_eq!(report["state_height"], 5);
    assert_eq!(report["anchor_height"], 6);
    drop(trust);
    clock.value = at(anchor + TRUST_SECONDS - 1);
    assert!(matches!(
        GuardedClientTrust::bootstrap(
            ClientTrustProfile::CurrentDpos,
            &history.genesis,
            &history.helper,
            &history.engine,
            &history.blocks,
            pin(6),
            &mut clock,
            history.deadline,
            &guard,
            GuardMode::Open
        ),
        Err(ClientTrustError::ClockRollback)
    ));
    eprintln!(
        "B06 component exact_expiry renewal_crossing_expiry independent_rebootstrap durable_clock_floor=PASS; native_actor_expiry=NOT_RUN"
    );
}
