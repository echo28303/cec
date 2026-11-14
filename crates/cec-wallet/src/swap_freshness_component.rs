//! Genuine isolated owner composition through protected publication and selection.
//! All signed history and monetary verification is real; only time/transport vary.
use super::*;
use crate::{
    pndr_import_history::{self, HistoryPaths},
    pndr_owner_backend::bitcoin::{self, AbortClock},
    swap_freshness_bitcoin_fixture::BitcoinFixture,
    swap_freshness_native_fixture::{GENESIS_SECONDS, NativeFixture},
};
use rand_core::RngCore;
use std::{
    fs,
    os::unix::fs::DirBuilderExt,
    path::PathBuf,
    sync::{Arc, atomic::AtomicBool},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

#[path = "swap_freshness_observation_component.rs"]
mod observation;

// Capture Instant before reading CLOCK_MONOTONIC so conversion is conservative:
// the Rust deadline can be slightly earlier, never later than Python's exact
// one absolute parent. No setup/target/late-Core phase renews that parent.
fn observation_parent_deadline() -> Instant {
    let parent: u64 = std::env::var("CEC_NAM_PHASE_DEADLINE_NS")
        .unwrap()
        .parse()
        .unwrap();
    let captured = Instant::now();
    let mut sample: libc::timespec = unsafe { std::mem::zeroed() };
    assert_eq!(
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut sample) },
        0
    );
    let seconds = u64::try_from(sample.tv_sec).unwrap();
    let nanos = u64::try_from(sample.tv_nsec).unwrap();
    let now = seconds
        .checked_mul(1_000_000_000)
        .unwrap()
        .checked_add(nanos)
        .unwrap();
    captured
        .checked_add(Duration::from_nanos(
            parent
                .checked_sub(now)
                .expect("OBS1 parent expired before fixture"),
        ))
        .unwrap()
}

#[test]
#[ignore = "fresh disposable signed/protected native + genuine isolated Core component"]
fn genuine_protected_abort_freshness() {
    let fixture_started = Instant::now();
    let observation_only = std::env::var_os("CEC_OBS1_COMPONENT").is_some();
    let observation_parent = observation_only.then(observation_parent_deadline);
    let root = PathBuf::from(
        std::env::var_os("CEC_DIAG6_COMPONENT_ROOT").expect("explicit unique disposable root"),
    );
    assert!(root.is_absolute() && root.starts_with("/tmp/cec-diag6-component"));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    let driver = PathBuf::from(std::env::var_os("CEC_DIAG6_SIGNED_DRIVER").unwrap());
    let observer = PathBuf::from(std::env::var_os("CEC_DIAG6_OBSERVER").unwrap());
    let mut seed = [0; 32];
    rand_core::OsRng.fill_bytes(&mut seed);
    let mut btc = if observation_only {
        BitcoinFixture::new_funded(&root.join("bitcoin"), GENESIS_SECONDS + 36)
    } else {
        BitcoinFixture::new(&root.join("bitcoin"), GENESIS_SECONDS + 36)
    }
    .unwrap();
    let mut native = NativeFixture::new(
        &root.join("native-source"),
        &driver,
        &observer,
        &seed,
        |actual, a, b| {
            let mut t = terms(a, b);
            t.context = actual.clone();
            t.native_atoms = 100;
            let owner = crate::nam_owner_from_seed(&seed).unwrap();
            t.beneficiaries.native_claim = owner;
            t.beneficiaries.native_refund = owner;
            t.timing.native_refund = GENESIS_SECONDS + 20_000;
            btc.apply_to_terms(&mut t).unwrap();
            t
        },
        |helper, engine, engine_sha, config, artifacts, trust| {
            cec_abci::genesis::ApplicationGenesis::load_swaps_freshness_component(
                helper,
                engine,
                engine_sha,
                config,
                artifacts,
                trust,
                Arc::new(AtomicBool::new(false)),
                observation_parent.map_or_else(
                    || Instant::now() + Duration::from_secs(120),
                    |parent| parent.min(Instant::now() + Duration::from_secs(120)),
                ),
            )
            .unwrap()
        },
    );
    // Construct the complete finite signed source once. The observation cases
    // reveal its successive authenticated prefixes at the transport boundary;
    // they generate no new native proof, certificate or block signature.
    native.append_empty_to_time(GENESIS_SECONDS + 63 * 12);
    let setup_source_height = native.height();
    let fixture_setup_seconds = fixture_started.elapsed().as_secs_f64();
    eprintln!(
        "DIAG6_COMPONENT case=FixtureSetup elapsed_seconds={} native_proofs={} signed_blocks={}",
        fixture_setup_seconds, native.work.monetary_proofs, native.work.signed_blocks
    );
    let sampled_height = 3;
    let pages = root.join("owner-pages");
    fs::DirBuilder::new().mode(0o700).create(&pages).unwrap();
    let paths = HistoryPaths {
        helper: &native.helper,
        engine_genesis: &native.engine_genesis,
        blocks: &native.history,
        pages: &pages,
    };
    let deadline = observation_parent.unwrap_or_else(|| Instant::now() + Duration::from_secs(180));
    let setup = Instant::now();
    let owner_setup_started = Instant::now();
    let (mut wallet, mut view) = pndr_import_history::create_fresh_local_network_until(
        &root.join("wallet"),
        &root.join("keyring"),
        Zeroizing::new(seed),
        &native.genesis,
        &paths,
        1,
        Arc::new(AtomicBool::new(false)),
        deadline,
    )
    .unwrap();
    eprintln!(
        "DIAG6_COMPONENT protected_initialize_us={}",
        setup.elapsed().as_micros()
    );
    let actual = crate::swap_owner::native_context(&view).unwrap();
    let approval = ApprovalData::approved(
        &native.signed,
        &native.expected_external,
        &actual,
        crate::nam_owner_from_seed(&seed).unwrap(),
        GENESIS_SECONDS,
    )
    .unwrap();
    let trade =
        TradeData::from_approval(&approval, &native.escrow, &actual, approval.owner).unwrap();
    wallet.store.retain_swap_approval(&approval).unwrap();
    wallet.refresh_view(&mut view).unwrap();
    // A second, independently signed setup approval provides a legitimate
    // unrelated private selection change for the stale-lease refusal. It has
    // its own identities/intent and creates no monetary effect.
    let mut a_seed = [0; 32];
    let mut b_seed = [0; 32];
    rand_core::OsRng.fill_bytes(&mut a_seed);
    rand_core::OsRng.fill_bytes(&mut b_seed);
    let a = SigningKey::from_bytes(&a_seed);
    let b = SigningKey::from_bytes(&b_seed);
    a_seed.fill(0);
    b_seed.fill(0);
    let mut spare_terms = native.signed.offer.terms.clone();
    spare_terms.native_identity = a.verifying_key().to_bytes();
    spare_terms.external_identity = b.verifying_key().to_bytes();
    let spare_n = ExpectedTerms::new(
        &spare_terms,
        Role::NativeContributor,
        a.verifying_key().to_bytes(),
    )
    .unwrap();
    let spare_e = ExpectedTerms::new(
        &spare_terms,
        Role::ExternalContributor,
        b.verifying_key().to_bytes(),
    )
    .unwrap();
    let spare_signed = SignedOffer::create(spare_terms, &a, &spare_n, GENESIS_SECONDS)
        .unwrap()
        .countersign(&b, &spare_e, GENESIS_SECONDS)
        .unwrap();
    let spare_approval = ApprovalData::approved(
        &spare_signed,
        &spare_e,
        &actual,
        approval.owner,
        GENESIS_SECONDS,
    )
    .unwrap();
    assert_ne!(spare_approval.id, approval.id);
    drop(a);
    drop(b);
    let provider = PathBuf::from(std::env::var_os("CEC_DIAG6_PROVIDER").unwrap());
    let archive = PathBuf::from(std::env::var_os("CEC_DIAG6_ARCHIVE_VERIFIER").unwrap());
    let provider_sha: [u8; 32] = Sha256::digest(fs::read(&provider).unwrap()).into();
    let archive_sha: [u8; 32] = Sha256::digest(fs::read(&archive).unwrap()).into();
    let supplemental = PathBuf::from(std::env::var_os("CEC_DIAG6_SUPPLEMENTAL_VERIFIER").unwrap());
    let supplemental_sha: [u8; 32] = Sha256::digest(fs::read(&supplemental).unwrap()).into();
    let publication = crate::swap_freshness_publication_fixture::PublicationFixture::attach(
        &mut wallet,
        &mut view,
        &root.join("publication"),
        &provider,
        provider_sha,
        &archive,
        archive_sha,
        &supplemental,
        supplemental_sha,
    )
    .unwrap();
    let approved = approval.restore(&actual, approval.owner).unwrap();
    let clock = cec_swap_base::nam::ComponentClock::new(&view, GENESIS_SECONDS + 36).unwrap();
    let mut adapter = btc
        .create_adapter(
            &native.signed,
            &native.expected_external,
            &actual,
            &root.join("external-journal"),
            &root.join("external-keyring"),
        )
        .unwrap();
    adapter.set_component_clock(clock.clone()).unwrap();
    let owner_setup_seconds = owner_setup_started.elapsed().as_secs_f64();
    eprintln!(
        "DIAG6_COMPONENT case=ProtectedOwnerSetup elapsed_seconds={owner_setup_seconds} bilateral_setup_signatures=4"
    );
    if observation_only {
        observation::run(
            wallet,
            view,
            native,
            btc,
            publication,
            approval,
            trade,
            spare_approval,
            adapter,
            actual,
            clock,
            root,
            pages,
            deadline,
            fixture_setup_seconds,
            owner_setup_seconds,
        );
        return;
    }
    // H3 was sampled at virtual T+36. Complete the genuine protected Fund/Claim
    // catch-up, including full archive/provider selection, while a virtual414s
    // delay models the long installation observed in the retained lifecycle.
    let bulk = Instant::now();
    view = pndr_import_history::advance_until(
        &mut wallet,
        &native.genesis,
        &paths,
        sampled_height,
        deadline,
    )
    .unwrap();
    eprintln!(
        "DIAG6_COMPONENT protected_bulk_us={} virtual_delay_seconds=414",
        bulk.elapsed().as_micros()
    );
    clock.advance_seconds(414).unwrap();
    let timing = AbortClock {
        component: Some(clock.clone()),
        after_native_verify: Default::default(),
        ..Default::default()
    };
    eprintln!("DIAG6_COMPONENT case=StaleInitial begin=true");
    let baseline_started = Instant::now();
    assert!(matches!(
        bitcoin::observe_bitcoin_abort_selected(
            &mut view,
            &trade,
            &approved,
            native.funding_transaction,
            &mut adapter,
            deadline,
            &timing
        ),
        Err(cec_swap_core::Error::Stale)
    ));
    let baseline_seconds = baseline_started.elapsed().as_secs_f64();
    eprintln!("DIAG6_COMPONENT case=StaleInitial elapsed_seconds={baseline_seconds}");
    if std::env::var_os("CEC_DIAG6_LATE_SCHEDULE_ONLY").is_some() {
        // This reuses the genuine protected setup and production two-selection
        // path. The only synthetic interval is the declared virtual414s delay.
        let fresh_target = (clock.sample().unwrap().0 - GENESIS_SECONDS) / 12 + 1;
        view = pndr_import_history::advance_until(
            &mut wallet,
            &native.genesis,
            &paths,
            fresh_target,
            deadline,
        )
        .unwrap();
        let early = AbortClock {
            component: Some(clock.clone()),
            late_schedule_fixture: std::cell::RefCell::new(Some(Box::new(|| Ok(())))),
            ..Default::default()
        };
        let early_result = bitcoin::observe_bitcoin_abort_selected(
            &mut view,
            &trade,
            &approved,
            native.funding_transaction,
            &mut adapter,
            deadline,
            &early,
        );
        assert!(matches!(
            early_result,
            Err(cec_swap_core::Error::Observation)
        ));
        eprintln!(
            "DIAG6_COMPONENT case=EarlyCoreAgedAfterProtectedPreparation native_initial_current=true actual_btc_refusal=true virtual_delay_seconds=414"
        );
        let requests = root.join("requests");
        fs::create_dir(&requests).unwrap();
        fs::write(
            requests.join("final-external-bob.json"),
            serde_json::to_vec(&serde_json::json!({
            "fixture_trade":hex::encode(trade.id)}))
            .unwrap(),
        )
        .unwrap();
        let terms = serde_json::json!({"timing":{"external_clock_lag":300,"clock_uncertainty":2}});
        fs::write(
            requests.join("terms.json"),
            serde_json::to_vec(&terms).unwrap(),
        )
        .unwrap();
        fs::write(
            root.join("trade.json"),
            serde_json::to_vec(&serde_json::json!({"terms":terms})).unwrap(),
        )
        .unwrap();
        fs::write(
            root.join("late-core.json"),
            serde_json::to_vec(&btc.late_schedule_descriptor()).unwrap(),
        )
        .unwrap();
        fs::write(root.join("late-now"), clock.sample().unwrap().0.to_string()).unwrap();
        let fd: i32 = std::env::var("CEC_SWAPS_S08_ABORT_SCHEDULE_FD")
            .unwrap()
            .parse()
            .unwrap();
        let scope = std::env::var("CEC_SWAPS_S08_ABORT_SCHEDULE_SCOPE").unwrap();
        let resample_clock = clock.clone();
        let resample_now = root.join("late-now");
        let scheduled = AbortClock {
            component: Some(clock.clone()),
            after_external: std::cell::RefCell::new(Some(Box::new(move || {
                // First observation consumes the sole schedule. Cross native
                // lag only, leaving BTC just inside its final MTP bound; the
                // production loop must select native once more without a hook.
                resample_clock.advance_seconds(295).unwrap();
                fs::write(
                    &resample_now,
                    resample_clock.sample().unwrap().0.to_string(),
                )
                .unwrap();
            }))),
            late_schedule_fixture: std::cell::RefCell::new(Some(Box::new(move || {
                bitcoin::late_abort_schedule_request(fd, &scope, deadline)
            }))),
            ..Default::default()
        };
        let mut selections = 0;
        let started = Instant::now();
        let result = bitcoin::observe_bitcoin_abort_selected_sequence(
            &mut wallet,
            &mut view,
            &trade,
            &approved,
            native.funding_transaction,
            &mut adapter,
            deadline,
            |wallet, view, parent| {
                selections += 1;
                let target = (clock.sample().unwrap().0 - GENESIS_SECONDS) / 12 + 1;
                if target > view.height() {
                    *view = pndr_import_history::advance_until(
                        wallet,
                        &native.genesis,
                        &paths,
                        target,
                        parent,
                    )?;
                }
                Ok(())
            },
            &scheduled,
        )
        .unwrap();
        assert_eq!(selections, 2);
        assert_eq!(result["decision"], "native_resolved");
        assert_eq!(result["financial_effects"], false);
        eprintln!(
            "DIAG6_COMPONENT case=LateCoreSchedule selections={selections} virtual_delay_seconds=414 elapsed_seconds={} financial_effects=false",
            started.elapsed().as_secs_f64()
        );
        btc.stop();
        return;
    }
    let helper = native.helper.clone();
    let engine = native.engine_genesis.clone();
    let blocks = native.history.clone();
    let genesis = native.genesis.clone();
    let mut fetches = 0;
    eprintln!("DIAG6_COMPONENT case=CorrectedInitial begin=true");
    let corrected_started = Instant::now();
    let result = bitcoin::observe_bitcoin_abort_selected_sequence(
        &mut wallet,
        &mut view,
        &trade,
        &approved,
        native.funding_transaction,
        &mut adapter,
        deadline,
        |wallet, view, parent| {
            fetches += 1;
            if fetches == 2 {
                let time = clock.sample().unwrap().0;
                btc.mine_fresh_suffix(time).unwrap();
            }
            let target = if fetches == 1 {
                sampled_height
            } else {
                (clock.sample().unwrap().0 - GENESIS_SECONDS) / 12 + 1
            };
            if target > view.height() {
                let suffix_start = Instant::now();
                *view = pndr_import_history::advance_until(
                    wallet,
                    &genesis,
                    &HistoryPaths {
                        helper: &helper,
                        engine_genesis: &engine,
                        blocks: &blocks,
                        pages: &pages,
                    },
                    target,
                    parent,
                )?;
                eprintln!(
                    "DIAG6_COMPONENT final_suffix_us={} height={}",
                    suffix_start.elapsed().as_micros(),
                    view.height()
                );
            } else {
                wallet.refresh_view(view)?;
            }
            Ok(())
        },
        &timing,
    )
    .unwrap();
    let corrected_seconds = corrected_started.elapsed().as_secs_f64();
    eprintln!("DIAG6_COMPONENT case=CorrectedInitial elapsed_seconds={corrected_seconds}");
    assert_eq!(fetches, 2);
    assert_eq!(result["decision"], "native_resolved");
    assert_eq!(
        result["native_consumed_by_transaction_id_hex"],
        hex::encode(native.consumption_winner)
    );
    assert!(view.height() > 3);
    assert_eq!(native.work.monetary_proofs, 3);
    let first_suffix_height = view.height();
    let mut second_fetches = 0;
    let delayed_clock = clock.clone();
    let delayed = AbortClock {
        component: Some(clock.clone()),
        after_native_verify: Default::default(),
        after_external: std::cell::RefCell::new(Some(Box::new(move || {
            delayed_clock.advance_seconds(300).unwrap()
        }))),
        ..Default::default()
    };
    eprintln!("DIAG6_COMPONENT case=CorrectedExternal begin=true");
    let external_aged_started = Instant::now();
    let external_aged = bitcoin::observe_bitcoin_abort_selected_sequence(
        &mut wallet,
        &mut view,
        &trade,
        &approved,
        native.funding_transaction,
        &mut adapter,
        deadline,
        |wallet, view, parent| {
            second_fetches += 1;
            if second_fetches == 2 {
                let time = clock.sample().unwrap().0;
                // Deliberately leave only positive1s MTP margin at the final
                // native upper sample; the later cross-boundary test uses it.
                btc.mine_fresh_suffix(time - 294).unwrap();
            }
            let target = if second_fetches == 1 {
                first_suffix_height
            } else {
                (clock.sample().unwrap().0 - GENESIS_SECONDS) / 12 + 1
            };
            if target > view.height() {
                let start = Instant::now();
                *view = pndr_import_history::advance_until(
                    wallet,
                    &genesis,
                    &HistoryPaths {
                        helper: &helper,
                        engine_genesis: &engine,
                        blocks: &blocks,
                        pages: &pages,
                    },
                    target,
                    parent,
                )?;
                eprintln!(
                    "DIAG6_COMPONENT final_suffix_us={} height={}",
                    start.elapsed().as_micros(),
                    view.height()
                );
            } else {
                wallet.refresh_view(view)?;
            }
            Ok(())
        },
        &delayed,
    )
    .unwrap();
    let external_aged_seconds = external_aged_started.elapsed().as_secs_f64();
    eprintln!("DIAG6_COMPONENT case=CorrectedExternal elapsed_seconds={external_aged_seconds}");
    assert_eq!(second_fetches, 2);
    assert!(view.height() > first_suffix_height);
    assert_eq!(external_aged["decision"], "native_resolved");
    assert_eq!(
        external_aged["native_consumed_by_transaction_id_hex"],
        hex::encode(native.consumption_winner)
    );
    // Expiry can also cross between external tip validation and the actual
    // final native consumption sample. Native remains fresh in this case.
    let edge_clock = clock.clone();
    let edge = AbortClock {
        component: Some(clock.clone()),
        after_native_verify: Default::default(),
        after_external: std::cell::RefCell::new(Some(Box::new(move || {
            edge_clock.advance_seconds(2).unwrap()
        }))),
        ..Default::default()
    };
    assert!(matches!(
        bitcoin::observe_bitcoin_abort_selected(
            &mut view,
            &trade,
            &approved,
            native.funding_transaction,
            &mut adapter,
            deadline,
            &edge
        ),
        Err(cec_swap_core::Error::Observation)
    ));
    let mut refusals = vec![
        "stale_initial",
        "aged_after_external_revalidated",
        "external_mtp_crosses_at_final_join",
    ];
    let locks_before = serde_json::to_vec(&wallet.store.inspection_locks().unwrap()).unwrap();
    let commands_before = wallet.store.pndr_send_commands(256).unwrap();
    let selected_before = view.selection_hash();
    let mut calls = 0;
    assert!(
        bitcoin::observe_bitcoin_abort_selected_sequence(
            &mut wallet,
            &mut view,
            &trade,
            &approved,
            native.funding_transaction,
            &mut adapter,
            Instant::now(),
            |_, _, _| {
                calls += 1;
                Ok(())
            },
            &timing
        )
        .is_err()
    );
    assert_eq!(calls, 0);
    refusals.push("expired_parent_before_work");
    assert!(
        bitcoin::observe_bitcoin_abort_selected_sequence(
            &mut wallet,
            &mut view,
            &trade,
            &approved,
            native.funding_transaction,
            &mut adapter,
            deadline,
            |_, _, _| Err(crate::WalletError::Network),
            &timing
        )
        .is_err()
    );
    assert_eq!(view.selection_hash(), selected_before);
    refusals.push("unavailable_native_source");
    for field in ["trade", "context", "approval", "C", "N"] {
        let mut bad = trade.clone();
        match field {
            "trade" => bad.id[0] ^= 1,
            "context" => bad.native.engine_genesis[0] ^= 1,
            "approval" => {
                let mut bytes = cec_api::decode(&bad.agreement, 32768).unwrap();
                let n = bytes.len();
                bytes[n - 1] ^= 1;
                bad.agreement = cec_api::encode(&bytes);
            }
            "C" => bad.escrow[0] ^= 1,
            "N" => bad.consumption[0] ^= 1,
            _ => unreachable!(),
        }
        assert!(
            bitcoin::observe_bitcoin_abort_selected_sequence(
                &mut wallet,
                &mut view,
                &bad,
                &approved,
                native.funding_transaction,
                &mut adapter,
                deadline,
                |wallet, view, _| wallet.refresh_view(view),
                &timing
            )
            .is_err(),
            "crossed {field}"
        );
    }
    refusals.push("crossed_trade_context_approval_C_N");
    assert!(
        bitcoin::observe_bitcoin_abort_selected(
            &mut view,
            &trade,
            &approved,
            [91; 32],
            &mut adapter,
            deadline,
            &timing
        )
        .is_err()
    );
    refusals.push("wrong_funding_transaction");
    // Real verification completes before this finite test delay expires the
    // parent. No external phase may begin afterward, regardless of freshness.
    let verification_completed = std::rc::Rc::new(std::cell::Cell::new(false));
    let completed = verification_completed.clone();
    let expired_after_verify = AbortClock {
        component: Some(clock.clone()),
        after_native_verify: std::cell::RefCell::new(Some(Box::new(move || {
            completed.set(true);
            std::thread::sleep(Duration::from_millis(30));
        }))),
        ..Default::default()
    };
    assert!(matches!(
        bitcoin::observe_bitcoin_abort_selected(
            &mut view,
            &trade,
            &approved,
            native.funding_transaction,
            &mut adapter,
            Instant::now() + Duration::from_millis(20),
            &expired_after_verify
        ),
        Err(cec_swap_core::Error::Deadline)
    ));
    assert!(verification_completed.get());
    refusals.push("parent_exhausted_by_verification_before_external");
    // A genuine currentness token refuses a real intervening private selection.
    wallet.store.retain_swap_approval(&spare_approval).unwrap();
    assert!(
        bitcoin::observe_bitcoin_abort_selected(
            &mut view,
            &trade,
            &approved,
            native.funding_transaction,
            &mut adapter,
            deadline,
            &timing
        )
        .is_err()
    );
    wallet.refresh_view(&mut view).unwrap();
    refusals.push("stale_protected_selection_lease");
    let external = adapter.observe_abort().unwrap();
    let now = clock.sample().unwrap().0;
    btc.mine_suffix(now).unwrap();
    assert!(adapter.check_abort_observation(&external).is_err());
    refusals.push("changed_external_tip");
    clock.advance_seconds(12).unwrap();
    btc.mine_fresh_suffix(clock.sample().unwrap().0).unwrap();
    // The final unused signed fixture block gives a corruption test without
    // generating another monetary proof or altering any private signer history.
    let height = setup_source_height;
    let file = native.history.join(format!("commit-{height}.json"));
    let saved = fs::read(&file).unwrap();
    let mut changed: serde_json::Value = serde_json::from_slice(&saved).unwrap();
    let header = if changed.get("result").is_some() {
        &mut changed["result"]
    } else {
        &mut changed
    };
    for signature in header["signed_header"]["commit"]["signatures"]
        .as_array_mut()
        .expect("genuine fixture commit signatures")
    {
        signature["signature"] = serde_json::json!(
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="
        );
    }
    fs::write(&file, serde_json::to_vec(&changed).unwrap()).unwrap();
    let before = view.selection_hash();
    let broken = pndr_import_history::advance_until(
        &mut wallet,
        &genesis,
        &HistoryPaths {
            helper: &helper,
            engine_genesis: &engine,
            blocks: &blocks,
            pages: &pages,
        },
        height,
        deadline,
    );
    assert!(broken.is_err());
    assert_eq!(view.selection_hash(), before);
    fs::write(&file, saved).unwrap();
    refusals.push("altered_signed_suffix_no_selection");
    view = pndr_import_history::advance_until(
        &mut wallet,
        &genesis,
        &HistoryPaths {
            helper: &helper,
            engine_genesis: &engine,
            blocks: &blocks,
            pages: &pages,
        },
        height,
        deadline,
    )
    .unwrap();
    assert_eq!(
        view.spend(&trade.consumption).unwrap(),
        Some(native.consumption_winner)
    );
    assert_ne!(view.spend(&trade.consumption).unwrap(), Some([92; 32]));
    assert_ne!(
        external_aged["native_consumed_by_transaction_id_hex"],
        hex::encode([92; 32])
    );
    refusals.push("unexpected_winner_not_equal_authenticated_winner");
    assert_eq!(
        serde_json::to_vec(&wallet.store.inspection_locks().unwrap()).unwrap(),
        locks_before
    );
    assert_eq!(
        wallet.store.pndr_send_commands(256).unwrap(),
        commands_before
    );
    assert!(adapter.attempt_ids().is_empty());
    let checkpoint = adapter.journal_checkpoint();
    drop(adapter);
    adapter = btc
        .open_adapter(
            &native.signed,
            &native.expected_external,
            &actual,
            &root.join("external-journal"),
            &root.join("external-keyring"),
        )
        .unwrap();
    assert_eq!(adapter.journal_checkpoint(), checkpoint);
    adapter.set_component_clock(clock.clone()).unwrap();
    eprintln!("DIAG6_COMPONENT case=StrictLifetimeEquality begin=true");
    let equality_clock = clock.clone();
    let equality = AbortClock {
        component: Some(clock.clone()),
        after_native_verify: Default::default(),
        after_external: std::cell::RefCell::new(Some(Box::new(move || {
            equality_clock.advance_seconds(298).unwrap()
        }))),
        ..Default::default()
    };
    assert!(matches!(
        bitcoin::observe_bitcoin_abort_selected(
            &mut view,
            &trade,
            &approved,
            native.funding_transaction,
            &mut adapter,
            deadline,
            &equality
        ),
        Err(cec_swap_core::Error::Stale)
    ));
    refusals.push("strict_lifetime_equality_actual_owner");
    btc.stop();
    assert!(adapter.observe_abort().is_err());
    assert!(
        bitcoin::observe_bitcoin_abort_selected(
            &mut view,
            &trade,
            &approved,
            native.funding_transaction,
            &mut adapter,
            deadline,
            &timing
        )
        .is_err()
    );
    refusals.push("unavailable_external_source");
    clock.advance_seconds(300).unwrap();
    let mut no_progress = 0;
    assert!(
        bitcoin::observe_bitcoin_abort_selected_sequence(
            &mut wallet,
            &mut view,
            &trade,
            &approved,
            native.funding_transaction,
            &mut adapter,
            deadline,
            |wallet, view, _| {
                no_progress += 1;
                wallet.refresh_view(view)
            },
            &timing
        )
        .is_err()
    );
    assert_eq!(no_progress, 2);
    refusals.push("stale_native_no_progress_two_selections");
    assert_eq!(native.work.monetary_proofs, 3);
    assert!(adapter.attempt_ids().is_empty());
    fs::write(root.join("refusals.json"),serde_json::to_vec(&serde_json::json!({"cases":refusals,"fixture_setup_seconds":fixture_setup_seconds,"owner_setup_seconds":owner_setup_seconds,"bilateral_setup_signatures":4,"native_financial_setup_seconds":native.setup_seconds,"native_signed_empty_setup_seconds":native.suffix_seconds,"baseline_seconds":baseline_seconds,"corrected_initial_seconds":corrected_seconds,"corrected_external_seconds":external_aged_seconds,"first_source_selections":fetches,"second_source_selections":second_fetches,"no_progress_selections":no_progress,"native_work":native.work,"setup_bitcoin_blocks":btc.setup_blocks,"observation_monetary_proofs":0,"observation_outgoing_trade_attempts":0,"locks_unchanged":true,"commands_unchanged":true,"publication":publication.stats().unwrap(),"external_aged_corrected":external_aged})).unwrap()).unwrap();
    fs::write(root.join("initial-composition.json"),serde_json::to_vec(&serde_json::json!({"result":result,"setup":native.work,"source_fetches":fetches,"publication":publication.stats().unwrap(),"scope":"genuine signed protected publication and selected view"})).unwrap()).unwrap();
    drop(adapter);
    drop(view);
    drop(wallet);
    let (_wallet, reopened) = publication
        .reopen(
            &root.join("wallet"),
            &root.join("keyring"),
            &genesis,
            &pages,
        )
        .unwrap();
    assert_eq!(reopened.height(), native.height());
    drop(reopened);
    drop(_wallet);
    publication.close().unwrap();
    native.finish();
    btc.stop();
}
