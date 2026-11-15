//! Fresh S03 owning component. Scripted S07 time is not live freshness.
use super::*;
use crate::restricted_holdings::EconomicValue;

fn deadline() {
    let end: u64 = std::env::var("CEC_S03_CASE_DEADLINE")
        .unwrap()
        .parse()
        .unwrap();
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert!(
        end > now + 120 && end <= now + 900,
        "retain original cleanup reserve"
    );
}
fn save(path: &Path, bytes: &[u8]) {
    use std::io::Write;
    let mut file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    file.write_all(bytes).unwrap();
    file.sync_all().unwrap();
}

#[test]
#[ignore = "S03 fresh genuine restricted owner; prospectively recorded 900-second case required"]
fn genuine_restricted_claim_valuation_spent_lock_and_carry() {
    deadline();
    let original_end: u64 = std::env::var("CEC_S03_CASE_DEADLINE")
        .unwrap()
        .parse()
        .unwrap();
    let remaining_work = (SystemTime::UNIX_EPOCH + Duration::from_secs(original_end - 120))
        .duration_since(SystemTime::now())
        .unwrap();
    let work_deadline = Instant::now() + remaining_work;
    let root = std::path::PathBuf::from(std::env::var_os("CEC_S03_CASE_ROOT").unwrap())
        .canonicalize()
        .unwrap();
    let source = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap();
    assert!(root.starts_with(source.join(".local/w11-w15/s03")));
    assert_eq!(
        fs::metadata(&root).unwrap().permissions().mode() & 0o777,
        0o700
    );
    // No rerun/reset of the same case: retain the selected identities first.
    save(
        &root.join("owning-started"),
        b"S03: 2 genesis-owner + 6 claim proofs; 20 signed headers; 7 retained claims\n",
    );
    // Reject a wrong historical evidence helper before spending genesis proofs.
    let helper = std::path::PathBuf::from(std::env::var_os("CEC_S07_OBSERVER").unwrap());
    cec_ledger::native_verifier::NativeExecutable::pin_s07_controlled(
        &helper,
        std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        work_deadline,
    )
    .expect("exact existing S07 evidence pin preflight");
    let mut seeds = [[0; 32]; 3];
    for (i, seed) in seeds.iter_mut().enumerate() {
        rand_core::OsRng.fill_bytes(seed);
        save(&root.join(format!("financial-owner-{i}.seed")), seed);
    }
    let [own, later, operator] = seeds.map(|seed| crate::nam_spending_secret(&seed).unwrap());
    let mut core = Core::new_s07(&root, own, later, operator);
    assert!(!core.initial.descriptor().network_admission_allowed());
    assert!(core.initial.staking().unwrap().config().pr01_h());
    assert_eq!(core.initial.staking().unwrap().config().epoch_blocks(), 5);
    // New signed history: establish block, epoch and two epochs before claims.
    for h in 1..=10 {
        deadline();
        core.apply(None);
        assert_eq!(core.ledger.height(), h);
        if matches!(h, 1 | 5 | 10) {
            eprintln!("S03 basic signed gate H{h} PASS");
        }
    }
    deadline();
    let initial = core.initial.clone();
    let owner_root = root.join("owning-owner");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&owner_root)
        .unwrap();
    let (mut wallet, mut view) = core.protected_owner(&owner_root, seeds[0]);
    assert_eq!(view.height(), 10);
    let entitlement = initial
        .descriptor()
        .nam_genesis()
        .partition()
        .entitlements()
        .iter()
        .find(|e| e.pool == core.own_pool && e.owner == owner(own) && e.role == Role::Delegation)
        .unwrap()
        .identity;
    let state = core.ledger.staking().unwrap();
    let witness = Witness::adoption(
        state.binding(),
        state.checkpoint(),
        entitlement,
        own.field(),
        state.initial_metadata(entitlement).unwrap(),
        core.ledger.descriptor().nam_context().identity(),
        FieldBytes::new(core.ledger.root()).unwrap(),
    )
    .unwrap();
    let adopted = commit(&mut core, &mut wallet.store, &witness);
    view = core.advance_protected_owner(&owner_root, &mut wallet);
    assert_eq!(view.height(), 11);
    let original = claim(&mut wallet.store, &adopted, 0);
    let original_nf = original
        .nullifier(
            core.ledger.staking().unwrap().binding(),
            dpos::Artifacts::profile(),
            own.field(),
        )
        .unwrap()
        .bytes();
    assert!(
        crate::dpos_owner::continuation_witness(
            core.ledger.staking().unwrap(),
            operator,
            vec![original.clone()],
            Action::Split,
            Some(1),
            core.ledger.descriptor().nam_context().identity(),
            core.ledger.root()
        )
        .is_err()
    );
    // Choose a deterministic small share split using the real economic book.
    let selected = (1..=4096u128)
        .find(|units| {
            let outputs = dpos::split_metadata(&original.metadata, dpos::Shares::new(*units));
            outputs.is_ok_and(|rows| {
                rows.iter().any(|metadata| {
                    core.ledger
                        .staking()
                        .unwrap()
                        .owned_assets(metadata)
                        .is_ok_and(|value| value.atoms_and_carry().1 != Units::ZERO)
                })
            })
        })
        .expect("real accountant must expose nonzero carry before split proof");
    let split = crate::dpos_owner::continuation_witness(
        core.ledger.staking().unwrap(),
        own,
        vec![original],
        Action::Split,
        Some(selected),
        core.ledger.descriptor().nam_context().identity(),
        core.ledger.root(),
    )
    .unwrap();
    deadline();
    let split_plan = commit(&mut core, &mut wallet.store, &split);
    view = core.advance_protected_owner(&owner_root, &mut wallet);
    assert_eq!(view.height(), 12);
    assert_eq!(core.ledger.height(), 12);
    assert_eq!(core.proof_count, 2);
    let small = claim(&mut wallet.store, &split_plan, 0);
    let large = claim(&mut wallet.store, &split_plan, 1);
    assert!(assets(&core, &large.metadata).atoms_and_carry().0 > 0);
    deadline();
    let exit_request = crate::dpos_owner::continuation_witness(
        core.ledger.staking().unwrap(),
        own,
        vec![large.clone()],
        Action::RequestExit,
        Some(large.metadata.units.get()),
        core.ledger.descriptor().nam_context().identity(),
        core.ledger.root(),
    )
    .unwrap();
    let exit_plan = commit(&mut core, &mut wallet.store, &exit_request); // H13
    let reserved = claim(&mut wallet.store, &exit_plan, 0);
    assert!(reserved.metadata.class == Class::Reserved);
    while core.ledger.height() < 17 {
        deadline();
        core.apply(None);
    }
    let result = core
        .ledger
        .staking()
        .unwrap()
        .result(reserved.metadata.reservation)
        .unwrap();
    assert_eq!(result.effective_height, 17);
    let maturity = u64::try_from(result.metadata.maturity_seconds).unwrap();
    let net = assets(&core, &result.metadata);
    let (expected_payout, expected_carry) = net.atoms_and_carry();
    assert!(
        expected_payout > 0 && expected_carry != Units::ZERO,
        "require actual payout and residual carry before remaining proof jobs"
    );
    let realization = continuation(&core, own, reserved, Action::RealizeExit, None);
    deadline();
    let (realization_plan, candidate) = prepare(&mut core, &mut wallet.store, &realization);
    core.apply_signed_at(
        Some(&candidate),
        maturity.checked_add(1).unwrap(),
        0,
        None,
        false,
    ); // H18
    confirm(&mut core, &mut wallet.store, &realization_plan, &candidate);
    let exited = claim(&mut wallet.store, &realization_plan, 0);
    deadline();
    let (payout, mature) = finish_exit(&mut core, &mut wallet.store, own, exited); // H19/20
    assert_eq!(payout, expected_payout);
    assert_eq!(mature.metadata.units, expected_carry);
    assert!(mature.metadata.class == Class::Mature);
    view = core.advance_protected_owner(&owner_root, &mut wallet);
    assert_eq!(view.height(), 20);
    assert_eq!(core.ledger.height(), 20);
    assert_eq!(core.proof_count, 6);
    let current = [small, mature];
    let expected = current
        .iter()
        .map(|claim| {
            core.ledger
                .staking()
                .unwrap()
                .owned_assets(&claim.metadata)
                .unwrap()
        })
        .collect::<Vec<_>>();
    assert!(
        expected
            .iter()
            .any(|value| value.atoms_and_carry().1 != Units::ZERO)
    );
    assert!(core.ledger.staking().unwrap().claim_spent(original_nf));
    assert!(wallet.store.dpos_claim_locked(&original_nf).unwrap());
    let generation = wallet.store.generation();
    let before = wallet.store.work();
    let before_metadata = serde_json::to_vec(wallet.store.metadata().unwrap()).unwrap();
    let before_state = core.ledger.state_hash();
    let started = Instant::now();
    let snapshot = wallet
        .balances_with_restrictions(&mut view, &initial)
        .unwrap();
    let result = snapshot
        .restrictions
        .as_ref()
        .unwrap()
        .staking
        .as_ref()
        .unwrap();
    assert_eq!(snapshot.cut.verified_height, 20);
    assert_eq!(snapshot.ordinary_cec(), u128::from(payout));
    assert_eq!(snapshot.cut.private_generation, generation);
    assert!(snapshot.valid());
    eprintln!("S03 owning restricted collection {:?}", started.elapsed());
    assert_eq!(result.spent_claims, 5);
    assert_eq!(result.positions.len(), 2);
    let mut actual = result
        .positions
        .iter()
        .map(|p| serde_json::to_string(&p.value).unwrap())
        .collect::<Vec<_>>();
    let expected_quanta = expected
        .iter()
        .try_fold(0u128, |sum, value| sum.checked_add(u128::from(value.get())))
        .unwrap();
    assert_eq!(
        snapshot.restrictions.as_ref().unwrap().known_cec_subtotal,
        EconomicValue::from_quanta(u128::from(payout) * u128::from(dpos::Q) + expected_quanta)
    );
    let mut wanted = expected
        .into_iter()
        .map(|u| serde_json::to_string(&EconomicValue::from_units(u)).unwrap())
        .collect::<Vec<_>>();
    actual.sort();
    wanted.sort();
    assert_eq!(actual, wanted);
    assert_eq!(wallet.store.generation(), generation);
    assert_eq!(
        serde_json::to_vec(wallet.store.metadata().unwrap()).unwrap(),
        before_metadata
    );
    assert_eq!(core.ledger.state_hash(), before_state);
    assert_eq!(core.proof_count, 6);
    let after = wallet.store.work();
    assert_eq!(after.objects_written, before.objects_written);
    assert_eq!(after.ciphertext_written, before.ciphertext_written);
    assert_eq!(after.encryption_calls, before.encryption_calls);
    assert_eq!(after.syncs, before.syncs);
    assert!(wallet.store.dpos_claim_locked(&original_nf).unwrap());
    // Derive actual transfer policy/resource bounds at the same authenticated
    // cut. This descriptor has no local endpoints, so estimation cannot probe.
    assert!(
        core.signed_genesis()
            .ledger()
            .descriptor()
            .local_pndr_authorization()
            .is_none()
    );
    let legs = [crate::pndr_api::PaymentLeg {
        root_hex: hex::encode([81; 32]),
        asset_hex: hex::encode(cec_nam::note::NATIVE),
        amount: 1,
    }];
    let selection = view.selection_hash();
    let selected_state = view.state_hash();
    let estimate = crate::fee_estimator::estimate_current(
        &mut view,
        core.signed_genesis(),
        &legs,
        60,
        true,
        Some(work_deadline),
    )
    .unwrap();
    assert_eq!(estimate.configured_nodes, 0);
    assert!(matches!(
        estimate.advice,
        crate::fee_estimator::Advice::Manual { .. }
    ));
    assert!(estimate.zero_offer_allowed);
    assert_eq!(view.selection_hash(), selection);
    assert_eq!(view.state_hash(), selected_state);
    assert_eq!(wallet.store.generation(), generation);
    assert_eq!(snapshot.cut.private_generation, generation);
    assert_eq!(snapshot.cut.verified_height, view.height());
    assert!(payout >= 2);
    for fee in [1, 0, payout] {
        let advice = crate::holding_advice::transfer_fee_advice(
            Some(&snapshot),
            crate::holding_advice::TransferFeeSelection {
                wallet: snapshot.wallet_id,
                cut: snapshot.cut.cut_id,
                nam_context: view.network_descriptor().nam_context().identity(),
                policy: view.network_descriptor().resource_policy().id().unwrap(),
                now: estimate.estimated_at,
                legs: &legs,
                fee: Some(fee),
                estimate: Some(&estimate),
                estimate_cut: Some(&snapshot.cut),
            },
        )
        .unwrap();
        assert_eq!(advice.cec_principal.unwrap().to_string(), "1");
        assert_eq!(
            advice.required_cec.unwrap().to_string(),
            (u128::from(fee) + 1).to_string()
        );
        assert_eq!(advice.eligible_cec.unwrap().to_string(), payout.to_string());
        assert_eq!(
            advice.shortfall.unwrap().to_string(),
            if fee == payout { "1" } else { "0" }
        );
        assert_eq!(advice.zero_offer_allowed, Some(true));
        assert_eq!(
            advice.prerequisite,
            if fee == payout {
                crate::holding_advice::FundingPrerequisite::InsufficientEligibleCec
            } else {
                crate::holding_advice::FundingPrerequisite::RequiresSpendingReview
            }
        );
    }
    // The exact genuine collector result traverses the managed IPC decoder and
    // native cache attachment. This is method-only publication, with unchanged
    // operational factory/trust evidence reused separately from S02.
    let native_context = crate::wallet_accounts::AccountContext {
        network: snapshot.cut.network,
        configuration: snapshot.cut.config,
        genesis: snapshot.cut.genesis,
        profile: snapshot.cut.profile,
    };
    crate::native_balances::verify_publication_data(
        snapshot.clone(),
        snapshot.wallet_id,
        native_context,
        &root,
    );
    assert_eq!(wallet.store.generation(), generation);
    // Actual decoder/audit refusal for a missing current opening association.
    let cm = current[0]
        .commitment(
            core.ledger.staking().unwrap().binding(),
            dpos::Artifacts::profile(),
        )
        .unwrap()
        .bytes();
    let mut bad = from_engine(
        wallet
            .store
            .engine
            .component_changed_snapshot(
                &root.join("missing-claim"),
                context(&initial),
                &[key(b"p/dpos-claim/", &cm)],
                &[],
                None,
            )
            .unwrap(),
    );
    assert!(
        audit_commission_inventory(&mut bad, &mut core, &initial, InventoryCompletion::Retain)
            .is_err()
    );
    deadline();
    drop(bad);
    drop(wallet);
    drop(core);
    eprintln!("S03 genuine restricted owning PASS; original private case retained");
}
