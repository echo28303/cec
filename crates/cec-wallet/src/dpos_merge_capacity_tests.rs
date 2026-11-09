//! Encrypted-plan capacity DATA: valid private witnesses, no generated proofs,
//! accepted money, financial signing history, or native service.
use super::*;
use cec_nam::note;

#[test]
fn two_linked_exits_merge_and_uncertain_reserve_use_exact_prepaid_plan_slots() {
    linked_exits_capacity(Role::Delegation);
}

#[test]
fn self_bond_exits_merge_and_uncertain_reserve_use_same_exact_prepaid_plan_slots() {
    linked_exits_capacity(Role::SelfBond);
}

fn linked_exits_capacity(role: Role) {
    let root = crate::tests::scratch();
    let context = Context {
        network: [1; 32],
        config: [2; 32],
        genesis: [3; 32],
        profile: [4; 32],
    };
    let mut seed = [0; 32];
    rand_core::OsRng.fill_bytes(&mut seed);
    let secret = crate::nam_spending_secret(&seed).unwrap();
    let metadata = metadata_for_context(&context, seed);
    let mut store = from_engine(
        IndexedStore::component_create(
            &root.join("base"),
            encode(&metadata).unwrap().to_vec(),
            [5; 32],
            context.clone(),
        )
        .unwrap(),
    );
    let binding = [6; 32];
    let checkpoint = [7; 32];
    let native_root = fixture::field(8);
    let active = dpos::Metadata {
        pool: [9; 32],
        role,
        class: dpos::Class::Active,
        units: Units::new(5000).unwrap().into(),
        effective_height: 1,
        maturity_seconds: 0,
        reservation: [0; 32],
        target_lineage: [0; 32],
        move_lineage: [0; 32],
        exposures: vec![],
    };
    let adoption = |source| {
        Witness::adoption(
            binding,
            checkpoint,
            source,
            secret.field(),
            active.clone(),
            context.config,
            native_root,
        )
        .unwrap()
    };
    let continuing = |inputs: &[dpos::Claim],
                      outputs: Vec<dpos::Metadata>,
                      action,
                      payout: Option<note::Opening>| {
        let commitments = inputs
            .iter()
            .map(|input| {
                input
                    .commitment(binding, dpos::Artifacts::profile())
                    .unwrap()
            })
            .collect::<Vec<_>>();
        let tree = cec_nam::proof::NoteTree::new(&commitments).unwrap();
        Witness::continuation(
            binding,
            checkpoint,
            tree.root(),
            inputs,
            (0..inputs.len())
                .map(|i| tree.membership(i as u32).unwrap())
                .collect(),
            secret.field(),
            outputs,
            action,
            payout,
            context.config,
            native_root,
        )
        .unwrap()
    };
    let plan = |witness: &Witness| PlanData::from_witness(witness, native_root.bytes()).unwrap();
    let original = adoption([10; 32]);
    store.dpos_reserve(&plan(&original)).unwrap();
    let input = &original.output_claims()[0];
    let mut partial = dpos::split_metadata(&active, Units::new(2500).unwrap()).unwrap();
    partial[1].class = dpos::Class::Reserved;
    partial[1].reservation = input
        .nullifier(binding, dpos::Artifacts::profile(), secret.field())
        .unwrap()
        .bytes();
    let first = continuing(
        std::slice::from_ref(input),
        partial,
        Action::RequestExit,
        None,
    );
    let first_plan = plan(&first);
    store.dpos_reserve(&first_plan).unwrap();
    let remainder = &first.output_claims()[0];
    let mut full = remainder.metadata.clone();
    full.class = dpos::Class::Reserved;
    full.reservation = remainder
        .nullifier(binding, dpos::Artifacts::profile(), secret.field())
        .unwrap()
        .bytes();
    let second = continuing(
        std::slice::from_ref(remainder),
        vec![full],
        Action::RequestExit,
        None,
    );
    assert_eq!(second.output_claims().len(), 1);
    let second_plan = plan(&second);
    let capture = Witness::reserve_capture(
        binding,
        checkpoint,
        dpos::ReserveSelection {
            pool: active.pool,
            predecessor: 0,
        },
        secret.field(),
        context.config,
        native_root,
    )
    .unwrap();
    let capture_plan = plan(&capture);
    store.dpos_reserve(&capture_plan).unwrap();
    // One adoption + two requests + one capture + optional plans must retain
    // six share continuations, their Merge, and five Reserve continuations.
    // SelfBond also owes the later Merge with that same-role Reserve carry.
    let reserve_merge = usize::from(role == Role::SelfBond);
    for index in 0..(16 - reserve_merge) as u64 {
        let mut source = [11; 32];
        source[..8].copy_from_slice(&index.to_le_bytes());
        store.dpos_reserve(&plan(&adoption(source))).unwrap();
    }
    let optional = plan(&adoption([12; 32]));
    let mut before_second = from_engine(
        store
            .engine
            .component_changed_snapshot(
                &root.join("overflow-before-second"),
                context.clone(),
                &[],
                &[],
                None,
            )
            .unwrap(),
    );
    before_second.dpos_reserve(&optional).unwrap();
    let generation = before_second.generation();
    assert!(matches!(
        before_second.dpos_reserve(&second_plan),
        Err(WalletError::Limit)
    ));
    assert_eq!(before_second.generation(), generation);
    let second_input = second.statement.nullifiers[0].bytes();
    assert!(!before_second.dpos_claim_locked(&second_input).unwrap());
    drop(before_second);

    store.dpos_reserve(&second_plan).unwrap();
    let refuse_optional = |store: &mut WalletStore| {
        let generation = store.generation();
        assert!(matches!(
            store.dpos_reserve(&optional),
            Err(WalletError::Limit)
        ));
        assert_eq!(store.generation(), generation);
    };
    refuse_optional(&mut store);
    let mut carries = Vec::new();
    for (branch, request) in [&first, &second].into_iter().enumerate() {
        let reserved = request.output_claims().last().unwrap();
        let mut exit = reserved.metadata.clone();
        exit.class = dpos::Class::Exit;
        exit.reservation = [0; 32];
        exit.effective_height = 2 + branch as u64;
        exit.maturity_seconds = 604802 + branch as u128;
        let realized = continuing(
            std::slice::from_ref(reserved),
            vec![exit],
            Action::RealizeExit,
            None,
        );
        store.dpos_reserve(&plan(&realized)).unwrap();
        refuse_optional(&mut store);
        let mut resolved = realized.output_claims()[0].metadata.clone();
        resolved.class = dpos::Class::Resolved;
        let settlement = continuing(
            &realized.output_claims()[..1],
            vec![resolved.clone()],
            Action::Settle,
            None,
        );
        // Alternate private randomness cannot discharge this exact branch's
        // settlement promise even when all public metadata agrees.
        let unrelated = dpos::Claim::new(
            secret.field(),
            [30 + branch as u8; 32],
            realized.output_claims()[0].metadata.clone(),
        )
        .unwrap();
        let wrong = plan(&continuing(
            &[unrelated],
            vec![resolved],
            Action::Settle,
            None,
        ));
        let generation = store.generation();
        assert!(matches!(
            store.dpos_reserve(&wrong),
            Err(WalletError::Limit)
        ));
        assert_eq!(store.generation(), generation);
        store.dpos_reserve(&plan(&settlement)).unwrap();
        refuse_optional(&mut store);
        let mut mature = settlement.output_claims()[0].metadata.clone();
        mature.class = dpos::Class::Mature;
        mature.maturity_seconds = 0;
        mature.exposures.clear();
        let redeemed = continuing(
            &settlement.output_claims()[..1],
            vec![mature],
            Action::Redeem,
            None,
        );
        store.dpos_reserve(&plan(&redeemed)).unwrap();
        carries.push(redeemed.output_claims()[0].clone());
        refuse_optional(&mut store);
    }
    // Both share redemptions are retained. Their pending Merge, the full
    // Reserve chain, and any later same-role Merge still exactly fill 32.
    assert_eq!(store.dpos_plans().unwrap().len() + 6 + reserve_merge, 32);
    let mut successor = carries[1].metadata.clone();
    successor.units = Units::new(5000 % dpos::Q).unwrap().into();
    assert_eq!(successor.reserved_slots(), 1);
    assert_eq!(
        carries
            .iter()
            .map(|c| c.metadata.reserved_slots())
            .sum::<u32>(),
        2
    );
    let payout = note::Opening::new(
        note::NATIVE,
        1,
        FieldBytes::from_field(note::owner_hash(secret.field())),
    )
    .unwrap();
    let merge = continuing(
        &carries,
        vec![successor.clone()],
        Action::Merge,
        Some(payout.clone()),
    );
    assert_eq!(merge.statement.nullifiers.len(), 2);
    let merge_plan = plan(&merge);
    let mut wrong_carries = carries.clone();
    wrong_carries[1] =
        dpos::Claim::new(secret.field(), [40; 32], carries[1].metadata.clone()).unwrap();
    let wrong_merge = plan(&continuing(
        &wrong_carries,
        vec![successor],
        Action::Merge,
        Some(payout),
    ));
    let generation = store.generation();
    assert!(matches!(
        store.dpos_reserve(&wrong_merge),
        Err(WalletError::Limit)
    ));
    assert_eq!(store.generation(), generation);
    assert!(
        merge
            .statement
            .nullifiers
            .iter()
            .all(|nf| !store.dpos_claim_locked(&nf.bytes()).unwrap())
    );
    store.dpos_reserve(&merge_plan).unwrap();
    let generation = store.generation();
    store.dpos_reserve(&merge_plan).unwrap();
    assert_eq!(store.generation(), generation);
    assert_eq!(store.dpos_plans().unwrap().len() + 5 + reserve_merge, 32);
    refuse_optional(&mut store);
    assert!(
        merge
            .statement
            .nullifiers
            .iter()
            .all(|nf| store.dpos_claim_locked(&nf.bytes()).unwrap())
    );
    assert!(
        store
            .dpos_source_locked(&capture.statement.entitlement)
            .unwrap()
    );
    assert!(
        store
            .dpos_status(&capture_plan.id)
            .unwrap()
            .confirmed
            .is_none()
    );
    assert!(
        store
            .dpos_status(&merge_plan.id)
            .unwrap()
            .confirmed
            .is_none()
    );

    let result = cec_ledger::staking::ReserveResult {
        identity: [41; 32],
        source: capture.statement.entitlement,
        statement: cec_nam::digest(
            b"CEC/DPoS/reserve-owner-request/v1",
            &[&capture.statement.encode().unwrap()],
        ),
        pool: active.pool,
        predecessor: 0,
        applied_height: 1,
        applied_seconds: 1,
        applied_nanos: 0,
        block: [42; 32],
        origin: [43; 32],
        origin_height: 1,
        amount: Units::new(17).unwrap(),
        realized_height: None,
    };
    let realization = plan(
        &Witness::reserve_realization(
            binding,
            checkpoint,
            result.identity,
            secret.field(),
            result.metadata().unwrap(),
            context.config,
            native_root,
        )
        .unwrap(),
    );
    // Unknown capture outcome cannot be replaced by a guessed realization.
    assert!(matches!(
        store.dpos_reserve(&realization),
        Err(WalletError::Limit)
    ));
    assert_eq!(store.generation(), generation);
    assert!(
        merge
            .statement
            .nullifiers
            .iter()
            .all(|nf| store.dpos_claim_locked(&nf.bytes()).unwrap())
    );
    let frozen = ResultData::authenticated(&capture_plan, [44; 32], (1, 0), &result).unwrap();
    let writes = vec![
        (
            key(b"p/dpos-reserve-result/", &frozen.identity),
            wrapped(serde_json::to_value(&frozen).unwrap()),
        ),
        (
            current_key(b"dpos-status/", &capture_plan.id)
                .unwrap()
                .as_bytes()
                .to_vec(),
            wrapped(
                serde_json::to_value(dpos_owner_store::StatusData {
                    proof_started: true,
                    tx: Some(frozen.transaction),
                    confirmed: Some((frozen.applied_height, frozen.index)),
                })
                .unwrap(),
            ),
        ),
    ];
    let mut known = from_engine(
        store
            .engine
            .component_changed_snapshot(&root.join("known-positive"), context, &[], &writes, None)
            .unwrap(),
    );
    known.dpos_reserve(&realization).unwrap();
    assert_eq!(
        known.dpos_plans().unwrap().len() + 4 + reserve_merge,
        dpos_owner_store::MAX_PLANS
    );
    refuse_optional(&mut known);
    assert!(
        merge
            .statement
            .nullifiers
            .iter()
            .all(|nf| known.dpos_claim_locked(&nf.bytes()).unwrap())
    );
    drop(known);
    drop(store);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn mixed_role_exits_reserve_each_chain_without_cross_role_merge_promise() {
    // Encrypted capacity DATA with actual retained private witness lineage.
    // SelfBond and Delegation each owe three continuations, but their carries
    // cannot merge with each other. The Reserve's full five-step completion
    // and its later same-role SelfBond Merge are both already prepaid.
    let root = crate::tests::scratch();
    let context = Context {
        network: [1; 32],
        config: [2; 32],
        genesis: [3; 32],
        profile: [4; 32],
    };
    let mut seed = [0; 32];
    rand_core::OsRng.fill_bytes(&mut seed);
    let secret = crate::nam_spending_secret(&seed).unwrap();
    let metadata = metadata_for_context(&context, seed);
    let mut store = from_engine(
        IndexedStore::component_create(
            &root.join("base"),
            encode(&metadata).unwrap().to_vec(),
            [5; 32],
            context.clone(),
        )
        .unwrap(),
    );
    let binding = [6; 32];
    let checkpoint = [7; 32];
    let native_root = fixture::field(8);
    let adoption = |source, role| {
        Witness::adoption(
            binding,
            checkpoint,
            source,
            secret.field(),
            dpos::Metadata {
                pool: [9; 32],
                role,
                class: dpos::Class::Active,
                units: Units::new(17).unwrap().into(),
                effective_height: 1,
                maturity_seconds: 0,
                reservation: [0; 32],
                target_lineage: [0; 32],
                move_lineage: [0; 32],
                exposures: vec![],
            },
            context.config,
            native_root,
        )
        .unwrap()
    };
    let plan = |witness: &Witness| PlanData::from_witness(witness, native_root.bytes()).unwrap();
    let operator = adoption([10; 32], Role::SelfBond);
    let delegation = adoption([11; 32], Role::Delegation);
    store.dpos_reserve(&plan(&operator)).unwrap();
    store.dpos_reserve(&plan(&delegation)).unwrap();
    let request = |adopted: &Witness| {
        let input = &adopted.output_claims()[0];
        let cm = input
            .commitment(binding, dpos::Artifacts::profile())
            .unwrap();
        let tree = cec_nam::proof::NoteTree::new(&[cm]).unwrap();
        let mut reserved = input.metadata.clone();
        reserved.class = dpos::Class::Reserved;
        reserved.reservation = input
            .nullifier(binding, dpos::Artifacts::profile(), secret.field())
            .unwrap()
            .bytes();
        Witness::continuation(
            binding,
            checkpoint,
            tree.root(),
            std::slice::from_ref(input),
            vec![tree.membership(0).unwrap()],
            secret.field(),
            vec![reserved],
            Action::RequestExit,
            None,
            context.config,
            native_root,
        )
        .unwrap()
    };
    let first = request(&operator);
    let second = request(&delegation);
    let second_plan = plan(&second);
    store.dpos_reserve(&plan(&first)).unwrap();
    let capture = Witness::reserve_capture(
        binding,
        checkpoint,
        dpos::ReserveSelection {
            pool: [9; 32],
            predecessor: 0,
        },
        secret.field(),
        context.config,
        native_root,
    )
    .unwrap();
    store.dpos_reserve(&plan(&capture)).unwrap();
    for index in 0..15u64 {
        let mut source = [12; 32];
        source[..8].copy_from_slice(&index.to_le_bytes());
        store
            .dpos_reserve(&plan(&adoption(source, Role::SelfBond)))
            .unwrap();
    }
    let optional = plan(&adoption([13; 32], Role::Delegation));
    let mut overflow = from_engine(
        store
            .engine
            .component_changed_snapshot(&root.join("overflow"), context, &[], &[], None)
            .unwrap(),
    );
    overflow.dpos_reserve(&optional).unwrap();
    let generation = overflow.generation();
    assert!(matches!(
        overflow.dpos_reserve(&second_plan),
        Err(WalletError::Limit)
    ));
    assert_eq!(overflow.generation(), generation);
    assert!(
        !overflow
            .dpos_claim_locked(&second.statement.nullifiers[0].bytes())
            .unwrap()
    );
    store.dpos_reserve(&second_plan).unwrap();
    assert_eq!(store.dpos_plans().unwrap().len() + 3 + 3 + 5 + 1, 32);
    let generation = store.generation();
    assert!(matches!(
        store.dpos_reserve(&optional),
        Err(WalletError::Limit)
    ));
    assert_eq!(store.generation(), generation);
    for request in [&first, &second] {
        assert!(
            store
                .dpos_claim_locked(&request.statement.nullifiers[0].bytes())
                .unwrap()
        );
    }
    assert!(
        store
            .dpos_source_locked(&capture.statement.entitlement)
            .unwrap()
    );
    drop(overflow);
    drop(store);
    fs::remove_dir_all(root).unwrap();
}
