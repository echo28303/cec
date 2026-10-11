//! Focused policy boundaries through the actual account ledger. Unsigned plans
//! are used only to test authorization; these tests make no signing claim.
use super::*;
use crate::Header;

const CASH: u128 = 1_000_000_000_000_000_000;

fn account(role: Role) -> PublicAccount {
    PublicAccount::initialize([1; 20], role, [2; 32], 0, 0, 0, true, true, CASH, CASH, 1).unwrap()
}

fn preparation(action: Action, id: u8, nonce: u64) -> PublicPreparation {
    let input = vec![action.tag(); 68];
    PublicPreparation {
        intent: [id; 32],
        action,
        plan: TransactionPlan {
            chain: SEPOLIA,
            signer: [1; 20],
            to: [3; 20],
            value: u128::from(action == Action::FundExternal),
            nonce,
            calldata_digest: digest(&input),
            gas: GAS[action_index(action).unwrap()],
            max_fee: 10_000_000_000,
            priority_fee: 1_000_000_000,
            l1_fee_cap: 0,
        },
        input,
        signed: None,
        replacement_of: None,
        created_at: 100,
        last_replacement_at: 100,
        broadcast_attempts: 0,
        possible_exposure: action == Action::ClaimExternal,
        retirement: false,
        receipt: None,
        historical_receipts: vec![],
        finalized: false,
    }
}

fn failure(p: &PublicPreparation) -> ReceiptCertificate {
    ReceiptCertificate {
        transaction: p.transaction().unwrap_or(p.intent),
        block: Header {
            number: 1,
            hash: [9; 32],
            parent: [8; 32],
            timestamp: 100,
        },
        success: false,
        gas_used: 21_000,
        effective_gas_price: 1_000_000_000,
        logs: vec![],
    }
}

fn bumped(old: &PublicPreparation, id: u8, now: u64) -> PublicPreparation {
    let mut p = old.clone();
    p.intent = [id; 32];
    p.plan.max_fee = (old.plan.max_fee * 9).div_ceil(8);
    p.plan.priority_fee = (old.plan.priority_fee * 9).div_ceil(8);
    p.replacement_of = old.transaction();
    p.last_replacement_at = now;
    p
}

#[test]
fn l19_all_action_gas_fee_and_estimate_boundaries() {
    let a = account(Role::ExternalContributor);
    let actions = [
        Action::FundExternal,
        Action::ClaimExternal,
        Action::RefundExternal,
        Action::WithdrawExternal {
            destination: [4; 20],
        },
    ];
    for action in actions {
        let i = action_index(action).unwrap();
        let mut p = preparation(action, 10 + i as u8, 0).plan;
        p.max_fee = MAX_FEE_PER_GAS;
        p.priority_fee = MAX_PRIORITY_FEE;
        assert!(a.validate_plan(&p, action).is_ok());
        assert!(gas_cost(&p).unwrap() <= ACTION_FEE[i]);
        for field in 0..4 {
            let mut bad = p.clone();
            match field {
                0 => bad.gas = GAS[i] + 1,
                1 => bad.max_fee = MAX_FEE_PER_GAS + 1,
                2 => bad.priority_fee = MAX_PRIORITY_FEE + 1,
                _ => bad.l1_fee_cap = 1,
            }
            assert_eq!(a.validate_plan(&bad, action), Err(Error::Fee));
        }
        if matches!(
            action,
            Action::ClaimExternal | Action::WithdrawExternal { .. }
        ) {
            p.gas -= 1;
            assert_eq!(a.validate_plan(&p, action), Err(Error::Fee));
            // The fixed limits do not use an RPC estimate, even a hostile one.
            assert_eq!(gas_limit(action, Some(u64::MAX)), Ok(GAS[i]));
        } else {
            let maximum_estimate = GAS[i] * 5 / 6;
            assert_eq!(gas_limit(action, Some(maximum_estimate)), Ok(GAS[i]));
            for estimate in [0, maximum_estimate + 1, u64::MAX] {
                assert_eq!(gas_limit(action, Some(estimate)), Err(Error::Fee));
            }
            assert_eq!(gas_limit(action, None), Err(Error::Fee));
        }
    }
    assert_eq!(
        initial_fees(0, [0; 5], GAS[1], Action::ClaimExternal),
        Ok((1_000_000_000, 1_000_000_000))
    );
    assert_eq!(
        initial_fees(
            47_500_000_000,
            [5_000_000_000; 5],
            GAS[1],
            Action::ClaimExternal
        ),
        Ok((100_000_000_000, 5_000_000_000))
    );
    assert_eq!(
        initial_fees(
            47_500_000_001,
            [5_000_000_000; 5],
            GAS[1],
            Action::ClaimExternal
        ),
        Err(Error::Fee)
    );
    assert_eq!(
        initial_fees(1, [5_000_000_001; 5], GAS[1], Action::ClaimExternal),
        Err(Error::Fee)
    );
    assert_eq!(
        initial_fees(u128::MAX, [1; 5], GAS[1], Action::ClaimExternal),
        Err(Error::Fee)
    );
    let mut overflowing = preparation(Action::ClaimExternal, 1, 0).plan;
    overflowing.max_fee = u128::MAX;
    assert_eq!(gas_cost(&overflowing), Err(Error::Fee));
}

#[test]
fn l19_both_role_cumulative_caps_are_independent_of_cash_and_same_nonce_versions() {
    for (role, actions) in [
        (
            Role::CecContributor,
            vec![
                Action::ClaimExternal,
                Action::ClaimExternal,
                Action::WithdrawExternal {
                    destination: [4; 20],
                },
                Action::WithdrawExternal {
                    destination: [4; 20],
                },
            ],
        ),
        (
            Role::ExternalContributor,
            vec![
                Action::FundExternal,
                Action::FundExternal,
                Action::RefundExternal,
                Action::RefundExternal,
                Action::WithdrawExternal {
                    destination: [4; 20],
                },
                Action::WithdrawExternal {
                    destination: [4; 20],
                },
            ],
        ),
    ] {
        let mut a = account(role);
        for (n, action) in actions.into_iter().enumerate() {
            let mut p = preparation(action, 10 + n as u8, n as u64);
            p.plan.max_fee = 80_000_000_000;
            assert!(a.validate_plan(&p.plan, action).is_ok());
            a.prepared.insert(hex::encode(p.intent), p);
        }
        assert!(a.cumulative(None, 0).is_ok());
        for p in a.prepared.values_mut() {
            p.plan.max_fee = MAX_FEE_PER_GAS;
        }
        assert_eq!(a.cumulative(None, 0), Err(Error::Fee));
        // Incoming cash and the extra cash reserve do not change signed authority.
        assert_eq!(a.cumulative(None, EXTRA_RESERVE), Err(Error::Fee));
        assert_eq!(a.cumulative(None, u128::MAX), Err(Error::Fee));
    }
    let mut a = account(Role::CecContributor);
    let p = preparation(Action::ClaimExternal, 1, 0);
    a.allocate(p.clone(), CASH).unwrap();
    let q = bumped(&p, 2, 160);
    a.replace(p.intent, q.clone(), CASH, 160, false).unwrap();
    assert_eq!(a.cumulative(None, 0).unwrap(), gas_cost(&q.plan).unwrap());
    let before = a.prepared.len();
    a.allocate(q.clone(), CASH).unwrap();
    assert_eq!(a.prepared.len(), before);
}

#[test]
fn l19_replacement_fields_timing_and_four_version_cap() {
    let mut a = account(Role::CecContributor);
    let p = preparation(Action::ClaimExternal, 1, 0);
    a.allocate(p.clone(), CASH).unwrap();
    let q = bumped(&p, 2, 159);
    assert_eq!(
        a.replace(p.intent, q.clone(), CASH, 159, false),
        Err(Error::Limit)
    );
    for max_only in [false, true] {
        let mut bad = q.clone();
        if max_only {
            bad.plan.priority_fee = p.plan.priority_fee;
        } else {
            bad.plan.max_fee = p.plan.max_fee;
        }
        assert_eq!(a.replace(p.intent, bad, CASH, 160, false), Err(Error::Fee));
    }
    let mut previous = p;
    for (id, now) in [(2, 101), (3, 161), (4, 221)] {
        let next = bumped(&previous, id, now);
        if id > 2 {
            assert_eq!(
                a.replace(previous.intent, next.clone(), CASH, now - 1, true),
                Err(Error::Limit)
            );
        }
        a.replace(previous.intent, next.clone(), CASH, now, true)
            .unwrap();
        previous = next;
    }
    assert_eq!(a.prepared.len(), 4);
    assert_eq!(
        a.replace(previous.intent, bumped(&previous, 5, 281), CASH, 281, true),
        Err(Error::Limit)
    );
    for mutation in 0..6 {
        let mut b = account(Role::CecContributor);
        let original = preparation(Action::ClaimExternal, 20, 0);
        b.allocate(original.clone(), CASH).unwrap();
        let mut bad = bumped(&original, 21, 160);
        match mutation {
            0 => bad.plan.to = [5; 20],
            1 => bad.plan.value = 1,
            2 => bad.plan.gas -= 1,
            3 => bad.plan.nonce = 1,
            4 => bad.input.push(0),
            _ => bad.action = Action::RefundExternal,
        }
        assert_eq!(
            b.replace(original.intent, bad, CASH, 160, false),
            Err(Error::Intent)
        );
    }
}

#[test]
fn l19_global_nonce_version_and_fresh_attempt_ceilings_refuse() {
    // These deliberately impossible retained histories are negative limits,
    // not a claim that every role may lawfully use eight nonces/32 versions.
    let mut a = account(Role::CecContributor);
    a.latest_nonce = 8;
    assert_eq!(
        a.allocate(preparation(Action::ClaimExternal, 1, 8), CASH),
        Err(Error::NonceConflict)
    );
    let mut a = account(Role::CecContributor);
    for id in 1..=32 {
        let p = preparation(Action::ClaimExternal, id, 0);
        a.prepared.insert(hex::encode(p.intent), p);
    }
    assert_eq!(
        a.allocate(preparation(Action::ClaimExternal, 33, 0), CASH),
        Err(Error::NonceConflict)
    );
    let p = preparation(Action::ClaimExternal, 34, 0);
    a.prepared.insert(hex::encode(p.intent), p);
    assert_eq!(a.validate_restore(), Err(Error::NonceConflict));
    for action in [
        Action::FundExternal,
        Action::ClaimExternal,
        Action::RefundExternal,
        Action::WithdrawExternal {
            destination: [4; 20],
        },
    ] {
        let role = if action == Action::ClaimExternal {
            Role::CecContributor
        } else {
            Role::ExternalContributor
        };
        let mut a = account(role);
        let first = preparation(action, 40, 0);
        a.allocate(first.clone(), CASH).unwrap();
        a.nonces.pending.clear();
        a.latest_nonce = 1;
        assert_eq!(
            a.allocate(preparation(action, 41, 1), CASH),
            Err(Error::State)
        );
        a.prepared
            .get_mut(&hex::encode(first.intent))
            .unwrap()
            .receipt = Some(failure(&first));
        let second = preparation(action, 41, 1);
        a.allocate(second.clone(), CASH).unwrap();
        a.nonces.pending.clear();
        a.latest_nonce = 2;
        a.prepared
            .get_mut(&hex::encode(second.intent))
            .unwrap()
            .receipt = Some(failure(&second));
        assert_eq!(
            a.allocate(preparation(action, 42, 2), CASH),
            Err(Error::State)
        );
    }
}

#[test]
fn l20_initial_finalized_provision_and_recovery_cash_are_separate() {
    for (role, principal) in [
        (Role::CecContributor, 0),
        (Role::ExternalContributor, 10_000),
    ] {
        let required =
            ROLE_FEE[usize::from(role == Role::ExternalContributor)] + EXTRA_RESERVE + principal;
        assert!(
            PublicAccount::initialize(
                [1; 20], role, [2; 32], 0, 0, 0, true, true, required, required, principal
            )
            .is_ok()
        );
        for (latest, finalized) in [(required - 1, required), (required, required - 1)] {
            assert!(matches!(
                PublicAccount::initialize(
                    [1; 20], role, [2; 32], 0, 0, 0, true, true, latest, finalized, principal
                ),
                Err(Error::Fee)
            ));
        }
    }
    let mut a = account(Role::ExternalContributor);
    let p = preparation(Action::RefundExternal, 60, 0);
    let needed = gas_cost(&p.plan).unwrap() + remaining_budget(p.action).unwrap() + EXTRA_RESERVE;
    assert_eq!(a.allocate(p.clone(), needed - 1), Err(Error::Fee));
    assert!(a.prepared.is_empty() && a.nonces.pending.is_empty());
    // An observed latest-balance top-up can cover recovery without resetting
    // the dedicated account or conferring any new cumulative authorization.
    a.allocate(p.clone(), needed).unwrap();
    assert_eq!(a.prepared.len(), 1);
    let q = bumped(&p, 61, 160);
    assert_eq!(
        a.replace(p.intent, q.clone(), needed, 160, false),
        Err(Error::Fee)
    );
    let topped_up =
        gas_cost(&q.plan).unwrap() + remaining_budget(q.action).unwrap() + EXTRA_RESERVE;
    a.replace(p.intent, q, topped_up, 160, false).unwrap();
    assert_eq!(a.origin_nonce, 0);
}

#[test]
fn l20_retirement_refuses_wrong_credit_private_secret_and_premature_funding() {
    for action in [
        Action::ClaimExternal,
        Action::RefundExternal,
        Action::FundExternal,
    ] {
        let role = if action == Action::ClaimExternal {
            Role::CecContributor
        } else {
            Role::ExternalContributor
        };
        let mut a = account(role);
        let p = preparation(action, 70, 0);
        a.allocate(p.clone(), CASH).unwrap();
        let secret = [7; 32];
        let valid = a
            .retirement(
                p.intent,
                Some(&secret),
                digest(&secret),
                1,
                1,
                a.address,
                action == Action::ClaimExternal,
                500,
                500,
                true,
            )
            .unwrap();
        assert_eq!(valid.plan, p.plan);
        assert_eq!(valid.input, p.input);
        assert!(valid.retirement);
        if action == Action::FundExternal {
            for (time, continuous) in [(499, true), (500, false)] {
                assert!(
                    a.retirement(
                        p.intent,
                        None,
                        digest(&secret),
                        1,
                        1,
                        a.address,
                        false,
                        time,
                        500,
                        continuous
                    )
                    .is_err()
                );
            }
            assert!(
                a.retirement(
                    p.intent,
                    None,
                    digest(&secret),
                    1,
                    2,
                    a.address,
                    false,
                    500,
                    500,
                    true
                )
                .is_err()
            );
        } else {
            for (credit, owner, claimed) in [
                (0, a.address, action == Action::ClaimExternal),
                (2, a.address, action == Action::ClaimExternal),
                (1, [8; 20], action == Action::ClaimExternal),
                (1, a.address, action != Action::ClaimExternal),
            ] {
                assert!(
                    a.retirement(
                        p.intent,
                        Some(&secret),
                        digest(&secret),
                        credit,
                        1,
                        owner,
                        claimed,
                        500,
                        500,
                        true
                    )
                    .is_err()
                );
            }
            if action == Action::ClaimExternal {
                assert!(
                    a.retirement(
                        p.intent,
                        None,
                        digest(&secret),
                        1,
                        1,
                        a.address,
                        true,
                        500,
                        500,
                        true
                    )
                    .is_err()
                );
                assert!(
                    a.retirement(
                        p.intent,
                        Some(&[8; 32]),
                        digest(&secret),
                        1,
                        1,
                        a.address,
                        true,
                        500,
                        500,
                        true
                    )
                    .is_err()
                );
            }
        }
        a.prepared.get_mut(&hex::encode(p.intent)).unwrap().receipt = Some(failure(&p));
        assert!(
            a.retirement(
                p.intent,
                Some(&secret),
                digest(&secret),
                1,
                1,
                a.address,
                action == Action::ClaimExternal,
                500,
                500,
                true
            )
            .is_err()
        );
    }
}

#[test]
fn l15_actual_adapter_incoming_balance_and_eoa_delegation_refusal() {
    use crate::public_adapter::PublicPairAdapter;
    use crate::public_policy::{Fixture, MemoryPersistence, TEST_CLOCK, clock};
    use cec_swap_core::adapter::ChainAdapter;
    let _clock = TEST_CLOCK.lock().unwrap();
    for code in [
        vec![],
        vec![0x60, 0],
        [vec![0xef, 1, 0], vec![7; 20]].concat(),
    ] {
        let f = Fixture::new();
        let owner = f.recovery.account.address;
        {
            let mut rpc = f.rpc.0.lock().unwrap();
            rpc.code
                .insert(format!("0x{}", hex::encode(owner)), code.clone());
            // Incoming value can fund gas while all three origin nonces stay zero.
            rpc.balance = ROLE_FEE[0] + EXTRA_RESERVE;
        }
        let mut adapter = PublicPairAdapter::candidate(
            f.native,
            f.rpc.clone(),
            MemoryPersistence::default(),
            f.recovery,
            f.certificates,
            clock,
        )
        .unwrap();
        let observed = adapter.observe_public(&f.agreement).unwrap();
        assert!(observed.cec_verified.is_some());
        if code.is_empty() {
            let eth = observed.eth.unwrap();
            assert!(eth.account_ready && eth.gas_ready);
            assert_eq!(eth.own_nonce, 0);
        } else {
            assert!(observed.eth.is_none());
        }
        assert_eq!(f.rpc.0.lock().unwrap().submissions, 0);
    }
}

#[test]
#[ignore = "explicit actual signed-pool variants; frozen CEC_PUBLIC_VECTOR_SIGNER required"]
fn l11_l18_actual_signed_pool_eviction_alternate_and_foreign_nonce_cases() {
    use crate::public_adapter::{AdapterRecovery, PublicPairAdapter};
    use crate::public_policy::{Fixture, MemoryPersistence, TEST_CLOCK, clock, maximum_history};
    use cec_swap_core::adapter::ChainAdapter;
    use serde_json::json;
    use std::{fs, os::unix::fs::DirBuilderExt};
    fn hx(bytes: &[u8]) -> String {
        format!("0x{}", hex::encode(bytes))
    }
    let _clock = TEST_CLOCK.lock().unwrap();
    for case in [
        "known_pending",
        "known_queued",
        "evicted_null_receipt",
        "foreign_pending",
        "foreign_queued",
        "foreign_consumed",
    ] {
        let mut f = Fixture::new();
        let root = std::env::current_dir()
            .unwrap()
            .join(".local/eth-public-policy-v1/nonce-variant-vectors")
            .join(hex::encode(f.recovery.account.address));
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&root)
            .unwrap();
        maximum_history::install(&root, &mut f);
        // Select an earlier, actually signed replacement at the same nonce.
        let alternate = f
            .recovery
            .account
            .prepared
            .values()
            .filter(|p| p.plan.nonce == 3)
            .min_by_key(|p| p.plan.max_fee)
            .unwrap()
            .clone();
        let tx = alternate.transaction().unwrap();
        let body = json!({"hash":hx(&tx),"from":hx(&alternate.plan.signer),
            "to":hx(&alternate.plan.to),"input":hx(&alternate.input),
            "value":"0x0","nonce":"0x3"});
        {
            let mut rpc = f.rpc.0.lock().unwrap();
            rpc.pending_transactions.clear();
            rpc.pool = json!({"pending":{},"queued":{}});
            match case {
                "known_pending" => rpc.pool["pending"]["3"] = body,
                "known_queued" => rpc.pool["queued"]["3"] = body,
                "evicted_null_receipt" => {
                    rpc.pending_nonce = 3;
                    for p in f
                        .recovery
                        .account
                        .prepared
                        .values()
                        .filter(|p| p.plan.nonce == 3)
                    {
                        rpc.transactions.remove(&hx(&p.transaction().unwrap()));
                        rpc.receipts.remove(&hx(&p.transaction().unwrap()));
                    }
                }
                "foreign_pending" | "foreign_queued" => {
                    let mut foreign = body;
                    foreign["hash"] = json!(hx(&[0xa4; 32]));
                    let kind = if case == "foreign_pending" {
                        "pending"
                    } else {
                        "queued"
                    };
                    rpc.pool[kind]["3"] = foreign;
                }
                "foreign_consumed" => {
                    rpc.nonce = 4;
                    rpc.finalized_nonce = 4;
                    rpc.pending_nonce = 4;
                }
                _ => unreachable!(),
            }
        }
        let mut adapter = PublicPairAdapter::candidate(
            f.native,
            f.rpc.clone(),
            MemoryPersistence::default(),
            f.recovery,
            f.certificates,
            clock,
        )
        .unwrap();
        let observation = adapter.observe_public(&f.agreement).unwrap();
        assert!(
            observation.cec_verified.is_some(),
            "INDEPENDENT_CEC_EVIDENCE_REQUIRED"
        );
        if case.starts_with("foreign_") {
            assert!(
                observation.eth.is_none(),
                "UNKNOWN_NONCE_MUST_NOT_BE_ADOPTED"
            );
        } else {
            let eth = observation.eth.unwrap();
            assert!(eth.account_ready);
            assert_eq!(eth.own_nonce, 3);
            assert!(eth.unresolved_obligations > 0, "EVICTION_IS_NOT_COMPLETION");
            let restored: AdapterRecovery =
                serde_json::from_slice(&adapter.recovery_bytes().unwrap()).unwrap();
            restored.account.validate_restore().unwrap();
            assert_eq!(restored.account.prepared.len(), 16);
            assert_eq!(restored.account.origin_nonce, 0);
        }
        assert_eq!(f.rpc.0.lock().unwrap().submissions, 0);
    }
}
