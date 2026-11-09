use super::*;
use cec_swap_base::transaction::{address_for_key, sign_local, verify_signed};

fn terms() -> Terms {
    Terms {
        funder: [1; 20],
        recipient: [2; 20],
        refund_recipient: [3; 20],
        amount: 100,
        hashlock: hash_secret(&[7; 32]).unwrap(),
        refund_at: 200,
        nonce: [4; 32],
        offer: [5; 32],
    }
}
#[test]
fn native_eth_identifier_binds_all_terms_and_domain() {
    let t = terms();
    let id = t.id(31337, [6; 20]);
    let mut variants = vec![];
    for n in 0..8 {
        let mut v = t.clone();
        match n {
            0 => v.funder[0] ^= 1,
            1 => v.recipient[0] ^= 1,
            2 => v.refund_recipient[0] ^= 1,
            3 => v.amount += 1,
            4 => v.hashlock[0] ^= 1,
            5 => v.refund_at += 1,
            6 => v.nonce[0] ^= 1,
            7 => v.offer[0] ^= 1,
            _ => unreachable!(),
        }
        variants.push(v)
    }
    for v in variants {
        assert_ne!(id, v.id(31337, [6; 20]))
    }
    assert_ne!(id, t.id(1, [6; 20]));
    assert_ne!(id, t.id(31337, [8; 20]));
    let base = cec_swap_base::Terms {
        funder: t.funder,
        recipient: t.recipient,
        amount: t.amount,
        hashlock: t.hashlock,
        refund_at: t.refund_at,
        nonce: t.nonce,
        offer: t.offer,
    };
    assert_ne!(id, base.id(31337, [6; 20], [9; 20]));
    assert_eq!(t.fund_calldata().len(), 228);
    assert_eq!(withdraw_calldata(id, [8; 20]).len(), 68);
}
#[test]
fn native_eth_public_networks_and_empty_identity_fail_closed() {
    let local = Identity {
        chain: 31337,
        genesis: [1; 32],
        escrow: [2; 20],
        escrow_code_hash: [3; 32],
        local_fixture: true,
    };
    assert!(local.permit_write().is_ok());
    for chain in [1, 11155111, 8453, 84532, 0] {
        let mut i = local.clone();
        i.chain = chain;
        assert_eq!(i.permit_write(), Err(Error::ProductionDisabled));
    }
    let mut i = local.clone();
    i.genesis = [0; 32];
    assert_eq!(i.validate(), Err(Error::Network));
    let mut i = local;
    i.local_fixture = false;
    assert_eq!(i.validate(), Err(Error::ProductionDisabled));
    assert!(
        FinalityPolicy {
            synthetic_local: false,
            ..FinalityPolicy::default()
        }
        .validate()
        .is_err()
    );
    assert_ne!(
        FinalityPolicy::default().digest(31337),
        cec_swap_base::FinalityPolicy {
            maximum_head_age: 60,
            maximum_ancestry: 8192,
            synthetic_local: true
        }
        .digest(31337)
    );
}
#[test]
fn native_principal_and_recovery_gas_have_exact_checked_reservations() {
    let key = [7; 32];
    let signer = address_for_key(&key).unwrap();
    let input = terms().fund_calldata();
    let plan = TransactionPlan {
        chain: 31337,
        signer,
        to: [8; 20],
        value: 100,
        nonce: 0,
        calldata_digest: digest(&input),
        gas: 50,
        max_fee: 2,
        priority_fee: 1,
        l1_fee_cap: 0,
    };
    assert_eq!(plan.maximum_cost().unwrap(), 200);
    let mut book = NonceBook::default();
    assert!(book.reserve(plan.clone(), 0, 249, 50).is_err());
    assert!(book.reserve(plan.clone(), 0, 250, 50).is_ok());
    assert!(book.reserve(plan.clone(), 0, 250, 50).is_ok());
    assert_eq!(book.pending.len(), 1);
    let signed = sign_local(&plan, &input, &key).unwrap();
    assert!(verify_signed(&signed, &plan, &input).is_ok());
    for n in 0..8 {
        let mut changed = plan.clone();
        match n {
            0 => changed.chain += 1,
            1 => changed.signer[0] ^= 1,
            2 => changed.to[0] ^= 1,
            3 => changed.value += 1,
            4 => changed.nonce += 1,
            5 => changed.gas += 1,
            6 => changed.max_fee += 1,
            7 => changed.priority_fee += 1,
            _ => unreachable!(),
        }
        assert!(verify_signed(&signed, &changed, &input).is_err());
    }
    let mut changed = input.clone();
    changed[10] ^= 1;
    assert!(verify_signed(&signed, &plan, &changed).is_err());
    let mut overflow = plan;
    overflow.value = u128::MAX;
    assert!(overflow.maximum_cost().is_err());
}
#[test]
fn terms_enforce_nonzero_exact_principal_and_expiry() {
    let t = terms();
    assert!(t.validate([6; 20], 199).is_ok());
    assert_eq!(t.validate([6; 20], 200), Err(Error::Terms));
    let mut zero = t;
    zero.amount = 0;
    assert_eq!(zero.validate([6; 20], 100), Err(Error::Terms));
    assert!(hash_secret(&[1; 31]).is_err());
    assert!(hash_secret(&[1; 33]).is_err());
}
