//! Authenticated reducer coverage. Block coordinates are DATA, not native evidence.
use super::*;
use cec_nam::dpos::admin::{Context, ControlAction, ControlRequest};
use cec_nam::operation::{Body, Candidate, Kind};
fn origin() -> (State, Trust) {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    let f = FIXTURE.get_or_init(|| build_fixture_count(0, false, 4));
    (
        State::initialize(
            &f.state.genesis,
            &f.trust,
            Config {
                initial_height: 1,
                protocol_minimum: 2,
                trust_seconds: TRUST_SECONDS,
                evidence_seconds: EVIDENCE_SECONDS,
                unbonding_seconds: UNBONDING_SECONDS,
                local_profile: authority_continuity_profile(),
            },
        )
        .unwrap(),
        f.trust.clone(),
    )
}
fn begin(s: &mut State) {
    let h = s.height + 1;
    s.begin_finalized(h, h * 12, 0, [h as u8; 32], [99; 32], &[])
        .unwrap();
}
fn finish(s: &mut State, t: &Trust) {
    s.finish_finalized(0, 0).unwrap();
    let bytes = s.encode().unwrap();
    assert_eq!(&bytes[..8], b"CECSTK\x1b\x00");
    assert!(
        State::decode(&s.genesis, t, s.config, &bytes)
            .unwrap_or_else(|e| panic!("B03 decode at {}: {:?}", s.height, e))
            == *s
    );
}
fn advance(s: &mut State, t: &Trust, h: u64) {
    while s.height < h {
        begin(s);
        finish(s, t);
    }
}
fn control(
    s: &State,
    pool: Id,
    sequence: u64,
    action: ControlAction,
    pop: Option<&SigningKey>,
) -> Candidate {
    let admin = s.registration(pool).unwrap().operator;
    let key = (0..4)
        .map(|i| SigningKey::from_bytes(&[52 + i * 2; 32]))
        .find(|k| k.verifying_key().to_bytes() == admin)
        .unwrap();
    let mut request = ControlRequest {
        context: Context {
            network: s.genesis.allocations().bootstrap().network,
            genesis: s.genesis.artifact_identity(),
            configuration: [9; 32],
            profile: s.genesis.context().proof,
            state_binding: s.binding(),
        },
        nam_context: s.genesis.context().identity(),
        pool,
        request_id: [sequence as u8; 32],
        sequence,
        action,
    };
    if let Some(k) = pop {
        let sig = k.sign(&request.possession_message().unwrap()).to_bytes();
        match &mut request.action {
            ControlAction::FinancialEnroll { possession, .. }
            | ControlAction::RotateConsensus { possession, .. } => *possession = sig,
            _ => panic!(),
        }
    }
    let mut candidate = Candidate {
        body: Body {
            admission: cec_nam::operation::AdmissionPolicy::HistoricalNam2,
            context: s.genesis.context().clone(),
            root: scalar(0),
            nullifiers: vec![],
            outputs: vec![],
            fee: 0,
            kind: Kind::DposAdmin {
                statement: request.encode().unwrap(),
            },
        },
        proof: vec![],
        signature: None,
    };
    candidate.signature = Some(
        key.sign(&candidate.authorization_message().unwrap())
            .to_bytes(),
    );
    candidate
}
fn accept(s: &mut State, c: &Candidate) {
    let Kind::DposAdmin { statement } = &c.body.kind else {
        panic!()
    };
    let request = ControlRequest::decode(statement).unwrap();
    let checked = s.check_live_control(c, request.context).unwrap();
    s.accept_live_control(c, &checked, 0).unwrap();
}
#[test]
fn b03_two_authorized_rotations_replay_pricing_and_permanent_retirement() {
    let (mut s, t) = origin();
    let selected = s
        .current
        .iter()
        .find(|p| s.registration(p.pool).unwrap().initial_commission > 0)
        .unwrap();
    let pool = selected.pool;
    let initial = selected.consensus;
    assert!(s.candidate(pool).unwrap().accepted_commission > 0);
    let first = SigningKey::from_bytes(&[111; 32]);
    let second = SigningKey::from_bytes(&[112; 32]);
    begin(&mut s);
    let c = control(
        &s,
        pool,
        1,
        ControlAction::RotateConsensus {
            old_key: initial,
            new_key: first.verifying_key().to_bytes(),
            possession: [0; 64],
        },
        Some(&first),
    );
    accept(&mut s, &c);
    finish(&mut s, &t);
    // No pending promise can be replaced and no used key can be recycled.
    begin(&mut s);
    let premature = control(
        &s,
        pool,
        2,
        ControlAction::RotateConsensus {
            old_key: first.verifying_key().to_bytes(),
            new_key: second.verifying_key().to_bytes(),
            possession: [0; 64],
        },
        Some(&second),
    );
    let Kind::DposAdmin { statement } = &premature.body.kind else {
        panic!()
    };
    let request = ControlRequest::decode(statement).unwrap();
    assert!(s.check_live_control(&premature, request.context).is_err());
    let reduced = control(
        &s,
        pool,
        2,
        ControlAction::Commission {
            current: 0,
            maximum: 0,
        },
        None,
    );
    accept(&mut s, &reduced);
    finish(&mut s, &t);
    advance(&mut s, &t, 7);
    assert_eq!(
        s.consensus_at(pool, 7).unwrap(),
        Some(first.verifying_key().to_bytes())
    );
    begin(&mut s);
    let c = control(
        &s,
        pool,
        3,
        ControlAction::RotateConsensus {
            old_key: first.verifying_key().to_bytes(),
            new_key: second.verifying_key().to_bytes(),
            possession: [0; 64],
        },
        Some(&second),
    );
    accept(&mut s, &c);
    finish(&mut s, &t);
    advance(&mut s, &t, 12);
    assert_eq!(
        s.consensus_at(pool, 12).unwrap(),
        Some(second.verifying_key().to_bytes())
    );
    assert_eq!(s.consensus_at(pool, 6).unwrap(), Some(initial));
    assert_eq!(s.consensus_history(pool).unwrap().len(), 2);
    assert_eq!(s.used_consensus_keys().len(), 6);
    assert_eq!(
        (
            s.candidate(pool).unwrap().accepted_commission,
            s.candidate(pool).unwrap().accepted_maximum_commission
        ),
        (0, 0)
    );
    begin(&mut s);
    let c = control(&s, pool, 4, ControlAction::Retire, None);
    accept(&mut s, &c);
    finish(&mut s, &t);
    advance(&mut s, &t, 17);
    assert_eq!(s.consensus_at(pool, 17).unwrap(), None);
    begin(&mut s);
    let c = control(&s, pool, 5, ControlAction::Return, None);
    accept(&mut s, &c);
    finish(&mut s, &t);
    advance(&mut s, &t, 22);
    assert!(s.is_retired(pool));
    assert_eq!(s.consensus_at(pool, 22).unwrap(), None);
    assert_eq!(s.candidate(pool).unwrap().origin.consensus, initial);
}
#[test]
fn b03_historical_b02_identity_and_profile_separation() {
    eprintln!(
        "B03_PROFILE={}",
        hex::encode(authority_continuity_profile())
    );
    assert_eq!(
        hex::encode(live_registry_profile()),
        "07dd73e87096acb25ef9f3ff9d86474511bd3264c6f241a0e8ec6bc6d47b7647"
    );
    assert_ne!(live_registry_profile(), authority_continuity_profile());
    let c = Config {
        initial_height: 1,
        protocol_minimum: 2,
        trust_seconds: TRUST_SECONDS,
        evidence_seconds: EVIDENCE_SECONDS,
        unbonding_seconds: UNBONDING_SECONDS,
        local_profile: authority_continuity_profile(),
    };
    assert!(c.authority_continuity());
    assert_eq!(c.epoch_blocks(), 5);
    assert!(c.operational_native());
}

#[test]
fn b03_registration_financial_enrollment_append_only_historical_slots() {
    use cec_nam::genesis_partition::{Registration, stable_pool_id};
    let (mut s, t) = origin();
    let admin = SigningKey::from_bytes(&[113; 32]);
    let native = SigningKey::from_bytes(&[114; 32]);
    let financial = SigningKey::from_bytes(&[115; 32]);
    let pool = stable_pool_id(
        s.genesis.allocations().bootstrap().network,
        admin.verifying_key().to_bytes(),
    );
    let origins = s
        .genesis
        .partition()
        .pools()
        .iter()
        .enumerate()
        .map(|(i, p)| {
            (
                p.registration.pool,
                SigningKey::from_bytes(&[141 + i as u8; 32])
                    .verifying_key()
                    .to_bytes(),
            )
        })
        .collect::<Vec<_>>();
    let make = |s: &State, sequence, action: ControlAction, pop: &SigningKey| {
        let mut r = ControlRequest {
            context: Context {
                network: s.genesis.allocations().bootstrap().network,
                genesis: s.genesis.artifact_identity(),
                configuration: [9; 32],
                profile: s.genesis.context().proof,
                state_binding: s.binding(),
            },
            nam_context: s.genesis.context().identity(),
            pool,
            request_id: [sequence as u8; 32],
            sequence,
            action,
        };
        let signature = pop
            .sign(&if matches!(r.action, ControlAction::Register { .. }) {
                r.registration_pop_message().unwrap()
            } else {
                r.possession_message().unwrap()
            })
            .to_bytes();
        match &mut r.action {
            ControlAction::Register { consensus_pop, .. } => *consensus_pop = signature,
            ControlAction::FinancialEnroll { possession, .. } => *possession = signature,
            _ => panic!(),
        }
        let mut c = Candidate {
            body: Body {
                admission: cec_nam::operation::AdmissionPolicy::HistoricalNam2,
                context: s.genesis.context().clone(),
                root: scalar(0),
                nullifiers: vec![],
                outputs: vec![],
                fee: 0,
                kind: Kind::DposAdmin {
                    statement: r.encode().unwrap(),
                },
            },
            proof: vec![],
            signature: None,
        };
        c.signature = Some(admin.sign(&c.authorization_message().unwrap()).to_bytes());
        c
    };
    let r = Registration {
        pool,
        operator: admin.verifying_key().to_bytes(),
        consensus: native.verifying_key().to_bytes(),
        financial_owner: scalar(9),
        initial_commission: 0,
        commission: 0,
        maximum_commission: 0,
        self_bond_minimum: 2,
        metadata: String::new(),
        sequence: 0,
        paused: false,
        retired: false,
    };
    begin(&mut s);
    let c = make(
        &s,
        1,
        ControlAction::Register {
            registration: r,
            consensus_pop: [0; 64],
        },
        &native,
    );
    accept(&mut s, &c);
    finish(&mut s, &t);
    assert_eq!(s.financial_mapping(&origins, 1).unwrap(), origins);
    begin(&mut s);
    let c = make(
        &s,
        2,
        ControlAction::FinancialEnroll {
            financial_key: financial.verifying_key().to_bytes(),
            possession: [0; 64],
        },
        &financial,
    );
    accept(&mut s, &c);
    finish(&mut s, &t);
    let mapping = s.financial_mapping(&origins, 2).unwrap();
    assert_eq!(&mapping[..4], &origins);
    assert_eq!(mapping[4], (pool, financial.verifying_key().to_bytes()));
    assert_eq!(s.financial_mapping(&origins, 1).unwrap(), origins);
    assert!(s.candidate(pool).unwrap().origin.financial_owner == scalar(9));
    assert!(s.consensus_at(pool, 2).unwrap().is_none()); // registration/enrollment create no value or authority
    begin(&mut s);
    let Kind::DposAdmin { statement } = &c.body.kind else {
        panic!()
    };
    let req = ControlRequest::decode(statement).unwrap();
    let checked = s.check_live_control(&c, req.context).unwrap();
    s.accept_live_control(&c, &checked, 0).unwrap(); // exact retry retains original receipt
    assert_eq!(
        s.control_receipt(checked.candidate_identity())
            .unwrap()
            .accepted_height,
        2
    );
    let duplicate = make(
        &s,
        3,
        ControlAction::FinancialEnroll {
            financial_key: financial.verifying_key().to_bytes(),
            possession: [0; 64],
        },
        &financial,
    );
    let Kind::DposAdmin { statement } = &duplicate.body.kind else {
        panic!()
    };
    let req = ControlRequest::decode(statement).unwrap();
    assert!(s.check_live_control(&duplicate, req.context).is_err());
    finish(&mut s, &t);
    assert_eq!(s.financial_mapping(&origins, 3).unwrap(), mapping);
}

#[test]
fn b03_hypothetical_control_fold_is_not_durable_native_evidence() {
    let (mut state, _) = origin();
    let pool = state.current[0].pool;
    state.begin_commission_proposal(1).unwrap();
    let request = control(&state, pool, 1, ControlAction::Pause, None);
    accept(&mut state, &request);
    assert!(state.candidate(pool).unwrap().paused);
    assert!(!state.blocks.contains_key(&1));
    assert!(
        state.encode().is_err(),
        "a proposal preview must never serialize as native state"
    );
}
