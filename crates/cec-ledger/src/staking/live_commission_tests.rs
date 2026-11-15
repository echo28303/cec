//! DATA checks of the pricing primitive used by authenticated administration.
//! Signatures, receipt chronology and actual reward effects have their joined case.
use super::*;
use cec_nam::genesis_partition::Registration;

fn row() -> LiveCandidate {
    LiveCandidate::from_origin(
        Registration {
            pool: [1; 32],
            operator: [2; 32],
            consensus: [3; 32],
            financial_owner: FieldBytes::new([1; 32]).unwrap(),
            initial_commission: 50_000,
            commission: 50_000,
            maximum_commission: 50_000,
            self_bond_minimum: 1,
            metadata: String::new(),
            sequence: 0,
            paused: false,
            retired: false,
        },
        0,
    )
}
#[test]
fn b02_f1_data_pending_pair_atomicity_and_permanent_ceilings() {
    let mut r = row();
    r.accept_commission(20_000, 30_000, 2, 7).unwrap();
    let accepted = r.clone();
    for (current, maximum) in [(10_000, 20_000), (50_000, 50_000), (20_000, 30_000)] {
        assert_eq!(
            r.accept_commission(current, maximum, 3, 7),
            Err(Reject::Conflict)
        );
        assert!(r == accepted);
    }
    for (current, maximum) in [
        (50_000, 30_000),
        (20_000, 50_000),
        (20_000, 10_000),
        (1_000_001, 1_000_001),
    ] {
        assert!(r.accept_commission(current, maximum, 7, 12).is_err());
        assert!(r == accepted);
    }
    // The old cut is effective at R=E, so a new complete commitment is allowed.
    r.accept_commission(20_000, 25_000, 7, 12).unwrap();
    assert_eq!(
        (r.accepted_commission, r.accepted_maximum_commission),
        (20_000, 25_000)
    );
    r.accept_commission(0, 0, 12, 17).unwrap();
    let zero = r.clone();
    assert!(r.accept_commission(1, 1, 17, 22).is_err());
    assert!(r.accept_commission(0, 1, 17, 22).is_err());
    assert!(r == zero);
    assert_eq!(
        (
            r.origin.initial_commission,
            r.origin.commission,
            r.origin.maximum_commission
        ),
        (50_000, 50_000, 50_000)
    );
}
/// The joined case writes this public snapshot; this check reads no writer DB,
/// generates no proofs, and never touches the original B02 H10/Stage11 instance.
#[test]
#[ignore = "requires completed NEW F1 public snapshot in CEC_B02_F1_PRIVATE_DIR"]
fn b02_f1_common_state_history_refusals_and_identity_seam() {
    use cec_nam::{
        dpos::admin::{ControlAction, ControlRequest},
        genesis::{Genesis, Trust},
        operation::{Body, Candidate, Kind},
    };
    use ed25519_dalek::{Signer, SigningKey};
    let root = std::path::PathBuf::from(
        std::env::var_os("CEC_B02_F1_PRIVATE_DIR").expect("new F1 public snapshot root"),
    );
    let pins = std::fs::read_to_string(root.join("initialization-pins.txt"))
        .unwrap()
        .lines()
        .map(|s| hex::decode(s).unwrap().try_into().unwrap())
        .collect::<Vec<Id>>();
    let trust = Trust {
        artifact: pins[0],
        proof: pins[1],
        policy: pins[2],
    };
    let genesis =
        Genesis::authenticate(&std::fs::read(root.join("genesis.bin")).unwrap(), &trust).unwrap();
    let config = Config {
        initial_height: 1,
        protocol_minimum: 1,
        trust_seconds: TRUST_SECONDS,
        evidence_seconds: EVIDENCE_SECONDS,
        unbonding_seconds: UNBONDING_SECONDS,
        local_profile: live_registry_profile(),
    };
    let state = State::decode(
        &genesis,
        &trust,
        config,
        &std::fs::read(root.join("final-staking.bin")).unwrap(),
    )
    .unwrap();
    let mut request =
        ControlRequest::decode(&std::fs::read(root.join("commission-R2.request")).unwrap())
            .unwrap();
    let pool = request.pool;
    let mut changed = state.clone();
    changed.pools.get_mut(&pool).unwrap().consensus = [244; 32];
    for h in 0..=state.height() {
        assert_eq!(
            changed.commission_terms_at(pool, h).unwrap(),
            state.commission_terms_at(pool, h).unwrap()
        );
    }
    assert!(
        changed.encode().is_err(),
        "DATA key substitution grants no B03 transition"
    );
    let id = *state
        .controls
        .iter()
        .find(|(_, receipt)| {
            receipt.accepted_height == 2
                && matches!(
                    receipt.request().unwrap().action,
                    ControlAction::Commission { .. }
                )
        })
        .unwrap()
        .0;
    let mut future = state.clone();
    future.controls.get_mut(&id).unwrap().accepted_height = state.height() + 1;
    assert!(future.encode().is_err());
    let mut crossed = state.clone();
    let different = state
        .controls
        .iter()
        .find(|(other, _)| **other != id)
        .unwrap()
        .1
        .candidate
        .clone();
    crossed.controls.get_mut(&id).unwrap().candidate = different;
    assert!(crossed.encode().is_err());
    for malformed_pair in [true, false] {
        let mut malformed = state.clone();
        let r = malformed.live.get_mut(&pool).unwrap();
        if malformed_pair {
            r.accepted_commission = r.origin.initial_commission + 1;
        } else {
            r.commission_effective_height += 1;
        }
        assert!(malformed.encode().is_err());
    }
    // A syntactically current candidate with a genuine original-admin signature.
    request.sequence = state.live[&pool].sequence + 1;
    request.request_id = [240; 32];
    request.action = ControlAction::Commission {
        current: 0,
        maximum: 0,
    };
    let mut candidate = Candidate {
        body: Body {
            admission: cec_nam::operation::AdmissionPolicy::HistoricalNam2,
            context: genesis.context().clone(),
            root: FieldBytes::new([0; 32]).unwrap(),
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
    let key = SigningKey::from_bytes(
        &std::fs::read(root.join("operator-0.seed"))
            .unwrap()
            .try_into()
            .unwrap(),
    );
    assert_eq!(
        key.verifying_key().to_bytes(),
        state.registration(pool).unwrap().operator
    );
    candidate.signature = Some(
        key.sign(&candidate.authorization_message().unwrap())
            .to_bytes(),
    );
    assert!(
        state
            .check_live_control(&candidate, request.context)
            .is_ok()
    );
    let mut sequence_overflow = state.clone();
    sequence_overflow.live.get_mut(&pool).unwrap().sequence = u64::MAX;
    assert!(matches!(
        sequence_overflow.check_live_control(&candidate, request.context),
        Err(Reject::Bounds)
    ));
    for h in [125, u64::MAX] {
        let mut overflow = state.clone();
        overflow.height = h;
        assert!(matches!(
            overflow.check_live_control(&candidate, request.context),
            Err(Reject::Bounds)
        ));
    }
    let mut old = state.encode().unwrap();
    old[6] = 0x19;
    assert!(State::decode(&genesis, &trust, config, &old).is_err());
    // Positive inclusive boundary at the actual retained R6 snapshot, for R7=E.
    let before_e = State::decode(
        &genesis,
        &trust,
        config,
        &std::fs::read(root.join("height-6.staking")).unwrap(),
    )
    .unwrap();
    request.sequence = before_e.live[&pool].sequence + 1;
    request.action = ControlAction::Commission {
        current: 10_000,
        maximum: 20_000,
    };
    candidate.body.kind = Kind::DposAdmin {
        statement: request.encode().unwrap(),
    };
    candidate.signature = Some(
        key.sign(&candidate.authorization_message().unwrap())
            .to_bytes(),
    );
    assert_eq!(before_e.height(), 6);
    assert!(
        before_e
            .check_live_control(&candidate, request.context)
            .is_ok(),
        "R=prior E has no extra notice/block delay"
    );
}
