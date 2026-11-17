//! Genuine administration signatures through the owning V2 reducer. Supplied
//! blocks are COMPONENT DATA; this is not native funded-control evidence.
use super::*;
use cec_nam::{
    dpos::admin::{Context, ControlAction, ControlRequest},
    operation::{Body, Candidate, Kind},
};

fn signed(state: &State, pool: Id, sequence: u64, action: ControlAction) -> Candidate {
    let key = (0..4)
        .map(|i| SigningKey::from_bytes(&[52 + i * 2; 32]))
        .find(|k| k.verifying_key().to_bytes() == state.registration(pool).unwrap().operator)
        .unwrap();
    let mut request = ControlRequest {
        context: Context {
            network: state.genesis.allocations().bootstrap().network,
            genesis: state.genesis.artifact_identity(),
            configuration: [9; 32],
            profile: state.genesis.context().proof,
            state_binding: state.binding(),
        },
        nam_context: state.genesis.context().identity(),
        pool,
        request_id: [sequence as u8; 32],
        sequence,
        action,
    };
    if matches!(request.action, ControlAction::RotateConsensus { .. }) {
        let successor = SigningKey::from_bytes(&[211; 32]);
        let signature = successor
            .sign(&request.possession_message().unwrap())
            .to_bytes();
        if let ControlAction::RotateConsensus { possession, .. } = &mut request.action {
            *possession = signature;
        }
    }
    let mut candidate = Candidate {
        body: Body {
            admission: cec_nam::operation::AdmissionPolicy::HistoricalNam2,
            context: state.genesis.context().clone(),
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
fn context(candidate: &Candidate) -> Context {
    let Kind::DposAdmin { statement } = &candidate.body.kind else {
        panic!()
    };
    ControlRequest::decode(statement).unwrap().context
}

#[test]
fn a6_controls_past64_exact_retry_history_refusals_and_reopen() {
    let fixture = build_fixture_count(0, false, 4);
    let config = Config {
        local_profile: cec_core::pndr_dpos_b10_a6_binding::owner_frontier_profile(),
        trust_seconds: 5 * 86400,
        evidence_seconds: 6 * 86400,
        unbonding_seconds: 7 * 86400,
        ..fixture.state.config
    };
    let directory = std::env::temp_dir().join(format!("cec-controls-v2-{}", std::process::id()));
    assert!(!directory.exists());
    let page_context = State::retained_page_context(&fixture.state.genesis, config);
    let mut state = State::initialize_retained(
        &fixture.state.genesis,
        &fixture.trust,
        config,
        &directory,
        page_context,
    )
    .unwrap();
    let pool = state.current()[0].pool;
    let original_key = state.registration(pool).unwrap().consensus;
    let successor = SigningKey::from_bytes(&[211; 32])
        .verifying_key()
        .to_bytes();
    state
        .begin_finalized(1, 12, 0, [1; 32], [99; 32], &[])
        .unwrap();
    let mut first = None;
    for sequence in 1..=65 {
        // Preserve the normal32-candidate block envelope and the shared
        // publication allocation; never reset a budget within a block.
        if matches!(sequence, 26 | 51) {
            state.finish_finalized(0, 0).unwrap();
            let height = state.height + 1;
            state
                .begin_finalized(height, height * 12, 0, [height as u8; 32], [99; 32], &[])
                .unwrap();
        }
        let action = match sequence {
            2 => ControlAction::RotateConsensus {
                old_key: original_key,
                new_key: successor,
                possession: [0; 64],
            },
            3 => ControlAction::Commission {
                current: 0,
                maximum: 0,
            },
            _ => ControlAction::Metadata {
                metadata: format!("control-{sequence}"),
            },
        };
        let candidate = signed(&state, pool, sequence, action);
        let checked = state
            .check_live_control(&candidate, context(&candidate))
            .unwrap();
        state
            .accept_live_control(&candidate, &checked, ((sequence - 1) % 25) as u32)
            .unwrap();
        if sequence == 1 {
            first = Some(candidate);
        }
    }
    assert_eq!(state.checked_control_count(), 65);
    assert_eq!(state.checked_control_summary().unwrap().0, 65);
    let suffix = state
        .checked_retained_control_receipts_after(Some((3, 12)))
        .unwrap()
        .map(|row| {
            let (_, row) = row.unwrap();
            (row.accepted_height, row.accepted_operation)
        })
        .collect::<Vec<_>>();
    assert_eq!(suffix, [(3, 13), (3, 14)]);
    assert!(state.controls.is_empty());
    assert_eq!(state.candidate(pool).unwrap().sequence, 65);
    assert_eq!(state.candidate(pool).unwrap().metadata, "control-65");
    assert_eq!(state.registry_at(0).unwrap()[&pool].sequence, 0);
    assert_eq!(state.registry_at(1).unwrap()[&pool].sequence, 25);
    assert_eq!(state.registry_at(2).unwrap()[&pool].sequence, 50);
    assert_eq!(state.registry_at(3).unwrap()[&pool].sequence, 65);
    assert_eq!(state.control_consensus_at(pool, 6).unwrap(), original_key);
    assert_eq!(state.control_consensus_at(pool, 7).unwrap(), successor);
    assert_eq!(
        state.checked_consensus_key_owner(successor).unwrap(),
        Some(pool)
    );
    assert_eq!(
        state
            .pending_commission(pool)
            .unwrap()
            .unwrap()
            .effective_height,
        7
    );
    let first = first.unwrap();
    let before = state.clone();
    let checked = state.check_live_control(&first, context(&first)).unwrap();
    state.accept_live_control(&first, &checked, 65).unwrap();
    assert!(state == before);
    let invalid_sequence = signed(
        &state,
        pool,
        65,
        ControlAction::Metadata {
            metadata: "crossed".into(),
        },
    );
    assert!(
        state
            .check_live_control(&invalid_sequence, context(&invalid_sequence))
            .is_err()
    );
    let mut invalid_signature = signed(
        &state,
        pool,
        66,
        ControlAction::Metadata {
            metadata: "bad".into(),
        },
    );
    invalid_signature.signature.as_mut().unwrap()[0] ^= 1;
    assert!(
        state
            .check_live_control(&invalid_signature, context(&invalid_signature))
            .is_err()
    );
    assert!(state == before);
    let refused = signed(
        &state,
        pool,
        66,
        ControlAction::Metadata {
            metadata: "not-published".into(),
        },
    );
    let checked = state
        .check_live_control(&refused, context(&refused))
        .unwrap();
    let selected = state.retained_controls.as_ref().unwrap().encode();
    state
        .set_retained_publication_budget(Some(std::sync::Arc::new(|_, _| Err(()))))
        .unwrap();
    assert!(state.accept_live_control(&refused, &checked, 15).is_err());
    assert!(state == before);
    assert_eq!(state.retained_controls.as_ref().unwrap().encode(), selected);
    state.set_retained_publication_budget(None).unwrap();
    let mut fork_a = state.clone();
    let mut fork_b = state.clone();
    for (fork, name) in [(&mut fork_a, "fork-a"), (&mut fork_b, "fork-b")] {
        let candidate = signed(
            fork,
            pool,
            66,
            ControlAction::Metadata {
                metadata: name.into(),
            },
        );
        let checked = fork
            .check_live_control(&candidate, context(&candidate))
            .unwrap();
        fork.accept_live_control(&candidate, &checked, 15).unwrap();
        assert_eq!(
            fork.retained_controls
                .as_ref()
                .unwrap()
                .checked_prefix()
                .unwrap(),
            Some(Some((3, 15)))
        );
    }
    assert_eq!(
        state
            .retained_controls
            .as_ref()
            .unwrap()
            .checked_prefix()
            .unwrap(),
        Some(Some((3, 14)))
    );
    assert_ne!(
        fork_a.retained_controls.as_ref().unwrap().encode(),
        fork_b.retained_controls.as_ref().unwrap().encode()
    );
    let fresh = fork_a
        .retained_controls
        .as_ref()
        .unwrap()
        .select(&fork_a.retained_controls.as_ref().unwrap().encode())
        .unwrap();
    assert_eq!(
        fresh.checked_prefix().unwrap(),
        None,
        "decoding never imports checked-prefix facts"
    );
    assert!(fresh.checked_summary(3).is_err());
    let mut crossed_fork = fork_b.clone();
    crossed_fork.retained_controls = Some(fork_a.retained_controls.as_ref().unwrap().clone());
    assert!(
        crossed_fork.encode().is_err(),
        "checked receipt does not override the current registry"
    );
    drop(fork_a);
    drop(fork_b);
    drop(crossed_fork);
    drop(fresh);
    state.finish_finalized(0, 0).unwrap();
    state.audit_retained_controls().unwrap();
    let bytes = state.encode().unwrap();
    let reopened = State::decode_retained(
        &state.genesis,
        &fixture.trust,
        config,
        &bytes,
        &directory,
        page_context,
    )
    .unwrap();
    assert!(reopened == state);
    assert_eq!(
        reopened
            .checked_control_receipts()
            .collect::<Result<Vec<_>>>()
            .unwrap()
            .len(),
        65
    );
    assert_eq!(
        reopened
            .checked_control_receipt(first.identity().unwrap())
            .unwrap()
            .unwrap()
            .candidate,
        first.encode().unwrap()
    );
    // Selected roots remain context bound, and malformed current projections
    // cannot acquire validity merely by retaining an otherwise genuine root.
    let mut crossed = state.clone();
    crossed.live.get_mut(&pool).unwrap().metadata = "forged".into();
    assert!(crossed.encode().is_err());
    let mut truncated = state.retained_controls.as_ref().unwrap().encode();
    truncated.pop();
    assert!(
        state
            .retained_controls
            .as_ref()
            .unwrap()
            .select(&truncated)
            .is_err()
    );
    drop(reopened);
    drop(state);
    drop(before);
    drop(crossed);
    std::fs::remove_dir_all(directory).unwrap();
}
