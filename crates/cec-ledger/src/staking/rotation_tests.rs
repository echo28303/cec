//! Native/evidence reducer DATA with genuine admin/PoP and authenticated genesis.
//! The separate signed fixture establishes actual native cryptographic ingress.
use super::*;
use cec_nam::dpos::admin::{Context, Rotate};
fn initial() -> (State, Trust) {
    initial_profile(rotation_profile())
}
fn initial_profile(profile: Id) -> (State, Trust) {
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
                local_profile: profile,
            },
        )
        .unwrap(),
        f.trust.clone(),
    )
}
fn sign(state: &State, r: &mut Rotate, new: &SigningKey) {
    let admin = state
        .genesis
        .partition()
        .pools()
        .iter()
        .find(|p| p.registration.pool == r.pool)
        .unwrap()
        .registration
        .operator;
    let key = (0..4)
        .map(|i| SigningKey::from_bytes(&[52 + i * 2; 32]))
        .find(|k| k.verifying_key().to_bytes() == admin)
        .unwrap();
    r.admin_signature = key.sign(&r.admin_message().unwrap()).to_bytes();
    r.possession = new.sign(&r.possession_message().unwrap()).to_bytes();
}
pub(super) fn request(state: &State, pool: Id, new: &SigningKey) -> Rotate {
    let mut r = Rotate {
        context: Context {
            network: state.genesis.allocations().bootstrap().network,
            genesis: state.genesis.artifact_identity(),
            configuration: [9; 32],
            profile: state.genesis.context().proof,
            state_binding: state.binding(),
        },
        pool,
        old_key: state.account(pool).unwrap().consensus,
        new_key: new.verifying_key().to_bytes(),
        request_id: [8; 32],
        sequence: 1,
        admin_signature: [0; 64],
        possession: [0; 64],
    };
    sign(state, &mut r, new);
    r
}
fn begin(s: &mut State) {
    let h = s.height + 1;
    s.begin_finalized(h, h, 500, [h as u8 | 1; 32], [99; 32], &[])
        .unwrap();
}
fn finish(s: &mut State, trust: &Trust) {
    s.finish_finalized(0, 0).unwrap();
    let b = s.encode().unwrap();
    assert!(State::decode(&s.genesis, trust, s.config, &b).unwrap() == *s);
}
fn advance(s: &mut State, t: &Trust, to: u64) {
    while s.height < to {
        begin(s);
        finish(s, t);
    }
}
fn accept(s: &mut State, r: &Rotate) {
    let checked = s.check_rotation(r, r.context, &[]).unwrap();
    s.accept_rotation(&checked, 0).unwrap();
}
fn evidence(s: &mut State, pool: Id, identity: u8, reference: u64) {
    let h = s.height + 1;
    let mut observed = super::s07_evidence_tests::observation(identity, h, h, 500);
    observed.offense_height = reference;
    observed.offense_seconds = reference;
    let index = s.current.iter().position(|p| p.pool == pool).unwrap();
    let mut v = super::s07_evidence_tests::verdict(s, &observed, index);
    let power = s
        .authority_at(reference)
        .unwrap()
        .into_iter()
        .find(|p| p.pool == pool)
        .unwrap();
    v.reference_height = reference;
    v.trusted_height = reference;
    v.offenders = vec![EvidenceOffender {
        consensus: power.consensus,
        power: power.power,
        attribution_height: reference,
    }];
    super::s07_evidence_tests::apply(s, h, 500, &[observed], vec![v]).unwrap();
}
#[test]
fn rotation_routine_history_exact_retry_and_current_format() {
    let (mut s, t) = initial();
    let pool = s.current[0].pool;
    let old = s.account(pool).unwrap().consensus;
    let new = SigningKey::from_bytes(&[61; 32]);
    let r = request(&s, pool, &new);
    assert_eq!(
        hex::encode(rotation_profile()),
        "3a98cf7febbcd61ba462ccab9a8bb74575dcfc0d00fad63033eca86a6e4316e8"
    );
    assert!(s.config.pr01_h() && s.config.funded_entry() && s.config.financial_handover());
    assert_eq!(s.config.epoch_blocks(), 5);
    let bound = s.maximum_encoded_bytes().unwrap();
    assert!(bound <= MAX_STATE_BYTES);
    advance(&mut s, &t, 4);
    begin(&mut s);
    let promised = s.authority_at(6).unwrap();
    accept(&mut s, &r);
    let before = s.clone();
    let other = request(&s, s.current[1].pool, &SigningKey::from_bytes(&[62; 32]));
    let checked = s.check_rotation(&other, other.context, &[]).unwrap();
    assert_eq!(s.accept_rotation(&checked, 1), Err(Reject::Conflict));
    assert!(s == before);
    finish(&mut s, &t);
    assert_eq!(s.authority_at(6).unwrap(), promised);
    assert_eq!(s.consensus_at(pool, 6).unwrap(), Some(old));
    assert_eq!(s.consensus_at(pool, 7).unwrap(), Some(r.new_key));
    assert_eq!(s.rotation_receipt().unwrap().emitted_height, Some(5));
    assert_eq!(s.rotation_receipt().unwrap().effective_height, None);
    advance(&mut s, &t, 7);
    assert_eq!(s.rotation_receipt().unwrap().effective_height, Some(7));
    assert_eq!(s.consensus_at(pool, 1).unwrap(), Some(old));
    assert_eq!(s.account(pool).unwrap().consensus, old); // bootstrap equality retained
    assert_eq!(s.used_consensus_keys().len(), 5);
    let receipt = s.rotation_receipt().unwrap().clone();
    begin(&mut s);
    accept(&mut s, &r);
    finish(&mut s, &t);
    assert_eq!(s.rotation_receipt(), Some(&receipt));
    let b = s.encode().unwrap();
    assert_eq!(&b[..8], b"CECSTK\x14\x00");
    assert!(b.len() <= bound);
    let mut crossed = b.clone();
    crossed[..8].copy_from_slice(b"CECSTK\x13\x00");
    assert!(State::decode(&s.genesis, &t, s.config, &crossed).is_err());
    assert!(
        State::decode(
            &s.genesis,
            &t,
            Config {
                local_profile: s08_profile(),
                ..s.config
            },
            &b
        )
        .is_err()
    );
}
fn descriptor_data(s: &State, schema: &str) -> Vec<u8> {
    let members=s.genesis.partition().pools().iter().enumerate().map(|(i,p)|serde_json::json!({
        "cec_public_key_hex":hex::encode(SigningKey::from_bytes(&[90+i as u8;32]).verifying_key().to_bytes()),
        "comet_public_key_hex":hex::encode(p.registration.consensus),
        "transport_peer_id":libp2p_identity::Keypair::generate_ed25519().public().to_peer_id().to_string()})).collect::<Vec<_>>();
    cec_core::cj::encode(&serde_json::json!({"schema_version":schema,
        "genesis_artifact":hex::encode(s.genesis.artifact_identity()),"profile_id":hex::encode(s.genesis.context().proof),"roster":members,
        "consensus_limits":{"max_transaction_bytes":cec_nam::operation::MAX_CANDIDATE,"max_frame_bytes":131072,"max_checkpoint_bytes":1048576,"max_checkpoint_transactions":64},
        "resource_policy":{"weights":[1,1,1,1,1,1,1],"max_public_bytes":16777216,"max_work":"33554432"},
        "staking":{"initial_height":1,"protocol_minimum":2,"trust_seconds":TRUST_SECONDS,"evidence_seconds":EVIDENCE_SECONDS,
            "unbonding_seconds":UNBONDING_SECONDS,"local_profile_hex":hex::encode(s.config.local_profile)}})).unwrap()
}
#[test]
fn operational_entry_uses_the_bounded_rotation_and_is_an_exact_profile() {
    let (mut state, trust) = initial_profile(operational_entry_profile());
    let config = state.config();
    assert_eq!(
        hex::encode(config.local_profile),
        "c2e56a2695836bb25757fbcefd557ee0b62bbad1f32b9e3348054736772a911c"
    );
    assert_eq!(OPERATIONAL_ENTRY_BLOCK_INTERVAL_MS, 12_000);
    assert_eq!(config.epoch_blocks(), 5);
    assert!(config.operational_entry() && config.rotation_history() && config.pr01_h());
    assert!(config.funded_entry() && config.financial_handover());
    assert!(!config.rotation() && !config.rotation_removal() && !config.retirement());
    let schema = "cec-network-dpos-s08-operational-entry-local-v1";
    let parse = |bytes: &[u8]| {
        crate::NetworkDescriptor::parse_nam(
            bytes,
            &state.genesis,
            nam_artifacts(),
            crate::descriptor_digest(bytes),
        )
    };
    let raw = descriptor_data(&state, schema);
    let descriptor = parse(&raw).unwrap();
    assert!(descriptor.dpos_operational_entry());
    assert!(!descriptor.network_admission_allowed());
    let financial_slots = descriptor.financial_pool_slots().unwrap();
    assert_eq!(financial_slots.len(), 4);
    assert!(
        parse(&descriptor_data(
            &state,
            "cec-network-dpos-s08-rotation-core-v1"
        ))
        .is_err()
    );
    let mut crossed: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    crossed["staking"]["local_profile_hex"] = serde_json::json!(hex::encode(rotation_profile()));
    assert!(parse(&cec_core::cj::encode(&crossed).unwrap()).is_err());

    let pool = state.current[0].pool;
    let mut rotation = request(&state, pool, &SigningKey::from_bytes(&[61; 32]));
    rotation.context = descriptor.retirement_context(&state);
    sign(&state, &mut rotation, &SigningKey::from_bytes(&[61; 32]));
    let financial = crate::cec_roster(&descriptor, Some(&state), 1).unwrap();
    let keys = financial.keys().collect::<Vec<_>>();
    advance(&mut state, &trust, 2);
    begin(&mut state);
    accept(&mut state, &rotation);
    finish(&mut state, &trust);
    assert_eq!(state.rotation_receipt().unwrap().emitted_height, None);
    advance(&mut state, &trust, 6);
    assert_eq!(state.rotation_receipt().unwrap().emitted_height, Some(5));
    assert_eq!(state.rotation_receipt().unwrap().effective_height, None);
    assert_eq!(state.consensus_at(pool, 6).unwrap(), Some(rotation.old_key));
    assert_eq!(state.consensus_at(pool, 7).unwrap(), Some(rotation.new_key));
    advance(&mut state, &trust, 7);
    assert_eq!(state.rotation_receipt().unwrap().effective_height, Some(7));
    assert_eq!(state.used_consensus_keys().len(), 5);
    let next_financial = crate::cec_roster(&descriptor, Some(&state), 7).unwrap();
    assert_eq!(next_financial.keys().collect::<Vec<_>>(), keys);
    assert_ne!(next_financial.authority_tag(), financial.authority_tag());
    let bytes = state.encode().unwrap();
    assert_eq!(&bytes[..8], b"CECSTK\x14\x00");
    assert!(
        State::decode(
            &state.genesis,
            &trust,
            Config {
                local_profile: rotation_profile(),
                ..config
            },
            &bytes,
        )
        .is_err()
    );
}

#[test]
fn operational_entry_proposal_previews_genuine_rotate_without_native_record() {
    let (state, trust) = initial_profile(operational_entry_profile());
    let raw = descriptor_data(&state, "cec-network-dpos-s08-operational-entry-local-v1");
    let crypto = crate::NativeCrypto::new();
    let ledger = crate::Ledger::initialize_nam(
        &crypto,
        nam_artifacts(),
        &raw,
        state.genesis.bytes(),
        &crate::InitializationTrust {
            genesis: trust,
            descriptor: crate::descriptor_digest(&raw),
        },
    )
    .unwrap();
    let staking = ledger.staking().unwrap();
    let key = SigningKey::from_bytes(&[61; 32]);
    let mut rotation = request(staking, staking.current[0].pool, &key);
    rotation.context = ledger.descriptor().retirement_context(staking);
    sign(staking, &mut rotation, &key);
    let mut entry = Vec::new();
    cec_core::wire::put_bytes(&mut entry, &rotation.encode().unwrap()).unwrap();

    let proposal = crate::BlockContext {
        height: 1,
        engine_hash: None,
        time: Some(crate::ConsensusTime {
            seconds: 1,
            nanos: 0,
        }),
    };
    assert!(staking.committed_native_context(1).is_err());
    let original_hash = ledger.state_hash();
    ledger
        .validate_operational_entry_rotation(&crypto, proposal, &entry)
        .unwrap();
    assert!(ledger.staking().unwrap().rotation_receipt().is_none());
    assert_eq!(ledger.state_hash(), original_hash);
    assert!(
        ledger
            .prepare_with_context(&crypto, proposal, &[entry.clone()])
            .is_err()
    );

    // Reducer DATA only. Real signed Comet evidence runs through the separately
    // pinned verifier before this same finalized evaluator.
    let finalized = crate::BlockContext {
        engine_hash: Some([7; 32]),
        ..proposal
    };
    let native = crate::NativeBlockInput {
        current: native_powers(staking.authority_at(1).unwrap()),
        next: native_powers(staking.authority_at(2).unwrap()),
        evidence_hash: [99; 32],
        evidence: vec![],
    };
    let mut view = crate::state_view::MemoryView { ledger: &ledger };
    let evaluated =
        crate::state_view::Evaluator::new(&mut view, ledger.descriptor(), ledger.context())
            .with_block_context(finalized)
            .with_native_context(&native)
            .evaluate(&crypto, 1, &[entry])
            .unwrap();
    let receipt = evaluated
        .effects
        .staking
        .as_ref()
        .unwrap()
        .rotation_receipt()
        .unwrap();
    assert_eq!(receipt.request, rotation);
    assert_eq!(receipt.accepted_height, 1);
    assert_eq!(receipt.emitted_height, None);
}

#[test]
fn rotation_forbidden_keys_and_stable_original_financial_mapping() {
    let (mut s, t) = initial();
    let pool = s.current[0].pool;
    let new = SigningKey::from_bytes(&[61; 32]);
    for seed in [52, 53, 55, 57, 59, 90] {
        let k = SigningKey::from_bytes(&[seed; 32]);
        if k.verifying_key().to_bytes() == s.account(pool).unwrap().consensus {
            continue;
        }
        let mut r = request(&s, pool, &k);
        sign(&s, &mut r, &k);
        assert!(
            s.check_rotation(
                &r,
                r.context,
                &[SigningKey::from_bytes(&[90; 32]).verifying_key().to_bytes()]
            )
            .is_err()
        );
    }
    let raw = descriptor_data(&s, "cec-network-dpos-s08-rotation-core-v1");
    let d = crate::NetworkDescriptor::parse_nam(
        &raw,
        &s.genesis,
        nam_artifacts(),
        crate::descriptor_digest(&raw),
    )
    .unwrap();
    let before = crate::cec_roster(&d, Some(&s), 1).unwrap();
    let keys = before.keys().collect::<Vec<_>>();
    let slots = d.financial_pool_slots().unwrap();
    assert_eq!(slots.len(), 4);
    let v: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    for mode in 0..3 {
        let mut bad = v.clone();
        if mode == 0 {
            bad["roster"].as_array_mut().unwrap().pop();
        } else if mode == 1 {
            bad["roster"][1]["comet_public_key_hex"] =
                bad["roster"][0]["comet_public_key_hex"].clone();
        } else {
            bad["roster"][0]["comet_public_key_hex"] =
                serde_json::json!(hex::encode(new.verifying_key().to_bytes()));
        }
        let bytes = cec_core::cj::encode(&bad).unwrap();
        assert!(
            crate::NetworkDescriptor::parse_nam(
                &bytes,
                &s.genesis,
                nam_artifacts(),
                crate::descriptor_digest(&bytes)
            )
            .is_err()
        );
    }
    let mut changed = v.clone();
    changed["roster"][0]["cec_public_key_hex"] = serde_json::json!(hex::encode(
        SigningKey::from_bytes(&[94; 32]).verifying_key().to_bytes()
    ));
    let changed = cec_core::cj::encode(&changed).unwrap();
    assert!(
        crate::NetworkDescriptor::parse_nam(
            &changed,
            &s.genesis,
            nam_artifacts(),
            crate::descriptor_digest(&raw)
        )
        .is_err()
    );
    let mut r = request(&s, pool, &new);
    r.context = d.retirement_context(&s);
    sign(&s, &mut r, &new);
    advance(&mut s, &t, 4);
    begin(&mut s);
    accept(&mut s, &r);
    finish(&mut s, &t);
    advance(&mut s, &t, 7);
    let after = crate::cec_roster(&d, Some(&s), 7).unwrap();
    assert_eq!(after.keys().collect::<Vec<_>>(), keys);
    assert_eq!(d.financial_pool_slots().unwrap(), slots);
    assert_ne!(before.authority_tag(), after.authority_tag());
}
#[test]
fn rotation_security_before_emission_does_not_invent_successor_e() {
    let (mut s, t) = initial();
    let pool = s.current[0].pool;
    let new = SigningKey::from_bytes(&[61; 32]);
    let r = request(&s, pool, &new);
    begin(&mut s);
    accept(&mut s, &r);
    finish(&mut s, &t);
    evidence(&mut s, pool, 201, 1);
    advance(&mut s, &t, 7);
    assert!(s.rotation_receipt().unwrap().emitted_height.is_none());
    assert!(s.rotation_receipt().unwrap().effective_height.is_none());
    assert_eq!(s.consensus_at(pool, 7).unwrap(), None);
    assert!(s.history.contains_key(&7)); // an unrelated vector at E is insufficient
    let mut forged = s.clone();
    forged.rotation.as_mut().unwrap().effective_height = Some(7);
    assert!(forged.encode().is_err());
    begin(&mut s);
    accept(&mut s, &r);
    finish(&mut s, &t); // exact retry after tombstone
    let (mut known, t) = initial();
    advance(&mut known, &t, 1);
    let target = known.current[0].pool;
    evidence(&mut known, target, 202, 1);
    begin(&mut known);
    let r = request(&known, target, &new);
    let checked = known.check_rotation(&r, r.context, &[]).unwrap();
    let before = known.clone();
    assert_eq!(
        known.accept_rotation(&checked, 0),
        Err(Reject::Authorization)
    );
    assert!(known == before);
}
#[test]
fn rotation_promised_key_survives_until_security_boundary_and_event_does_not_reset() {
    let (mut s, t) = initial();
    let pool = s.current[0].pool;
    let new = SigningKey::from_bytes(&[61; 32]);
    let r = request(&s, pool, &new);
    advance(&mut s, &t, 4);
    begin(&mut s);
    accept(&mut s, &r);
    finish(&mut s, &t);
    let promised = s.authority_at(7).unwrap();
    evidence(&mut s, pool, 203, 1);
    assert_eq!(s.authority_at(7).unwrap(), promised);
    advance(&mut s, &t, 7);
    assert_eq!(s.rotation_receipt().unwrap().effective_height, Some(7));
    evidence(&mut s, pool, 204, 7); // new-key evidence, same stable lifetime event
    assert_eq!(s.serious_events().len(), 1);
    assert_eq!(
        s.serious_event(pool).unwrap().historical_consensus,
        r.old_key
    );
    assert!(s.consensus_key_tombstoned(r.old_key) && s.consensus_key_tombstoned(r.new_key));
    assert_eq!(s.consensus_at(pool, 8).unwrap(), None);
    assert_eq!(s.rotation_receipt().unwrap().effective_height, Some(7));
    let b = s.encode().unwrap();
    State::decode(&s.genesis, &t, s.config, &b).unwrap();
}
